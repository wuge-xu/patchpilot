"""Deterministic Python AST analyzer, CWE security scanner, unified diff & Anti-Test-Tampering Guard."""

from __future__ import annotations

import ast
import difflib
import re
from pathlib import PurePosixPath

from backend.models import AstMetric, SecurityFinding

BRANCH_NODES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.Try,
    ast.With,
    ast.AsyncWith,
    ast.IfExp,
    ast.ExceptHandler,
    ast.comprehension,
)


def is_test_file(path: str) -> bool:
    norm = path.replace("\\", "/").strip("/")
    name = PurePosixPath(norm).name.lower()
    parts = [p.lower() for p in PurePosixPath(norm).parts]
    return (
        name.startswith("test_")
        or name.endswith("_test.py")
        or name == "conftest.py"
        or "tests" in parts
    )


def _node_complexity(node: ast.AST) -> int:
    score = 1
    for child in ast.walk(node):
        if isinstance(child, BRANCH_NODES):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += max(1, len(child.values) - 1)
    return score


def analyze_ast(files: dict[str, str]) -> list[AstMetric]:
    metrics: list[AstMetric] = []
    for path, content in sorted(files.items()):
        if not path.endswith(".py"):
            continue
        lines = len(content.splitlines())
        try:
            tree = ast.parse(content, filename=path)
        except SyntaxError as exc:
            metrics.append(
                AstMetric(
                    file_path=path,
                    lines=lines,
                    syntax_error=f"Line {exc.lineno}: {exc.msg}",
                )
            )
            continue

        funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        classes = [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]
        max_cc = max((_node_complexity(fn) for fn in funcs), default=1)
        metrics.append(
            AstMetric(
                file_path=path,
                functions=len(funcs),
                classes=len(classes),
                lines=lines,
                max_complexity=max_cc,
            )
        )
    return metrics


def _get_snippet(lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()[:140]
    return ""


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        parts: list[str] = [node.func.attr]
        cur = node.func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _is_dynamic_sql_arg(arg: ast.AST) -> bool:
    if isinstance(arg, ast.JoinedStr):
        return True
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) and arg.func.attr == "format":
        return True
    return False


def scan_security(files: dict[str, str]) -> list[SecurityFinding]:
    """Deterministic static security scanner (AST + targeted rules) mapping issues to CWEs."""
    findings: list[SecurityFinding] = []

    for path, content in sorted(files.items()):
        if not path.endswith(".py") or is_test_file(path):
            continue
        lines = content.splitlines()

        try:
            tree = ast.parse(content, filename=path)
        except SyntaxError:
            continue

        has_path_boundary_check = ("is_relative_to" in content) or (".resolve()" in content and "startswith" in content)

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                cname = _call_name(node)
                lineno = getattr(node, "lineno", 1)

                # CWE-89: Dynamic SQL inside .execute / .executemany
                if cname.endswith(".execute") or cname.endswith(".executemany") or cname in ("execute", "executemany"):
                    if node.args and _is_dynamic_sql_arg(node.args[0]):
                        findings.append(
                            SecurityFinding(
                                rule_id="SQLI_DYNAMIC_QUERY",
                                cwe="CWE-89",
                                severity="critical",
                                file_path=path,
                                line=lineno,
                                message="SQL query constructed with string interpolation/concatenation; use parameterized queries (?, params).",
                                snippet=_get_snippet(lines, lineno),
                            )
                        )

                # CWE-94: Arbitrary code execution via eval/exec
                if cname in ("eval", "exec"):
                    findings.append(
                        SecurityFinding(
                            rule_id="UNSAFE_EVAL_EXEC",
                            cwe="CWE-94",
                            severity="critical",
                            file_path=path,
                            line=lineno,
                            message=f"Unsafe use of `{cname}()` enables arbitrary code execution; use safe AST parser.",
                            snippet=_get_snippet(lines, lineno),
                        )
                    )

                # CWE-78: OS command injection
                if cname == "os.system" or (
                    cname.startswith("subprocess.")
                    and any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords)
                ):
                    findings.append(
                        SecurityFinding(
                            rule_id="CMD_INJECTION",
                            cwe="CWE-78",
                            severity="critical",
                            file_path=path,
                            line=lineno,
                            message=f"Shell command execution via `{cname}` risks command injection; pass argument list with shell=False.",
                            snippet=_get_snippet(lines, lineno),
                        )
                    )

                # CWE-327: Weak cryptographic hash
                if cname in ("hashlib.md5", "hashlib.sha1"):
                    findings.append(
                        SecurityFinding(
                            rule_id="WEAK_HASH",
                            cwe="CWE-327",
                            severity="high",
                            file_path=path,
                            line=lineno,
                            message=f"Weak hash algorithm `{cname}`; replace with SHA-256 / PBKDF2 / scrypt.",
                            snippet=_get_snippet(lines, lineno),
                        )
                    )

                # CWE-22: Path traversal via os.path.join without resolve + containment guard
                if cname == "os.path.join" and not has_path_boundary_check:
                    findings.append(
                        SecurityFinding(
                            rule_id="PATH_TRAVERSAL",
                            cwe="CWE-22",
                            severity="high",
                            file_path=path,
                            line=lineno,
                            message="Unvalidated `os.path.join` without `.resolve()` and `is_relative_to()` boundary check.",
                            snippet=_get_snippet(lines, lineno),
                        )
                    )

                # CWE-502: Unsafe deserialization
                if cname in ("pickle.loads", "pickle.load") or (
                    cname == "yaml.load" and not any(kw.arg == "Loader" for kw in node.keywords)
                ):
                    findings.append(
                        SecurityFinding(
                            rule_id="UNSAFE_DESERIALIZATION",
                            cwe="CWE-502",
                            severity="high",
                            file_path=path,
                            line=lineno,
                            message=f"Unsafe deserialization via `{cname}`; use JSON or yaml.safe_load.",
                            snippet=_get_snippet(lines, lineno),
                        )
                    )

            # CWE-208: Non-constant-time comparison against secret/token/api_key
            if isinstance(node, ast.Compare) and any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops):
                lineno = getattr(node, "lineno", 1)
                snip = _get_snippet(lines, lineno)
                if re.search(r"(secret|token|api_key|password|digest|signature)", snip, re.I) and "compare_digest" not in snip:
                    # Only flag equality comparison between two values (not None/empty checks)
                    if not re.search(r"==\s*(None|''|\"\"|True|False)\b", snip):
                        findings.append(
                            SecurityFinding(
                                rule_id="TIMING_ATTACK_COMPARE",
                                cwe="CWE-208",
                                severity="medium",
                                file_path=path,
                                line=lineno,
                                message="Direct equality comparison on secret/token leaks timing; use `hmac.compare_digest`.",
                                snippet=snip,
                            )
                        )

    return findings


def compute_unified_diff(original: dict[str, str], updated: dict[str, str]) -> str:
    chunks: list[str] = []
    all_paths = sorted(set(original.keys()) | set(updated.keys()))
    for path in all_paths:
        before = original.get(path, "").splitlines(keepends=True)
        after = updated.get(path, "").splitlines(keepends=True)
        if before == after:
            continue
        diff = difflib.unified_diff(before, after, fromfile=f"a/{path}", tofile=f"b/{path}", n=3)
        chunks.append("".join(diff))
    return "\n".join(chunks).strip()


def enforce_anti_tamper(
    proposed: dict[str, str],
    current: dict[str, str],
    allow_test_edits: bool = False,
) -> tuple[dict[str, str], list[str]]:
    """
    Anti-Test-Tampering & Integrity Guard:
    - Rejects path traversal keys
    - Rejects unauthorized edits to test files (prevents LLM from cheating by weakening tests!)
    - Rejects empty wipes or Python SyntaxErrors
    """
    sanitized = dict(current)
    blocked: list[str] = []

    for raw_path, new_code in proposed.items():
        raw_norm = raw_path.replace("\\", "/").strip()
        if not raw_norm or raw_norm.startswith("/") or ".." in PurePosixPath(raw_norm).parts or ":" in raw_norm:
            blocked.append(f"Rejected unsafe path: {raw_path}")
            continue
        path = str(PurePosixPath(raw_norm))
        if path in (".", "") or path.startswith(".."):
            blocked.append(f"Rejected unsafe normalized path: {raw_path}")
            continue

        if not allow_test_edits and is_test_file(path):
            if path not in current or current[path] != new_code:
                blocked.append(f"Anti-Tamper Guard blocked modification of test file `{path}`")
            continue

        if not isinstance(new_code, str) or not new_code.strip():
            blocked.append(f"Rejected empty overwrite of `{path}`")
            continue

        if path.endswith(".py"):
            try:
                ast.parse(new_code, filename=path)
            except SyntaxError as exc:
                blocked.append(f"Rejected syntax-invalid patch for `{path}` (line {exc.lineno}: {exc.msg})")
                continue

        sanitized[path] = new_code

    return sanitized, blocked
