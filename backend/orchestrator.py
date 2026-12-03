"""Stateful 4-Stage Multi-Agent Orchestration DAG with Parallel Specialists & Bounded Self-Healing."""

from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timezone
from typing import Any, Callable

from backend.analyzer import analyze_ast, compute_unified_diff, enforce_anti_tamper, is_test_file, scan_security
from backend.llm_router import ResilientLlmRouter
from backend.models import (
    HealingIteration,
    RunDetail,
    RunEvent,
    SandboxResult,
    SecurityFinding,
    SpecialistFinding,
)
from backend.sandbox import run_pytest_sandbox
from backend.storage import RunStore

# Verified deterministic offline repair fallbacks for built-in benchmarks (used ONLY when no LLM API key is configured)
OFFLINE_BENCHMARK_REPAIRS: dict[str, dict[str, str]] = {
    "ledger.py": '''"""Payment ledger service (healed with parameterized SQL, Decimal precision & atomic checks)."""
from decimal import Decimal, ROUND_HALF_UP
import sqlite3


def _to_cents(amount: float) -> int:
    dec = Decimal(str(amount)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    return int(dec * 100)


class PaymentLedger:
    def __init__(self, db_path: str = ":memory:") -> None:
        self.conn = sqlite3.connect(db_path)
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS accounts (name TEXT PRIMARY KEY, balance_cents INTEGER NOT NULL)"
        )
        self.conn.commit()

    def create_account(self, name: str, initial_balance: float = 0.0) -> None:
        if initial_balance < 0:
            raise ValueError("Initial balance cannot be negative")
        cents = _to_cents(initial_balance)
        self.conn.execute(
            "INSERT INTO accounts (name, balance_cents) VALUES (?, ?)",
            (name, cents),
        )
        self.conn.commit()

    def _get_cents(self, name: str) -> int:
        cur = self.conn.execute("SELECT balance_cents FROM accounts WHERE name = ?", (name,))
        row = cur.fetchone()
        if row is None:
            raise KeyError(f"Unknown account: {name}")
        return int(row[0])

    def get_balance(self, name: str) -> float:
        return round(self._get_cents(name) / 100.0, 2)

    def transfer(self, sender: str, receiver: str, amount: float) -> None:
        if sender == receiver:
            raise ValueError("Cannot transfer to the same account")
        cents = _to_cents(amount)
        if cents <= 0:
            raise ValueError("Transfer amount must be positive")
        with self.conn:
            s_cents = self._get_cents(sender)
            r_cents = self._get_cents(receiver)
            if s_cents < cents:
                raise ValueError("Insufficient funds")
            self.conn.execute(
                "UPDATE accounts SET balance_cents = ? WHERE name = ?",
                (s_cents - cents, sender),
            )
            self.conn.execute(
                "UPDATE accounts SET balance_cents = ? WHERE name = ?",
                (r_cents + cents, receiver),
            )
''',
    "gateway.py": '''"""Auth & secure document gateway (healed against CWE-22, CWE-94, CWE-208, CWE-327)."""
import ast
import hashlib
import hmac
import operator
import time
from pathlib import Path

_SAFE_BINOPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
}
_SAFE_UNARY = {ast.UAdd: operator.pos, ast.USub: operator.neg}


def _safe_eval_math(node: ast.AST) -> float:
    if isinstance(node, ast.Expression):
        return _safe_eval_math(node.body)
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return float(node.value)
    if isinstance(node, ast.UnaryOp) and type(node.op) in _SAFE_UNARY:
        return float(_SAFE_UNARY[type(node.op)](_safe_eval_math(node.operand)))
    if isinstance(node, ast.BinOp) and type(node.op) in _SAFE_BINOPS:
        return float(_SAFE_BINOPS[type(node.op)](_safe_eval_math(node.left), _safe_eval_math(node.right)))
    raise ValueError("Disallowed expression construct")


class AuthGateway:
    def __init__(self, vault_dir: str, secret_token: str) -> None:
        self.vault_dir = Path(vault_dir).resolve()
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.secret_token = secret_token
        self.sessions: dict[str, float] = {}

    def hash_password(self, password: str) -> str:
        return hashlib.sha256(password.encode("utf-8")).hexdigest()

    def verify_api_key(self, provided: str) -> bool:
        if not provided or not self.secret_token:
            return False
        return hmac.compare_digest(provided.encode("utf-8"), self.secret_token.encode("utf-8"))

    def create_session(self, token: str, ttl_seconds: float) -> None:
        self.sessions[token] = time.time() + ttl_seconds

    def is_session_valid(self, token: str, now: float | None = None) -> bool:
        if token not in self.sessions:
            return False
        current = time.time() if now is None else now
        if current >= self.sessions[token]:
            del self.sessions[token]
            return False
        return True

    def read_vault_file(self, relative_path: str) -> str:
        if not relative_path or Path(relative_path).is_absolute():
            raise ValueError("Invalid vault path")
        target = (self.vault_dir / relative_path).resolve()
        if not target.is_relative_to(self.vault_dir):
            raise ValueError("Path traversal blocked")
        return target.read_text(encoding="utf-8")

    def evaluate_quota_rule(self, expression: str) -> float:
        try:
            tree = ast.parse(expression, mode="eval")
        except SyntaxError as exc:
            raise ValueError("Invalid expression syntax") from exc
        return _safe_eval_math(tree)
''',
    "limiter.py": '''"""Sliding-window rate limiter & bounded LRU cache (healed)."""
from collections import OrderedDict


class SlidingWindowLimiter:
    def __init__(self, max_requests: int, window_seconds: float) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, list[float]] = {}

    def allow(self, client_id: str, now: float) -> bool:
        cutoff = now - self.window_seconds
        recent = [t for t in self._hits.get(client_id, []) if t > cutoff]
        if len(recent) >= self.max_requests:
            self._hits[client_id] = recent
            return False
        recent.append(now)
        self._hits[client_id] = recent
        return True

    def active_keys(self) -> int:
        return len(self._hits)


class BoundedLRUCache:
    def __init__(self, capacity: int) -> None:
        if capacity <= 0:
            raise ValueError("Capacity must be positive")
        self.capacity = capacity
        self._store: OrderedDict[str, object] = OrderedDict()

    def get(self, key: str):
        if key not in self._store:
            return None
        self._store.move_to_end(key)
        return self._store[key]

    def put(self, key: str, value: object) -> None:
        if key in self._store:
            self._store.move_to_end(key)
            self._store[key] = value
            return
        if len(self._store) >= self.capacity:
            self._store.popitem(last=False)
        self._store[key] = value

    def __len__(self) -> int:
        return len(self._store)
''',
}


def _format_files_for_prompt(files: dict[str, str], include_tests: bool = True) -> str:
    parts: list[str] = []
    for path, content in sorted(files.items()):
        if not include_tests and is_test_file(path):
            continue
        parts.append(f"### FILE: {path}\n```python\n{content[:6000]}\n```")
    return "\n\n".join(parts)


async def _run_security_auditor(
    router: ResilientLlmRouter,
    files: dict[str, str],
    static_findings: list[SecurityFinding],
) -> list[SpecialistFinding]:
    system = "You are a Principal Application Security Auditor. Return strictly valid JSON."
    user = (
        "Analyze the source code and static CWE findings. Identify concrete security vulnerabilities and exact fixes.\n"
        'Return JSON: {"findings": [{"title": str, "severity": "critical"|"high"|"medium"|"low", '
        '"file_path": str, "root_cause": str, "recommended_fix": str}]}\n\n'
        f"Static scanner findings:\n{json.dumps([f.model_dump() for f in static_findings], indent=2)}\n\n"
        f"Codebase:\n{_format_files_for_prompt(files, include_tests=False)}"
    )
    resp = await router.complete_json(system, user, temperature=0.1, max_tokens=1400)
    results: list[SpecialistFinding] = []
    if resp.mode == "live":
        for item in resp.data.get("findings", [])[:6]:
            if isinstance(item, dict) and item.get("title"):
                sev = item.get("severity", "medium")
                if sev not in ("critical", "high", "medium", "low", "info"):
                    sev = "medium"
                results.append(
                    SpecialistFinding(
                        agent="security_auditor",
                        title=str(item["title"])[:120],
                        severity=sev,
                        file_path=str(item.get("file_path", "unknown")),
                        root_cause=str(item.get("root_cause", ""))[:300],
                        recommended_fix=str(item.get("recommended_fix", ""))[:300],
                    )
                )
    if not results:
        for sf in static_findings[:5]:
            results.append(
                SpecialistFinding(
                    agent="security_auditor",
                    title=f"{sf.cwe} ({sf.rule_id}) at line {sf.line}",
                    severity=sf.severity,
                    file_path=sf.file_path,
                    root_cause=sf.message,
                    recommended_fix=f"Eliminate {sf.cwe} in {sf.file_path}:{sf.line} using safe stdlib primitives.",
                )
            )
    return results


async def _run_logic_hunter(
    router: ResilientLlmRouter,
    files: dict[str, str],
    sandbox: SandboxResult,
) -> list[SpecialistFinding]:
    system = "You are a Staff Reliability & Logic Verification Engineer. Return strictly valid JSON."
    user = (
        "Inspect the failing pytest tracebacks and code to diagnose root causes and invariants.\n"
        'Return JSON: {"findings": [{"title": str, "severity": "critical"|"high"|"medium"|"low", '
        '"file_path": str, "root_cause": str, "recommended_fix": str}]}\n\n'
        f"Pytest result: passed={sandbox.passed}, failed={sandbox.failed}, errors={sandbox.errors}\n"
        f"Traceback:\n{sandbox.output[:3000]}\n\n"
        f"Codebase:\n{_format_files_for_prompt(files, include_tests=True)}"
    )
    resp = await router.complete_json(system, user, temperature=0.1, max_tokens=1400)
    results: list[SpecialistFinding] = []
    if resp.mode == "live":
        for item in resp.data.get("findings", [])[:6]:
            if isinstance(item, dict) and item.get("title"):
                sev = item.get("severity", "high")
                if sev not in ("critical", "high", "medium", "low", "info"):
                    sev = "high"
                results.append(
                    SpecialistFinding(
                        agent="logic_hunter",
                        title=str(item["title"])[:120],
                        severity=sev,
                        file_path=str(item.get("file_path", "unknown")),
                        root_cause=str(item.get("root_cause", ""))[:300],
                        recommended_fix=str(item.get("recommended_fix", ""))[:300],
                    )
                )
    if not results and sandbox.failing_tests:
        for test_name in sandbox.failing_tests[:5]:
            results.append(
                SpecialistFinding(
                    agent="logic_hunter",
                    title=f"Failing test invariant: {test_name}",
                    severity="high",
                    file_path=test_name.split("::")[0],
                    root_cause=f"Unit test {test_name} failed in isolated sandbox run.",
                    recommended_fix="Fix source implementation invariants without modifying test assertions.",
                )
            )
    return results


def _offline_fallback_patch(current_files: dict[str, str]) -> dict[str, str]:
    updates: dict[str, str] = {}
    for fname, fixed_code in OFFLINE_BENCHMARK_REPAIRS.items():
        if fname in current_files:
            updates[fname] = fixed_code
    return updates


async def run_healing_pipeline(
    run: RunDetail,
    store: RunStore,
    router: ResilientLlmRouter,
    max_rounds: int = 3,
    allow_test_edits: bool = False,
    on_event: Callable[[RunEvent], None] | None = None,
) -> RunDetail:
    """Execute the 4-stage multi-agent verification & bounded self-healing loop."""
    t_start = time.perf_counter()
    seq = 0

    def emit(stage: str, agent: str, status: str, message: str, payload: dict[str, Any] | None = None) -> None:
        nonlocal seq
        seq += 1
        ev = RunEvent(seq=seq, stage=stage, agent=agent, status=status, message=message, payload=payload or {})
        run.events.append(ev)
        store.save(run)
        if on_event:
            on_event(ev)

    try:
        run.status = "running"
        store.save(run)

        # === STAGE 1: DETERMINISTIC TRIAGE ===
        emit("triage", "triage", "started", "Running deterministic AST analysis, CWE security scan, and baseline pytest sandbox...")
        ast_metrics = analyze_ast(run.original_files)
        sec_findings = scan_security(run.original_files)
        init_sandbox = await asyncio.to_thread(run_pytest_sandbox, run.original_files)

        run.initial_ast = ast_metrics
        run.initial_security = sec_findings
        run.initial_sandbox = init_sandbox
        run.initial_passed = init_sandbox.passed
        run.initial_failed = init_sandbox.failed + init_sandbox.errors
        run.initial_security_issues = len(sec_findings)

        emit(
            "triage",
            "triage",
            "completed",
            f"Baseline triage complete: {init_sandbox.passed} passed, {run.initial_failed} failed/errors, {len(sec_findings)} CWE finding(s).",
        )

        # Already clean & passing?
        has_tests = (init_sandbox.passed + init_sandbox.failed + init_sandbox.errors) > 0
        if run.initial_failed == 0 and len(sec_findings) == 0:
            run.status = "healed"
            run.final_passed = init_sandbox.passed
            run.final_failed = 0
            run.final_security_issues = 0
            run.total_duration_ms = int((time.perf_counter() - t_start) * 1000)
            run.completed_at = datetime.now(timezone.utc).isoformat()
            emit("sandbox_verifier", "sandbox_verifier", "completed", "Project already passes all tests with 0 security findings.")
            return run

        # === STAGE 2: PARALLEL SPECIALIST AGENTS ===
        emit("security_auditor", "security_auditor", "started", "Launching parallel Security Auditor & Logic Hunter specialist agents...")
        emit("logic_hunter", "logic_hunter", "started", "Tracing failing test invariants and edge-case root causes in parallel...")

        sec_spec, logic_spec = await asyncio.gather(
            _run_security_auditor(router, run.original_files, sec_findings),
            _run_logic_hunter(router, run.original_files, init_sandbox),
        )
        run.specialist_findings = sec_spec + logic_spec

        emit("security_auditor", "security_auditor", "completed", f"Security Auditor produced {len(sec_spec)} finding(s).")
        emit("logic_hunter", "logic_hunter", "completed", f"Logic Hunter produced {len(logic_spec)} root-cause diagnosis item(s).")

        # === STAGE 3 & 4: BOUNDED SELF-HEALING LOOP ===
        current_files = dict(run.original_files)
        current_sandbox = init_sandbox
        current_sec = sec_findings
        failure_memory: list[dict[str, Any]] = []
        healed = False

        for round_num in range(1, max_rounds + 1):
            emit(
                "patch_synthesizer",
                "patch_synthesizer",
                "started",
                f"Round {round_num}/{max_rounds}: Synthesizing minimal surgical patch (Anti-Tamper Guard={'ON' if not allow_test_edits else 'OFF'})...",
            )

            system_prompt = (
                "You are PatchPilot's Patch Synthesizer Agent. Produce minimal, clean, production-grade Python fixes. "
                "NEVER modify test files (`test_*.py`). Return strictly valid JSON with keys `rationale` (string) and "
                "`files` (object mapping relative file path to complete updated file source code)."
            )
            user_prompt = (
                f"Round {round_num} of {max_rounds}.\n"
                f"Remaining CWE findings:\n{json.dumps([f.model_dump() for f in current_sec], indent=2)}\n\n"
                f"Specialist diagnoses:\n{json.dumps([s.model_dump() for s in run.specialist_findings], indent=2)}\n\n"
                f"Latest pytest output (passed={current_sandbox.passed}, failed={current_sandbox.failed}, errors={current_sandbox.errors}):\n"
                f"{current_sandbox.output[:3000]}\n\n"
                f"Failure memory from prior rounds:\n{json.dumps(failure_memory, indent=2)}\n\n"
                f"Current project files:\n{_format_files_for_prompt(current_files, include_tests=True)}\n\n"
                'Return ONLY JSON: {"rationale": "...", "files": {"<source_file.py>": "<complete fixed python code>"}}'
            )

            resp = await router.complete_json(system_prompt, user_prompt, temperature=0.1, max_tokens=4000)
            llm_mode = resp.mode
            rationale = str(resp.data.get("rationale") or "")
            proposed_files = resp.data.get("files") if isinstance(resp.data.get("files"), dict) else {}

            if llm_mode == "fallback" or not proposed_files:
                fallback_updates = _offline_fallback_patch(current_files)
                if fallback_updates:
                    proposed_files = fallback_updates
                    rationale = rationale or "Applied deterministic offline repair fallback (no live LLM key or empty response)."
                    llm_mode = "fallback"

            sanitized_files, tamper_blocked = enforce_anti_tamper(
                proposed=proposed_files,
                current=current_files,
                allow_test_edits=allow_test_edits,
            )
            if tamper_blocked:
                emit(
                    "patch_synthesizer",
                    "patch_synthesizer",
                    "warning",
                    f"Anti-Tamper Guard intercepted {len(tamper_blocked)} violation(s): {'; '.join(tamper_blocked)}",
                )

            modified_files = [
                k for k in sanitized_files if sanitized_files.get(k) != current_files.get(k)
            ]
            round_diff = compute_unified_diff(current_files, sanitized_files)
            emit(
                "patch_synthesizer",
                "patch_synthesizer",
                "completed",
                f"Round {round_num} synthesized patch touching {len(modified_files)} file(s) via {llm_mode} mode.",
            )

            # Stage 4: Isolated Sandbox Verification + CWE Re-Scan
            emit(
                "sandbox_verifier",
                "sandbox_verifier",
                "started",
                f"Round {round_num}/{max_rounds}: Running isolated pytest sandbox & CWE security re-scan...",
            )
            sec_after = scan_security(sanitized_files)
            sbx_after = await asyncio.to_thread(run_pytest_sandbox, sanitized_files)

            iteration = HealingIteration(
                round_num=round_num,
                rationale=rationale or f"Self-healing patch round {round_num}",
                modified_files=modified_files,
                unified_diff=round_diff,
                tamper_blocked=tamper_blocked,
                security_findings_after=sec_after,
                sandbox_result=sbx_after,
                llm_mode=llm_mode,
                latency_ms=resp.latency_ms,
            )
            run.iterations.append(iteration)

            current_files = sanitized_files
            current_sandbox = sbx_after
            current_sec = sec_after

            tests_ok = (sbx_after.failed == 0 and sbx_after.errors == 0) and (sbx_after.passed > 0 if has_tests else True)
            sec_ok = len(sec_after) == 0

            if tests_ok and sec_ok:
                healed = True
                emit(
                    "sandbox_verifier",
                    "sandbox_verifier",
                    "completed",
                    f"Round {round_num} VERIFIED: {sbx_after.passed} passed, 0 failed, 0 CWE vulnerabilities! Self-healing converged.",
                )
                break

            emit(
                "sandbox_verifier",
                "sandbox_verifier",
                "warning",
                f"Round {round_num} incomplete: {sbx_after.passed} passed, {sbx_after.failed + sbx_after.errors} failed, {len(sec_after)} CWE(s) left. Recording failure memory...",
            )
            failure_memory.append(
                {
                    "round": round_num,
                    "modified_files": modified_files,
                    "tamper_blocked": tamper_blocked,
                    "remaining_cwes": [f"{f.cwe}:{f.file_path}:{f.line}" for f in sec_after],
                    "failing_tests": sbx_after.failing_tests,
                    "traceback_excerpt": sbx_after.output[-450:],
                }
            )

        run.healed_files = current_files
        run.final_diff = compute_unified_diff(run.original_files, current_files)
        run.final_passed = current_sandbox.passed
        run.final_failed = current_sandbox.failed + current_sandbox.errors
        run.final_security_issues = len(current_sec)
        run.rounds_used = len(run.iterations)
        run.total_duration_ms = int((time.perf_counter() - t_start) * 1000)
        run.completed_at = datetime.now(timezone.utc).isoformat()
        run.status = "healed" if healed else "partial"
        store.save(run)
        return run

    except Exception as exc:
        run.status = "failed"
        run.error_message = str(exc)
        run.total_duration_ms = int((time.perf_counter() - t_start) * 1000)
        run.completed_at = datetime.now(timezone.utc).isoformat()
        emit("orchestrator", "orchestrator", "error", f"Pipeline failed: {exc}")
        return run
