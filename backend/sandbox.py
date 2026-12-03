"""Isolated pytest sandbox runner with scrubbed environment (strips host secrets)."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from backend.models import SandboxResult

SAFE_ENV_KEYS = {
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "PATHEXT",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
}


def _build_scrubbed_env(tmpdir: str) -> dict[str, str]:
    """Build a minimal subprocess env stripped of all host API keys, tokens, and secrets."""
    env = {k: v for k, v in os.environ.items() if k.upper() in SAFE_ENV_KEYS}
    env["PYTHONPATH"] = tmpdir
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _safe_write_project(root: Path, files: dict[str, str]) -> None:
    resolved_root = root.resolve()
    for rel_path, content in files.items():
        clean = rel_path.replace("\\", "/").lstrip("/")
        if not clean or ".." in Path(clean).parts:
            continue
        target = (resolved_root / clean).resolve()
        if not target.is_relative_to(resolved_root):
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def _parse_pytest_counts(output: str) -> tuple[int, int, int, list[str]]:
    passed = failed = errors = 0
    # Parse summary line like "3 passed, 2 failed in 0.12s"
    for line in reversed(output.splitlines()):
        m_p = re.search(r"(\d+)\s+passed", line)
        m_f = re.search(r"(\d+)\s+failed", line)
        m_e = re.search(r"(\d+)\s+error", line)
        if m_p or m_f or m_e:
            passed = int(m_p.group(1)) if m_p else 0
            failed = int(m_f.group(1)) if m_f else 0
            errors = int(m_e.group(1)) if m_e else 0
            break

    failing_tests: list[str] = []
    for line in output.splitlines():
        m = re.match(r"^(?:FAILED|ERROR)\s+(\S+)", line.strip())
        if m:
            failing_tests.append(m.group(1))

    return passed, failed, errors, failing_tests


def run_pytest_sandbox(files: dict[str, str], timeout_sec: int = 20) -> SandboxResult:
    """Execute pytest inside a temporary directory with a scrubbed environment & strict timeout."""
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="patchpilot_sbx_") as tmpdir:
        root = Path(tmpdir)
        _safe_write_project(root, files)
        env = _build_scrubbed_env(tmpdir)

        try:
            proc = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", "--tb=short", "--no-header"],
                cwd=tmpdir,
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
            )
            combined = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
            combined = combined.strip()[:8000]
            duration_ms = int((time.perf_counter() - t0) * 1000)

            # Exit code 5 means "no tests collected"
            if proc.returncode == 5:
                return SandboxResult(
                    passed=0,
                    failed=0,
                    errors=0,
                    exit_code=0,
                    duration_ms=duration_ms,
                    output=combined or "No pytest tests found in project.",
                    failing_tests=[],
                )

            passed, failed, errors, failing_tests = _parse_pytest_counts(combined)
            if proc.returncode not in (0, 1, 5):
                errors = max(errors, 1)
            elif proc.returncode != 0 and failed == 0 and errors == 0:
                errors = 1
            return SandboxResult(
                passed=passed,
                failed=failed,
                errors=errors,
                exit_code=proc.returncode,
                duration_ms=duration_ms,
                output=combined,
                failing_tests=failing_tests,
            )
        except subprocess.TimeoutExpired:
            return SandboxResult(
                passed=0,
                failed=0,
                errors=1,
                exit_code=124,
                duration_ms=int((time.perf_counter() - t0) * 1000),
                output=f"Sandbox execution timed out after {timeout_sec}s (possible infinite loop).",
                failing_tests=["TIMEOUT"],
            )
