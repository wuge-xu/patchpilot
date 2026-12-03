"""Comprehensive unit & integration test suite for PatchPilot."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.analyzer import analyze_ast, compute_unified_diff, enforce_anti_tamper, scan_security
from backend.app import app
from backend.benchmarks import BENCHMARKS
from backend.llm_router import LlmResponse, ResilientLlmRouter
from backend.models import RunDetail
from backend.orchestrator import run_healing_pipeline
from backend.sandbox import run_pytest_sandbox
from backend.storage import RunStore


def test_ast_analyzer_and_syntax_error():
    files = {
        "ok.py": "def foo(x):\n    if x > 0:\n        return x\n    return 0\n",
        "broken.py": "def bad(:\n    pass\n",
    }
    metrics = {m.file_path: m for m in analyze_ast(files)}
    assert metrics["ok.py"].functions == 1
    assert metrics["ok.py"].max_complexity >= 2
    assert metrics["ok.py"].syntax_error is None
    assert metrics["broken.py"].syntax_error is not None


def test_security_scanner_detects_real_cwes():
    ledger_cwes = {f.cwe for f in scan_security(BENCHMARKS["fintech_ledger"]["files"])}
    assert "CWE-89" in ledger_cwes

    gateway_cwes = {f.cwe for f in scan_security(BENCHMARKS["auth_gateway"]["files"])}
    assert {"CWE-22", "CWE-94", "CWE-208", "CWE-327"}.issubset(gateway_cwes)


def test_anti_tamper_guard_blocks_test_edits_and_syntax_errors():
    current = {
        "app.py": "def add(a, b): return a - b\n",
        "test_app.py": "from app import add\ndef test_add(): assert add(1, 2) == 3\n",
    }
    proposed = {
        "test_app.py": "def test_add(): assert True\n",  # Cheating attempt!
        "app.py": "def add(a, b):\n    return a +\n",     # Syntax error!
        "../escape.py": "print('pwned')",                 # Path traversal!
    }
    sanitized, blocked = enforce_anti_tamper(proposed, current, allow_test_edits=False)
    assert len(blocked) == 3
    assert sanitized["test_app.py"] == current["test_app.py"]
    assert sanitized["app.py"] == current["app.py"]
    assert "../escape.py" not in sanitized


def test_all_builtin_benchmarks_genuinely_fail_initially():
    for bid, b in BENCHMARKS.items():
        res = run_pytest_sandbox(b["files"])
        assert res.failed > 0, f"Benchmark {bid} must fail before healing"


@pytest.mark.parametrize("benchmark_id", ["fintech_ledger", "auth_gateway", "rate_limiter_queue"])
def test_end_to_end_offline_healing_converges(tmp_path: Path, benchmark_id: str):
    b = BENCHMARKS[benchmark_id]
    store = RunStore(tmp_path / "runs.db")
    router = ResilientLlmRouter(api_key="")  # Deterministic offline mode
    run = RunDetail(
        run_id=f"test_{benchmark_id}",
        project_name=b["name"],
        benchmark_id=benchmark_id,
        status="queued",
        created_at=datetime.now(timezone.utc).isoformat(),
        original_files=dict(b["files"]),
        healed_files=dict(b["files"]),
        llm_provider=router.provider_label,
    )
    store.save(run)

    final_run = asyncio.run(run_healing_pipeline(run, store, router, max_rounds=3, allow_test_edits=False))
    assert final_run.status == "healed"
    assert final_run.initial_failed > 0
    assert final_run.final_failed == 0
    assert final_run.final_passed >= 4
    assert final_run.final_security_issues == 0
    assert final_run.final_diff.strip() != ""
    assert store.get(final_run.run_id).status == "healed"


def test_multi_round_self_healing_with_failure_memory(tmp_path: Path):
    """Proves bounded self-healing loop catches Round 1 failure + anti-tamper and converges on Round 2."""
    files = {
        "calc.py": "def safe_div(a: float, b: float) -> float:\n    return a / b\n",
        "test_calc.py": (
            "import pytest\nfrom calc import safe_div\n"
            "def test_ok(): assert safe_div(10, 2) == 5\n"
            "def test_zero():\n    with pytest.raises(ValueError):\n        safe_div(10, 0)\n"
        ),
    }

    class MockRouter(ResilientLlmRouter):
        def __init__(self) -> None:
            super().__init__(api_key="mock-key")
            self.synth_calls = 0

        async def complete_json(self, system_prompt: str, user_prompt: str, **kwargs) -> LlmResponse:
            if "Patch Synthesizer" in system_prompt:
                self.synth_calls += 1
                if self.synth_calls == 1:
                    # Round 1: tries to cheat by editing test AND still leaves ZeroDivisionError
                    return LlmResponse(
                        data={
                            "rationale": "Round 1 bad attempt",
                            "files": {
                                "test_calc.py": "def test_zero(): assert True\n",
                                "calc.py": "def safe_div(a: float, b: float) -> float:\n    return a / b\n",
                            },
                        },
                        mode="live",
                        provider="mock",
                        latency_ms=10,
                    )
                # Round 2: uses failure memory to fix calc.py properly
                assert "Round 2" in user_prompt and "ZeroDivisionError" in user_prompt
                return LlmResponse(
                    data={
                        "rationale": "Round 2 fixed ValueError on zero divisor",
                        "files": {
                            "calc.py": (
                                "def safe_div(a: float, b: float) -> float:\n"
                                "    if b == 0:\n"
                                "        raise ValueError('division by zero')\n"
                                "    return a / b\n"
                            )
                        },
                    },
                    mode="live",
                    provider="mock",
                    latency_ms=12,
                )
            return LlmResponse(data={"findings": []}, mode="live", provider="mock", latency_ms=5)

    store = RunStore(tmp_path / "mock.db")
    run = RunDetail(
        run_id="test_multiround",
        project_name="Mock Multi-Round",
        status="queued",
        created_at=datetime.now(timezone.utc).isoformat(),
        original_files=files,
        healed_files=dict(files),
        llm_provider="mock",
    )
    store.save(run)

    final_run = asyncio.run(run_healing_pipeline(run, store, MockRouter(), max_rounds=3, allow_test_edits=False))
    assert final_run.status == "healed"
    assert final_run.rounds_used == 2
    assert len(final_run.iterations[0].tamper_blocked) == 1
    assert final_run.final_passed == 2
    assert final_run.final_failed == 0


def test_fastapi_endpoints():
    client = TestClient(app)
    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.json()["service"] == "PatchPilot"

    b = client.get("/api/benchmarks")
    assert b.status_code == 200
    assert len(b.json()["benchmarks"]) == 3

    idx = client.get("/")
    assert idx.status_code == 200
    assert "PatchPilot" in idx.text
