"""Pydantic v2 data contracts for PatchPilot Autonomous Multi-Agent Healing Engine."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from pydantic import BaseModel, Field


Severity = Literal["critical", "high", "medium", "low", "info"]
RunStatus = Literal["queued", "running", "healed", "partial", "failed"]


class SecurityFinding(BaseModel):
    rule_id: str
    cwe: str
    severity: Severity
    file_path: str
    line: int
    message: str
    snippet: str = ""


class AstMetric(BaseModel):
    file_path: str
    functions: int = 0
    classes: int = 0
    lines: int = 0
    max_complexity: int = 1
    syntax_error: str | None = None


class SandboxResult(BaseModel):
    passed: int = 0
    failed: int = 0
    errors: int = 0
    exit_code: int = 1
    duration_ms: int = 0
    output: str = ""
    failing_tests: list[str] = Field(default_factory=list)


class SpecialistFinding(BaseModel):
    agent: Literal["security_auditor", "logic_hunter"]
    title: str
    severity: Severity
    file_path: str
    root_cause: str
    recommended_fix: str


class HealingIteration(BaseModel):
    round_num: int
    rationale: str = ""
    modified_files: list[str] = Field(default_factory=list)
    unified_diff: str = ""
    tamper_blocked: list[str] = Field(default_factory=list)
    security_findings_after: list[SecurityFinding] = Field(default_factory=list)
    sandbox_result: SandboxResult
    llm_mode: str = "live"  # live | fallback
    latency_ms: int = 0


class RunEvent(BaseModel):
    seq: int
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    stage: str
    agent: str
    status: Literal["started", "progress", "completed", "warning", "error"]
    message: str
    payload: dict[str, Any] = Field(default_factory=dict)


class CreateRunRequest(BaseModel):
    benchmark_id: str | None = None
    project_name: str = "Custom Project"
    files: dict[str, str] | None = None
    github_url: str | None = None
    max_rounds: int = Field(default=3, ge=1, le=5)
    allow_test_edits: bool = False
    api_key_override: str | None = None
    base_url_override: str | None = None
    model_override: str | None = None


class RunSummary(BaseModel):
    run_id: str
    project_name: str
    benchmark_id: str | None = None
    status: RunStatus
    created_at: str
    completed_at: str | None = None
    initial_passed: int = 0
    initial_failed: int = 0
    final_passed: int = 0
    final_failed: int = 0
    initial_security_issues: int = 0
    final_security_issues: int = 0
    rounds_used: int = 0
    total_duration_ms: int = 0
    llm_provider: str = ""


class RunDetail(RunSummary):
    original_files: dict[str, str] = Field(default_factory=dict)
    healed_files: dict[str, str] = Field(default_factory=dict)
    final_diff: str = ""
    initial_ast: list[AstMetric] = Field(default_factory=list)
    initial_security: list[SecurityFinding] = Field(default_factory=list)
    initial_sandbox: SandboxResult | None = None
    specialist_findings: list[SpecialistFinding] = Field(default_factory=list)
    iterations: list[HealingIteration] = Field(default_factory=list)
    events: list[RunEvent] = Field(default_factory=list)
    error_message: str | None = None
