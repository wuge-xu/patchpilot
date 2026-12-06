> **Try Live Browser AI Patch Risk Auditor (Zero Install, 100% Client-Side):** https://wuge-xu.github.io/patch-guard.html
> **Commercial PatchPilot + ContractLens AI Audit Kit ($24):** https://chatterbox457.gumroad.com/l/lxddv

# PatchPilot — Autonomous Multi-Agent Code Verification & Self-Healing Patch Engine


> **Pro Commercial Kits & Support**: Looking for ready-to-deploy ZIP bundles, pre-verified test suites, and commercial-use templates? Check out our [Gumroad Engineering Store](https://chatterbox457.gumroad.com) ([PLE-VerifyPro Suite ($29)](https://chatterbox457.gumroad.com/l/nszjie) · [Python Automation & Data QA Kit ($19)](https://chatterbox457.gumroad.com/l/yuapxa)) or support on [Ko-fi](https://ko-fi.com/wugexu).

> Built for the **Zyrelyx Global AI Hackathon (Dec 1 – Dec 7, 2026)**.

![PatchPilot Live Multi-Agent War Room](docs/demo_war_room.png)

PatchPilot is a closed-loop, multi-agent engineering system that diagnoses security vulnerabilities and failing invariants in Python codebases, synthesizes minimal surgical patches, prevents LLM test-tampering, and **verifies every fix inside an isolated `pytest` sandbox with bounded self-healing retries**.

## Why PatchPilot Is Not a Generic LLM Wrapper

1. **Deterministic Verification Before & After Generation**: Every run executes real Python AST complexity analysis, deterministic CWE static security scanning (`CWE-89`, `CWE-22`, `CWE-94`, `CWE-78`, `CWE-208`, `CWE-327`, `CWE-502`), and real `pytest` runs inside a scrubbed temporary sandbox.
2. **Anti-Test-Tampering Guard**: LLMs frequently "cheat" by weakening or deleting failing assertions. PatchPilot intercepts and blocks unauthorized modifications to `test_*.py` / `*_test.py`, path traversal keys, empty overwrites, and syntax-invalid patches before execution.
3. **Host-Secret Scrubbed Sandbox**: Subprocess execution strips all host environment variables (`LLM_API_KEY`, `GITHUB_TOKEN`, etc.) so untrusted repositories cannot exfiltrate credentials.
4. **Parallel Specialist DAG + Structured Failure Memory**: Security Auditor and Logic Hunter agents run concurrently (`asyncio.gather`), feeding structured diagnostics into a bounded self-healing loop (max 3 rounds) that retains exact traceback deltas and remaining CWEs across retries.
5. **Live SSE War Room & Persistent SQLite Ledger**: Streams real-time agent state transitions over Server-Sent Events (SSE), renders syntax-colored unified diffs with `.patch` export, and persists every run to SQLite.

## System Architecture

```mermaid
flowchart LR
    U["Web UI / REST API / GitHub URL"] --> T["Stage 1: Deterministic Triage (AST + CWE + Pytest)"]
    T --> S1["Stage 2A: Security Auditor Agent"]
    T --> S2["Stage 2B: Logic Hunter Agent"]
    S1 & S2 --> P["Stage 3: Patch Synthesizer + Anti-Tamper Guard"]
    P --> V["Stage 4: Scrubbed Pytest Sandbox + CWE Re-Scan"]
    V -- "Failed / CWEs remain (Structured Failure Memory)" --> P
    V -- "100% Pass & 0 CWEs" --> D["Verified Unified Diff + SQLite Ledger + Live SSE"]
```

## Measured Verification Results (Live DeepSeek API + Automated Suite)

| Benchmark | Initial Tests | Healed Tests | Initial CWEs | Final CWEs | Convergence |
|---|---:|---:|---:|---:|---|
| **FinTech Payment Ledger** (`CWE-89`, float drift, overdraft) | `0 / 5` | **`5 / 5`** | `4` | **`0`** | 1 round (~15s live) |
| **Auth & Document Vault** (`CWE-22`, `CWE-94`, `CWE-208`, `CWE-327`) | `1 / 5` | **`5 / 5`** | `4` | **`0`** | 1 round |
| **Sliding-Window Rate Limiter & LRU Cache** | `0 / 4` | **`4 / 4`** | `0` | **`0`** | 1 round |

## Quick Start

```bash
git clone https://github.com/wuge-xu/patchpilot.git
cd patchpilot
pip install -r requirements.txt
cp .env.example .env
# Optional: set LLM_API_KEY (DeepSeek / OpenAI-compatible). Works offline in deterministic mode too!
uvicorn backend.app:app --host 0.0.0.0 --port 8000
```

Open `http://localhost:8000` in your browser, select any built-in benchmark (or paste a public Python GitHub repo URL / custom code), and click **Launch Autonomous Self-Healing**.

### Run with Docker

```bash
docker build -t patchpilot .
docker run -p 8000:8000 -e LLM_API_KEY=your_key patchpilot
```

### Run Automated Test Suite

```bash
pytest -v
```

## Third-Party Disclosures (Hackathon Compliance)
- Frameworks & libraries: FastAPI, Uvicorn, Pydantic v2, HTTPX, OpenAI Python SDK, Pytest.
- Foundation model APIs: Supports DeepSeek (`deepseek-chat`) and any OpenAI-compatible LLM endpoint; includes deterministic offline verification fallback.
- Developed originally during the Dec 1 – Dec 7, 2026 Zyrelyx Global AI Hackathon sprint window.

---

## $95 · 48-Hour Done-for-You AI PR & CI Patch Gate Deployment (Fixed Scope)

Want PatchPilot's anti-regression ruleset enforcing every AI-generated PR in your Python/TS repository within 48 hours?

| Stage | What Changes |
|---|---|
| **Before** | AI coding PRs silently slip hardcoded secrets, `shell=True`, `verify=False`, or deleted unit tests onto `main`. |
| **After (48h Delivery)** | Automated GitHub Actions diff risk gate + custom org rule pack + isolated `pytest` sandbox checks on every PR. |

**Fixed Deliverables**:
- Clean GitHub PR / workflow integrating PatchPilot diff checks into your CI
- Custom security & test-tampering rules tuned to your stack + 100% passing `pytest` suite
- **1 sample repo acceptance audit** + **1 free revision**

- **Order / Inquire ($95 Fixed Scope, 48h)**: https://www.fiverr.com/s/wbDdYj8
- **Ko-fi Shop / Direct PayPal Checkout (0% Fee · $15–$49 Kits)**: https://ko-fi.com/wugexu/shop
- **Gumroad Self-Serve Kits**: [AI Audit & PatchPilot Kit ($24)](https://chatterbox457.gumroad.com/l/lxddv) · [Complete 4-Kit Bundle ($49 · Save $38)](https://chatterbox457.gumroad.com/l/jcahyn)
- **Live Browser Diff Auditor (Zero Uploads)**: https://wuge-xu.github.io/patch-guard.html
