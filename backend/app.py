"""FastAPI server for PatchPilot — Autonomous Multi-Agent Code Verification & Self-Healing Engine."""

from __future__ import annotations

import asyncio
import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import AsyncIterator

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from backend.benchmarks import BENCHMARKS, list_benchmarks
from backend.llm_router import ResilientLlmRouter
from backend.models import CreateRunRequest, RunDetail, RunEvent
from backend.orchestrator import run_healing_pipeline
from backend.storage import RunStore

ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIR = ROOT / "frontend"

app = FastAPI(
    title="PatchPilot",
    description="Autonomous Multi-Agent Code Verification & Self-Healing Patch Engine",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

store = RunStore()
event_queues: dict[str, list[asyncio.Queue[RunEvent | None]]] = {}


def _publish_event(run_id: str, event: RunEvent) -> None:
    for q in event_queues.get(run_id, []):
        q.put_nowait(event)


def _close_streams(run_id: str) -> None:
    for q in event_queues.get(run_id, []):
        q.put_nowait(None)


async def _fetch_github_python_files(github_url: str, max_files: int = 8) -> tuple[str, dict[str, str]]:
    """Fetch up to max_files Python source/test files from a public GitHub repository URL."""
    m = re.match(r"https?://github\.com/([^/]+)/([^/#?]+)", github_url.strip())
    if not m:
        raise HTTPException(status_code=400, detail="Invalid GitHub repository URL (expected https://github.com/owner/repo)")
    owner, repo = m.group(1), m.group(2).removesuffix(".git")
    files: dict[str, str] = {}

    async with httpx.AsyncClient(timeout=20.0, follow_redirects=True) as client:
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "PatchPilot/1.0"}
        gh_tok = os.getenv("GITHUB_TOKEN", "").strip()
        if gh_tok:
            headers["Authorization"] = f"Bearer {gh_tok}"
        meta = await client.get(f"https://api.github.com/repos/{owner}/{repo}", headers=headers)
        if meta.status_code == 403 and meta.headers.get("X-RateLimit-Remaining") == "0":
            raise HTTPException(status_code=429, detail="GitHub API rate limit reached; set GITHUB_TOKEN or try again shortly.")
        if meta.status_code != 200:
            raise HTTPException(status_code=400, detail=f"Could not access GitHub repo {owner}/{repo} (HTTP {meta.status_code})")
        default_branch = meta.json().get("default_branch", "main")
        tree_resp = await client.get(
            f"https://api.github.com/repos/{owner}/{repo}/git/trees/{default_branch}?recursive=1",
            headers=headers,
        )
        if tree_resp.status_code != 200:
            raise HTTPException(status_code=400, detail="Could not list repository file tree")
        tree = tree_resp.json().get("tree", [])
        py_paths = [
            node["path"]
            for node in tree
            if node.get("type") == "blob"
            and node["path"].endswith(".py")
            and node.get("size", 0) < 40_000
            and not any(seg.startswith(".") or seg in ("venv", "node_modules", "migrations") for seg in node["path"].split("/"))
        ][:max_files]

        if not py_paths:
            raise HTTPException(status_code=400, detail="No small Python (.py) files found in repository")

        for path in py_paths:
            raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{default_branch}/{path}"
            r = await client.get(raw_url)
            if r.status_code == 200:
                files[path] = r.text

    return f"{owner}/{repo}", files


@app.get("/api/health")
async def health() -> dict[str, str]:
    router = ResilientLlmRouter()
    return {
        "status": "ok",
        "service": "PatchPilot",
        "llm_provider": router.provider_label,
    }


@app.get("/api/benchmarks")
async def get_benchmarks() -> dict[str, object]:
    return {"benchmarks": list_benchmarks()}


@app.get("/api/benchmarks/{benchmark_id}")
async def get_benchmark_detail(benchmark_id: str) -> dict[str, object]:
    if benchmark_id not in BENCHMARKS:
        raise HTTPException(status_code=404, detail="Benchmark not found")
    return BENCHMARKS[benchmark_id]


@app.get("/api/runs")
async def list_runs() -> dict[str, object]:
    return {"runs": [r.model_dump() for r in store.list_summaries(limit=30)]}


@app.get("/api/runs/{run_id}")
async def get_run(run_id: str) -> dict[str, object]:
    run = store.get(run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Run not found")
    return run.model_dump()


@app.post("/api/runs")
async def create_run(req: CreateRunRequest) -> dict[str, object]:
    files: dict[str, str] = {}
    project_name = req.project_name
    benchmark_id = req.benchmark_id

    if req.benchmark_id:
        if req.benchmark_id not in BENCHMARKS:
            raise HTTPException(status_code=404, detail=f"Unknown benchmark_id: {req.benchmark_id}")
        b = BENCHMARKS[req.benchmark_id]
        project_name = b["name"]
        files = dict(b["files"])
    elif req.github_url:
        project_name, files = await _fetch_github_python_files(req.github_url)
    elif req.files:
        files = {k.strip().lstrip("/"): v for k, v in req.files.items() if k.strip()}
    else:
        raise HTTPException(status_code=400, detail="Provide benchmark_id, github_url, or files")

    if not files:
        raise HTTPException(status_code=400, detail="Project contains no files")

    run_id = f"run_{uuid.uuid4().hex[:10]}"
    router = ResilientLlmRouter(
        api_key=req.api_key_override,
        base_url=req.base_url_override,
        model=req.model_override,
    )

    initial_run = RunDetail(
        run_id=run_id,
        project_name=project_name,
        benchmark_id=benchmark_id,
        status="queued",
        created_at=datetime.now(timezone.utc).isoformat(),
        original_files=files,
        healed_files=dict(files),
        llm_provider=router.provider_label,
    )
    store.save(initial_run)
    event_queues[run_id] = []

    async def _worker() -> None:
        try:
            await run_healing_pipeline(
                run=initial_run,
                store=store,
                router=router,
                max_rounds=req.max_rounds,
                allow_test_edits=req.allow_test_edits,
                on_event=lambda ev: _publish_event(run_id, ev),
            )
        finally:
            _close_streams(run_id)

    asyncio.create_task(_worker())
    return {"run_id": run_id, "status": "queued", "project_name": project_name, "llm_provider": router.provider_label}


@app.get("/api/runs/{run_id}/stream")
async def stream_run(run_id: str) -> StreamingResponse:
    run = store.get(run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Run not found")

    q: asyncio.Queue[RunEvent | None] = asyncio.Queue()
    event_queues.setdefault(run_id, []).append(q)

    async def event_gen() -> AsyncIterator[str]:
        sent_seqs: set[int] = set()
        # Replay already recorded events first
        current = store.get(run_id)
        if current:
            for ev in current.events:
                sent_seqs.add(ev.seq)
                yield f"data: {ev.model_dump_json()}\n\n"
            if current.status in ("healed", "partial", "failed"):
                yield f"event: done\ndata: {json.dumps({'status': current.status})}\n\n"
                return

        try:
            while True:
                ev = await asyncio.wait_for(q.get(), timeout=90.0)
                if ev is None:
                    final = store.get(run_id)
                    st = final.status if final else "failed"
                    yield f"event: done\ndata: {json.dumps({'status': st})}\n\n"
                    break
                if ev.seq not in sent_seqs:
                    sent_seqs.add(ev.seq)
                    yield f"data: {ev.model_dump_json()}\n\n"
        except asyncio.TimeoutError:
            yield f"event: done\ndata: {json.dumps({'status': 'timeout'})}\n\n"
        finally:
            if run_id in event_queues and q in event_queues[run_id]:
                event_queues[run_id].remove(q)

    return StreamingResponse(event_gen(), media_type="text/event-stream")


if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(FRONTEND_DIR / "index.html")
