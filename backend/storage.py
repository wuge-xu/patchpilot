"""SQLite persistent run ledger for PatchPilot."""

from __future__ import annotations

from contextlib import closing
import json
import sqlite3
import threading
from pathlib import Path

from backend.models import RunDetail, RunSummary

DB_PATH = Path(__file__).resolve().parent.parent / "patchpilot_runs.db"


class RunStore:
    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            with closing(self._connect()) as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS runs (
                        run_id TEXT PRIMARY KEY,
                        created_at TEXT NOT NULL,
                        status TEXT NOT NULL,
                        project_name TEXT NOT NULL,
                        payload_json TEXT NOT NULL
                    )
                    """
                )
                conn.commit()

    def save(self, run: RunDetail) -> None:
        payload = run.model_dump_json()
        with self._lock:
            with closing(self._connect()) as conn:
                conn.execute(
                    """
                    INSERT INTO runs (run_id, created_at, status, project_name, payload_json)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(run_id) DO UPDATE SET
                        status=excluded.status,
                        project_name=excluded.project_name,
                        payload_json=excluded.payload_json
                    """,
                    (run.run_id, run.created_at, run.status, run.project_name, payload),
                )
                conn.commit()

    def get(self, run_id: str) -> RunDetail | None:
        with self._lock:
            with closing(self._connect()) as conn:
                row = conn.execute("SELECT payload_json FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        if not row:
            return None
        return RunDetail.model_validate_json(row["payload_json"])

    def list_summaries(self, limit: int = 30) -> list[RunSummary]:
        with self._lock:
            with closing(self._connect()) as conn:
                rows = conn.execute(
                    "SELECT payload_json FROM runs ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        summaries: list[RunSummary] = []
        for row in rows:
            data = json.loads(row["payload_json"])
            summaries.append(RunSummary.model_validate(data))
        return summaries
