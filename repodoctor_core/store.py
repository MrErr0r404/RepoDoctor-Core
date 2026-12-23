"""The database. A report is stored as one piece, so nobody can ever see half of it."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path

from .models import Target

_TABLE = """
CREATE TABLE IF NOT EXISTS scan (
    id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, repo TEXT NOT NULL, asked_branch TEXT,
    state TEXT NOT NULL DEFAULT 'waiting', created TEXT NOT NULL, finished TEXT, error TEXT, score INTEGER, report TEXT
)"""


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class Store:
    """States: waiting, running, and then one of completed, failed or cancelled, which never changes again."""

    def __init__(self, path: Path):
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self._run("PRAGMA journal_mode=WAL")
        self._run(_TABLE)

    def _run(self, sql: str, *values) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, values).fetchall()

    def add(self, target: Target, most: int) -> int | None:
        """The new scan, or the one that is already waiting for the same address. None when too many wait."""
        with self._lock:
            for row in self._run("SELECT id FROM scan WHERE state IN ('waiting', 'running') AND lower(owner)=? AND lower(repo)=? "
                                 "AND asked_branch IS ?", target.owner.lower(), target.repo.lower(), target.branch):
                return row["id"]
            if self._run("SELECT count(*) AS n FROM scan WHERE state='waiting'")[0]["n"] >= most:
                return None
            return self._run("INSERT INTO scan (owner, repo, asked_branch, created) VALUES (?, ?, ?, ?) RETURNING id",
                             target.owner, target.repo, target.branch, _now())[0]["id"]

    def next(self) -> tuple[int, Target] | None:
        for r in self._run("UPDATE scan SET state='running' WHERE id=(SELECT min(id) FROM scan WHERE state='waiting') RETURNING *"):
            return r["id"], Target(r["owner"], r["repo"], r["asked_branch"])
        return None

    def end(self, scan: int, state: str, *, error: str | None = None, report: dict | None = None) -> None:
        self._run("UPDATE scan SET state=?, finished=?, error=?, score=?, report=? WHERE id=? AND state IN ('waiting', 'running')",
                  state, _now(), error, report["score"]["total"] if report else None, json.dumps(report) if report else None, scan)

    def recover(self) -> None:
        self._run("UPDATE scan SET state='failed', finished=?, error=? WHERE state='running'", _now(),
                  "RepoDoctor was closed during this scan. Scan the repository again.")

    def get(self, scan: int) -> dict | None:
        for r in self._run("SELECT * FROM scan WHERE id=?", scan):
            return {**dict(r), "report": json.loads(r["report"]) if r["report"] else None}
        return None

    def recent(self) -> list[dict]:
        return [dict(r) for r in self._run(
            "SELECT id, owner, repo, state, created, finished, score FROM scan ORDER BY id DESC LIMIT 50")]

    def delete(self, scan: int) -> bool:
        return bool(self._run("DELETE FROM scan WHERE id=? AND state NOT IN ('waiting', 'running') RETURNING id", scan))

    def close(self) -> None:
        with self._lock:
            self._db.close()
