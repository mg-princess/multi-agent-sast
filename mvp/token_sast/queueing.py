"""Deterministic risk-prioritized candidate work queue."""

from __future__ import annotations

import heapq
import hashlib
import json
import sqlite3
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from collections.abc import Callable, Iterable
from typing import Any


_SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def risk_score(finding: dict[str, Any]) -> int:
    score = _SEVERITY[finding["severity"]] * 100
    source = finding.get("source") or {}
    sink = finding.get("sink") or {}
    if source.get("external") or source.get("attacker_controlled"):
        score += 35
    if sink.get("reached"):
        score += 50
    if float(finding.get("uncertainty", 0.0)) >= 0.65:
        score += 20
    score += min(3, len(set(finding.get("origins", [])))) * 5
    if finding.get("metadata", {}).get("conflicts"):
        score += 15
    if finding.get("metadata", {}).get("repository_specification", {}).get(
        "matched_sink_evidence"
    ):
        score += 10
    return score


class RiskQueue:
    def __init__(self, findings: list[dict[str, Any]]) -> None:
        self._heap: list[tuple[int, str, dict[str, Any]]] = []
        for finding in findings:
            heapq.heappush(self._heap, (-risk_score(finding), finding["fingerprint"], finding))

    def pop(self) -> dict[str, Any]:
        return heapq.heappop(self._heap)[2]

    def __bool__(self) -> bool:
        return bool(self._heap)

    def __len__(self) -> int:
        return len(self._heap)

    def drain(self) -> list[dict[str, Any]]:
        drained: list[dict[str, Any]] = []
        while self._heap:
            drained.append(self.pop())
        return drained


@dataclass(frozen=True)
class Lease:
    job_id: str
    payload: dict[str, Any]
    worker_id: str
    lease_token: str
    leased_until: float
    attempt: int


class SQLiteLeaseQueue:
    """Single-host/process lease queue with stale-worker write protection."""

    SCHEMA_VERSION = "lease-v1"

    def __init__(
        self,
        path: Path,
        *,
        max_attempts: int = 3,
        now: Callable[[], float] = time.time,
    ) -> None:
        if max_attempts <= 0:
            raise ValueError("max_attempts must be positive")
        self.path = path
        self.max_attempts = max_attempts
        self._now = now
        path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    @contextmanager
    def _connect(self):
        connection = sqlite3.connect(self.path, timeout=5.0, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=5000")
        connection.execute("PRAGMA journal_mode=WAL")
        try:
            yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS jobs (
                    job_id TEXT PRIMARY KEY,
                    repository_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    priority INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('ready','leased','completed','failed')),
                    attempts INTEGER NOT NULL DEFAULT 0,
                    lease_owner TEXT,
                    lease_token TEXT,
                    lease_expires_at REAL,
                    last_error TEXT,
                    result_json TEXT,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS jobs_claim_idx ON jobs(state, priority DESC, fingerprint ASC)"
            )

    @classmethod
    def job_id(cls, repository_id: str, fingerprint: str) -> str:
        value = f"{cls.SCHEMA_VERSION}:{repository_id}:{fingerprint}".encode()
        return hashlib.sha256(value).hexdigest()

    def seed(self, repository_id: str, findings: Iterable[dict[str, Any]]) -> int:
        now = self._now()
        inserted = 0
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                for finding in findings:
                    fingerprint = str(finding["fingerprint"])
                    cursor = connection.execute(
                        """
                        INSERT OR IGNORE INTO jobs(
                            job_id, repository_id, fingerprint, priority, payload_json,
                            state, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, 'ready', ?, ?)
                        """,
                        (
                            self.job_id(repository_id, fingerprint),
                            repository_id,
                            fingerprint,
                            risk_score(finding),
                            json.dumps(finding, sort_keys=True, separators=(",", ":")),
                            now,
                            now,
                        ),
                    )
                    inserted += cursor.rowcount
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return inserted

    def claim(
        self,
        worker_id: str,
        lease_seconds: float = 60.0,
        *,
        repository_id: str | None = None,
    ) -> Lease | None:
        if not worker_id or lease_seconds <= 0:
            raise ValueError("worker_id and positive lease_seconds are required")
        now = self._now()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    UPDATE jobs SET state='ready', lease_owner=NULL, lease_token=NULL,
                        lease_expires_at=NULL, updated_at=?
                    WHERE state='leased' AND lease_expires_at <= ? AND attempts < ?
                    """,
                    (now, now, self.max_attempts),
                )
                connection.execute(
                    """
                    UPDATE jobs SET state='failed', last_error='lease attempts exhausted',
                        lease_owner=NULL, lease_token=NULL, lease_expires_at=NULL, updated_at=?
                    WHERE state='leased' AND lease_expires_at <= ? AND attempts >= ?
                    """,
                    (now, now, self.max_attempts),
                )
                if repository_id is None:
                    row = connection.execute(
                        """
                        SELECT * FROM jobs WHERE state='ready' AND attempts < ?
                        ORDER BY priority DESC, fingerprint ASC LIMIT 1
                        """,
                        (self.max_attempts,),
                    ).fetchone()
                else:
                    row = connection.execute(
                        """
                        SELECT * FROM jobs WHERE state='ready' AND attempts < ?
                            AND repository_id=?
                        ORDER BY priority DESC, fingerprint ASC LIMIT 1
                        """,
                        (self.max_attempts, repository_id),
                    ).fetchone()
                if row is None:
                    connection.commit()
                    return None
                token = uuid.uuid4().hex
                expires = now + lease_seconds
                connection.execute(
                    """
                    UPDATE jobs SET state='leased', attempts=attempts+1, lease_owner=?,
                        lease_token=?, lease_expires_at=?, updated_at=?
                    WHERE job_id=? AND state='ready'
                    """,
                    (worker_id, token, expires, now, row["job_id"]),
                )
                connection.commit()
                return Lease(
                    job_id=row["job_id"],
                    payload=json.loads(row["payload_json"]),
                    worker_id=worker_id,
                    lease_token=token,
                    leased_until=expires,
                    attempt=int(row["attempts"]) + 1,
                )
            except Exception:
                connection.rollback()
                raise

    def renew(self, lease: Lease, lease_seconds: float = 60.0) -> bool:
        if lease_seconds <= 0:
            raise ValueError("lease_seconds must be positive")
        now = self._now()
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE jobs SET lease_expires_at=?, updated_at=?
                WHERE job_id=? AND state='leased' AND lease_token=? AND lease_owner=?
                    AND lease_expires_at > ?
                """,
                (now + lease_seconds, now, lease.job_id, lease.lease_token, lease.worker_id, now),
            )
        return cursor.rowcount == 1

    def complete(self, lease: Lease, result: dict[str, Any]) -> bool:
        now = self._now()
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE jobs SET state='completed', result_json=?, lease_owner=NULL,
                    lease_token=NULL, lease_expires_at=NULL, updated_at=?
                WHERE job_id=? AND state='leased' AND lease_token=? AND lease_owner=?
                    AND lease_expires_at > ?
                """,
                (
                    json.dumps(result, sort_keys=True, separators=(",", ":")),
                    now,
                    lease.job_id,
                    lease.lease_token,
                    lease.worker_id,
                    now,
                ),
            )
        return cursor.rowcount == 1

    def release(self, lease: Lease, reason: str) -> bool:
        return self._finish_or_release(lease, reason, force_failed=False)

    def fail(self, lease: Lease, reason: str) -> bool:
        return self._finish_or_release(lease, reason, force_failed=True)

    def _finish_or_release(self, lease: Lease, reason: str, *, force_failed: bool) -> bool:
        now = self._now()
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT attempts FROM jobs WHERE job_id=? AND state='leased'
                    AND lease_token=? AND lease_owner=? AND lease_expires_at > ?
                """,
                (lease.job_id, lease.lease_token, lease.worker_id, now),
            ).fetchone()
            if row is None:
                return False
            state = "failed" if force_failed or int(row["attempts"]) >= self.max_attempts else "ready"
            cursor = connection.execute(
                """
                UPDATE jobs SET state=?, last_error=?, lease_owner=NULL, lease_token=NULL,
                    lease_expires_at=NULL, updated_at=?
                WHERE job_id=? AND state='leased' AND lease_token=? AND lease_owner=?
                    AND lease_expires_at > ?
                """,
                (
                    state, reason[:1_000], now, lease.job_id, lease.lease_token,
                    lease.worker_id, now,
                ),
            )
        return cursor.rowcount == 1

    def completed_result(self, repository_id: str, fingerprint: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT result_json FROM jobs WHERE job_id=? AND state='completed'",
                (self.job_id(repository_id, fingerprint),),
            ).fetchone()
        if row is None or row["result_json"] is None:
            return None
        result = json.loads(row["result_json"])
        return result if isinstance(result, dict) else None

    def stats(self) -> dict[str, int]:
        counts = {"ready": 0, "leased": 0, "completed": 0, "failed": 0, "total": 0}
        with self._connect() as connection:
            for row in connection.execute("SELECT state, COUNT(*) AS count FROM jobs GROUP BY state"):
                counts[str(row["state"])] = int(row["count"])
        counts["total"] = sum(counts[state] for state in ("ready", "leased", "completed", "failed"))
        return counts
