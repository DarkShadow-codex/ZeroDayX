"""SQLite persistent store for ZeroDayX (v1 storage architecture).

Implements the exact 7-table starter schema, parameterized queries,
append-only audit log with trigger-based tamper protection and hash-chaining verification.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)

STARTER_SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tool TEXT NOT NULL,
    target TEXT NOT NULL,
    profile TEXT,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    status TEXT NOT NULL,
    summary TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    title TEXT NOT NULL,
    severity TEXT,
    state TEXT NOT NULL CHECK (state IN ('candidate','observed','validation_pending','confirmed','inconclusive','rejected')),
    reason TEXT,
    actor TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id),
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    signature TEXT,
    redacted INTEGER DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    agent TEXT NOT NULL,
    target TEXT NOT NULL,
    action_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    event TEXT NOT NULL,
    detail TEXT,
    prev_hash TEXT,
    hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    format TEXT NOT NULL,
    exported_to TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    role TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- Append-only enforcement triggers for audit_log: reject UPDATE and DELETE
CREATE TRIGGER IF NOT EXISTS audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(FAIL, 'audit_log is append-only: UPDATE is prohibited');
END;

CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(FAIL, 'audit_log is append-only: DELETE is prohibited');
END;

-- =========================================================================
-- Security Tools Workspace Schema
-- =========================================================================
CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    owner TEXT NOT NULL DEFAULT 'developer',
    repository_path TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    archive_state INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS scopes (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    allowed_targets TEXT NOT NULL DEFAULT '[]',
    allowed_profiles TEXT NOT NULL DEFAULT '[]',
    exclusions TEXT NOT NULL DEFAULT '[]',
    expiry TEXT NOT NULL DEFAULT '2099-01-01T00:00:00Z',
    policy_version TEXT NOT NULL DEFAULT 'v1',
    authorized_by TEXT NOT NULL DEFAULT 'operator'
);

CREATE TABLE IF NOT EXISTS assessment_jobs (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scope_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    status TEXT NOT NULL,
    tool_ids TEXT NOT NULL DEFAULT '[]',
    started_at TEXT NOT NULL,
    completed_at TEXT,
    error TEXT,
    summary TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS tool_runs (
    id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL REFERENCES assessment_jobs(id) ON DELETE CASCADE,
    tool_id TEXT NOT NULL,
    version TEXT NOT NULL,
    status TEXT NOT NULL,
    exit_code INTEGER,
    raw_output_path TEXT,
    error_msg TEXT,
    finding_count INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS canonical_findings (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    asset_id TEXT NOT NULL,
    job_id TEXT NOT NULL REFERENCES assessment_jobs(id) ON DELETE CASCADE,
    tool_id TEXT NOT NULL,
    tool_version TEXT NOT NULL,
    fingerprint TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    category TEXT NOT NULL,
    location TEXT NOT NULL DEFAULT '{}',
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    validation_state TEXT NOT NULL,
    remediation_state TEXT NOT NULL,
    remediation_guidance TEXT,
    cwe TEXT NOT NULL DEFAULT '[]',
    cve TEXT NOT NULL DEFAULT '[]',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    retest_history TEXT NOT NULL DEFAULT '[]',
    source_metadata TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS evidence_records (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES canonical_findings(id) ON DELETE CASCADE,
    tool_run_id TEXT NOT NULL,
    artifact_ref TEXT NOT NULL,
    digest TEXT NOT NULL,
    redacted INTEGER NOT NULL DEFAULT 1,
    observed_at TEXT NOT NULL,
    raw_snippet TEXT
);
"""


class SQLiteStore:
    """Thread-safe SQLite persistent store implementing the ZeroDayX Blueprint schema."""

    def __init__(self, db_path: Path | str = ":memory:") -> None:
        self.db_path = str(db_path)
        self._init_schema()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_schema(self) -> None:
        with self._get_connection() as conn:
            conn.executescript(STARTER_SCHEMA)
            conn.commit()

    # -------------------------------------------------------------------------
    # 1. Scans
    # -------------------------------------------------------------------------
    def create_scan(
        self,
        *,
        tool: str,
        target: str,
        profile: str | None = None,
        status: str = "running",
        summary: dict[str, Any] | str | None = None,
        started_at: str | None = None,
    ) -> int:
        summary_str = (
            json.dumps(summary) if isinstance(summary, dict) else (summary or "")
        )
        start_ts = started_at or datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO scans (tool, target, profile, started_at, status, summary)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (tool, target, profile, start_ts, status, summary_str),
            )
            conn.commit()
            return cursor.lastrowid

    def update_scan(
        self,
        scan_id: int,
        *,
        status: str | None = None,
        summary: dict[str, Any] | str | None = None,
        ended_at: str | None = None,
    ) -> None:
        fields = []
        params = []
        if status is not None:
            fields.append("status = ?")
            params.append(status)
        if summary is not None:
            summary_str = json.dumps(summary) if isinstance(summary, dict) else summary
            fields.append("summary = ?")
            params.append(summary_str)
        if ended_at is not None:
            fields.append("ended_at = ?")
            params.append(ended_at)
        elif status in ("completed", "failed", "aborted"):
            fields.append("ended_at = ?")
            params.append(datetime.now(timezone.utc).isoformat())

        if not fields:
            return

        params.append(scan_id)
        sql = f"UPDATE scans SET {', '.join(fields)} WHERE id = ?"
        with self._get_connection() as conn:
            conn.execute(sql, params)
            conn.commit()

    def get_scan(self, scan_id: int) -> dict[str, Any] | None:
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if not row:
                return None
            res = dict(row)
            if res.get("summary"):
                try:
                    res["summary"] = json.loads(res["summary"])
                except (json.JSONDecodeError, TypeError):
                    pass
            return res

    def list_scans(self, target: str | None = None) -> list[dict[str, Any]]:
        with self._get_connection() as conn:
            if target:
                rows = conn.execute("SELECT * FROM scans WHERE target = ? ORDER BY id DESC", (target,)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
            return [dict(r) for r in rows]

    # -------------------------------------------------------------------------
    # 2. Findings
    # -------------------------------------------------------------------------
    def add_finding(
        self,
        *,
        scan_id: int,
        title: str,
        severity: str | None = "medium",
        state: str = "candidate",
        reason: str | None = None,
        actor: str | None = "agent",
        updated_at: str | None = None,
    ) -> int:
        now_ts = updated_at or datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO findings (scan_id, title, severity, state, reason, actor, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (scan_id, title, severity, state, reason, actor, now_ts),
            )
            conn.commit()
            return cursor.lastrowid

    def update_finding_state(
        self,
        finding_id: int,
        state: str,
        *,
        reason: str | None = None,
        actor: str | None = "verifier",
    ) -> None:
        now_ts = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            conn.execute(
                """
                UPDATE findings
                SET state = ?, reason = ?, actor = ?, updated_at = ?
                WHERE id = ?
                """,
                (state, reason, actor, now_ts, finding_id),
            )
            conn.commit()

    def get_finding(self, finding_id: int) -> dict[str, Any] | None:
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            return dict(row) if row else None

    def list_findings(
        self, scan_id: int | None = None, state: str | None = None
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM findings WHERE 1=1"
        params: list[Any] = []
        if scan_id is not None:
            query += " AND scan_id = ?"
            params.append(scan_id)
        if state is not None:
            query += " AND state = ?"
            params.append(state)
        query += " ORDER BY id ASC"

        with self._get_connection() as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]

    # -------------------------------------------------------------------------
    # 3. Evidence
    # -------------------------------------------------------------------------
    def add_evidence(
        self,
        *,
        finding_id: int,
        path: str,
        sha256: str,
        signature: str | None = None,
        redacted: bool = False,
        created_at: str | None = None,
    ) -> int:
        now_ts = created_at or datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO evidence (finding_id, path, sha256, signature, redacted, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (finding_id, path, sha256, signature, 1 if redacted else 0, now_ts),
            )
            conn.commit()
            return cursor.lastrowid

    def list_evidence(self, finding_id: int) -> list[dict[str, Any]]:
        with self._get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM evidence WHERE finding_id = ? ORDER BY id ASC",
                (finding_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    # -------------------------------------------------------------------------
    # 4. Approvals
    # -------------------------------------------------------------------------
    def create_approval(
        self,
        *,
        scan_id: int,
        agent: str,
        target: str,
        action_hash: str,
        expires_at: str,
    ) -> int:
        with self._get_connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO approvals (scan_id, agent, target, action_hash, expires_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (scan_id, agent, target, action_hash, expires_at),
            )
            conn.commit()
            return cursor.lastrowid

    def consume_approval(self, approval_id: int, action_hash: str) -> bool:
        """Mark approval token as used if not already consumed or expired."""
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            if not row:
                return False
            if row["used_at"] is not None:
                return False
            if row["action_hash"] != action_hash:
                return False
            now_iso = datetime.now(timezone.utc).isoformat()
            if row["expires_at"] < now_iso:
                return False

            conn.execute("UPDATE approvals SET used_at = ? WHERE id = ?", (now_iso, approval_id))
            conn.commit()
            return True

    def get_approval(self, approval_id: int) -> dict[str, Any] | None:
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            return dict(row) if row else None

    # -------------------------------------------------------------------------
    # 5. Audit Log (Append-Only Hash-Chained)
    # -------------------------------------------------------------------------
    def append_audit_log(
        self,
        *,
        actor: str,
        event: str,
        detail: str | dict[str, Any] | None = None,
        ts: str | None = None,
    ) -> int:
        now_ts = ts or datetime.now(timezone.utc).isoformat()
        detail_str = json.dumps(detail) if isinstance(detail, dict) else (detail or "")

        with self._get_connection() as conn:
            # Query last row's hash
            last_row = conn.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = last_row["hash"] if last_row else "GENESIS"

            # Compute SHA-256 hash chaining
            payload = f"{now_ts}:{actor}:{event}:{detail_str}:{prev_hash}".encode("utf-8")
            row_hash = hashlib.sha256(payload).hexdigest()

            cursor = conn.execute(
                """
                INSERT INTO audit_log (ts, actor, event, detail, prev_hash, hash)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (now_ts, actor, event, detail_str, prev_hash, row_hash),
            )
            conn.commit()
            return cursor.lastrowid

    def get_audit_logs(self) -> list[dict[str, Any]]:
        with self._get_connection() as conn:
            rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
            return [dict(r) for r in rows]

    def verify_audit_log_integrity(self) -> tuple[bool, list[str]]:
        """Verify the cryptographic hash chain of the append-only audit trail."""
        with self._get_connection() as conn:
            rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()

        if not rows:
            return True, []

        mismatches: list[str] = []
        expected_prev_hash = "GENESIS"

        for row in rows:
            row_id = row["id"]
            if row["prev_hash"] != expected_prev_hash:
                mismatches.append(
                    f"Row {row_id}: prev_hash mismatch. Expected {expected_prev_hash[:12]}..., got {row['prev_hash'][:12]}..."
                )

            # Recompute hash
            payload = f"{row['ts']}:{row['actor']}:{row['event']}:{row['detail'] or ''}:{row['prev_hash']}".encode("utf-8")
            calculated_hash = hashlib.sha256(payload).hexdigest()
            if calculated_hash != row["hash"]:
                mismatches.append(
                    f"Row {row_id}: content hash mismatch. Expected {calculated_hash[:12]}..., recorded {row['hash'][:12]}..."
                )

            expected_prev_hash = row["hash"]

        return len(mismatches) == 0, mismatches

    # -------------------------------------------------------------------------
    # 6. Reports
    # -------------------------------------------------------------------------
    def create_report(
        self,
        *,
        scan_id: int,
        format: str,
        exported_to: str,
        created_at: str | None = None,
    ) -> int:
        now_ts = created_at or datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO reports (scan_id, format, exported_to, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (scan_id, format, exported_to, now_ts),
            )
            conn.commit()
            return cursor.lastrowid

    def list_reports(self, scan_id: int | None = None) -> list[dict[str, Any]]:
        with self._get_connection() as conn:
            if scan_id is not None:
                rows = conn.execute(
                    "SELECT * FROM reports WHERE scan_id = ? ORDER BY id DESC",
                    (scan_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM reports ORDER BY id DESC").fetchall()
            return [dict(r) for r in rows]

    # -------------------------------------------------------------------------
    # 7. Users
    # -------------------------------------------------------------------------
    def create_user(self, email: str, role: str) -> int:
        now_ts = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            cursor = conn.execute(
                "INSERT INTO users (email, role, created_at) VALUES (?, ?, ?)",
                (email, role, now_ts),
            )
            conn.commit()
            return cursor.lastrowid

    def get_user(self, email: str) -> dict[str, Any] | None:
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            return dict(row) if row else None

    # =========================================================================
    # 8. Security Tools Workspace (Projects, Scopes, Jobs, Tool Runs, Canonical Findings)
    # =========================================================================
    def save_project(self, project: Any) -> str:
        """Insert or replace project."""
        p_dict = project.to_dict() if hasattr(project, "to_dict") else dict(project)
        p_id = p_dict["id"]
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO projects (id, name, owner, repository_path, created_at, archive_state)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    p_id,
                    p_dict["name"],
                    p_dict.get("owner", "developer"),
                    p_dict.get("repository_path", ""),
                    p_dict.get("created_at", datetime.now(timezone.utc).isoformat()),
                    1 if p_dict.get("archive_state") else 0,
                ),
            )
            conn.commit()
        return p_id

    def get_project(self, project_id: str) -> dict[str, Any] | None:
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
            if not row:
                return None
            res = dict(row)
            res["archive_state"] = bool(res["archive_state"])
            return res

    def list_projects(self) -> list[dict[str, Any]]:
        with self._get_connection() as conn:
            rows = conn.execute("SELECT * FROM projects ORDER BY created_at DESC").fetchall()
            results = []
            for r in rows:
                d = dict(r)
                d["archive_state"] = bool(d["archive_state"])
                results.append(d)
            return results

    def save_scope(self, scope: Any) -> str:
        """Insert or replace authorized scope."""
        s_dict = scope.to_dict() if hasattr(scope, "to_dict") else dict(scope)
        s_id = s_dict["id"]
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scopes (id, project_id, allowed_targets, allowed_profiles, exclusions, expiry, policy_version, authorized_by)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    s_id,
                    s_dict["project_id"],
                    json.dumps(s_dict.get("allowed_targets", [])),
                    json.dumps(s_dict.get("allowed_profiles", [])),
                    json.dumps(s_dict.get("exclusions", [])),
                    s_dict.get("expiry", "2099-01-01T00:00:00Z"),
                    s_dict.get("policy_version", "v1"),
                    s_dict.get("authorized_by", "operator"),
                ),
            )
            conn.commit()
        return s_id

    def get_scope(self, scope_id: str) -> dict[str, Any] | None:
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM scopes WHERE id = ?", (scope_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["allowed_targets"] = json.loads(d.get("allowed_targets", "[]"))
            d["allowed_profiles"] = json.loads(d.get("allowed_profiles", "[]"))
            d["exclusions"] = json.loads(d.get("exclusions", "[]"))
            return d

    def list_scopes(self, project_id: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM scopes WHERE 1=1"
        params: list[Any] = []
        if project_id is not None:
            query += " AND project_id = ?"
            params.append(project_id)
        with self._get_connection() as conn:
            rows = conn.execute(query, params).fetchall()
            results = []
            for r in rows:
                d = dict(r)
                d["allowed_targets"] = json.loads(d.get("allowed_targets", "[]"))
                d["allowed_profiles"] = json.loads(d.get("allowed_profiles", "[]"))
                d["exclusions"] = json.loads(d.get("exclusions", "[]"))
                results.append(d)
            return results

    def save_assessment_job(self, job: Any) -> str:
        j_dict = job.to_dict() if hasattr(job, "to_dict") else dict(job)
        j_id = j_dict["id"]
        status = j_dict.get("status", "queued")
        if hasattr(status, "value"):
            status = status.value
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO assessment_jobs (id, project_id, scope_id, profile_id, status, tool_ids, started_at, completed_at, error, summary)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    j_id,
                    j_dict["project_id"],
                    j_dict["scope_id"],
                    j_dict["profile_id"],
                    str(status),
                    json.dumps(j_dict.get("tool_ids", [])),
                    j_dict.get("started_at", datetime.now(timezone.utc).isoformat()),
                    j_dict.get("completed_at"),
                    j_dict.get("error"),
                    json.dumps(j_dict.get("summary", {})),
                ),
            )
            conn.commit()
        return j_id

    def update_assessment_job(
        self,
        job_id: str,
        *,
        status: str | None = None,
        completed_at: str | None = None,
        error: str | None = None,
        summary: dict[str, Any] | None = None,
    ) -> None:
        fields = []
        params = []
        if status is not None:
            fields.append("status = ?")
            params.append(status.value if hasattr(status, "value") else str(status))
        if completed_at is not None:
            fields.append("completed_at = ?")
            params.append(completed_at)
        elif status in ("completed", "failed", "cancelled", "partial"):
            fields.append("completed_at = ?")
            params.append(datetime.now(timezone.utc).isoformat())
        if error is not None:
            fields.append("error = ?")
            params.append(error)
        if summary is not None:
            fields.append("summary = ?")
            params.append(json.dumps(summary))

        if not fields:
            return

        params.append(job_id)
        sql = f"UPDATE assessment_jobs SET {', '.join(fields)} WHERE id = ?"
        with self._get_connection() as conn:
            conn.execute(sql, params)
            conn.commit()

    def get_assessment_job(self, job_id: str) -> dict[str, Any] | None:
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM assessment_jobs WHERE id = ?", (job_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["tool_ids"] = json.loads(d.get("tool_ids", "[]"))
            d["summary"] = json.loads(d.get("summary", "{}"))
            return d

    def list_assessment_jobs(self, project_id: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM assessment_jobs WHERE 1=1"
        params: list[Any] = []
        if project_id is not None:
            query += " AND project_id = ?"
            params.append(project_id)
        query += " ORDER BY started_at DESC"
        with self._get_connection() as conn:
            rows = conn.execute(query, params).fetchall()
            results = []
            for r in rows:
                d = dict(r)
                d["tool_ids"] = json.loads(d.get("tool_ids", "[]"))
                d["summary"] = json.loads(d.get("summary", "{}"))
                results.append(d)
            return results

    def save_tool_run(self, tool_run: Any) -> str:
        r_dict = tool_run.to_dict() if hasattr(tool_run, "to_dict") else dict(tool_run)
        r_id = r_dict["id"]
        status = r_dict.get("status", "running")
        if hasattr(status, "value"):
            status = status.value
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO tool_runs (id, job_id, tool_id, version, status, exit_code, raw_output_path, error_msg, finding_count, started_at, completed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    r_id,
                    r_dict["job_id"],
                    r_dict["tool_id"],
                    r_dict.get("version", "1.0"),
                    str(status),
                    r_dict.get("exit_code"),
                    r_dict.get("raw_output_path", ""),
                    r_dict.get("error_msg"),
                    r_dict.get("finding_count", 0),
                    r_dict.get("started_at", datetime.now(timezone.utc).isoformat()),
                    r_dict.get("completed_at"),
                ),
            )
            conn.commit()
        return r_id

    def update_tool_run(
        self,
        run_id: str,
        *,
        status: str | None = None,
        exit_code: int | None = None,
        raw_output_path: str | None = None,
        error_msg: str | None = None,
        finding_count: int | None = None,
        completed_at: str | None = None,
    ) -> None:
        fields = []
        params = []
        if status is not None:
            fields.append("status = ?")
            params.append(status.value if hasattr(status, "value") else str(status))
        if exit_code is not None:
            fields.append("exit_code = ?")
            params.append(exit_code)
        if raw_output_path is not None:
            fields.append("raw_output_path = ?")
            params.append(raw_output_path)
        if error_msg is not None:
            fields.append("error_msg = ?")
            params.append(error_msg)
        if finding_count is not None:
            fields.append("finding_count = ?")
            params.append(finding_count)
        if completed_at is not None:
            fields.append("completed_at = ?")
            params.append(completed_at)
        elif status in ("completed", "failed", "cancelled"):
            fields.append("completed_at = ?")
            params.append(datetime.now(timezone.utc).isoformat())

        if not fields:
            return

        params.append(run_id)
        sql = f"UPDATE tool_runs SET {', '.join(fields)} WHERE id = ?"
        with self._get_connection() as conn:
            conn.execute(sql, params)
            conn.commit()

    def get_tool_run(self, run_id: str) -> dict[str, Any] | None:
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM tool_runs WHERE id = ?", (run_id,)).fetchone()
            return dict(row) if row else None

    def list_tool_runs(self, job_id: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM tool_runs WHERE 1=1"
        params: list[Any] = []
        if job_id is not None:
            query += " AND job_id = ?"
            params.append(job_id)
        query += " ORDER BY started_at ASC"
        with self._get_connection() as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]

    def save_canonical_finding(self, finding: Any) -> str:
        """Insert canonical finding or update existing finding by fingerprint (deduplication)."""
        f_dict = finding.to_dict() if hasattr(finding, "to_dict") else dict(finding)
        f_id = f_dict["id"]
        fingerprint = f_dict["fingerprint"]

        # Serialize enum values if any
        def _val(x: Any) -> str:
            return x.value if hasattr(x, "value") else str(x)

        loc = f_dict.get("location", {})
        loc_json = json.dumps(loc.to_dict() if hasattr(loc, "to_dict") else loc)

        with self._get_connection() as conn:
            # Check if fingerprint already exists
            existing = conn.execute(
                "SELECT id, evidence_refs, retest_history FROM canonical_findings WHERE fingerprint = ?",
                (fingerprint,),
            ).fetchone()

            if existing:
                # Merge evidence_refs and update last_seen
                ex_refs = set(json.loads(existing["evidence_refs"] or "[]"))
                new_refs = f_dict.get("evidence_refs", [])
                merged_refs = list(ex_refs.union(new_refs))
                now_ts = datetime.now(timezone.utc).isoformat()

                conn.execute(
                    """
                    UPDATE canonical_findings
                    SET last_seen = ?,
                        evidence_refs = ?,
                        severity = ?,
                        confidence = ?,
                        validation_state = ?
                    WHERE id = ?
                    """,
                    (
                        now_ts,
                        json.dumps(merged_refs),
                        _val(f_dict.get("severity", "medium")),
                        _val(f_dict.get("confidence", "high")),
                        _val(f_dict.get("validation_state", "candidate")),
                        existing["id"],
                    ),
                )
                conn.commit()
                return existing["id"]

            # Insert new
            conn.execute(
                """
                INSERT INTO canonical_findings (
                    id, project_id, asset_id, job_id, tool_id, tool_version, fingerprint,
                    title, description, category, location, severity, confidence,
                    validation_state, remediation_state, remediation_guidance,
                    cwe, cve, evidence_refs, first_seen, last_seen, retest_history, source_metadata
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f_id,
                    f_dict["project_id"],
                    f_dict.get("asset_id", "default"),
                    f_dict["job_id"],
                    f_dict["tool_id"],
                    f_dict.get("tool_version", "1.0"),
                    fingerprint,
                    f_dict["title"],
                    f_dict.get("description", ""),
                    _val(f_dict["category"]),
                    loc_json,
                    _val(f_dict.get("severity", "medium")),
                    _val(f_dict.get("confidence", "high")),
                    _val(f_dict.get("validation_state", "candidate")),
                    _val(f_dict.get("remediation_state", "open")),
                    f_dict.get("remediation_guidance", ""),
                    json.dumps(f_dict.get("cwe", [])),
                    json.dumps(f_dict.get("cve", [])),
                    json.dumps(f_dict.get("evidence_refs", [])),
                    f_dict.get("first_seen", datetime.now(timezone.utc).isoformat()),
                    f_dict.get("last_seen", datetime.now(timezone.utc).isoformat()),
                    json.dumps(f_dict.get("retest_history", [])),
                    json.dumps(f_dict.get("source_metadata", {})),
                ),
            )
            conn.commit()
            return f_id

    def get_canonical_finding(self, finding_id: str) -> dict[str, Any] | None:
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM canonical_findings WHERE id = ?", (finding_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["location"] = json.loads(d.get("location", "{}"))
            d["cwe"] = json.loads(d.get("cwe", "[]"))
            d["cve"] = json.loads(d.get("cve", "[]"))
            d["evidence_refs"] = json.loads(d.get("evidence_refs", "[]"))
            d["retest_history"] = json.loads(d.get("retest_history", "[]"))
            d["source_metadata"] = json.loads(d.get("source_metadata", "{}"))
            return d

    def list_canonical_findings(
        self,
        project_id: str | None = None,
        job_id: str | None = None,
        tool_id: str | None = None,
        severity: str | None = None,
        validation_state: str | None = None,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM canonical_findings WHERE 1=1"
        params: list[Any] = []
        if project_id is not None:
            query += " AND project_id = ?"
            params.append(project_id)
        if job_id is not None:
            query += " AND job_id = ?"
            params.append(job_id)
        if tool_id is not None:
            query += " AND tool_id = ?"
            params.append(tool_id)
        if severity is not None:
            query += " AND severity = ?"
            params.append(severity)
        if validation_state is not None:
            query += " AND validation_state = ?"
            params.append(validation_state)

        query += " ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END"
        with self._get_connection() as conn:
            rows = conn.execute(query, params).fetchall()
            results = []
            for r in rows:
                d = dict(r)
                d["location"] = json.loads(d.get("location", "{}"))
                d["cwe"] = json.loads(d.get("cwe", "[]"))
                d["cve"] = json.loads(d.get("cve", "[]"))
                d["evidence_refs"] = json.loads(d.get("evidence_refs", "[]"))
                d["retest_history"] = json.loads(d.get("retest_history", "[]"))
                d["source_metadata"] = json.loads(d.get("source_metadata", "{}"))
                results.append(d)
            return results

    def update_canonical_finding_validation(
        self,
        finding_id: str,
        validation_state: str,
        *,
        note: str | None = None,
        actor: str = "operator",
    ) -> None:
        val_str = validation_state.value if hasattr(validation_state, "value") else str(validation_state)
        now_ts = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            row = conn.execute("SELECT retest_history FROM canonical_findings WHERE id = ?", (finding_id,)).fetchone()
            history = json.loads(row["retest_history"] or "[]") if row else []
            history.append({
                "timestamp": now_ts,
                "actor": actor,
                "action": "validation_change",
                "to_state": val_str,
                "note": note or "",
            })
            conn.execute(
                """
                UPDATE canonical_findings
                SET validation_state = ?, retest_history = ?, last_seen = ?
                WHERE id = ?
                """,
                (val_str, json.dumps(history), now_ts, finding_id),
            )
            conn.commit()

    def update_canonical_finding_remediation(
        self,
        finding_id: str,
        remediation_state: str,
        *,
        guidance: str | None = None,
    ) -> None:
        rem_str = remediation_state.value if hasattr(remediation_state, "value") else str(remediation_state)
        now_ts = datetime.now(timezone.utc).isoformat()
        fields = ["remediation_state = ?", "last_seen = ?"]
        params = [rem_str, now_ts]
        if guidance is not None:
            fields.append("remediation_guidance = ?")
            params.append(guidance)
        params.append(finding_id)
        with self._get_connection() as conn:
            conn.execute(f"UPDATE canonical_findings SET {', '.join(fields)} WHERE id = ?", params)
            conn.commit()

    def save_evidence_record(self, record: Any) -> str:
        e_dict = record.to_dict() if hasattr(record, "to_dict") else dict(record)
        e_id = e_dict["id"]
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO evidence_records (id, finding_id, tool_run_id, artifact_ref, digest, redacted, observed_at, raw_snippet)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    e_id,
                    e_dict["finding_id"],
                    e_dict.get("tool_run_id", ""),
                    e_dict.get("artifact_ref", ""),
                    e_dict["digest"],
                    1 if e_dict.get("redacted", True) else 0,
                    e_dict.get("observed_at", datetime.now(timezone.utc).isoformat()),
                    e_dict.get("raw_snippet", ""),
                ),
            )
            conn.commit()
        return e_id

    def list_evidence_records(self, finding_id: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM evidence_records WHERE 1=1"
        params: list[Any] = []
        if finding_id is not None:
            query += " AND finding_id = ?"
            params.append(finding_id)
        query += " ORDER BY observed_at ASC"
        with self._get_connection() as conn:
            rows = conn.execute(query, params).fetchall()
            results = []
            for r in rows:
                d = dict(r)
                d["redacted"] = bool(d["redacted"])
                results.append(d)
            return results

