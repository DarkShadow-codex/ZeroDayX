"""Base security tool adapter interface and lifecycle contract."""

from __future__ import annotations

import abc
import shutil
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from zeroday.security_tools.evidence_engine import EvidenceEngine
from zeroday.security_tools.models import (
    CanonicalFinding,
    JobStatus,
    Scope,
    ToolCategory,
    ToolManifest,
    ToolRunRecord,
)
from zeroday.security_tools.worker import ExecutionResult, IsolatedToolWorker


class BaseSecurityToolAdapter(abc.ABC):
    """Abstract contract for all integrated security scanning engines."""

    def __init__(self, fixture_path: Path | str | None = None) -> None:
        self.fixture_path = Path(fixture_path) if fixture_path else None
        self.evidence_engine = EvidenceEngine()

    @property
    @abc.abstractmethod
    def manifest(self) -> ToolManifest:
        """Engine identity, version, category, and capability metadata."""
        pass

    def check_availability(self) -> tuple[bool, str]:
        """Check if binary is installed on PATH or if offline fixture is available.

        Returns (is_available, status_message).
        """
        binary = self.manifest.binary_name
        binary_path = shutil.which(binary)
        if binary_path:
            return True, f"Binary '{binary}' is available at {binary_path}"

        if self.fixture_path and self.fixture_path.exists():
            return True, f"Binary '{binary}' not installed; offline fixture is ready"

        return False, f"Binary '{binary}' not found on PATH"

    @abc.abstractmethod
    def build_command(self, target: str, options: dict[str, Any] | None = None) -> list[str]:
        """Generate safe, parameterized argument list (strictly no shell strings)."""
        pass

    @abc.abstractmethod
    def parse_output(
        self,
        raw_output: str,
        exit_code: int,
        project_id: str,
        job_id: str,
    ) -> list[CanonicalFinding]:
        """Parse raw engine output into canonical findings schema."""
        pass

    def run(
        self,
        *,
        target: str,
        project_id: str,
        job_id: str,
        worker: IsolatedToolWorker,
        scope: Scope | None = None,
        options: dict[str, Any] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> tuple[ToolRunRecord, list[CanonicalFinding]]:
        """Execute tool assessment lifecycle with isolation, scope enforcement, and parsing."""
        tool_id = self.manifest.tool_id
        run_id = f"run-{tool_id}-{uuid.uuid4().hex[:8]}"
        start_ts = datetime.now(timezone.utc).isoformat()

        # Enforce scope validation for network-based tools
        if self.manifest.category in (ToolCategory.DAST, ToolCategory.API):
            in_scope, reason = worker.validate_target_scope(target, scope)
            if not in_scope:
                record = ToolRunRecord(
                    id=run_id,
                    job_id=job_id,
                    tool_id=tool_id,
                    version=self.manifest.version,
                    status=JobStatus.POLICY_BLOCKED,
                    error_msg=f"Scope policy violation: {reason}",
                    started_at=start_ts,
                    completed_at=datetime.now(timezone.utc).isoformat(),
                )
                return record, []

        is_avail, avail_msg = self.check_availability()
        binary_path = shutil.which(self.manifest.binary_name)

        # Path A: Real binary execution if available
        if binary_path:
            cmd = self.build_command(target, options)
            exec_res = worker.execute_command(
                cmd,
                cancel_event=cancel_event,
            )

            end_ts = datetime.now(timezone.utc).isoformat()
            if exec_res.cancelled:
                record = ToolRunRecord(
                    id=run_id,
                    job_id=job_id,
                    tool_id=tool_id,
                    version=self.manifest.version,
                    status=JobStatus.CANCELLED,
                    error_msg="Execution cancelled by operator",
                    started_at=start_ts,
                    completed_at=end_ts,
                )
                return record, []

            if exec_res.timed_out:
                record = ToolRunRecord(
                    id=run_id,
                    job_id=job_id,
                    tool_id=tool_id,
                    version=self.manifest.version,
                    status=JobStatus.FAILED,
                    error_msg=exec_res.error_msg,
                    started_at=start_ts,
                    completed_at=end_ts,
                )
                return record, []

            findings = self.parse_output(
                exec_res.stdout or exec_res.stderr,
                exec_res.exit_code,
                project_id,
                job_id,
            )

            record = ToolRunRecord(
                id=run_id,
                job_id=job_id,
                tool_id=tool_id,
                version=self.manifest.version,
                status=JobStatus.COMPLETED,
                exit_code=exec_res.exit_code,
                finding_count=len(findings),
                started_at=start_ts,
                completed_at=end_ts,
            )
            return record, findings

        # Path B: Deterministic offline fixture execution
        if self.fixture_path and self.fixture_path.exists():
            fixture_data = self.fixture_path.read_text(encoding="utf-8")
            findings = self.parse_output(fixture_data, 0, project_id, job_id)
            end_ts = datetime.now(timezone.utc).isoformat()
            record = ToolRunRecord(
                id=run_id,
                job_id=job_id,
                tool_id=tool_id,
                version=self.manifest.version,
                status=JobStatus.COMPLETED,
                exit_code=0,
                finding_count=len(findings),
                started_at=start_ts,
                completed_at=end_ts,
            )
            return record, findings

        # Path C: Unavailable
        end_ts = datetime.now(timezone.utc).isoformat()
        record = ToolRunRecord(
            id=run_id,
            job_id=job_id,
            tool_id=tool_id,
            version=self.manifest.version,
            status=JobStatus.FAILED,
            error_msg=f"Binary '{self.manifest.binary_name}' not available and no fixture configured",
            started_at=start_ts,
            completed_at=end_ts,
        )
        return record, []
