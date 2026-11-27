"""Isolated Tool Worker for ZeroDayX Security Tools Platform.

Enforces:
- Strict `shell=False` subprocess invocation with argument lists.
- Execution timeout limits and output size truncation.
- Target scope authorization validation via ScopeEngine.
- Cancellation and error handling with comprehensive run telemetry.
"""

from __future__ import annotations

import logging
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from zeroday.policy.scope import ScopeConfig, ScopeEngine, validate_target
from zeroday.security_tools.models import (
    JobStatus,
    Scope,
    ToolRunRecord,
)

logger = logging.getLogger(__name__)


class ExecutionResult:
    """Telemetry and output data resulting from an isolated tool run."""

    def __init__(
        self,
        exit_code: int,
        stdout: str,
        stderr: str,
        duration_seconds: float,
        timed_out: bool = False,
        cancelled: bool = False,
        policy_blocked: bool = False,
        error_msg: str | None = None,
    ) -> None:
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr
        self.duration_seconds = duration_seconds
        self.timed_out = timed_out
        self.cancelled = cancelled
        self.policy_blocked = policy_blocked
        self.error_msg = error_msg


class IsolatedToolWorker:
    """Worker providing safe, resource-bounded execution for security tools."""

    def __init__(
        self,
        work_dir: Path | str,
        default_timeout_seconds: int = 180,
        max_output_bytes: int = 20 * 1024 * 1024,  # 20 MB
    ) -> None:
        self.work_dir = Path(work_dir)
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.default_timeout_seconds = default_timeout_seconds
        self.max_output_bytes = max_output_bytes

    def validate_target_scope(self, target: str, scope: Scope | dict[str, Any] | None) -> tuple[bool, str]:
        """Validate if target complies with scope allowlist and private IP rules."""
        if not target:
            return True, "No network target specified"

        if scope is None:
            return False, "Scope configuration is required for network assessments"

        s_dict = scope.to_dict() if hasattr(scope, "to_dict") else dict(scope)
        allowed_targets = s_dict.get("allowed_targets", [])

        allowed_domains: list[str] = []
        allowed_urls: list[str] = []
        allowed_ips: list[str] = []

        for item in allowed_targets:
            item_str = str(item).strip()
            if item_str.startswith("http://") or item_str.startswith("https://"):
                allowed_urls.append(item_str)
                # Also extract domain from URL for domain matching
                try:
                    host = item_str.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
                    if host:
                        allowed_domains.append(host)
                except Exception:
                    pass
            elif any(c in item_str for c in "/:") and not any(c in item_str for c in "abcdefghijklmnopqrstuvwxyz"):
                allowed_ips.append(item_str)
            else:
                allowed_domains.append(item_str)

        config = ScopeConfig(
            allowed_domains=allowed_domains,
            allowed_urls=allowed_urls,
            allowed_ips=allowed_ips,
            allow_private_ranges=False,  # Strict fail-closed default
        )
        engine = ScopeEngine(config)
        decision = engine.is_in_scope(target)
        return decision.allowed, decision.reason

    def execute_command(
        self,
        command_args: list[str],
        *,
        cwd: Path | str | None = None,
        timeout_seconds: int | None = None,
        cancel_event: threading.Event | None = None,
        env: dict[str, str] | None = None,
    ) -> ExecutionResult:
        """Execute tool command in an isolated child process with shell=False."""
        if not command_args or not isinstance(command_args, list):
            return ExecutionResult(
                exit_code=-1,
                stdout="",
                stderr="Invalid command arguments: must be a non-empty list of strings",
                duration_seconds=0.0,
                error_msg="Command arguments must be a list of strings",
            )

        timeout = timeout_seconds or self.default_timeout_seconds
        run_cwd = Path(cwd) if cwd else self.work_dir
        start_time = time.monotonic()

        # Check pre-execution cancellation
        if cancel_event and cancel_event.is_set():
            return ExecutionResult(
                exit_code=-1,
                stdout="",
                stderr="Execution cancelled before start",
                duration_seconds=0.0,
                cancelled=True,
                error_msg="Job was cancelled by operator",
            )

        try:
            logger.info("Spawning isolated process: %s (cwd=%s)", command_args[0], run_cwd)
            process = subprocess.Popen(
                command_args,
                cwd=str(run_cwd),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                shell=False,  # CRITICAL: strictly forbidden to use shell=True
                env=env,
            )

            # Monitor execution with timeout and cancellation checks
            poll_interval = 0.2
            timed_out = False
            cancelled = False

            while True:
                if cancel_event and cancel_event.is_set():
                    cancelled = True
                    process.kill()
                    break

                elapsed = time.monotonic() - start_time
                if elapsed > timeout:
                    timed_out = True
                    process.kill()
                    break

                retcode = process.poll()
                if retcode is not None:
                    break

                time.sleep(poll_interval)

            stdout_data, stderr_data = process.communicate()
            duration = time.monotonic() - start_time

            # Truncate if output exceeds safety limits
            if stdout_data and len(stdout_data.encode("utf-8")) > self.max_output_bytes:
                stdout_data = stdout_data[: self.max_output_bytes] + "\n[OUTPUT TRUNCATED: MAX_BYTES_EXCEEDED]"

            if stderr_data and len(stderr_data.encode("utf-8")) > self.max_output_bytes:
                stderr_data = stderr_data[: self.max_output_bytes] + "\n[OUTPUT TRUNCATED: MAX_BYTES_EXCEEDED]"

            if cancelled:
                return ExecutionResult(
                    exit_code=-1,
                    stdout=stdout_data or "",
                    stderr=(stderr_data or "") + "\n[EXECUTION CANCELLED]",
                    duration_seconds=duration,
                    cancelled=True,
                    error_msg="Execution cancelled by operator",
                )

            if timed_out:
                return ExecutionResult(
                    exit_code=-1,
                    stdout=stdout_data or "",
                    stderr=(stderr_data or "") + f"\n[EXECUTION TIMED OUT AFTER {timeout}s]",
                    duration_seconds=duration,
                    timed_out=True,
                    error_msg=f"Execution exceeded timeout limit ({timeout}s)",
                )

            return ExecutionResult(
                exit_code=process.returncode,
                stdout=stdout_data or "",
                stderr=stderr_data or "",
                duration_seconds=duration,
            )

        except FileNotFoundError:
            duration = time.monotonic() - start_time
            return ExecutionResult(
                exit_code=127,
                stdout="",
                stderr=f"Executable '{command_args[0]}' not found on system PATH",
                duration_seconds=duration,
                error_msg=f"Binary '{command_args[0]}' is not installed or not in PATH",
            )
        except Exception as exc:
            duration = time.monotonic() - start_time
            logger.exception("Worker execution error: %s", exc)
            return ExecutionResult(
                exit_code=-1,
                stdout="",
                stderr=str(exc),
                duration_seconds=duration,
                error_msg=str(exc),
            )
