"""Controlled Adapters Safe Runner for ZeroDayX.

Implements the Safe Runner Pattern from the ZeroDayX Blueprint (Page 3):
Fixed argument templates, strict target validation, gateway authorization before execution,
shell=False subprocess calls, and candidate-only output generation.
"""

from __future__ import annotations

import logging
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from zeroday.adapters.models import CandidateFinding
from zeroday.adapters.parsers import parse_nmap_xml, parse_nuclei_json
from zeroday.policy.gateway import PolicyEnforcementGateway
from zeroday.policy.scope import validate_target


logger = logging.getLogger(__name__)

# Fixed argument profiles: no free text ever enters argv
PROFILES: dict[str, list[str]] = {
    "nmap_inventory": [
        "nmap",
        "-sT",
        "-T3",
        "--top-ports",
        "100",
        "-oX",
        "{out}",
        "{target}",
    ],
    "nmap_fast": [
        "nmap",
        "-sT",
        "-T4",
        "-F",
        "-oX",
        "{out}",
        "{target}",
    ],
    "nuclei_safe": [
        "nuclei",
        "-target",
        "{target}",
        "-severity",
        "info,low,medium",
        "-tags",
        "cve,exposure,tech",
        "-json-export",
        "{out}",
    ],
}


class AdapterRunner:
    """Orchestrates external scanning engines behind the Policy Enforcement Gateway."""

    def __init__(self, gateway: PolicyEnforcementGateway | None = None) -> None:
        self.gateway = gateway or PolicyEnforcementGateway()

    def run_profile(
        self,
        profile_name: str,
        target: str,
        out_path: Path | str,
        *,
        timeout: int = 300,
        runner_fn: Callable[[list[str], int], None] | None = None,
    ) -> list[CandidateFinding]:
        """Execute a fixed profile against an authorized target.

        Never invokes a shell. Strictly parses and returns CANDIDATE findings only.
        """
        if profile_name not in PROFILES:
            raise ValueError(f"Unknown adapter profile '{profile_name}'. Available: {list(PROFILES.keys())}")

        # 1. Strict Target Validation (Page 3)
        validated_target = validate_target(target)

        # 2. Policy Enforcement Gateway Authorization (Page 3)
        tool_name = "nmap" if "nmap" in profile_name else "nuclei"
        auth_decision = self.gateway.authorize(
            tool=tool_name,
            target=validated_target,
            agent_id="adapter_runner",
            action=profile_name,
        )
        if not auth_decision.allowed:
            raise PermissionError(f"Gateway rejected adapter execution: {auth_decision.reason}")

        # 3. Assemble command using fixed argument template (Page 3)
        out_str = str(out_path)
        argv = [a.format(out=out_str, target=validated_target) for a in PROFILES[profile_name]]

        # 4. Safe Subprocess Execution: shell=False, timeout, no string evaluation (Page 3)
        logger.info("Executing safe adapter profile '%s' for '%s' (argv: %s)", profile_name, validated_target, argv)
        if runner_fn is not None:
            runner_fn(argv, timeout)
        else:
            subprocess.run(argv, shell=False, timeout=timeout, check=True)

        # 5. Output parser: returns CANDIDATE findings only (Page 3)
        if tool_name == "nmap":
            return parse_nmap_xml(out_str)
        elif tool_name == "nuclei":
            return parse_nuclei_json(out_str)

        return []

