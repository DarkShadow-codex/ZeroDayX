"""Central Security Tool Registry for ZeroDayX."""

from __future__ import annotations

import logging
from typing import Any

from zeroday.security_tools.adapters.checkov import CheckovAdapter
from zeroday.security_tools.adapters.gitleaks import GitleaksAdapter
from zeroday.security_tools.adapters.nuclei import NucleiAdapter
from zeroday.security_tools.adapters.osv_scanner import OSVScannerAdapter
from zeroday.security_tools.adapters.semgrep import SemgrepAdapter
from zeroday.security_tools.adapters.trivy import TrivyAdapter
from zeroday.security_tools.adapters.zap import ZAPAdapter
from zeroday.security_tools.base import BaseSecurityToolAdapter
from zeroday.security_tools.models import ToolCategory, ToolManifest

logger = logging.getLogger(__name__)


class SecurityToolRegistry:
    """Central directory and manager of all integrated security tools."""

    def __init__(self) -> None:
        self._adapters: dict[str, BaseSecurityToolAdapter] = {}
        self._register_default_adapters()

    def _register_default_adapters(self) -> None:
        """Register the 7 foundational security tools."""
        adapters: list[BaseSecurityToolAdapter] = [
            SemgrepAdapter(),
            GitleaksAdapter(),
            OSVScannerAdapter(),
            TrivyAdapter(),
            CheckovAdapter(),
            NucleiAdapter(),
            ZAPAdapter(),
        ]
        for adapter in adapters:
            self.register(adapter)

    def register(self, adapter: BaseSecurityToolAdapter) -> None:
        """Register an adapter instance."""
        tool_id = adapter.manifest.tool_id
        self._adapters[tool_id] = adapter
        logger.info("Registered security tool adapter: %s (%s)", tool_id, adapter.manifest.category.value)

    def get_adapter(self, tool_id: str) -> BaseSecurityToolAdapter | None:
        """Retrieve adapter by its unique tool_id."""
        return self._adapters.get(tool_id)

    def list_manifests(self) -> list[dict[str, Any]]:
        """List manifests for all registered tools including availability state."""
        manifests = []
        for tool_id, adapter in self._adapters.items():
            m = adapter.manifest.to_dict()
            is_avail, avail_msg = adapter.check_availability()
            m["is_available"] = is_avail
            m["availability_message"] = avail_msg
            manifests.append(m)
        return manifests

    def get_category_map(self) -> dict[str, ToolCategory]:
        """Return mapping of tool_id to ToolCategory."""
        return {tool_id: adapter.manifest.category for tool_id, adapter in self._adapters.items()}

    def filter_by_category(self, category: ToolCategory | str) -> list[BaseSecurityToolAdapter]:
        """Retrieve adapters matching a specific category."""
        target_cat = category.value if isinstance(category, ToolCategory) else str(category)
        return [
            adapter
            for adapter in self._adapters.values()
            if adapter.manifest.category.value == target_cat
        ]
