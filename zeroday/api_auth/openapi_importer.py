"""OpenAPI and Swagger Specification Importer for ZeroDayX."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import yaml

from zeroday.api_auth.models import APIOperation


logger = logging.getLogger(__name__)


class OpenAPIImporter:
    """Parses OpenAPI 3.x and Swagger 2.0 specifications to extract operations."""

    @classmethod
    def load(cls, source: str | Path | dict[str, Any]) -> list[APIOperation]:
        """Load operations from a file path, YAML/JSON string, or dictionary."""
        if isinstance(source, dict):
            raw = source
        elif isinstance(source, (str, Path)):
            p = Path(source)
            if p.exists() and p.is_file():
                content = p.read_text(encoding="utf-8")
            else:
                content = str(source)
            try:
                raw = json.loads(content)
            except json.JSONDecodeError:
                raw = yaml.safe_load(content)

        if not isinstance(raw, dict):
            raise ValueError("Invalid OpenAPI spec: root must be a mapping")

        operations: list[APIOperation] = []
        paths = raw.get("paths", {})
        if not isinstance(paths, dict):
            return operations

        http_methods = {"get", "post", "put", "delete", "patch", "options", "head"}

        for path_str, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue
            common_params = path_item.get("parameters", [])
            if not isinstance(common_params, list):
                common_params = []

            for method_str, op_dict in path_item.items():
                if method_str.lower() not in http_methods or not isinstance(op_dict, dict):
                    continue

                op_params = op_dict.get("parameters", [])
                if not isinstance(op_params, list):
                    op_params = []
                all_params = common_params + op_params

                op_id = op_dict.get("operationId") or f"{method_str.lower()}_{path_str.replace('/', '_').strip('_')}"
                security = op_dict.get("security", raw.get("security", []))
                requires_auth = bool(security)

                operations.append(
                    APIOperation(
                        path=path_str,
                        method=method_str.upper(),
                        operation_id=op_id,
                        parameters=all_params,
                        requires_auth=requires_auth,
                        summary=str(op_dict.get("summary") or op_dict.get("description") or ""),
                    )
                )

        logger.info("Imported %d operations from OpenAPI specification", len(operations))
        return operations

