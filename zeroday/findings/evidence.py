"""Evidence Vault for ZeroDayX.

Provides tamper-evident, cryptographically signed, traversal-safe evidence storage
with automated secret redaction, SHA-256 digests, and manifest signing.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import time
from pathlib import Path
from typing import Any

from zeroday.tools.registry import redact_sensitive


logger = logging.getLogger(__name__)

DEFAULT_SIGNING_KEY = b"zerodayx-evidence-vault-hmac-key-v1"
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9_\-\.]+$")


def validate_safe_filename(name: str) -> str:
    """Ensure a filename or finding ID is traversal-safe and contains no special path separators."""
    if not name or not isinstance(name, str):
        raise ValueError("Filename must be a non-empty string")
    name = name.strip()
    if "/" in name or "\\" in name or "\x00" in name or ".." in name:
        raise ValueError(f"Path traversal detected in filename: {name!r}")
    if not SAFE_NAME_RE.fullmatch(name):
        raise ValueError(f"Illegal characters in filename: {name!r}")
    return name


class EvidenceVault:
    """Manages secure on-disk proof artifacts per confirmed finding."""

    def __init__(self, root_dir: Path | str, signing_key: bytes | None = None) -> None:
        self.root_dir = Path(root_dir)
        self.evidence_dir = self.root_dir / "evidence"
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.signing_key = signing_key or DEFAULT_SIGNING_KEY

    def store_evidence(
        self,
        finding_id: str,
        *,
        scan_id: str,
        agent_id: str,
        request_text: str = "",
        response_text: str = "",
        commands_text: str = "",
        timeline_events: list[dict[str, Any]] | None = None,
        poc_files: dict[str, str] | None = None,
        screenshot_bytes: bytes | None = None,
    ) -> dict[str, str]:
        """Store all evidence artifacts for a finding, redact secrets, and write signed manifest."""
        safe_fid = validate_safe_filename(finding_id)
        vault_path = self.evidence_dir / safe_fid
        vault_path.mkdir(parents=True, exist_ok=True)

        hashes: dict[str, str] = {}

        # 1. request.txt (redacted)
        clean_req = redact_sensitive(request_text)
        req_bytes = clean_req.encode("utf-8")
        req_path = vault_path / "request.txt"
        req_path.write_bytes(req_bytes)
        hashes["request.txt"] = hashlib.sha256(req_bytes).hexdigest()

        # 2. response.txt (redacted)
        clean_resp = redact_sensitive(response_text)
        resp_bytes = clean_resp.encode("utf-8")
        resp_path = vault_path / "response.txt"
        resp_path.write_bytes(resp_bytes)
        hashes["response.txt"] = hashlib.sha256(resp_bytes).hexdigest()

        # 3. commands.txt (redacted)
        clean_cmds = redact_sensitive(commands_text)
        cmds_bytes = clean_cmds.encode("utf-8")
        cmds_path = vault_path / "commands.txt"
        cmds_path.write_bytes(cmds_bytes)
        hashes["commands.txt"] = hashlib.sha256(cmds_bytes).hexdigest()

        # 4. timeline.json
        timeline_path = vault_path / "timeline.json"
        timeline_data = timeline_events or []
        timeline_bytes = json.dumps(timeline_data, indent=2).encode("utf-8")
        timeline_path.write_bytes(timeline_bytes)
        hashes["timeline.json"] = hashlib.sha256(timeline_bytes).hexdigest()

        # 5. poc/ directory (traversal safe)
        poc_dir = vault_path / "poc"
        poc_dir.mkdir(exist_ok=True)
        if poc_files:
            for fname, fcontent in poc_files.items():
                safe_fname = validate_safe_filename(fname)
                p_file = poc_dir / safe_fname
                clean_content = redact_sensitive(fcontent)
                poc_bytes = clean_content.encode("utf-8")
                p_file.write_bytes(poc_bytes)
                hashes[f"poc/{safe_fname}"] = hashlib.sha256(poc_bytes).hexdigest()

        # 6. screenshot.png (optional binary)
        if screenshot_bytes:
            ss_path = vault_path / "screenshot.png"
            ss_path.write_bytes(screenshot_bytes)
            hashes["screenshot.png"] = hashlib.sha256(screenshot_bytes).hexdigest()

        # 7. metadata.json
        metadata = {
            "finding_id": safe_fid,
            "scan_id": scan_id,
            "agent_id": agent_id,
            "timestamp": time.time(),
            "file_count": len(hashes),
        }
        meta_bytes = json.dumps(metadata, indent=2).encode("utf-8")
        meta_path = vault_path / "metadata.json"
        meta_path.write_bytes(meta_bytes)
        hashes["metadata.json"] = hashlib.sha256(meta_bytes).hexdigest()

        # 8. hashes.json (backwards compatibility)
        hashes_path = vault_path / "hashes.json"
        hashes_path.write_bytes(json.dumps(hashes, indent=2).encode("utf-8"))

        # 9. manifest.json and manifest.sig (cryptographically signed manifest)
        manifest_data = {
            "finding_id": safe_fid,
            "scan_id": scan_id,
            "agent_id": agent_id,
            "timestamp": metadata["timestamp"],
            "files": hashes,
        }
        manifest_bytes = json.dumps(manifest_data, sort_keys=True, indent=2).encode("utf-8")
        (vault_path / "manifest.json").write_bytes(manifest_bytes)

        sig = hmac.new(self.signing_key, manifest_bytes, hashlib.sha256).hexdigest()
        (vault_path / "manifest.sig").write_text(sig, encoding="utf-8")

        logger.info("Saved signed evidence vault for %s with %d artifacts", safe_fid, len(hashes))
        return hashes

    def verify_vault_integrity(
        self,
        finding_id: str,
        signing_key: bytes | None = None,
    ) -> tuple[bool, list[str]]:
        """Verify the cryptographic signature and digests of all files in an evidence vault."""
        safe_fid = validate_safe_filename(finding_id)
        vault_path = self.evidence_dir / safe_fid
        if not vault_path.exists():
            return False, [f"Evidence vault directory {vault_path} does not exist"]

        mismatches: list[str] = []
        key = signing_key or self.signing_key

        manifest_file = vault_path / "manifest.json"
        sig_file = vault_path / "manifest.sig"

        if manifest_file.exists() and sig_file.exists():
            manifest_bytes = manifest_file.read_bytes()
            expected_sig = sig_file.read_text(encoding="utf-8").strip()
            actual_sig = hmac.new(key, manifest_bytes, hashlib.sha256).hexdigest()

            if not hmac.compare_digest(actual_sig, expected_sig):
                mismatches.append(f"Manifest signature verification failed for {safe_fid} (tampered manifest or wrong key)")

            try:
                manifest_data = json.loads(manifest_bytes.decode("utf-8"))
                file_hashes: dict[str, str] = manifest_data.get("files", {})
            except Exception as e:
                return False, [f"Failed to parse manifest.json: {e}"]
        elif (vault_path / "hashes.json").exists():
            # Fallback to hashes.json if manifest not found
            try:
                file_hashes = json.loads((vault_path / "hashes.json").read_text(encoding="utf-8"))
            except Exception as e:
                return False, [f"Failed to parse hashes.json: {e}"]
        else:
            return False, ["Both manifest.json and hashes.json missing from evidence vault"]

        # Check each declared file's existence and hash
        for rel_path, expected_hash in file_hashes.items():
            f_path = vault_path / rel_path
            if not f_path.exists():
                mismatches.append(f"Missing evidence file: {rel_path}")
                continue
            actual_hash = hashlib.sha256(f_path.read_bytes()).hexdigest()
            if actual_hash != expected_hash:
                mismatches.append(
                    f"Hash mismatch for {rel_path}: expected {expected_hash}, got {actual_hash}"
                )

        return len(mismatches) == 0, mismatches
