"""Output parsers for external scanner adapters (Nmap XML, Nuclei JSON)."""

from __future__ import annotations

import json
import logging
import xml.etree.ElementTree as ET
from pathlib import Path

from zeroday.adapters.models import CandidateFinding


logger = logging.getLogger(__name__)


def parse_nmap_xml(xml_path: Path | str) -> list[CandidateFinding]:
    """Parse Nmap XML output into CandidateFinding objects (always state='candidate')."""
    p = Path(xml_path)
    if not p.exists():
        logger.warning("Nmap output file %s does not exist", p)
        return []

    candidates: list[CandidateFinding] = []
    try:
        tree = ET.parse(p)
        root = tree.getroot()
    except Exception as exc:
        logger.error("Failed to parse Nmap XML from %s: %exc", p, exc)
        return []

    for host_node in root.findall("host"):
        # Extract IP / hostname
        addr_node = host_node.find("address")
        host_addr = addr_node.get("addr", "") if addr_node is not None else ""

        ports_node = host_node.find("ports")
        if ports_node is None:
            continue

        for port_node in ports_node.findall("port"):
            state_node = port_node.find("state")
            if state_node is None or state_node.get("state") != "open":
                continue

            port_id = int(port_node.get("portid", 0))
            proto = port_node.get("protocol", "tcp")
            svc_node = port_node.find("service")
            svc_name = svc_node.get("name", "unknown") if svc_node is not None else "unknown"
            product = svc_node.get("product", "") if svc_node is not None else ""
            version = svc_node.get("version", "") if svc_node is not None else ""

            title = f"Open Port {port_id}/{proto}: {svc_name}"
            if product:
                title += f" ({product} {version})".strip()

            candidates.append(
                CandidateFinding(
                    finding_id=f"ZD-CAND-NMAP-{host_addr}-{port_id}",
                    title=title,
                    tool="nmap",
                    target=host_addr,
                    severity="info",
                    state="candidate",
                    host=host_addr,
                    port=port_id,
                    service=svc_name,
                    evidence_path=str(p),
                    details={"protocol": proto, "product": product, "version": version},
                )
            )

    logger.info("Parsed %d candidate findings from Nmap XML %s", len(candidates), p)
    return candidates


def parse_nuclei_json(json_path: Path | str) -> list[CandidateFinding]:
    """Parse Nuclei line-delimited JSON output into CandidateFinding objects."""
    p = Path(json_path)
    if not p.exists():
        logger.warning("Nuclei output file %s does not exist", p)
        return []

    candidates: list[CandidateFinding] = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue

        template_id = entry.get("template-id") or entry.get("templateID", "unknown-template")
        info = entry.get("info", {})
        title = info.get("name", template_id)
        severity = info.get("severity", "info").lower()
        matched_at = entry.get("matched-at") or entry.get("host", "")

        candidates.append(
            CandidateFinding(
                finding_id=f"ZD-CAND-NUCLEI-{template_id}",
                title=f"Nuclei: {title}",
                tool="nuclei",
                target=matched_at,
                severity=severity,
                state="candidate",
                host=matched_at,
                evidence_path=str(p),
                details=entry,
            )
        )

    logger.info("Parsed %d candidate findings from Nuclei JSON %s", len(candidates), p)
    return candidates

