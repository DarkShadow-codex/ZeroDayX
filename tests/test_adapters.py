"""Tests for ZeroDayX Controlled Engine Adapters and Safe Runner Pattern.

Validates fixed profiles, argument templates, gateway authorization,
shell=False execution, and candidate-only output parsing.
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from zeroday.adapters.parsers import parse_nmap_xml, parse_nuclei_json
from zeroday.adapters.runner import PROFILES, AdapterRunner
from zeroday.policy.gateway import PolicyEnforcementGateway
from zeroday.policy.scope import ScopeConfig, ScopeEngine


SAMPLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sT -T3 --top-ports 100 -oX out.xml 10.0.0.1" start="1700000000" version="7.94">
<host starttime="1700000000" endtime="1700000010">
    <status state="up" reason="conn-refused"/>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <hostnames><hostname name="target.local" type="user"/></hostnames>
    <ports>
        <port protocol="tcp" portid="80">
            <state state="open" reason="syn-ack"/>
            <service name="http" product="nginx" version="1.24.0"/>
        </port>
        <port protocol="tcp" portid="443">
            <state state="open" reason="syn-ack"/>
            <service name="https" product="nginx" version="1.24.0"/>
        </port>
        <port protocol="tcp" portid="22">
            <state state="closed" reason="conn-refused"/>
            <service name="ssh"/>
        </port>
    </ports>
</host>
</nmaprun>
"""

SAMPLE_NUCLEI_JSON = """{"template-id":"swagger-api-exposed","info":{"name":"Swagger API Documentation Exposed","severity":"low"},"matched-at":"https://api.example.com/swagger-ui.html","host":"https://api.example.com"}
{"template-id":"cors-misconfiguration","info":{"name":"CORS Misconfiguration","severity":"medium"},"matched-at":"https://api.example.com/api/v1","host":"https://api.example.com"}
"""


def test_adapter_runner_rejection_and_gateway_authorization(tmp_path: Path):
    scope = ScopeEngine(ScopeConfig(allowed_domains=["target.corp"]))
    gateway = PolicyEnforcementGateway(scope_engine=scope)
    runner = AdapterRunner(gateway=gateway)

    out_file = tmp_path / "out.xml"

    # 1. Unknown profile
    with pytest.raises(ValueError, match="Unknown adapter profile"):
        runner.run_profile("dangerous_full_fuzz", "target.corp", out_file)

    # 2. Argument injection attempt
    with pytest.raises(ValueError, match="leading dash"):
        runner.run_profile("nmap_inventory", "-sV", out_file)

    # 3. Out-of-scope target blocked by gateway
    with pytest.raises(PermissionError, match="Gateway rejected"):
        runner.run_profile("nmap_inventory", "evil.com", out_file)


def test_adapter_runner_fixed_argv_and_candidate_parsing(tmp_path: Path):
    scope = ScopeEngine(ScopeConfig(allowed_domains=["target.corp"]))
    gateway = PolicyEnforcementGateway(scope_engine=scope)
    runner = AdapterRunner(gateway=gateway)

    xml_out = tmp_path / "nmap_out.xml"
    captured_argv: list[str] = []

    def mock_subprocess(argv: list[str], timeout: int):
        captured_argv.extend(argv)
        # Write mock nmap XML output
        xml_out.write_text(SAMPLE_NMAP_XML, encoding="utf-8")

    # Run profile
    candidates = runner.run_profile(
        "nmap_inventory",
        "target.corp",
        xml_out,
        runner_fn=mock_subprocess,
    )

    # Verify fixed template was used
    assert captured_argv[0] == "nmap"
    assert captured_argv[1] == "-sT"
    assert captured_argv[2] == "-T3"
    assert captured_argv[-1] == "target.corp"
    assert captured_argv[-2] == str(xml_out)

    # Verify output parsed to CANDIDATES only
    assert len(candidates) == 2
    for c in candidates:
        assert c.state == "candidate"
        assert c.tool == "nmap"

    ports = [c.port for c in candidates]
    assert 80 in ports
    assert 443 in ports
    assert 22 not in ports  # Closed port is excluded


def test_nuclei_json_candidate_parsing(tmp_path: Path):
    json_out = tmp_path / "nuclei_out.json"
    json_out.write_text(SAMPLE_NUCLEI_JSON, encoding="utf-8")

    candidates = parse_nuclei_json(json_out)
    assert len(candidates) == 2

    c1 = candidates[0]
    assert c1.finding_id == "ZD-CAND-NUCLEI-swagger-api-exposed"
    assert c1.state == "candidate"
    assert c1.severity == "low"
    assert c1.tool == "nuclei"
    assert "https://api.example.com" in c1.host

    c2 = candidates[1]
    assert c2.finding_id == "ZD-CAND-NUCLEI-cors-misconfiguration"
    assert c2.state == "candidate"
    assert c2.severity == "medium"

