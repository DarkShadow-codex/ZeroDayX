"""Negative security test suite for ScopeEngine and target validation in ZeroDayX.

Validates deceptive-prefix protection, SSRF redirect defense, private IP isolation,
and command injection defenses.
"""

from __future__ import annotations

import pytest

from zeroday.policy.scope import ScopeConfig, ScopeEngine, validate_target


def test_validate_target_rejection():
    """Ensure validate_target strictly rejects command injection and argument injection."""
    # Argument injection (leading dash)
    with pytest.raises(ValueError, match="leading dash"):
        validate_target("-sV")
    with pytest.raises(ValueError, match="leading dash"):
        validate_target("--script=vuln")

    # Command injection characters
    with pytest.raises(ValueError, match="command injection"):
        validate_target("example.com; rm -rf /")
    with pytest.raises(ValueError, match="command injection"):
        validate_target("example.com && whoami")
    with pytest.raises(ValueError, match="command injection"):
        validate_target("example.com | cat /etc/passwd")
    with pytest.raises(ValueError, match="command injection"):
        validate_target("`id`.example.com")
    with pytest.raises(ValueError, match="command injection"):
        validate_target("$(id).example.com")
    with pytest.raises(ValueError, match="command injection"):
        validate_target("example.com\n127.0.0.1")

    # Empty or whitespace
    with pytest.raises(ValueError, match="non-empty"):
        validate_target("")
    with pytest.raises(ValueError, match="non-empty"):
        validate_target("   ")

    # Valid targets
    assert validate_target("example.com") == "example.com"
    assert validate_target("api.sub.example.com") == "api.sub.example.com"
    assert validate_target("93.184.216.34") == "93.184.216.34"
    assert validate_target("2606:2800:220:1:248:1893:25c8:1946") == "2606:2800:220:1:248:1893:25c8:1946"


def test_deceptive_prefix_hosts():
    """Ensure deceptive-prefix hosts cannot bypass domain scope allowlists."""
    config = ScopeConfig(allowed_domains=["example.com", "*.target.corp"])
    engine = ScopeEngine(config)

    # Legitimate subdomains
    assert engine.is_in_scope("example.com").allowed
    assert engine.is_in_scope("sub.target.corp").allowed
    assert engine.is_in_scope("api.sub.target.corp").allowed

    # Deceptive-prefix attacks: allowed domain followed by attacker domain
    assert not engine.is_in_scope("example.com.evil.com").allowed
    assert not engine.is_in_scope("example.com.attacker.org").allowed
    assert not engine.is_in_scope("target.corp.phishing.net").allowed

    # Deceptive substring matches
    assert not engine.is_in_scope("notexample.com").allowed
    assert not engine.is_in_scope("myexample.com").allowed
    assert not engine.is_in_scope("faketarget.corp").allowed

    # Deceptive URL userinfo attacks
    assert not engine.is_in_scope("https://example.com@evil.com/dashboard").allowed
    assert not engine.is_in_scope("http://target.corp:admin@evil.com:8080/test").allowed


def test_deceptive_url_prefixes_and_path_traversal():
    """Ensure URL prefix matching does not suffer from path boundary or traversal flaws."""
    config = ScopeConfig(
        allowed_domains=["api.example.com"],
        allowed_urls=["https://api.example.com/v1/users"],
    )
    engine = ScopeEngine(config)

    # Allowed exact and children
    assert engine.is_in_scope("https://api.example.com/v1/users").allowed
    assert engine.is_in_scope("https://api.example.com/v1/users/123").allowed
    assert engine.is_in_scope("https://api.example.com/v1/users?page=1").allowed

    # Deceptive sibling path (without trailing boundary)
    assert not engine.is_in_scope("https://api.example.com/v1/users_secrets").allowed
    assert not engine.is_in_scope("https://api.example.com/v1/users-admin").allowed

    # Path traversal attempt to escape allowed URL prefix
    assert not engine.is_in_scope("https://api.example.com/v1/users/../../admin").allowed

    # Deceptive host with matching URL prefix
    assert not engine.is_in_scope("https://api.example.com.evil.com/v1/users").allowed


def test_private_ip_blocking_by_default():
    """Ensure private, loopback, and cloud metadata IPs are blocked by default."""
    config = ScopeConfig(
        allowed_domains=["example.com"],
        allow_private_ranges=False,
    )
    engine = ScopeEngine(config)

    # Standard RFC 1918 private IPs
    assert not engine.is_in_scope("10.0.0.1").allowed
    assert not engine.is_in_scope("172.16.5.1").allowed
    assert not engine.is_in_scope("192.168.1.1").allowed

    # Loopback
    assert not engine.is_in_scope("127.0.0.1").allowed
    assert not engine.is_in_scope("127.0.1.1").allowed
    assert not engine.is_in_scope("::1").allowed

    # Cloud metadata service (AWS/GCP/Azure)
    assert not engine.is_in_scope("169.254.169.254").allowed
    assert not engine.is_in_scope("http://169.254.169.254/latest/meta-data/").allowed

    # Carrier NAT
    assert not engine.is_in_scope("100.64.0.1").allowed


def test_explicit_private_ip_override():
    """When allow_private_ranges is True and IP is in allowed_ips, permit it."""
    config = ScopeConfig(
        allowed_ips=["192.168.1.100", "10.10.10.0/24"],
        allow_private_ranges=True,
    )
    engine = ScopeEngine(config)

    assert engine.is_in_scope("192.168.1.100").allowed
    assert engine.is_in_scope("10.10.10.5").allowed

    # Unlisted private IP still rejected
    assert not engine.is_in_scope("192.168.1.200").allowed
    assert not engine.is_in_scope("169.254.169.254").allowed


def test_redirect_validation():
    """Ensure validate_redirect prevents open redirects and SSRF via redirects."""
    config = ScopeConfig(
        allowed_domains=["api.example.com"],
        allowed_urls=["https://api.example.com/auth"],
    )
    engine = ScopeEngine(config)

    # Safe relative redirect
    safe_rel = engine.validate_redirect("https://api.example.com/auth/login", "/auth/callback")
    assert safe_rel.allowed
    assert safe_rel.target == "https://api.example.com/auth/callback"

    # Malicious redirect to external out-of-scope domain
    evil_redirect = engine.validate_redirect(
        "https://api.example.com/auth/login",
        "https://evil.com/steal-token",
    )
    assert not evil_redirect.allowed
    assert "blocked" in evil_redirect.reason.lower()

    # Malicious redirect to cloud metadata service
    metadata_redirect = engine.validate_redirect(
        "https://api.example.com/auth/login",
        "http://169.254.169.254/latest/meta-data/",
    )
    assert not metadata_redirect.allowed

    # Deceptive host redirect
    deceptive_redirect = engine.validate_redirect(
        "https://api.example.com/auth/login",
        "https://api.example.com.evil.com/auth",
    )
    assert not deceptive_redirect.allowed
