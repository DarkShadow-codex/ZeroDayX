"""Deterministic Scope Engine for ZeroDay v2.0 / ZeroDayX.

Enforces fail-closed target boundaries across domains, subdomains, IP/CIDR ranges,
ports, protocols, URLs, and repository paths. Includes canonical URL normalization,
deceptive-prefix protection, redirect validation, and private-IP isolation.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import logging
import posixpath
import re
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit


logger = logging.getLogger(__name__)

HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")

# Standard private and reserved network ranges (RFC 1918, RFC 3927, Loopback, Carrier NAT, IPv6 ULA/Link-local)
DEFAULT_PRIVATE_NETWORKS: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local / Cloud metadata (169.254.169.254)
    ipaddress.ip_network("100.64.0.0/10"),   # Shared address space / CGNAT
    ipaddress.ip_network("192.0.2.0/24"),    # TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"), # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),  # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),     # Multicast
    ipaddress.ip_network("240.0.0.0/4"),     # Reserved
    ipaddress.ip_network("::1/128"),         # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),        # IPv6 Unique Local Address (ULA)
    ipaddress.ip_network("fe80::/10"),       # IPv6 Link-Local
]


def validate_target(t: str) -> str:
    """Validate target hostname or IP address strictly according to the blueprint.

    Blocks argument injection (targets starting with '-') and shell injection.
    """
    if not t or not isinstance(t, str):
        raise ValueError("bad target: target must be a non-empty string")
    t = t.strip()
    if not t:
        raise ValueError("bad target: target must be a non-empty string")
    if t.startswith("-"):  # blocks argument injection
        raise ValueError("bad target: leading dash not permitted")

    # Disallow shell metacharacters and control characters
    dangerous_chars = (";", "&", "|", "`", "$", "\n", "\r", "\x00", " ", "\t", "\\", "<", ">")
    if any(c in t for c in dangerous_chars):
        raise ValueError("bad target: command injection characters detected")

    try:
        ipaddress.ip_address(t)
        return t
    except ValueError:
        if not HOST_RE.fullmatch(t):
            raise ValueError(f"bad target: {t!r} is neither a valid IP address nor a valid hostname")
        return t


@dataclass(slots=True)
class ScopeDecision:
    """Decision outcome from scope evaluation."""

    allowed: bool
    reason: str
    target: str
    matched_rule: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "target": self.target,
            "matched_rule": self.matched_rule,
        }


@dataclass
class ScopeConfig:
    """Configuration defining authorized testing boundaries."""

    allowed_domains: list[str] = field(default_factory=list)
    denied_domains: list[str] = field(default_factory=list)
    allowed_ips: list[str] = field(default_factory=list)  # single IPs or CIDRs
    denied_ips: list[str] = field(default_factory=list)
    allowed_ports: list[int] = field(default_factory=list)
    denied_ports: list[int] = field(default_factory=list)
    allowed_protocols: list[str] = field(default_factory=lambda: ["http", "https"])
    denied_protocols: list[str] = field(default_factory=list)
    allowed_urls: list[str] = field(default_factory=list)
    denied_urls: list[str] = field(default_factory=list)
    allowed_paths: list[str] = field(default_factory=list)
    denied_paths: list[str] = field(default_factory=list)
    allow_private_ranges: bool = False
    max_requests_per_minute: int = 300


class ScopeEngine:
    """Deterministic, fail-closed security boundary for all network and tool actions."""

    def __init__(self, config: ScopeConfig | None = None) -> None:
        self.config = config or ScopeConfig()
        self._parsed_allowed_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._parsed_denied_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._request_timestamps: list[float] = []
        self._compile_cidrs()

    def _compile_cidrs(self) -> None:
        self._parsed_allowed_cidrs = self._parse_networks(self.config.allowed_ips)
        self._parsed_denied_cidrs = self._parse_networks(self.config.denied_ips)

    @staticmethod
    def _parse_networks(
        ip_specs: list[str],
    ) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        networks = []
        for raw_spec in ip_specs:
            spec = raw_spec.strip()
            if not spec:
                continue
            try:
                networks.append(ipaddress.ip_network(spec, strict=False))
            except ValueError:
                logger.warning("Invalid IP or CIDR in scope config: %s", spec)
        return networks

    def check_rate_limit(self) -> ScopeDecision:
        """Verify that current request rate is within configured limits."""
        now = time.time()
        one_minute_ago = now - 60.0
        self._request_timestamps = [ts for ts in self._request_timestamps if ts > one_minute_ago]

        if len(self._request_timestamps) >= self.config.max_requests_per_minute:
            return ScopeDecision(
                allowed=False,
                reason=(
                    f"Rate limit exceeded: {len(self._request_timestamps)} requests "
                    f"in last 60s (max: {self.config.max_requests_per_minute})"
                ),
                target="rate_limit",
            )
        self._request_timestamps.append(now)
        return ScopeDecision(allowed=True, reason="Within rate limit", target="rate_limit")

    def is_in_scope(
        self,
        target: str,
        *,
        port: int | None = None,
        protocol: str | None = None,
    ) -> ScopeDecision:
        """Determine deterministically whether a target is permitted.

        Fail-closed: if the target is empty, malformed, or doesn't explicitly
        match allowed criteria, access is denied.
        """
        if not target or not isinstance(target, str):
            return ScopeDecision(
                allowed=False,
                reason="Fail closed: empty or invalid target string",
                target=str(target),
            )

        cleaned_target = target.strip()
        if not cleaned_target:
            return ScopeDecision(
                allowed=False,
                reason="Fail closed: blank target string",
                target=cleaned_target,
            )

        # 1. Full URL check
        if "://" in cleaned_target:
            return self._check_url(cleaned_target)

        # 2. Host:port check
        extracted_port = port
        hostname_part = cleaned_target
        if ":" in cleaned_target and not cleaned_target.startswith("["):
            parts = cleaned_target.rsplit(":", 1)
            if parts[1].isdigit():
                hostname_part = parts[0]
                if extracted_port is None:
                    extracted_port = int(parts[1])

        # 3. Check Port restrictions
        if extracted_port is not None:
            port_decision = self._check_port(extracted_port, cleaned_target)
            if not port_decision.allowed:
                return port_decision

        # 4. Check Protocol restrictions
        if protocol is not None:
            proto_decision = self._check_protocol(protocol, cleaned_target)
            if not proto_decision.allowed:
                return proto_decision

        # 5. Check if target is an IP address
        try:
            ip_obj = ipaddress.ip_address(hostname_part)
            return self._check_ip(ip_obj, hostname_part)
        except ValueError:
            pass  # Hostname / domain check

        # 6. Check domain / hostname
        return self._check_domain(hostname_part)

    def _check_port(self, port: int, target: str) -> ScopeDecision:
        if self.config.denied_ports and port in self.config.denied_ports:
            return ScopeDecision(
                allowed=False,
                reason=f"Port {port} is explicitly denied in scope",
                target=target,
                matched_rule=f"denied_port:{port}",
            )
        if self.config.allowed_ports and port not in self.config.allowed_ports:
            return ScopeDecision(
                allowed=False,
                reason=f"Port {port} is not in allowed ports list",
                target=target,
                matched_rule="allowed_ports_restriction",
            )
        return ScopeDecision(allowed=True, reason=f"Port {port} allowed", target=target)

    def _check_protocol(self, protocol: str, target: str) -> ScopeDecision:
        proto = protocol.lower().rstrip(":")
        if self.config.denied_protocols and proto in [
            p.lower() for p in self.config.denied_protocols
        ]:
            return ScopeDecision(
                allowed=False,
                reason=f"Protocol {proto} is explicitly denied in scope",
                target=target,
                matched_rule=f"denied_protocol:{proto}",
            )
        if self.config.allowed_protocols and proto not in [
            p.lower() for p in self.config.allowed_protocols
        ]:
            return ScopeDecision(
                allowed=False,
                reason=f"Protocol {proto} is not in allowed protocols list",
                target=target,
                matched_rule="allowed_protocols_restriction",
            )
        return ScopeDecision(allowed=True, reason=f"Protocol {proto} allowed", target=target)

    def _check_ip(
        self, ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, target: str
    ) -> ScopeDecision:
        # Check explicit denied CIDRs first
        for net in self._parsed_denied_cidrs:
            if ip_obj in net:
                return ScopeDecision(
                    allowed=False,
                    reason=f"IP {target} matches denied CIDR {net}",
                    target=target,
                    matched_rule=str(net),
                )

        # Check if IP is explicitly in allowed CIDRs
        matches_allowed = False
        matched_net: str | None = None
        if self._parsed_allowed_cidrs:
            for net in self._parsed_allowed_cidrs:
                if ip_obj in net:
                    matches_allowed = True
                    matched_net = str(net)
                    break

        # Check default private / loopback / link-local blocking
        is_private_or_reserved = any(ip_obj in priv_net for priv_net in DEFAULT_PRIVATE_NETWORKS)
        if is_private_or_reserved:
            if not self.config.allow_private_ranges and not matches_allowed:
                return ScopeDecision(
                    allowed=False,
                    reason=f"Private or reserved IP address {target} is blocked by default",
                    target=target,
                    matched_rule="private_range_blocked",
                )

        if self._parsed_allowed_cidrs:
            if matches_allowed:
                return ScopeDecision(
                    allowed=True,
                    reason=f"IP {target} matches allowed CIDR {matched_net}",
                    target=target,
                    matched_rule=matched_net,
                )
            return ScopeDecision(
                allowed=False,
                reason=f"IP {target} is not in any allowed CIDR range",
                target=target,
            )

        # If no allowed IPs are specified, fail closed
        if not self.config.allowed_domains and not self.config.allowed_urls:
            return ScopeDecision(
                allowed=False,
                reason="Fail closed: no allowed domains, URLs, or IPs configured in scope",
                target=target,
            )
        return ScopeDecision(
            allowed=False,
            reason=f"Raw IP {target} not authorized when only domain scope is defined",
            target=target,
        )

    def _check_domain(self, domain: str) -> ScopeDecision:
        norm_domain = domain.lower().strip(".")

        # Deceptive-prefix guard: reject domains containing shell characters or whitespace
        if not HOST_RE.fullmatch(norm_domain):
            return ScopeDecision(
                allowed=False,
                reason=f"Invalid domain format or illegal characters: {domain!r}",
                target=domain,
            )

        # Check denied domains first
        for denied in self.config.denied_domains:
            norm_denied = denied.lower().strip(".")
            if self._domain_matches(norm_domain, norm_denied):
                return ScopeDecision(
                    allowed=False,
                    reason=f"Domain {norm_domain} matches denied pattern {denied}",
                    target=domain,
                    matched_rule=denied,
                )

        # Check allowed domains
        if not self.config.allowed_domains and not self.config.allowed_urls:
            return ScopeDecision(
                allowed=False,
                reason="Fail closed: no allowed domains configured in scope",
                target=domain,
            )

        for allowed in self.config.allowed_domains:
            norm_allowed = allowed.lower().strip(".")
            if self._domain_matches(norm_domain, norm_allowed):
                return ScopeDecision(
                    allowed=True,
                    reason=f"Domain {norm_domain} matches allowed pattern {allowed}",
                    target=domain,
                    matched_rule=allowed,
                )

        return ScopeDecision(
            allowed=False,
            reason=f"Domain {norm_domain} is not in authorized domain scope",
            target=domain,
        )

    @staticmethod
    def _domain_matches(domain: str, pattern: str) -> bool:
        """Match domain against pattern with strict boundary semantics.

        Prevents deceptive prefixes like 'example.com.evil.com' from matching 'example.com'.
        """
        if pattern.startswith("*."):
            base_pattern = pattern[2:]
            # Must strictly be the base domain or end with '.' + base_pattern
            if domain == base_pattern or domain.endswith("." + base_pattern):
                return True
            return False
        elif pattern.startswith("."):
            base_pattern = pattern[1:]
            if domain == base_pattern or domain.endswith("." + base_pattern):
                return True
            return False
        elif "*" in pattern:
            return fnmatch.fnmatch(domain, pattern)

        # Exact match required — prevents deceptive prefix hosts
        return domain == pattern

    def _canonicalize_url(self, raw_url: str) -> tuple[str, str, int, str]:
        """Canonicalize and parse a URL into (scheme, hostname, port, normalized_path).

        Strips userinfo deception (e.g. https://legit.com@evil.com) and normalizes paths.
        """
        parsed = urlsplit(raw_url)
        scheme = parsed.scheme.lower()
        if not scheme:
            raise ValueError("URL is missing scheme")

        netloc = parsed.netloc
        if not netloc:
            raise ValueError("URL is missing network location (netloc)")

        # Strip userinfo (user:pass@) to prevent deceptive userinfo host masking
        if "@" in netloc:
            _, host_port = netloc.rsplit("@", 1)
        else:
            host_port = netloc

        # Extract hostname and port
        if ":" in host_port and not host_port.startswith("["):
            host_str, port_str = host_port.rsplit(":", 1)
            port = int(port_str) if port_str.isdigit() else (443 if scheme == "https" else 80)
        else:
            host_str = host_port.strip("[]")
            port = 443 if scheme == "https" else 80

        hostname = host_str.lower().strip(".")

        # Canonicalize path: resolve /./ and /../ segments to avoid traversal bypass
        raw_path = parsed.path or "/"
        canonical_path = posixpath.normpath(raw_path)
        if raw_path.endswith("/") and not canonical_path.endswith("/"):
            canonical_path += "/"

        return scheme, hostname, port, canonical_path

    def _check_url(self, raw_url: str) -> ScopeDecision:
        try:
            scheme, hostname, port, canonical_path = self._canonicalize_url(raw_url)
        except (ValueError, Exception) as exc:
            return ScopeDecision(
                allowed=False,
                reason=f"Fail closed: malformed URL ({exc})",
                target=raw_url,
            )

        # 1. Check protocol
        proto_decision = self._check_protocol(scheme, raw_url)
        if not proto_decision.allowed:
            return proto_decision

        # 2. Check port
        port_decision = self._check_port(port, raw_url)
        if not port_decision.allowed:
            return port_decision

        # 3. Check explicit denied URLs
        for denied_url in self.config.denied_urls:
            try:
                _, d_host, d_port, d_path = self._canonicalize_url(denied_url)
                if hostname == d_host and (d_port == port or d_port is None):
                    if canonical_path == d_path or canonical_path.startswith(d_path.rstrip("/") + "/"):
                        return ScopeDecision(
                            allowed=False,
                            reason=f"URL matches denied URL prefix {denied_url}",
                            target=raw_url,
                            matched_rule=denied_url,
                        )
            except Exception:
                if raw_url.startswith(denied_url):
                    return ScopeDecision(
                        allowed=False,
                        reason=f"URL matches denied URL prefix {denied_url}",
                        target=raw_url,
                        matched_rule=denied_url,
                    )

        # 4. Check explicit denied paths
        for denied_path in self.config.denied_paths:
            if fnmatch.fnmatch(canonical_path, denied_path) or canonical_path.startswith(denied_path):
                return ScopeDecision(
                    allowed=False,
                    reason=f"Path {canonical_path} matches denied path {denied_path}",
                    target=raw_url,
                    matched_rule=denied_path,
                )

        # 5. Check underlying host (includes domain matching and private IP checks)
        host_decision = self.is_in_scope(hostname, port=port)
        if not host_decision.allowed:
            return host_decision

        # 6. Check explicit allowed URLs (with strict host and path boundary)
        if self.config.allowed_urls:
            url_allowed = False
            matched_allowed: str | None = None
            for allowed_url in self.config.allowed_urls:
                try:
                    _, a_host, a_port, a_path = self._canonicalize_url(allowed_url)
                    # Host and port must match strictly
                    if hostname == a_host and a_port == port:
                        if canonical_path == a_path or canonical_path.startswith(a_path.rstrip("/") + "/"):
                            url_allowed = True
                            matched_allowed = allowed_url
                            break
                except Exception:
                    pass
            if not url_allowed:
                return ScopeDecision(
                    allowed=False,
                    reason=f"URL {raw_url} does not match any authorized URL prefix",
                    target=raw_url,
                )
            if matched_allowed:
                return ScopeDecision(
                    allowed=True,
                    reason=f"URL matches allowed URL prefix {matched_allowed}",
                    target=raw_url,
                    matched_rule=matched_allowed,
                )

        # 7. Check explicit allowed paths if specified
        if self.config.allowed_paths:
            path_allowed = False
            for allowed_path in self.config.allowed_paths:
                if fnmatch.fnmatch(canonical_path, allowed_path) or canonical_path.startswith(allowed_path):
                    path_allowed = True
                    break
            if not path_allowed:
                return ScopeDecision(
                    allowed=False,
                    reason=f"Path {canonical_path} not in allowed paths list",
                    target=raw_url,
                )

        return ScopeDecision(
            allowed=True,
            reason="URL and host are within authorized scope",
            target=raw_url,
        )

    def validate_redirect(self, original_url: str, redirect_target: str) -> ScopeDecision:
        """Validate an HTTP redirect destination against authorized scope.

        Ensures redirects cannot jump out-of-scope or target internal private infrastructure.
        """
        if not original_url or not redirect_target:
            return ScopeDecision(
                allowed=False,
                reason="Invalid redirect parameters: original or target URL missing",
                target=str(redirect_target),
            )

        # Resolve relative redirect URLs against the original URL
        resolved_url = urljoin(original_url, redirect_target.strip())
        decision = self.is_in_scope(resolved_url)
        if not decision.allowed:
            return ScopeDecision(
                allowed=False,
                reason=f"Redirect to {resolved_url} blocked: {decision.reason}",
                target=resolved_url,
                matched_rule=decision.matched_rule,
            )
        return ScopeDecision(
            allowed=True,
            reason=f"Redirect to {resolved_url} is within authorized scope",
            target=resolved_url,
        )
