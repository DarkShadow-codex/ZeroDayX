# ZeroDayX Security Model & Trust Boundaries

## Overview

The ZeroDayX security model ensures that autonomous AI capabilities, deterministic security scanners, and human operators function within strictly enforced boundaries. This document outlines the cryptographic controls, process isolation mechanisms, and policy validation rules enforced across the platform.

---

## 1. Threat Model & Trust Boundaries

```
[ Untrusted Internet / Target Application ]
                   ▲
                   │ (Enforced by ScopeEngine & Private IP Blockers)
                   ▼
[ Bounded DAST Scanners: Nuclei / ZAP ]
                   ▲
                   │ (Policy Gateway: Approval Tokens & Action Hashing)
                   ▼
[ Isolated Tool Worker: shell=False, Timeouts, Resource Quotas ]
                   ▲
                   │ (Internal API: Structured JSON only, NO shell injection)
                   ▼
[ AI Workspace / Autonomous Agents ] ──────► [ Operator / Security Lead ]
                   ▲                                   ▲
                   │ (Read-Only Structured Findings)   │ (Manual Validation)
                   ▼                                   ▼
[ Evidence Engine: Secret Redaction, SHA-256 Digesting, SQLite WAL ]
```

### Trust Zones
1. **Target Environment (Untrusted)**: The application, repository, or container under review. May contain malicious payloads, untrusted source code, or deceptive redirects.
2. **Execution Worker (Restricted Sandbox)**: Subprocesses executing security scanners under strict timeouts, memory limits, and process isolation.
3. **AI Workspace (Constrained Agent)**: Autonomous LLM agents providing analysis, reasoning, and test orchestration. **Never granted arbitrary shell access.**
4. **Platform Core (Trusted)**: Policy Enforcement Gateway, Scope Engine, SQLite Store, and Evidence Engine.
5. **Operator (Authoritative)**: Human security engineer authorizing testing scopes, approving destructive actions, and validating critical findings.

---

## 2. Process Execution Invariants

### Strict `shell=False` Execution
- **Mandatory Policy**: All tools and scripts are spawned via `subprocess.Popen(args, shell=False)` where `args` is a validated list of strings.
- **Prohibited Patterns**: Using `shell=True`, concatenating shell strings, or passing commands through `sh -c`, `cmd.exe /c`, or `eval` is forbidden.
- **Argument Injection Protection**: The `validate_target` function rejects any target starting with a leading dash (`-`) or containing command separators (`;`, `&`, `|`, `` ` ``, `$`, `\n`, `\r`, `\0`, `<`, `>`).

### Resource Bounds
- **Timeouts**: Every tool execution is bounded by an execution timeout (default: 180 seconds). Exceeding this limit triggers process termination (`process.kill()`).
- **Memory & Output Caps**: Output streams are capped at 20MB. Any output exceeding this threshold is truncated with `[OUTPUT TRUNCATED: MAX_BYTES_EXCEEDED]` to prevent out-of-memory denial of service.
- **Immediate Cancellation**: The worker polls cancellation events during execution and immediately kills child process trees upon operator abort.

---

## 3. Scope Policy & Network Safety

### Fail-Closed by Default
Target validation operates on a strict fail-closed model: any target not explicitly approved in the project's authorized scope is blocked.

### Deceptive-Prefix & Subdomain Protection
The `ScopeEngine` prevents subdomains from masquerading as authorized targets:
- If `target.com` is in scope, `evil-target.com` is **blocked**.
- Only exact host matches (`target.com`) or explicit subdomains (`*.target.com` when wildcard authorized) are permitted.

### Private IP & Cloud Metadata Isolation
- By default, all private, loopback, carrier-grade NAT, and cloud metadata IP ranges are blocked (`allow_private_ranges=False`):
  - `10.0.0.0/8` (RFC 1918)
  - `172.16.0.0/12` (RFC 1918)
  - `192.168.0.0/16` (RFC 1918)
  - `127.0.0.0/8` (Loopback)
  - `169.254.0.0/16` (Link-Local / AWS & GCP Cloud Metadata `169.254.169.254`)
  - `100.64.0.0/10` (Carrier-Grade NAT)
  - `::1/128`, `fc00::/7`, `fe80::/10` (IPv6 Loopback and Local)

### Redirect Traversal Validation
Network scanners follow HTTP redirects only when the redirect destination remains within the authorized scope. Redirects attempting to pivot into internal networks or cloud metadata endpoints are terminated.

---

## 4. Evidence Integrity & Secret Redaction

### Automated Secret Scrubbing
Before any evidence snippet, tool log, or finding detail is persisted or surfaced in the UI, it passes through `EvidenceEngine.redact_secrets()`. Known high-risk credentials are automatically sanitized:
- **AWS Credentials**: Access keys (`AKIA...`), secret keys (`aws_secret_access_key = ...`).
- **GitHub Tokens**: Personal access tokens (`ghp_...`, `gho_...`).
- **JWTs**: JSON Web Tokens (`ey...`).
- **Private Keys**: RSA, EC, OpenSSH, and generic private key blocks.
- **Passwords & Tokens**: Assignments (`password = '...'`, `token = '...'`).
- **Authorization Headers**: Bearer and Basic authentication headers.

### Cryptographic Provenance
- **Evidence Digesting**: Every piece of evidence is hashed using SHA-256 upon capture.
- **Tamper Detection**: The Evidence Vault signs evidence manifests using HMAC-SHA256 (`manifest.sig`). Modifying evidence files on disk is detected immediately during verification.
- **Append-Only Audit Log**: SQLite database triggers (`audit_log_no_update`, `audit_log_no_delete`) prevent tampering or record modification. Every audit record includes the SHA-256 hash of its predecessor, creating a continuous cryptographic hash chain from the genesis record.

---

## 5. Candidate Finding Lifecycle

Findings progress through an explicit state machine:

```
[ Observed / Engine Output ]
             │
             ▼
      ( CANDIDATE ) ───► Corroborated by independent engine
             │
             ▼
      ( VALIDATED ) ───► Confirmed with concrete reproducible evidence
             │
             ▼
      ( REJECTED )  ───► False positive, accepted risk, or out of scope
```

- **Candidate**: Discovered by a single engine. Awaiting correlation or verification.
- **Corroborated**: Confirmed by two or more independent scanning categories (e.g., SAST + Gitleaks).
- **Validated**: Confirmed with reproducible evidence artifacts.
- **Grounding Rule**: AI models cannot introduce findings as "Validated" without concrete tool execution telemetry and reproducible evidence. Fabricated or hallucinated vulnerabilities are rejected.
