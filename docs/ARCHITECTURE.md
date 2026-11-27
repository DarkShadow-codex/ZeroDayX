# ZeroDayX Unified Security Platform Architecture

## Executive Overview

ZeroDayX has been upgraded from an agent-only pentesting prototype into a **modular, unified cybersecurity platform** that bridges deterministic, standalone security engines with AI-powered synthesis and correlation.

The platform architecture enforces a strict architectural boundary:
1. **Independent Security Tools Workspace**: Direct execution of specialized security engines (Semgrep, Gitleaks, OSV-Scanner, Trivy, Checkov, Nuclei, OWASP ZAP) operating deterministically without requiring an AI model or LLM API keys.
2. **AI Workspace**: Consumes approved, normalized, and secret-scrubbed findings to explain root causes, correlate attack paths, and generate validated remediation advice. Unverified AI claims cannot declare validated vulnerabilities without underlying engine evidence.

---

## Architectural Diagram

```
+-------------------------------------------------------------------------------------------------+
|                                 ZeroDayX Unified Platform                                       |
+-------------------------------------------------------------------------------------------------+
                                                  |
                 +--------------------------------+--------------------------------+
                 |                                                                 |
                 v                                                                 v
+----------------------------------+                              +----------------------------------+
|     Security Tools Workspace     |                              |           AI Workspace           |
|  - Deterministic Execution       |                              |  - Autonomous Pentest Agents     |
|  - Zero LLM Dependency           |                              |  - Multi-Agent Orchestration     |
|  - Direct CLI / API Invocation   |                              |  - Root-Cause Reasoning          |
+----------------------------------+                              +----------------------------------+
                 |                                                                 |
                 +--------------------------------+--------------------------------+
                                                  |
                                                  v
                      +-------------------------------------------------------+
                      |         Policy Enforcement Gateway & Scope            |
                      |  - Target Allowlist & Private IP Fail-Closed (RFC 1918)|
                      |  - Cryptographic Action Hashing & Approvals          |
                      |  - Capability Profiling & Kill-Switch Controls        |
                      +-------------------------------------------------------+
                                                  |
                                                  v
                      +-------------------------------------------------------+
                      |               Isolated Execution Worker               |
                      |  - Strict `shell=False` Subprocess Invocation         |
                      |  - Timeouts & Output Byte Truncation Limits           |
                      |  - Cancellation Event Propagation                     |
                      +-------------------------------------------------------+
                                                  |
                                                  v
                      +-------------------------------------------------------+
                      |               Security Tool Registry                  |
                      |  - Semgrep (SAST)           - Checkov (IaC)           |
                      |  - Gitleaks (Secrets)       - Nuclei (DAST)           |
                      |  - OSV-Scanner (SCA)        - OWASP ZAP (API / DAST)  |
                      |  - Trivy (Container & Deps)                           |
                      +-------------------------------------------------------+
                                                  |
                                                  v
                      +-------------------------------------------------------+
                      |            Evidence Engine & Normalizer               |
                      |  - Automated Secret Redaction (AWS, JWT, Tokens)      |
                      |  - Deterministic Finding Fingerprinting (SHA-256)      |
                      |  - Canonical Finding Data Model                       |
                      |  - Candidate Lifecycle Management                     |
                      +-------------------------------------------------------+
                                                  |
                                                  v
                      +-------------------------------------------------------+
                      |                SQLite Storage Layer                   |
                      |  - WAL Mode & Foreign Keys                            |
                      |  - Append-Only Audit Log with Hash-Chaining           |
                      |  - Projects, Scopes, Jobs, Runs, Findings, Evidence   |
                      +-------------------------------------------------------+
                                                  |
                                                  v
                      +-------------------------------------------------------+
                      |            Viewer REST API & React SPA                |
                      |  - Live Dashboard & 7-Pillar Coverage Intelligence    |
                      |  - Interactive Evidence Viewer & Secret Scrubbing     |
                      |  - JSON, Markdown, and OASIS SARIF 2.1.0 Exports      |
                      +-------------------------------------------------------+
```

---

## Core Platform Components

### 1. Data Contracts (`zeroday/security_tools/models.py`)

All security scanners adhere to canonical data contracts:
- `ToolManifest`: Tool metadata, version, category, license, and supported targets.
- `Project`: Organizational workspace container managing assets and assessments.
- `Scope`: Authorized target boundaries, permitted scan profiles, and expiration timestamps.
- `AssessmentJob`: Batch or single-tool assessment job lifecycle.
- `ToolRunRecord`: Engine execution telemetry (exit codes, execution duration, finding counts).
- `FindingLocation`: Normalized resource coordinates (file, line range, column, URL, component).
- `EvidenceRecord`: Cryptographically signed evidence artifact with SHA-256 digest and scrubbed raw snippets.
- `CanonicalFinding`: Unified vulnerability finding schema with deterministic fingerprinting for cross-run deduplication.

### 2. Isolated Tool Worker (`zeroday/security_tools/worker.py`)

Ensures safe, contained execution of all security binaries:
- **`shell=False` Invariant**: All commands are executed via parameterized string lists (`subprocess.Popen(command_args, shell=False)`). Shell metacharacters (`;`, `&&`, `|`, `` ` ``, `$`) are strictly rejected.
- **Resource Limits**: Default 180s execution timeout per tool, with output truncation caps (20MB) to protect against memory exhaustion.
- **Pre-Execution Cancellation**: Listens to thread events to immediately terminate running child processes upon operator cancellation.
- **Scope Verification**: Evaluates network targets against `ScopeEngine` prior to execution.

### 3. Integrated Tool Adapters (`zeroday/security_tools/adapters/`)

Seven foundational security engines are integrated:
1. **Semgrep (`semgrep.py`)**: Static application source code analysis (SAST). Detects SQL injection, insecure deserialization, command injection, and logic flaws.
2. **Gitleaks (`gitleaks.py`)**: Secret detection. Scans repositories and configuration files for exposed AWS keys, GitHub PATs, private keys, and high-entropy secrets.
3. **OSV-Scanner (`osv_scanner.py`)**: Software composition analysis (SCA). Cross-references package manifests (`requirements.txt`, lockfiles) against the Google OSV vulnerability database.
4. **Trivy (`trivy.py`)**: Container and dependency scanner. Detects CVEs in container base images and installed OS packages.
5. **Checkov (`checkov.py`)**: Infrastructure-as-Code (IaC) security scanner. Audits Terraform, CloudFormation, and Dockerfiles for misconfigurations and insecure defaults.
6. **Nuclei (`nuclei.py`)**: Bounded dynamic application vulnerability scanner (DAST). Executes template-driven probes against authorized web applications.
7. **OWASP ZAP (`zap.py`)**: Dynamic web application proxy and DAST scanner. Checks for security header omissions, cookie attribute flaws, and injection vectors.

All adapters implement `check_availability()` and support realistic offline test fixtures in `tests/fixtures/security_tools/` to guarantee deterministic, offline testability in environments without pre-installed third-party binaries.

### 4. Evidence Engine (`zeroday/security_tools/evidence_engine.py`)

- **Automated Secret Redaction**: Applies compiled regular expressions to scrub AWS access keys, GitHub personal access tokens, JSON Web Tokens (JWT), private keys, and authorization headers from evidence snippets.
- **Deterministic Fingerprinting**: Computes `sha256(tool:category:rule:file:line:url)` for deterministic finding deduplication across repeated runs.
- **Candidate Lifecycle**: Manages finding state transitions (`candidate` -> `corroborated` -> `validated` / `rejected`) with tamper-evident audit history.

### 5. Coverage Intelligence Analyzer (`zeroday/security_tools/coverage.py`)

Analyzes assessment completeness across the 7 security pillars:
- SAST, Secrets, SCA, Container, IaC, DAST, API.
- Classifies each category as `tested`, `partially_tested`, `not_tested`, `blocked`, or `error`.
- Reports overall platform coverage percentage and explicit coverage gaps.
- Guarantees zero unverified AI claims without underlying tool execution.

### 6. Persistence Layer (`zeroday/storage/sqlite_store.py`)

Extends the ZeroDay SQLite database:
- Configured with Write-Ahead Logging (`PRAGMA journal_mode = WAL`) and foreign key constraints.
- Tables: `projects`, `scopes`, `assessment_jobs`, `tool_runs`, `canonical_findings`, `evidence_records`, `retest_records`.
- Preserves the append-only `audit_log` with database triggers (`audit_log_no_update`, `audit_log_no_delete`) and SHA-256 hash chaining.

### 7. Viewer REST API & React Workspace (`zeroday/interface/viewer/`)

- Modular API controller (`tools_api.py`) exposing `/api/tools/*` endpoints.
- React 19 + TypeScript frontend (`SecurityToolsView.tsx`):
  - Searchable tool catalogue with category filters.
  - Project and scope management.
  - Job execution controls and live cancellation.
  - Results dashboard and canonical findings table.
  - Evidence inspection modal with cryptographic digests and scrubbed snippets.
  - Coverage intelligence gauge.
  - JSON, Markdown, and OASIS SARIF 2.1.0 report exports.
