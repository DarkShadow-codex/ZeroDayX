# ZeroDayX Implementation Plan

**Author:** Principal Software Architect & Application Security Lead  
**Reference Document:** PRD.md (v2.0) and ZeroDayX Strategy & Roadmap  
**Target:** Modular AI-Powered Unified Cybersecurity Platform with Standalone Security Tools Workspace  

---

## 1. Overview & Architectural Principles

The upgrade introduces a standalone **Security Tools Workspace** that allows developer security engines to execute independently of any AI model, while enabling the AI assistant to consume normalized, evidence-grounded findings.

```
+-----------------------------------------------------------------------------------+
|                           ZeroDayX User Interfaces                                |
|        [AI Penetration Testing Workspace]    [Security Tools Workspace (NEW)]      |
+-----------------------------------------+-----------------------------------------+
                                          |
                      +-------------------+-------------------+
                      |   Policy Enforcement Gateway          |
                      |   - ScopeEngine (Fail-closed)         |
                      |   - Target & Path Validation          |
                      |   - Approval Token Binding            |
                      |   - Global KillSwitch                 |
                      +-------------------+-------------------+
                                          |
                      +-------------------+-------------------+
                      |   Security Tool Worker & Registry     |
                      |   - Tool Manifests & Version Checks   |
                      |   - Resource Limits & Timeouts        |
                      |   - Job Lifecycle & Cancellation      |
                      +-------------------+-------------------+
                                          |
     +------------------------------------+------------------------------------+
     |                 |                |              |             |         |
[Semgrep SAST]    [Gitleaks]      [OSV-Scanner]    [Trivy]       [Checkov]  [Nuclei/ZAP]
 (Source Code)     (Secrets)        (SCA Deps)    (Containers)     (IaC)       (DAST)
     |                 |                |              |             |         |
     +------------------------------------+------------------------------------+
                                          |
                      +-------------------+-------------------+
                      |   Canonical Evidence Engine           |
                      |   - Normalization & Fingerprinting    |
                      |   - Secret Redaction                  |
                      |   - Cryptographic Manifest Signing    |
                      |   - Conservative Deduplication        |
                      |   - Candidate-to-Confirmed Lifecycle  |
                      +-------------------+-------------------+
                                          |
                      +-------------------+-------------------+
                      |   SQLite Unified Persistence Store    |
                      |   - Projects & Scopes                 |
                      |   - Jobs, Tool Runs, & Findings       |
                      |   - Append-Only Hash-Chained Audit    |
                      +-------------------+-------------------+
                                          |
         +--------------------------------+--------------------------------+
         |                                                                 |
[Coverage Intelligence Matrix]                               [Advisory AI Assistant]
(Tested / Partial / Skipped / Blocked)                       (Grounding in Redacted Evidence)
```

---

## 2. Phase-by-Phase Execution Plan

### Phase B: Safe Foundation & Canonical Data Contracts
1. Create `zeroday/security_tools/models.py`:
   - `Project`: id, name, owner, repository_path, created_at, archive_state.
   - `Scope`: id, project_id, allowed_targets, allowed_profiles, exclusions, expiry, authorized_by.
   - `AssessmentJob`: id, project_id, scope_id, profile_id, status (QUEUED, RUNNING, COMPLETED, PARTIAL, FAILED, CANCELLED, BLOCKED), timestamps, budget.
   - `ToolRun`: id, job_id, tool_id, version, status, exit_code, raw_output_path, error_msg, timestamps.
   - `CanonicalFinding`: id, project_id, asset_id, fingerprint, title, description, category, cwe, cve, location, severity, confidence, validation_state, remediation_state, remediation_guidance, evidence_refs, timestamps.
   - `EvidenceRecord`: id, finding_id, tool_run_id, artifact_path, sha256_digest, redacted, observed_at.
   - `CoverageSummary`: tested categories, partial categories, blocked, not applicable.
2. Upgrade `zeroday/storage/sqlite_store.py`:
   - Extend SQLite schema with tables for `projects`, `scopes`, `assessment_jobs`, `tool_runs`, `canonical_findings`, `evidence_records`, preserving append-only triggers and existing tables.

### Phase C: Scanner Data & Evidence Engine
1. Implement `zeroday/security_tools/base.py`:
   - `BaseToolAdapter`: abstract methods for `manifest`, `check_availability()`, `validate_config()`, `run()`, `parse_output()`.
2. Implement `zeroday/security_tools/evidence_engine.py`:
   - Unified evidence capture, automated secret scrubbing (`redact_sensitive`), SHA-256 integrity calculation, deterministic finding fingerprinting (`sha256(tool:category:rule:location)`), and conservative deduplication.
3. Implement `zeroday/security_tools/worker.py`:
   - Subprocess execution worker without shell, timeout boundaries, output size caps, cancellation token support, and Policy Gateway integration.
4. Implement Tool Adapters incrementally with offline fixtures:
   - **Slice 1 (Static Analysis):** `SemgrepAdapter` (`zeroday/security_tools/adapters/semgrep.py`)
   - **Slice 2 (Secret Detection):** `GitleaksAdapter` (`zeroday/security_tools/adapters/gitleaks.py`)
   - **Slice 3 (SCA Dependencies):** `OSVScannerAdapter` (`zeroday/security_tools/adapters/osv_scanner.py`)
   - **Slice 4 (Container & Vulns):** `TrivyAdapter` (`zeroday/security_tools/adapters/trivy.py`)
   - **Slice 5 (Infrastructure as Code):** `CheckovAdapter` (`zeroday/security_tools/adapters/checkov.py`)
   - **Slice 6 (Web Assessments):** `NucleiAdapter` and `OWASPZAPAdapter` (`zeroday/security_tools/adapters/nuclei.py`, `zap.py`) with strict scope gating.
5. Implement `zeroday/security_tools/registry.py`:
   - Central registry for discovering, listing, configuring, and invoking tool adapters.
6. Implement `zeroday/security_tools/coverage.py`:
   - Category-level coverage reporting across SAST, Secrets, SCA, Container, IaC, DAST.

### Phase D: Product Experience (Frontend Security Tools Section)
1. Add backend API routes in `zeroday/interface/viewer/server.py`:
   - `GET /api/tools`: Catalogue of registered tools, availability, version, status.
   - `GET /api/tools/projects`: List projects and scopes.
   - `POST /api/tools/projects`: Create or update project/scope.
   - `POST /api/tools/jobs/run`: Launch standalone tool assessment job.
   - `POST /api/tools/jobs/cancel`: Cancel running assessment.
   - `GET /api/tools/jobs`: List assessment history.
   - `GET /api/tools/findings`: Filterable canonical findings table.
   - `GET /api/tools/coverage`: Assessment coverage intelligence summary.
   - `GET /api/tools/export`: Export Markdown, JSON, SARIF reports.
2. Build frontend React components:
   - `zeroday/interface/viewer/frontend/src/components/tools/SecurityToolsView.tsx`:
     - Tool catalogue with category filter pills (All, SAST, Secrets, SCA, Container, IaC, DAST).
     - Availability indicators (Installed / Offline Fixture Ready).
     - Project / repository / target selector.
     - Configuration form and run controls.
     - Job status progress bar with cancel button.
     - Findings table with severity and validation pills.
     - Evidence detail modal with redacted raw output and copyable reproduction steps.
     - Coverage intelligence status cards.
     - Report export buttons.
   - Integrate into `Sidebar.tsx` and `App.tsx` maintaining the ZeroDayX dark visual theme.

### Phase E: Advisory AI Assistant Integration
1. Ensure the advisory AI agent consumes structured findings from `sqlite_store` rather than performing unconstrained shell execution.
2. Provide grounding functions that cite finding IDs and evidence hashes.

### Phase F: Automated Testing & Validation
1. Create offline fixtures in `tests/fixtures/security_tools/` for all 7 tools.
2. Implement automated tests:
   - `tests/test_security_tools_models.py`: Data contracts and validations.
   - `tests/test_security_tools_adapters.py`: Adapter execution, parsing, and offline fixtures.
   - `tests/test_security_tools_evidence.py`: Evidence engine, secret redaction, and deduplication.
   - `tests/test_security_tools_worker.py`: Worker timeouts, cancellation, and policy gating.
   - `tests/test_security_tools_server.py`: Viewer API endpoints.
3. Validate full test suite passes with 100% reliability.
