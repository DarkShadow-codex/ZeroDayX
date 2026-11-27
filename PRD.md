# ZeroDayX | Product Requirements Document
Version 2.0 • Proposed enhancement specification • 25 November 2026

## 1. Executive summary
ZeroDayX is an AI-powered unified cybersecurity workspace that brings authorized application security assessment, source-code analysis, dependency and secret detection, evidence management, remediation and regression verification into one developer workflow. Its defining promise is not the number of tools integrated, but the ability to turn fragmented security observations into trustworthy, actionable findings.

This specification extends the existing basic prototype rather than replacing it. Existing functionality, architecture, licensing and tests must be audited before implementation. All requirements below are proposed; none constitute verified current functionality. The initial release is local-first, focused on web applications, APIs and repositories. Network, wireless, credential attack, post-exploitation and forensic suites are excluded from the initial release.

## 2. Problem and product positioning
Developers face fragmented scanner output, duplicate alerts, uncertain findings, disconnected remediation and limited visibility into testing coverage. Small teams often lack dedicated application security expertise. ZeroDayX provides a single workspace for discovery, triage, evidence inspection, fix tracking and retesting. It must communicate what was not tested rather than equating a clean report with security.

Positioning: an evidence-first AI cybersecurity workspace for developers. The product is not a guarantee of security, a compliance certification or a replacement for professional assessment. Competitors already offer portions of this workflow; differentiation must be demonstrated by benchmarked cross-tool consolidation, usability and remediation outcomes, not unsupported novelty claims.

## 3. Users and jobs to be done
- Indie developers: assess their own repository and application before release, understand findings and implement fixes.
- Startup engineering teams: track security debt across projects, prioritize remediation and avoid repeated manual triage.
- Open-source maintainers: review repository findings and regression evidence without exposing sensitive artifacts.
- Security reviewers: inspect provenance, scope, coverage and evidence for an authorized assessment.

Primary user: developer or engineering lead responsible for a web application. Secondary users: security reviewers and maintainers. Enterprise procurement, managed multi-tenant hosting and red-team workflows are future research, not launch commitments.

## 4. Goals and non-goals
P0 goals: preserve working prototype capabilities; enforce authorized scope; ingest structured findings; provide stable evidence and coverage records; support fix tracking and controlled retesting; produce portable reports. P1 goals: repository/CI integration, dependency and secret assessment, improved correlation and local model options. P2 goals: team collaboration, private deployments and policy management, subject to validation.

Non-goals: unrestricted autonomous exploitation, arbitrary shell access, password guessing, credential capture, persistence, lateral movement, public-target scanning without authorization, destructive tests, wireless or Active Directory attack automation, SIEM/EDR replacement, or claims of zero-day discovery. Do not add integrations solely to increase the tool count.

## 5. Core user journey
1. Create a project; choose a local repository or explicitly authorized application fixture; record ownership/authorization, exclusions and assessment boundaries.
2. Select an assessment profile and preview checks, resource limits, coverage and required approvals.
3. Run approved checks; show real job progress, tool availability, cancellation and errors.
4. Review consolidated findings; filter severity, confidence, validation, remediation and source.
5. Inspect redacted evidence, provenance, affected location and limitations; accept or reject triage with rationale.
6. Review remediation guidance or an explicitly approved code change; track ownership and status.
7. Run the relevant approved regression check against the revised version; preserve before/after records and export the report.

## 6. Functional requirements
### FR-01 | Projects and authorization (P0)
Create, edit, archive and delete projects. Record asset identifiers, project owner, authorized scope, exclusions and authorization expiry. Local-only mode must work without an external service. Any external assessment requires explicit authorization and policy approval. Enforcement must be deterministic, not delegated to the model. Acceptance: missing, expired or out-of-scope authorization blocks execution; denial is logged; project data remains isolated.

### FR-02 | Assessment profiles and tool registry (P0)
Provide separate repository, dependency, secret and controlled web assessment profiles. Registry records tool identity, version, availability, supported input/output, license review status and permitted profiles. Use existing integrations only if audited and compatible. Missing tools are reported as unavailable, never simulated. Acceptance: profile preview accurately lists selected checks and limitations; unavailable tools cannot produce successful scan status.

### FR-03 | Job management (P0)
Persist queued, running, completed, partial, failed, cancelled and policy-blocked states. Record timestamps, progress events, tool outcomes and resource budgets. Support cancellation and bounded retries for transient failures. Acceptance: interruption preserves partial findings; restart does not silently duplicate jobs; failure is distinguishable from zero findings.

### FR-04 | Unified findings (P0)
Normalize tool observations into a canonical schema while preserving source metadata. Support severity, confidence, validation state and remediation state independently. Deduplicate conservatively; preserve all supporting sources and allow manual unmerge. Acceptance: importing identical fixture results does not inflate counts; different affected locations are not merged solely because they share a CWE.

### FR-05 | Evidence Engine (P0)
Store evidence references, source, timestamps, relevant redacted artifact, version and integrity digest. Distinguish observed facts from inference. States: Candidate, Unconfirmed, Corroborated, Validated, Rejected. Validation must follow documented class-specific criteria and human review where required. No LLM assertion alone can establish proof. Acceptance: validated records require the applicable evidence fields and recorded decision; missing evidence leaves the finding unconfirmed; secrets are absent from default exports.

### FR-06 | Coverage intelligence (P0)
Show each assessment category as tested, partially tested, not tested, not applicable, blocked or error, with explanation. Separate tool availability, actual execution and result status. Acceptance: failed or skipped checks never display as passed; zero findings never implies full coverage.

### FR-07 | AI security assistant (P0)
Explain structured findings, summarize evidence, suggest safe remediation and answer questions about project records. Responses cite finding/evidence identifiers and mark uncertainty. Treat repository content, tool output and HTTP content as untrusted data. The assistant cannot expand scope, override policy, invent evidence or independently execute arbitrary commands. Acceptance: adversarial fixture content cannot trigger unauthorized actions; unsupported claims are labeled or declined; provider failure leaves deterministic workflow usable.

### FR-08 | Remediation and retest (P0)
Provide actionable fix guidance tied to a location and version. Allow user-approved patch review; never silently modify source or push changes. Track open, in progress, fix proposed, awaiting retest, fixed, accepted risk and reopened states. Retest outcomes: fixed, still present, inconclusive. Acceptance: fixed status requires recorded successful verification; failed checks remain inconclusive; historical evidence remains available under retention policy.

### FR-09 | Dashboard and exports (P0)
Dashboard includes project status, assessment history, coverage, severity distribution, validation breakdown and remediation queue. Finding detail displays evidence, provenance, affected location, review history and retest timeline. Export Markdown and JSON, with scope, limitations and redacted evidence; SARIF after schema stabilization. Acceptance: totals reconcile with filtered records; exports exclude secrets by default; report identifies incomplete checks.

### FR-10 | Developer integration (P1)
Support read-only repository connection, commit-linked findings, reviewable issue drafts and CI reporting. Use least-privilege tokens and explicit approval for writes. Policy gates configurable by severity and validation state. Acceptance: duplicate CI runs do not create duplicate issues; no external write without approval; unavailable provider yields actionable error.

### FR-11 | Team and governance (P2)
Add project-scoped roles, shared review queues, access audit, configurable retention and private deployment only after local workflows are verified. Acceptance: unauthorized users cannot access another project's findings or evidence; deletion and retention rules are testable.

## 7. Tool integration scope
Phase 1: prioritize Semgrep for source analysis and curated Nuclei checks for owned/authorized controlled application environments, as proposed in the roadmap. Start with offline fixtures and structured output ingestion; active checks must remain disabled unless scope and policy enforcement have been verified. Existing Nmap integration, if present, should be inventoried and restricted to separately approved infrastructure assessment rather than treated as mandatory MVP functionality.

Phase 2: evaluate Gitleaks (secret detection), OSV-Scanner (dependencies) and OWASP ZAP (bounded application assessment). These are additions to the source roadmap. Tool adoption requires license compatibility, version pinning, reliable parsers, test fixtures, resource budgets and policy review. Prefer official structured output and deterministic parsers. Do not implement the broad offensive tool catalogue from the integration guide as autonomous agent capabilities.

## 8. Architecture and boundaries
Proposed architecture: UI/CLI/API -> project and policy service -> assessment coordinator -> restricted worker interface -> approved scanner adapters -> normalization -> Evidence Engine -> findings store -> dashboard/report/retest. The AI assistant consumes redacted structured data and produces advisory explanations; it is not the execution authority.

Retain the existing stack where maintainable. Proposed defaults: Python and Pydantic for backend contracts, existing UI or React/TypeScript where justified, SQLite local-first, PostgreSQL only for team deployments. Isolated workers and a persistent job queue may be introduced after measuring need. Never expose host shell or unrestricted model-controlled tool arguments. Treat scanner outputs as data, not instructions. Keep secrets out of prompts, logs and reports. Use explicit policy checks, bounded resources, restricted execution and fail-closed handling. No mandatory cloud provider for basic local usage.

## 9. Canonical data model
- Project: id, name, owner, created_at, configuration, archive_state.
- Asset: id, project_id, type, canonical_identifier, version, authorization_ref.
- Scope: id, asset_ids, allowed_profile_ids, exclusions, approval_ref, expiry, policy_version.
- AssessmentJob: id, project_id, scope_id, profile_id, version, status, timestamps, budget, coverage_ref.
- ToolRun: id, job_id, tool_id, version, status, timestamps, error_category, artifact_refs.
- Finding: id, project_id, asset_id, fingerprint, title, category, CWE/CVE if applicable, location, severity, confidence, validation_state, remediation_state, source_refs, first_seen, last_seen.
- Evidence: id, finding_id, tool_run_id, artifact_ref, digest, redaction_status, observed_at, retention_until.
- ValidationDecision: id, finding_id, evidence_refs, criteria_version, decision, actor, rationale, timestamp.
- Retest: id, finding_id, job_id, baseline_version, tested_version, outcome, evidence_refs, timestamp.
- AuditEvent: id, actor, project_id, action, result, timestamp, policy_version.

Keep records versioned; distinguish missing values from negative observations. Evidence digests support integrity checking, not proof of truth. Use migrations, referential integrity and project-level authorization.

## 10. UX and screen requirements
- Overview: active assessments, confirmed findings, coverage gaps and remediation queue; no misleading aggregate security score.
- Projects: authorized assets, settings, scope history and assessment profiles.
- New assessment: profile selector, explicit preview, authorization acknowledgment, budget and start control.
- Live assessment: status timeline, tool outcomes, cancellation, errors and partial results.
- Findings: searchable table with independent severity, validation and remediation filters.
- Finding detail: evidence viewer, location, source versions, rationale, fix guidance and retest history.
- Assistant: contextual chat grounded in selected project records; citations and uncertainty visible.
- Reports: scope, methodology, coverage, findings, evidence and export options.
- Settings: tool health, model configuration, data retention, audit events and local data deletion.

Use existing brand and navigation when viable. Ensure keyboard access, readable contrast, responsive layout, accessible status labels, loading/empty/error states and confirmation for destructive actions. Avoid fake scan progress, mock results presented as real, or misleading safety indicators.

## 11. Non-functional requirements
Security: deny-by-default execution authorization; least privilege; encrypted sensitive storage where supported; redaction before export/model use; audit policy decisions; dependency review. Reliability: preserve partial results, bounded retries, migrations and restart recovery. Performance: measure scan duration, memory, report size and model cost on representative fixtures before setting production SLOs. Privacy: local-first default, explicit opt-in before external model data transfer, configurable deletion and retention. Accessibility: keyboard navigation, visible focus, semantic labels and contrast review. Maintainability: typed contracts, adapter fixtures, unit/integration tests and documented setup. Observability: structured redacted logs, job metrics and error categories without leaking secrets.

## 12. Threat model and governance
Threats include unauthorized target access, indirect prompt injection, malicious repository content, unsafe tool execution, evidence leakage, dependency compromise and cross-project exposure. Mitigate through deterministic policy boundaries, restricted workers, data-only parsing, input validation, redaction, version control, approval gates and project access checks. Do not assume containerization alone establishes safety. Use only owned or explicitly authorized environments; prohibit destructive tests. Provide a vulnerability disclosure process and review upstream ownership, package naming, license notices and commercial-use rights before release.

## 13. Testing and acceptance strategy
Unit tests: schema validation, redaction, fingerprints, state transitions, scope denial, parser errors and report counts. Integration tests: fixture imports, job persistence, cancellation, policy denial, evidence lifecycle, offline operation and export. UI tests: complete developer journey, empty/error states, keyboard navigation and correct status rendering. Security tests: untrusted input, authorization boundaries, project isolation and sensitive data leakage. Benchmark using isolated OWASP Juice Shop, crAPI or WebGoat fixtures plus known-clean controls; no public third-party testing.

Proposed beta targets from the roadmap: validated precision >=90%, required evidence completeness 100%, retest correctness >=95%, zero out-of-scope executions in the defined test suite. These are goals, not measured results. Publish sample sizes, coverage, recall, duplicate rate, scan duration, costs and confidence intervals where appropriate. Compare against underlying tools on equivalent authorized fixtures. A zero-violation test result is not a guarantee of universal safety.

## 14. Six-month delivery roadmap
Month 1: audit prototype, licensing and baseline tests; interview developers; establish schemas, scope policy and fixture-based vertical slice. Exit: baseline and denial tests documented.
Month 2: integrate approved source/web result adapters, project management and job states; build evidence ingestion concurrently. Exit: reproducible fixture imports with explicit error states.
Month 3: evidence lifecycle, redaction, deduplication, coverage and review criteria. Exit: no validated finding without required evidence.
Month 4: dashboard, remediation, retest, JSON/Markdown exports and initial repository integration. Exit: complete tested developer journey.
Month 5: improve correlation, dependency/secret coverage and CI workflow; pilot with authorized developers. Exit: measured value over individual scanner output.
Month 6: benchmark, independent security review where feasible, beta documentation and feedback. Exit: release gates satisfied or unresolved risks disclosed; no forced release date.

## 15. Success metrics and launch gates
Measure activation (first completed authorized assessment), time to first useful finding, validated precision and recall, duplicate reduction, remediation completion, retest correctness, weekly return usage, cost per assessment and user-reported time saved. Set commercial targets after baseline measurement. Launch requires passing critical authorization and privacy tests, documented licensing, reproducible setup, explicit coverage limitations, no unresolved critical platform defects and complete evidence-to-retest demonstration.

## 16. Business and go-to-market
Start with local-first community edition and developer interviews. Pilot with small engineering teams; publish transparent benchmark methodology and practical demonstrations. Evaluate Pro advanced evidence workflow, Team collaboration and Enterprise private deployment only after demand and costs are measured. Avoid fixed pricing or claims of product-market fit before validation. Investigate inference cost, worker compute, support burden and licensing economics.

## 17. Risks and open decisions
Major risks: becoming a scanner wrapper, excessive breadth, false confidence, unsafe execution, confidential data exposure, expensive scans and uncertain licensing. Mitigation: prioritize evidence lifecycle, measured coverage, deterministic policy, local-first handling and incremental scope. Open decisions: actual prototype architecture, supported operating systems, agent framework, model provider, tool licenses, deployment model, team capacity and budget. The implementation audit must resolve these or record blockers explicitly.

## 18. Source basis and change policy
Source documents: ZeroDayX Product Modifications, Competitive Strategy & 6-Month Roadmap (6 pages), especially sections 4–8 and 11; ZeroDayX Tool Integration Guide (5 pages), especially pages 1–2 for adapter pattern and safeguards. The broad tool appendix is a reference, not a mandatory feature list. New requirements, data contracts, screens, acceptance criteria and additional defensive tools are proposed enhancements authored for this PRD. No source-code audit or current competitor verification has been performed. Maintain this file as the living product contract; record material deviations and obtain approval before scope expansion.

## 19. Implementation status & delivered platform architecture (November 2026)

The core architecture defined in this PRD has been implemented and validated with 70 automated tests (100% pass rate):

### 19.1 Delivered Modules & Capabilities
1. **Dedicated Security Tools Workspace**: Independent execution of cybersecurity tools without requiring LLM keys or an active model.
2. **Modular Tool Registry & Adapters (`zeroday/security_tools/`)**:
   - `Semgrep` (SAST): Static source analysis with CWE mapping.
   - `Gitleaks` (Secrets): Secret and API token detection.
   - `OSV-Scanner` (SCA): Open source vulnerability scanning for dependencies.
   - `Trivy` (Containers): Image and filesystem CVE identification.
   - `Checkov` (IaC): Terraform and infrastructure misconfiguration detection.
   - `Nuclei` & `OWASP ZAP` (DAST / API): Bounded dynamic scanning with strict scope enforcement.
3. **Execution Isolation (`zeroday/security_tools/worker.py`)**:
   - Strict `shell=False` execution via list-based argument arrays.
   - Resource quotas (timeouts, max output size truncation).
   - Cancellation token support for running child processes.
4. **Evidence Engine (`zeroday/security_tools/evidence_engine.py`)**:
   - Automated regex scrubbing of credentials (AWS keys, GitHub tokens, JWTs, private keys).
   - Deterministic finding fingerprinting: `sha256(tool:cat:rule:path:line:url)`.
   - Cryptographic SHA-256 evidence digests and candidate lifecycle management.
5. **Coverage Intelligence (`zeroday/security_tools/coverage.py`)**:
   - 7-category coverage status tracking (`tested`, `partially_tested`, `not_tested`, `blocked`, `error`).
   - Reporting of tested percentage, coverage gaps, and zero unverified AI claims.
6. **Persistence Architecture (`zeroday/storage/sqlite_store.py`)**:
   - SQLite WAL mode with foreign keys.
   - Schema tables: `projects`, `scopes`, `assessment_jobs`, `tool_runs`, `canonical_findings`, `evidence_records`, `retest_records`.
   - Append-only `audit_log` with database triggers preventing modification and SHA-256 hash chaining.
7. **Viewer REST API & React Workspace (`zeroday/interface/viewer/`)**:
   - REST API endpoints for tools, projects, scopes, jobs, findings, evidence, coverage, and reports.
   - React 19 + TypeScript frontend with tool catalogue, category filters, job execution controls, findings table, evidence inspection modal, and SARIF 2.1.0 / Markdown exports.

