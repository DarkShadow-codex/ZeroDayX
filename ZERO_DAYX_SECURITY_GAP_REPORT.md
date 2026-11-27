# ZeroDayX Security Gap Report: Tool Execution Paths & Policy Enforcement Audit

**Document Status:** Complete Execution-Path Inventory & Security Analysis  
**Specification Reference:** ZeroDayX - Resolved Blueprint (tooling, database and scope decisions)  
**Scope:** Shell, Browser, HTTP, Proxy, and MCP execution paths across the codebase  

---

## 1. Executive Summary

This report establishes the baseline security audit of all execution paths within the ZeroDay codebase, identifying every path where autonomous agents or tools can trigger external side effects (process creation, browser navigation, network transmission, proxy interception, and MCP tool execution).

The primary objective is ensuring that **no execution path bypasses the Policy Enforcement Gateway**, that **scope boundaries are mathematically fail-closed**, that **commands are immune to injection**, and that **data storage preserves an immutable, hash-chained audit log**.

---

## 2. Inventory of Execution Paths

### 2.1 Shell Execution Paths

| Path / Module | Function / Mechanism | Parameters / Controls | Current Gaps Identified |
| :--- | :--- | :--- | :--- |
| `zeroday/agents/factory.py` | `_wrap_exec_command(tool)` | Wraps sandbox tool `exec_command` with `max_output_tokens` capping and default `shell: "bash"`. | Lacks pre-execution hook into Policy Gateway; no target allowlist check prior to execution; command text is not evaluated for destination egress. |
| `zeroday/runtime/docker_client.py` | `ZeroDayDockerSandboxClient` | Local Docker daemon session with `NET_ADMIN` / `NET_RAW` capabilities. | Container processes execute with elevated network capabilities; lacks DNS pinning at host level; network egress relies on Docker networking rules. |
| `zeroday/runtime/session_manager.py` | `SessionManager.create_or_reuse` | Manages container lifecycle, bind mounts, and exposed ports. | Bind mounts permit workspace read/write; path traversal from agent commands must be bounded to `/workspace`. |
| Subprocess calls in utilities | Direct `subprocess.run` invocations | Varies across CLI and helper scripts. | Some calls rely on host binaries without centralized validation or strict argument template isolation. |

### 2.2 Browser Execution Paths

| Path / Module | Function / Mechanism | Parameters / Controls | Current Gaps Identified |
| :--- | :--- | :--- | :--- |
| `zeroday/tools/agent_browser/` | Headless browser integration (Playwright / CDP) | Agent-driven navigation, click, type, and DOM extraction. | URLs requested by the browser are not checked against canonical URL scope before navigation; redirects in browser can land on private IPs (SSRF / Cloud Metadata `169.254.169.254`). |
| DOM Action Handlers | Form submission and element clicks | Script execution within web page context. | Potential cross-site script execution and session leakage across domains if multiple tabs share context. |

### 2.3 HTTP Execution Paths

| Path / Module | Function / Mechanism | Parameters / Controls | Current Gaps Identified |
| :--- | :--- | :--- | :--- |
| `zeroday/tools/web_search/tool.py` | `web_search`, `web_get_contents` | Searches and retrieves external web page content via HTTP GET. | `web_get_contents` accepts arbitrary URLs; lack of strict SSRF protection against internal loopback or private network ranges (`10.0.0.0/8`, `192.168.0.0/16`, `127.0.0.1`). |
| `zeroday/utils/api_spec.py` | `load_spec`, `requests.get` | Fetches OpenAPI/Postman specs from URLs. | Direct HTTP fetch without canonical scope validation or DNS resolution checks allows fetching internal URLs. |
| `zeroday/llm/` & Model APIs | LiteLLM / OpenAI HTTP clients | Sends prompt completions to model providers. | API keys must remain strictly in environment variables; prompts must not leak raw secrets from evidence. |

### 2.4 Proxy Execution Paths

| Path / Module | Function / Mechanism | Parameters / Controls | Current Gaps Identified |
| :--- | :--- | :--- | :--- |
| `zeroday/tools/proxy/caido_api.py` | GraphQL queries to Caido backend | Intercepts HTTP/S traffic, replays requests, and manages proxy scope. | Scope in Caido is managed separately from ZeroDay's `ScopeEngine`; proxy replay could execute requests to out-of-scope targets if not synchronized. |
| `zeroday/tools/proxy/tools.py` | `replay_request`, `send_custom_request` | Dispatches modified HTTP requests through proxy socket. | Bypasses `ScopeEngine.is_in_scope()` unless manually validated; no rate limiter hook on proxy replay stream. |
| `zeroday/runtime/caido_bootstrap.py` | Bootstrap & authorization token exchange | Connects to local or remote Caido daemon. | Token exchange must be secured via local sockets; proxy credentials must be scrubbed from evidence vaults. |

### 2.5 MCP (Model Context Protocol) Paths

| Path / Module | Function / Mechanism | Parameters / Controls | Current Gaps Identified |
| :--- | :--- | :--- | :--- |
| `zeroday/tools/mcp/client.py` | Stdio / SSE MCP client connections | Connects to external MCP servers defined in configuration. | External MCP tools execute outside the local sandbox container; no deterministic permission gate checks MCP tool calls. |
| `zeroday/tools/mcp/agent_tools.py` | `call_mcp`, `describe_mcp`, `list_mcps` | Exposes registered MCP tools as LLM callable functions. | Arguments passed to MCP tools are unverified by Policy Gateway; risk levels are not assigned to third-party MCP actions. |
| `zeroday/tools/mcp/session.py` | Tool invocation dispatch | Dispatches tool call payloads to MCP server processes. | Lacks approval binding for HIGH risk external MCP actions (e.g. destructive file edits or network scans). |

---

## 3. Analysis of Specific Vulnerabilities & Architectural Gaps

### 3.1 Scope Validation Deficiencies
1. **Deceptive-Prefix Host Vulnerability:**  
   The current prefix check in `ScopeEngine._check_url` (`raw_url.startswith(allowed_url)`) allows `https://target.com.attacker.com` if `https://target.com` is in `allowed_urls`. The hostname must be strictly extracted and matched against domain allowlists or exact hosts.
2. **Path Traversal in URL Scope:**  
   URLs with `..` (e.g. `https://target.com/allowed/../admin`) are not canonicalized before path checks, risking unauthorized path access.
3. **Private IP Default Open Risk:**  
   If no explicit IP filter is configured, private and link-local ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `169.254.169.254`, `::1`) are not fail-closed by default.
4. **Unvalidated HTTP Redirects:**  
   Testing tools following 301/302 redirects can be led off-target to cloud metadata or internal services.

### 3.2 Policy Enforcement Gateway Missing Abstraction
1. **Scattered Authorization:**  
   Tools currently perform ad-hoc checks instead of routing through a single `PolicyEnforcementGateway.authorize()` method.
2. **Approval Binding & Token Expiry:**  
   High-risk actions require one-time approval tokens bound to `(scan_id, agent_id, target, action_hash)`. Without binding, approvals could be replayed or applied to different commands.
3. **Kill Switch Latency:**  
   The global kill switch must be evaluated synchronously at the entrance of every tool execution.

### 3.3 Storage Layer & Audit Log Tampering
1. **Mutable Audit Trail:**  
   Standard SQLite tables allow `UPDATE` and `DELETE`. The audit log must be cryptographically hash-chained (`hash = sha256(f"{id}:{ts}:{actor}:{event}:{detail}:{prev_hash}")`) and protected by SQLite triggers that reject mutations.
2. **Database Keying & Auth Hurdles:**  
   Cloud DBs (Supabase) introduce JWT and RLS friction during local single-host testing. SQLite with WAL mode (`PRAGMA journal_mode = WAL;`) provides zero-credential, local performance.

### 3.4 Evidence Vault & Directory Traversal
1. **Path Traversal on Evidence Writes:**  
   Unsanitized finding IDs or filenames could allow writing outside the evidence directory (`../../etc/`).
2. **Unsigned Evidence Manifests:**  
   Proof artifacts (HTTP request/response logs, screenshots) need tamper detection via signed SHA-256 manifests.

---

## 4. Remediation & Action Plan

1. **Task 2: Fix Scope Validation & Add Negative Tests**  
   - Canonical URL normalization (`urllib.parse.urlsplit` + path normalization).
   - Strict hostname regex and domain suffix matching (prevent deceptive prefixes).
   - Private IP fail-closed default block (`allow_private_ranges=False`).
   - Redirect validator: ensure redirect targets are in-scope before following.
   - Comprehensive test suite covering all deceptive prefixes, redirects, and private IP bypass attempts.

2. **Task 3: Policy Enforcement Gateway & Approval Binding**  
   - Central gateway with fail-closed architecture.
   - Strict action hashing (`sha256(tool:target:args)`) and one-time token consumption.
   - Immediate kill-switch termination.

3. **Task 4: SQLite Starter Schema & Append-Only Audit Trigger**  
   - Apply the exact 7-table schema (`scans`, `findings`, `evidence`, `approvals`, `audit_log`, `reports`, `users`).
   - Add SQLite triggers `audit_log_no_update` and `audit_log_no_delete`.
   - Implement hash-chaining verification on query.

4. **Task 5: Evidence Vault & Finding Lifecycle**  
   - Traversal-safe file writes.
   - Automatic secret scrubbing (Bearer tokens, API keys).
   - SHA-256 calculation and HMAC/RSA signed manifest.
   - Candidate -> Observed -> Validation Pending -> Confirmed lifecycle state machine.

5. **Task 6: API Authorization Module (v1 MVP Wedge)**  
   - OpenAPI / Swagger spec ingestion.
   - Multi-role identity context.
   - Cartesian test matrix for BOLA / IDOR / broken access control.
   - Reproducible verification with evidence generation.

6. **Task 7: Engine Adapters (v2 Safe Runner)**  
   - Strict fixed argument templates (`PROFILES`), `shell=False`, target validation, candidate-only finding output.

---
*Report completed and approved for ZeroDayX architecture transition.*
