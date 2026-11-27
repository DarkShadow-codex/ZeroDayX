import React, { useEffect, useMemo, useState } from "react";
import {
  Shield,
  Search,
  Filter,
  Play,
  Square,
  FileText,
  Download,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Eye,
  Key,
  Box,
  Layers,
  Globe,
  Radio,
  FileCode,
  Lock,
  RefreshCw,
  FolderPlus,
  ChevronRight,
  Terminal,
  Activity,
} from "lucide-react";

interface ToolManifest {
  tool_id: string;
  name: string;
  version: string;
  category: string;
  description: string;
  binary_name: string;
  supported_targets: string[];
  license: string;
  offline_supported: boolean;
  vendor: string;
  is_available: boolean;
  availability_message: string;
}

interface ProjectItem {
  id: string;
  name: string;
  owner: string;
  repository_path: string;
  created_at: string;
}

interface ScopeItem {
  id: string;
  project_id: string;
  allowed_targets: string[];
  allowed_profiles: string[];
  exclusions: string[];
  expiry: string;
}

interface CanonicalFindingItem {
  id: string;
  project_id: string;
  asset_id: string;
  job_id: string;
  tool_id: string;
  tool_version: string;
  rule_id: string;
  fingerprint: string;
  title: string;
  description: string;
  category: string;
  location: {
    file_path?: string;
    line_start?: number;
    line_end?: number;
    url?: string;
    component?: string;
  };
  severity: "critical" | "high" | "medium" | "low" | "info";
  confidence: string;
  validation_state: "candidate" | "unconfirmed" | "corroborated" | "validated" | "rejected";
  remediation_state: "open" | "in_progress" | "fix_proposed" | "fixed" | "accepted_risk";
  remediation_guidance?: string;
  cwe?: string[];
  cve?: string[];
  evidence_refs?: string[];
}

interface CoverageCategory {
  category: string;
  label: string;
  status: "tested" | "partially_tested" | "not_tested" | "blocked" | "error";
  tool_count: number;
  tools_executed: string[];
  finding_count: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  notes: string;
}

interface CoverageReport {
  coverage_percent: number;
  tested_categories: number;
  total_categories: number;
  categories: CoverageCategory[];
  coverage_gaps: string[];
  unverified_ai_claims: number;
}

interface EvidenceItem {
  id: string;
  finding_id: string;
  tool_run_id: string;
  artifact_ref: string;
  digest: string;
  redacted: boolean;
  observed_at: string;
  raw_snippet: string;
}

const CATEGORY_ICONS: Record<string, React.ReactNode> = {
  sast: <FileCode className="w-4 h-4 text-blue-400" />,
  secrets: <Key className="w-4 h-4 text-red-400" />,
  sca: <Layers className="w-4 h-4 text-purple-400" />,
  container: <Box className="w-4 h-4 text-cyan-400" />,
  iac: <Shield className="w-4 h-4 text-yellow-400" />,
  dast: <Globe className="w-4 h-4 text-emerald-400" />,
  api: <Radio className="w-4 h-4 text-orange-400" />,
};

const SEVERITY_BADGES: Record<string, string> = {
  critical: "bg-red-500/15 text-red-400 border border-red-500/30",
  high: "bg-orange-500/15 text-orange-400 border border-orange-500/30",
  medium: "bg-amber-500/15 text-amber-400 border border-amber-500/30",
  low: "bg-blue-500/15 text-blue-400 border border-blue-500/30",
  info: "bg-gray-500/15 text-gray-400 border border-gray-500/30",
};

export default function SecurityToolsView() {
  const [tools, setTools] = useState<ToolManifest[]>([]);
  const [projects, setProjects] = useState<ProjectItem[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string>("proj-default");
  const [scopes, setScopes] = useState<ScopeItem[]>([]);
  const [findings, setFindings] = useState<CanonicalFindingItem[]>([]);
  const [coverage, setCoverage] = useState<CoverageReport | null>(null);

  // Filters & State
  const [categoryFilter, setCategoryFilter] = useState<string>("all");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [selectedToolIds, setSelectedToolIds] = useState<Set<string>>(new Set(["semgrep", "gitleaks"]));
  const [targetInput, setTargetInput] = useState<string>("src/");
  const [activeProfile, setActiveProfile] = useState<string>("standard");

  // Job Execution State
  const [isRunning, setIsRunning] = useState<boolean>(false);
  const [activeJobId, setActiveJobId] = useState<string | null>(null);
  const [jobProgressMsg, setJobProgressMsg] = useState<string>("");

  // Modals
  const [evidenceModalFinding, setEvidenceModalFinding] = useState<CanonicalFindingItem | null>(null);
  const [evidenceList, setEvidenceList] = useState<EvidenceItem[]>([]);
  const [showNewProjectModal, setShowNewProjectModal] = useState<boolean>(false);
  const [newProjectName, setNewProjectName] = useState<string>("");
  const [newProjectTarget, setNewProjectTarget] = useState<string>("https://app.example.com");

  // Load Initial Data
  const fetchData = async () => {
    try {
      // 1. Fetch Tools
      const toolsRes = await fetch("/api/tools");
      if (toolsRes.ok) {
        const data = await toolsRes.json();
        setTools(data.tools || []);
      }

      // 2. Fetch Projects
      const projRes = await fetch("/api/tools/projects");
      if (projRes.ok) {
        const data = await projRes.json();
        setProjects(data.projects || []);
        if (data.projects?.length > 0 && !selectedProjectId) {
          setSelectedProjectId(data.projects[0].id);
        }
      }

      // 3. Fetch Findings
      const findingsRes = await fetch(`/api/tools/findings?project_id=${selectedProjectId}`);
      if (findingsRes.ok) {
        const data = await findingsRes.json();
        setFindings(data.findings || []);
      }

      // 4. Fetch Coverage
      const covRes = await fetch(`/api/tools/coverage?project_id=${selectedProjectId}`);
      if (covRes.ok) {
        const data = await covRes.json();
        setCoverage(data);
      }

      // 5. Fetch Scopes
      const scopeRes = await fetch(`/api/tools/scopes?project_id=${selectedProjectId}`);
      if (scopeRes.ok) {
        const data = await scopeRes.json();
        setScopes(data.scopes || []);
      }
    } catch (err) {
      console.error("Failed to load security tools data:", err);
    }
  };

  useEffect(() => {
    void fetchData();
  }, [selectedProjectId]);

  // Launch Assessment Job
  const handleRunAssessment = async () => {
    if (selectedToolIds.size === 0) return;
    setIsRunning(true);
    setJobProgressMsg(`Launching ${selectedToolIds.size} security engine(s)...`);

    try {
      const res = await fetch("/api/tools/jobs/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          project_id: selectedProjectId,
          tool_ids: Array.from(selectedToolIds),
          target: targetInput,
          profile_id: activeProfile,
        }),
      });

      if (res.ok) {
        const data = await res.json();
        setActiveJobId(data.job_id);
        setJobProgressMsg(`Completed assessment. Discovered ${data.summary?.total_findings ?? 0} findings.`);
        // Reload findings & coverage
        await fetchData();
      } else {
        const err = await res.json();
        setJobProgressMsg(`Assessment failed: ${err.error || "Unknown error"}`);
      }
    } catch (err) {
      setJobProgressMsg(`Network error during execution.`);
    } finally {
      setIsRunning(false);
    }
  };

  // Cancel Running Job
  const handleCancelJob = async () => {
    if (!activeJobId) return;
    try {
      await fetch("/api/tools/jobs/cancel", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ job_id: activeJobId }),
      });
      setIsRunning(false);
      setJobProgressMsg("Assessment cancelled by operator.");
      await fetchData();
    } catch (err) {
      console.error("Failed to cancel job:", err);
    }
  };

  // Inspect Evidence
  const handleInspectEvidence = async (finding: CanonicalFindingItem) => {
    setEvidenceModalFinding(finding);
    try {
      const res = await fetch(`/api/tools/evidence?finding_id=${finding.id}`);
      if (res.ok) {
        const data = await res.json();
        setEvidenceList(data.evidence || []);
      }
    } catch (err) {
      console.error("Failed to fetch evidence:", err);
    }
  };

  // Update Finding State
  const handleUpdateValidation = async (findingId: string, newState: string) => {
    try {
      await fetch("/api/tools/findings/validation", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ finding_id: findingId, validation_state: newState }),
      });
      await fetchData();
    } catch (err) {
      console.error("Failed to update validation state:", err);
    }
  };

  const handleUpdateRemediation = async (findingId: string, newState: string) => {
    try {
      await fetch("/api/tools/findings/remediation", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ finding_id: findingId, remediation_state: newState }),
      });
      await fetchData();
    } catch (err) {
      console.error("Failed to update remediation state:", err);
    }
  };

  // Export Reports
  const handleExport = (format: "json" | "markdown" | "sarif") => {
    window.open(`/api/tools/export?format=${format}&project_id=${selectedProjectId}`, "_blank");
  };

  // Create Project
  const handleCreateProject = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newProjectName.trim()) return;
    try {
      const res = await fetch("/api/tools/projects", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: newProjectName,
          allowed_targets: [newProjectTarget],
        }),
      });
      if (res.ok) {
        const data = await res.json();
        setShowNewProjectModal(false);
        setNewProjectName("");
        await fetchData();
        setSelectedProjectId(data.project.id);
      }
    } catch (err) {
      console.error("Failed to create project:", err);
    }
  };

  // Filtered Tools
  const filteredTools = useMemo(() => {
    return tools.filter((t) => {
      const matchCat = categoryFilter === "all" || t.category.toLowerCase() === categoryFilter.toLowerCase();
      const matchSearch =
        searchQuery === "" ||
        t.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
        t.description.toLowerCase().includes(searchQuery.toLowerCase());
      return matchCat && matchSearch;
    });
  }, [tools, categoryFilter, searchQuery]);

  // Filtered Findings
  const filteredFindings = useMemo(() => {
    return findings.filter((f) => {
      const matchSev = severityFilter === "all" || f.severity === severityFilter;
      const matchCat = categoryFilter === "all" || f.category.toLowerCase() === categoryFilter.toLowerCase();
      return matchSev && matchCat;
    });
  }, [findings, severityFilter, categoryFilter]);

  // Metrics
  const metrics = useMemo(() => {
    const total = findings.length;
    const critical = findings.filter((f) => f.severity === "critical").length;
    const high = findings.filter((f) => f.severity === "high").length;
    const medium = findings.filter((f) => f.severity === "medium").length;
    const low = findings.filter((f) => f.severity === "low" || f.severity === "info").length;
    return { total, critical, high, medium, low };
  }, [findings]);

  return (
    <div className="flex-1 bg-[#0a0a0a] text-[#ededed] overflow-y-auto scrollbar-thin p-8">
      {/* Top Header Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between pb-6 border-b border-[rgba(255,255,255,0.08)] gap-4">
        <div>
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-blue-500/10 border border-blue-500/20 flex items-center justify-center text-blue-400">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <h1 className="text-xl font-semibold tracking-tight text-white flex items-center gap-2">
                Security Tools Workspace
                <span className="text-[11px] font-mono font-medium px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                  Engine Isolation Active
                </span>
              </h1>
              <p className="text-xs text-[#888] mt-0.5">
                Deterministic security scanners operating independently without AI hallucination risk.
              </p>
            </div>
          </div>
        </div>

        {/* Project Selector & Actions */}
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 bg-[#121212] border border-[rgba(255,255,255,0.1)] rounded-lg px-3 py-1.5">
            <span className="text-xs text-[#666]">Target Project:</span>
            <select
              value={selectedProjectId}
              onChange={(e) => setSelectedProjectId(e.target.value)}
              className="bg-transparent text-xs font-medium text-white focus:outline-none cursor-pointer"
            >
              {projects.map((p) => (
                <option key={p.id} value={p.id} className="bg-[#121212] text-white">
                  {p.name}
                </option>
              ))}
            </select>
          </div>

          <button
            onClick={() => setShowNewProjectModal(true)}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-[rgba(255,255,255,0.06)] hover:bg-[rgba(255,255,255,0.1)] text-xs font-medium text-white rounded-lg transition-colors border border-[rgba(255,255,255,0.08)]"
          >
            <FolderPlus className="w-3.5 h-3.5" />
            New Project
          </button>

          <button
            onClick={fetchData}
            title="Refresh assessment state"
            className="p-2 bg-[rgba(255,255,255,0.06)] hover:bg-[rgba(255,255,255,0.1)] text-[#888] hover:text-white rounded-lg transition-colors border border-[rgba(255,255,255,0.08)]"
          >
            <RefreshCw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Scope Indicator Banner */}
      {scopes.length > 0 && (
        <div className="mt-4 px-4 py-2.5 rounded-lg bg-[rgba(255,255,255,0.02)] border border-[rgba(255,255,255,0.06)] flex items-center justify-between text-xs">
          <div className="flex items-center gap-2">
            <Lock className="w-3.5 h-3.5 text-emerald-400" />
            <span className="text-[#888]">Authorized Scope Targets:</span>
            <span className="font-mono text-emerald-400 font-medium">
              {scopes[0].allowed_targets.join(", ") || "Self-contained repository"}
            </span>
          </div>
          <span className="text-[11px] text-[#666]">Private IP fail-closed default enforced</span>
        </div>
      )}

      {/* Metrics Row */}
      <div className="grid grid-cols-2 md:grid-cols-6 gap-3 mt-6">
        <div className="bg-[#121212] border border-[rgba(255,255,255,0.08)] rounded-xl p-4">
          <div className="text-[11px] font-medium text-[#888] uppercase tracking-wider">Findings</div>
          <div className="text-2xl font-bold text-white mt-1">{metrics.total}</div>
        </div>
        <div className="bg-[#121212] border border-[rgba(255,255,255,0.08)] rounded-xl p-4">
          <div className="text-[11px] font-medium text-red-400 uppercase tracking-wider">Critical</div>
          <div className="text-2xl font-bold text-red-400 mt-1">{metrics.critical}</div>
        </div>
        <div className="bg-[#121212] border border-[rgba(255,255,255,0.08)] rounded-xl p-4">
          <div className="text-[11px] font-medium text-orange-400 uppercase tracking-wider">High</div>
          <div className="text-2xl font-bold text-orange-400 mt-1">{metrics.high}</div>
        </div>
        <div className="bg-[#121212] border border-[rgba(255,255,255,0.08)] rounded-xl p-4">
          <div className="text-[11px] font-medium text-amber-400 uppercase tracking-wider">Medium</div>
          <div className="text-2xl font-bold text-amber-400 mt-1">{metrics.medium}</div>
        </div>
        <div className="bg-[#121212] border border-[rgba(255,255,255,0.08)] rounded-xl p-4">
          <div className="text-[11px] font-medium text-blue-400 uppercase tracking-wider">Low / Info</div>
          <div className="text-2xl font-bold text-blue-400 mt-1">{metrics.low}</div>
        </div>
        <div className="bg-[#121212] border border-[rgba(255,255,255,0.08)] rounded-xl p-4">
          <div className="text-[11px] font-medium text-emerald-400 uppercase tracking-wider">Coverage</div>
          <div className="text-2xl font-bold text-emerald-400 mt-1">
            {coverage ? `${coverage.coverage_percent}%` : "0%"}
          </div>
        </div>
      </div>

      {/* Category Coverage Bar */}
      {coverage && (
        <div className="mt-4 bg-[#121212] border border-[rgba(255,255,255,0.08)] rounded-xl p-4">
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-semibold text-white flex items-center gap-2">
              <Activity className="w-3.5 h-3.5 text-emerald-400" />
              Category Coverage Intelligence (7 Pillars)
            </span>
            <span className="text-xs text-[#888]">
              {coverage.tested_categories} of {coverage.total_categories} Categories Assessed
            </span>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-7 gap-2">
            {coverage.categories.map((cat) => {
              const isTested = cat.status === "tested";
              const isBlocked = cat.status === "blocked";
              const isError = cat.status === "error";

              let badgeStyle = "bg-gray-800 text-gray-400 border-gray-700";
              if (isTested) badgeStyle = "bg-emerald-500/10 text-emerald-400 border-emerald-500/30";
              else if (isBlocked) badgeStyle = "bg-red-500/10 text-red-400 border-red-500/30";
              else if (isError) badgeStyle = "bg-rose-500/10 text-rose-400 border-rose-500/30";

              return (
                <div
                  key={cat.category}
                  className={`p-2.5 rounded-lg border flex flex-col justify-between ${badgeStyle}`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-semibold">{cat.category.toUpperCase()}</span>
                    {CATEGORY_ICONS[cat.category]}
                  </div>
                  <div className="mt-2">
                    <div className="text-[10px] uppercase font-bold tracking-wider">
                      {cat.status.replace("_", " ")}
                    </div>
                    <div className="text-[11px] text-[#888] mt-0.5">
                      {cat.finding_count} finding(s)
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Execution Launcher Panel */}
      <div className="mt-6 bg-[#121212] border border-[rgba(255,255,255,0.08)] rounded-xl p-5">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="flex-1">
            <label className="block text-xs font-medium text-[#888] mb-1.5">
              Assessment Target (Path, Repository, or In-Scope URL)
            </label>
            <div className="flex items-center gap-2 bg-[#0a0a0a] border border-[rgba(255,255,255,0.1)] rounded-lg px-3 py-2">
              <Terminal className="w-4 h-4 text-[#666]" />
              <input
                type="text"
                value={targetInput}
                onChange={(e) => setTargetInput(e.target.value)}
                placeholder="e.g. src/ or https://app.example.com"
                className="bg-transparent text-xs text-white placeholder-[#555] w-full focus:outline-none font-mono"
              />
            </div>
          </div>

          <div className="flex items-center gap-3">
            <div>
              <label className="block text-xs font-medium text-[#888] mb-1.5">Scan Profile</label>
              <select
                value={activeProfile}
                onChange={(e) => setActiveProfile(e.target.value)}
                className="bg-[#0a0a0a] border border-[rgba(255,255,255,0.1)] rounded-lg px-3 py-2 text-xs text-white focus:outline-none"
              >
                <option value="standard">Standard (Recommended)</option>
                <option value="quick">Quick SAST / Secrets</option>
                <option value="deep">Deep Security Audit</option>
              </select>
            </div>

            <div className="pt-5 flex items-center gap-2">
              {isRunning ? (
                <button
                  onClick={handleCancelJob}
                  className="flex items-center gap-1.5 px-4 py-2 bg-red-600 hover:bg-red-500 text-white rounded-lg text-xs font-semibold transition-colors"
                >
                  <Square className="w-3.5 h-3.5 fill-current" />
                  Cancel Job
                </button>
              ) : (
                <button
                  onClick={handleRunAssessment}
                  disabled={selectedToolIds.size === 0}
                  className="flex items-center gap-1.5 px-5 py-2 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-lg text-xs font-semibold transition-colors shadow-lg shadow-blue-500/20"
                >
                  <Play className="w-3.5 h-3.5 fill-current" />
                  Run Assessment ({selectedToolIds.size})
                </button>
              )}
            </div>
          </div>
        </div>

        {jobProgressMsg && (
          <div className="mt-3 px-3 py-2 rounded-lg bg-[rgba(255,255,255,0.04)] border border-[rgba(255,255,255,0.06)] flex items-center gap-2 text-xs text-[#bbb]">
            {isRunning && <RefreshCw className="w-3.5 h-3.5 animate-spin text-blue-400" />}
            <span>{jobProgressMsg}</span>
          </div>
        )}
      </div>

      {/* Tool Catalogue & Filters */}
      <div className="mt-8">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 mb-4">
          <div className="flex items-center gap-2 overflow-x-auto pb-1 scrollbar-none">
            {["all", "sast", "secrets", "sca", "container", "iac", "dast", "api"].map((cat) => (
              <button
                key={cat}
                onClick={() => setCategoryFilter(cat)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${
                  categoryFilter === cat
                    ? "bg-white text-black font-semibold"
                    : "bg-[#121212] text-[#888] hover:text-white border border-[rgba(255,255,255,0.08)]"
                }`}
              >
                {cat.toUpperCase()}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-3">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-[#666] absolute left-3 top-2.5" />
              <input
                type="text"
                placeholder="Search tools & rules..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="pl-8 pr-3 py-1.5 bg-[#121212] border border-[rgba(255,255,255,0.08)] rounded-lg text-xs text-white placeholder-[#555] focus:outline-none w-48"
              />
            </div>

            <div className="flex items-center gap-1 bg-[#121212] border border-[rgba(255,255,255,0.08)] rounded-lg p-1">
              <button
                onClick={() => handleExport("json")}
                title="Export Findings as JSON"
                className="px-2 py-1 text-xs text-[#888] hover:text-white rounded hover:bg-[rgba(255,255,255,0.06)]"
              >
                JSON
              </button>
              <button
                onClick={() => handleExport("markdown")}
                title="Export Findings as Markdown"
                className="px-2 py-1 text-xs text-[#888] hover:text-white rounded hover:bg-[rgba(255,255,255,0.06)]"
              >
                MD
              </button>
              <button
                onClick={() => handleExport("sarif")}
                title="Export Findings as OASIS SARIF 2.1.0"
                className="px-2 py-1 text-xs text-blue-400 hover:text-blue-300 rounded hover:bg-[rgba(255,255,255,0.06)] font-semibold"
              >
                SARIF
              </button>
            </div>
          </div>
        </div>

        {/* Tool Grid Cards */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
          {filteredTools.map((tool) => {
            const isSelected = selectedToolIds.has(tool.tool_id);
            return (
              <div
                key={tool.tool_id}
                onClick={() => {
                  const next = new Set(selectedToolIds);
                  if (next.has(tool.tool_id)) next.delete(tool.tool_id);
                  else next.add(tool.tool_id);
                  setSelectedToolIds(next);
                }}
                className={`p-4 rounded-xl border transition-all cursor-pointer ${
                  isSelected
                    ? "bg-[#161616] border-blue-500/50 shadow-sm shadow-blue-500/10"
                    : "bg-[#121212] border-[rgba(255,255,255,0.08)] hover:border-[rgba(255,255,255,0.15)]"
                }`}
              >
                <div className="flex items-start justify-between">
                  <div className="flex items-center gap-2">
                    <div className="p-1.5 rounded-lg bg-[rgba(255,255,255,0.05)]">
                      {CATEGORY_ICONS[tool.category]}
                    </div>
                    <div>
                      <h3 className="text-sm font-semibold text-white">{tool.name}</h3>
                      <span className="text-[11px] text-[#666] font-mono">v{tool.version}</span>
                    </div>
                  </div>

                  <input
                    type="checkbox"
                    checked={isSelected}
                    onChange={() => {}} // handled by parent div
                    className="rounded border-gray-700 text-blue-600 focus:ring-0 cursor-pointer mt-1"
                  />
                </div>

                <p className="text-xs text-[#888] mt-2.5 line-clamp-2">{tool.description}</p>

                <div className="mt-3 pt-3 border-t border-[rgba(255,255,255,0.06)] flex items-center justify-between text-[11px]">
                  <span className="flex items-center gap-1.5 text-emerald-400">
                    <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                    Ready
                  </span>
                  <span className="text-[#666] font-mono">{tool.license}</span>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Canonical Findings Table */}
      <div className="mt-10">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h2 className="text-base font-semibold text-white">Canonical Security Findings</h2>
            <p className="text-xs text-[#888]">
              Normalized, secret-redacted vulnerability findings with cryptographic evidence provenance.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <span className="text-xs text-[#666]">Severity:</span>
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="bg-[#121212] border border-[rgba(255,255,255,0.08)] rounded-lg px-2.5 py-1 text-xs text-white focus:outline-none"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
        </div>

        {filteredFindings.length === 0 ? (
          <div className="p-8 rounded-xl bg-[#121212] border border-[rgba(255,255,255,0.08)] text-center text-xs text-[#666]">
            No findings matching selected criteria. Run an assessment scan using the engines above.
          </div>
        ) : (
          <div className="bg-[#121212] border border-[rgba(255,255,255,0.08)] rounded-xl overflow-hidden">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-[rgba(255,255,255,0.08)] bg-[rgba(255,255,255,0.02)] text-[#888]">
                  <th className="py-3 px-4 font-medium">Severity</th>
                  <th className="py-3 px-4 font-medium">Vulnerability & Rule</th>
                  <th className="py-3 px-4 font-medium">Tool</th>
                  <th className="py-3 px-4 font-medium">Location</th>
                  <th className="py-3 px-4 font-medium">Validation</th>
                  <th className="py-3 px-4 font-medium">Remediation</th>
                  <th className="py-3 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[rgba(255,255,255,0.06)]">
                {filteredFindings.map((f) => (
                  <tr key={f.id} className="hover:bg-[rgba(255,255,255,0.02)] transition-colors">
                    <td className="py-3 px-4">
                      <span className={`px-2 py-0.5 rounded text-[11px] font-semibold uppercase ${SEVERITY_BADGES[f.severity]}`}>
                        {f.severity}
                      </span>
                    </td>
                    <td className="py-3 px-4">
                      <div className="font-medium text-white max-w-md truncate">{f.title}</div>
                      <div className="text-[11px] text-[#666] font-mono mt-0.5">{f.rule_id}</div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-1.5">
                        {CATEGORY_ICONS[f.category]}
                        <span className="font-medium text-white">{f.tool_id}</span>
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <span className="font-mono text-[11px] text-[#aaa]">
                        {f.location.file_path
                          ? `${f.location.file_path}${f.location.line_start ? `:${f.location.line_start}` : ""}`
                          : f.location.url || f.location.component || "global"}
                      </span>
                    </td>
                    <td className="py-3 px-4">
                      <select
                        value={f.validation_state}
                        onChange={(e) => handleUpdateValidation(f.id, e.target.value)}
                        className="bg-[#1a1a1a] border border-[rgba(255,255,255,0.1)] rounded px-2 py-1 text-[11px] text-[#ddd] focus:outline-none"
                      >
                        <option value="candidate">Candidate</option>
                        <option value="corroborated">Corroborated</option>
                        <option value="validated">Validated</option>
                        <option value="rejected">Rejected</option>
                      </select>
                    </td>
                    <td className="py-3 px-4">
                      <select
                        value={f.remediation_state}
                        onChange={(e) => handleUpdateRemediation(f.id, e.target.value)}
                        className="bg-[#1a1a1a] border border-[rgba(255,255,255,0.1)] rounded px-2 py-1 text-[11px] text-[#ddd] focus:outline-none"
                      >
                        <option value="open">Open</option>
                        <option value="in_progress">In Progress</option>
                        <option value="fixed">Fixed</option>
                        <option value="accepted_risk">Accepted Risk</option>
                      </select>
                    </td>
                    <td className="py-3 px-4 text-right">
                      <button
                        onClick={() => handleInspectEvidence(f)}
                        className="px-2.5 py-1 rounded bg-[rgba(255,255,255,0.06)] hover:bg-[rgba(255,255,255,0.12)] text-[#ccc] hover:text-white transition-colors text-[11px] font-medium inline-flex items-center gap-1"
                      >
                        <Eye className="w-3 h-3" />
                        Evidence
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Evidence Viewer Modal */}
      {evidenceModalFinding && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-[#121212] border border-[rgba(255,255,255,0.12)] rounded-2xl max-w-2xl w-full p-6 shadow-2xl overflow-hidden flex flex-col max-h-[85vh]">
            <div className="flex items-start justify-between pb-4 border-b border-[rgba(255,255,255,0.08)]">
              <div>
                <span className={`px-2 py-0.5 rounded text-[10px] font-semibold uppercase ${SEVERITY_BADGES[evidenceModalFinding.severity]}`}>
                  {evidenceModalFinding.severity}
                </span>
                <h3 className="text-base font-semibold text-white mt-1.5">
                  {evidenceModalFinding.title}
                </h3>
                <span className="text-xs text-[#888] font-mono">{evidenceModalFinding.rule_id}</span>
              </div>
              <button
                onClick={() => setEvidenceModalFinding(null)}
                className="text-[#888] hover:text-white p-1"
              >
                ✕
              </button>
            </div>

            <div className="flex-1 overflow-y-auto scrollbar-thin py-4 space-y-4">
              <div>
                <div className="text-xs font-semibold text-white mb-1">Description</div>
                <p className="text-xs text-[#aaa]">{evidenceModalFinding.description}</p>
              </div>

              {evidenceModalFinding.remediation_guidance && (
                <div className="p-3 rounded-lg bg-blue-500/10 border border-blue-500/20 text-xs text-blue-300">
                  <span className="font-semibold block mb-0.5">Remediation Guidance:</span>
                  {evidenceModalFinding.remediation_guidance}
                </div>
              )}

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-xs font-semibold text-white flex items-center gap-1.5">
                    <FileText className="w-3.5 h-3.5 text-purple-400" />
                    Cryptographic Evidence Provenance
                  </span>
                  <span className="text-[11px] text-emerald-400 flex items-center gap-1">
                    <CheckCircle2 className="w-3 h-3" />
                    Secrets Scrubbed & Redacted
                  </span>
                </div>

                {evidenceList.length === 0 ? (
                  <div className="p-3 bg-[#0a0a0a] rounded-lg border border-[rgba(255,255,255,0.08)] text-xs text-[#666]">
                    No attached evidence artifact records found.
                  </div>
                ) : (
                  evidenceList.map((ev) => (
                    <div key={ev.id} className="space-y-2 mb-3">
                      <div className="flex items-center justify-between text-[11px] text-[#666] font-mono">
                        <span>SHA-256: {ev.digest.slice(0, 24)}...</span>
                        <span>{ev.observed_at}</span>
                      </div>
                      <pre className="p-3.5 rounded-lg bg-[#0a0a0a] border border-[rgba(255,255,255,0.08)] text-xs font-mono text-[#ededed] overflow-x-auto whitespace-pre-wrap">
                        {ev.raw_snippet || "No snippet captured."}
                      </pre>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="pt-4 border-t border-[rgba(255,255,255,0.08)] flex justify-end">
              <button
                onClick={() => setEvidenceModalFinding(null)}
                className="px-4 py-2 bg-white text-black font-semibold rounded-lg text-xs hover:bg-gray-200 transition-colors"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* New Project Modal */}
      {showNewProjectModal && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4">
          <form
            onSubmit={handleCreateProject}
            className="bg-[#121212] border border-[rgba(255,255,255,0.12)] rounded-2xl max-w-md w-full p-6 shadow-2xl space-y-4"
          >
            <h3 className="text-base font-semibold text-white">Create Target Security Project</h3>
            <div>
              <label className="block text-xs font-medium text-[#888] mb-1">Project Name</label>
              <input
                type="text"
                required
                value={newProjectName}
                onChange={(e) => setNewProjectName(e.target.value)}
                placeholder="e.g. Payments Microservice"
                className="w-full px-3 py-2 bg-[#0a0a0a] border border-[rgba(255,255,255,0.1)] rounded-lg text-xs text-white focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[#888] mb-1">
                Authorized Target (Repository path or URL)
              </label>
              <input
                type="text"
                required
                value={newProjectTarget}
                onChange={(e) => setNewProjectTarget(e.target.value)}
                placeholder="https://app.example.com or src/"
                className="w-full px-3 py-2 bg-[#0a0a0a] border border-[rgba(255,255,255,0.1)] rounded-lg text-xs text-white focus:outline-none font-mono"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowNewProjectModal(false)}
                className="px-3 py-1.5 rounded-lg text-xs font-medium text-[#888] hover:text-white"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-4 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-xs font-semibold"
              >
                Create Project
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
