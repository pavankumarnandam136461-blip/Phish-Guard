import React, { useEffect, useMemo, useState } from "react";
import {
  Activity, Bell, CheckCircle2, ChevronRight, Cpu, FileChartColumn,
  Globe, LayoutDashboard, LockKeyhole, Mail, Menu, MonitorPlay, MoreHorizontal,
  Palette, Plus, Presentation, RotateCcw, Search, ShieldCheck, X
} from "lucide-react";
import AmbientBackground from "./components/AmbientBackground";
import CommandPalette from "./components/CommandPalette";
import OverviewView from "./components/OverviewView";
import EmailAnalyzerView from "./components/EmailAnalyzerView";
import UrlAnalyzerView from "./components/UrlAnalyzerView";
import DetectionLabView from "./components/DetectionLabView";
import { CaseModal, HistoryView } from "./components/HistoryView";
import ReportsView from "./components/ReportsView";
import PresentationModal from "./components/PresentationModal";
import { EMAIL_PRESETS, INITIAL_CASES, INITIAL_POLICY, URL_PRESETS } from "./data/samples";
import { analyzeEmail } from "./engines/emailEngine";
import { analyzeUrl } from "./engines/urlEngine";
import { evaluateAtThreshold, LABELED_DATASET } from "./engines/benchmarkEngine";
import {
  DEFAULT_ENSEMBLE_WEIGHTS,
  fitEnsembleModels,
  scoreWithEnsemble
} from "./engines/mlModelEngine";

const STORAGE_CASES_KEY = "phishguard_cases_v3";
const STORAGE_POLICY_KEY = "phishguard_policy_v3";
const STORAGE_THRESHOLD_KEY = "phishguard_threshold_v3";
const STORAGE_THEME_KEY = "phishguard_theme_v3";
const STORAGE_WEIGHTS_KEY = "phishguard_weights_v3";

const THEMES = ["aurora", "obsidian", "emerald"];
const THEME_LABELS = {
  aurora: "Aurora SOC",
  obsidian: "Obsidian Cyber",
  emerald: "Emerald Matrix"
};

const NAV_ITEMS = [
  ["Overview", LayoutDashboard],
  ["Email Analyzer", Mail],
  ["URL & Domain Analysis", Globe],
  ["Architecture & Model Lab", Cpu],
  ["Investigation History", Activity],
  ["Reports", FileChartColumn]
];

function loadJson(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}

export default function App() {
  const [page, setPage] = useState("Overview");
  const [mobileNav, setMobileNav] = useState(false);
  const [projectorMode, setProjectorMode] = useState(false);
  const [showDeck, setShowDeck] = useState(false);
  const [showCmd, setShowCmd] = useState(false);
  const [theme, setTheme] = useState(() => loadJson(STORAGE_THEME_KEY, "aurora"));

  const [cases, setCases] = useState(() => loadJson(STORAGE_CASES_KEY, INITIAL_CASES));
  const [policy, setPolicy] = useState(() => loadJson(STORAGE_POLICY_KEY, INITIAL_POLICY));
  const [threshold, setThreshold] = useState(() => loadJson(STORAGE_THRESHOLD_KEY, 55));
  const [ensembleWeights, setEnsembleWeights] = useState(() =>
    loadJson(STORAGE_WEIGHTS_KEY, DEFAULT_ENSEMBLE_WEIGHTS)
  );
  const [trainConfig, setTrainConfig] = useState({ learningRate: 0.9, epochs: 60, l2: 0.03 });

  const [query, setQuery] = useState("");
  const [typeFilter, setTypeFilter] = useState("All types");
  const [severityFilter, setSeverityFilter] = useState("All severities");
  const [statusFilter, setStatusFilter] = useState("All statuses");

  const [email, setEmail] = useState({ sender: "", subject: "", rawHeaders: "", body: "" });
  const [emailResult, setEmailResult] = useState(null);
  const [url, setUrl] = useState("");
  const [urlResult, setUrlResult] = useState(null);

  const [reportType, setReportType] = useState("Semester Project Technical Evaluation Report");
  const [reportPeriod, setReportPeriod] = useState("Current Workspace Session");
  const [reportGenerated, setReportGenerated] = useState(true);
  const [selectedCase, setSelectedCase] = useState(null);
  const [toast, setToast] = useState("");

  // Live in-browser Hybrid Ensemble Training Bundle (Logistic Regression + Naive Bayes + Centroids)
  const ensembleBundle = useMemo(
    () => fitEnsembleModels(LABELED_DATASET, policy, trainConfig),
    [policy, trainConfig]
  );

  // Live headline metrics for Hero Banner & sidebar
  const liveBenchmark = useMemo(
    () => evaluateAtThreshold(threshold, policy, ensembleBundle, ensembleWeights),
    [threshold, policy, ensembleBundle, ensembleWeights]
  );

  useEffect(() => {
    try { localStorage.setItem(STORAGE_CASES_KEY, JSON.stringify(cases)); } catch {}
  }, [cases]);

  useEffect(() => {
    try { localStorage.setItem(STORAGE_POLICY_KEY, JSON.stringify(policy)); } catch {}
  }, [policy]);

  useEffect(() => {
    try { localStorage.setItem(STORAGE_THRESHOLD_KEY, JSON.stringify(threshold)); } catch {}
  }, [threshold]);

  useEffect(() => {
    try { localStorage.setItem(STORAGE_THEME_KEY, JSON.stringify(theme)); } catch {}
  }, [theme]);

  useEffect(() => {
    try { localStorage.setItem(STORAGE_WEIGHTS_KEY, JSON.stringify(ensembleWeights)); } catch {}
  }, [ensembleWeights]);

  // Global Ctrl+K / Cmd+K shortcut for Command Palette
  useEffect(() => {
    const onKeyDown = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setShowCmd((v) => !v);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const notify = (msg) => {
    setToast(msg);
    window.clearTimeout(window.__pgToastTimer);
    window.__pgToastTimer = window.setTimeout(() => setToast(""), 3200);
  };

  const cycleTheme = () => {
    setTheme((prev) => {
      const next = THEMES[(THEMES.indexOf(prev) + 1) % THEMES.length];
      notify(`Backdrop theme switched to ${THEME_LABELS[next]}.`);
      return next;
    });
  };

  const filteredCases = useMemo(() => {
    return cases.filter((c) => {
      const q = query.toLowerCase();
      const matchQuery = !q || [c.id, c.subject, c.indicator, c.analyst, c.mitre || "", c.threatCategory || ""]
        .some((v) => v.toLowerCase().includes(q));
      const matchType = typeFilter === "All types" || c.type === typeFilter;
      const matchSev = severityFilter === "All severities" || c.severity === severityFilter;
      const matchStatus = statusFilter === "All statuses" || c.status === statusFilter;
      return matchQuery && matchType && matchSev && matchStatus;
    });
  }, [cases, query, typeFilter, severityFilter, statusFilter]);

  const addCase = (record) => {
    const nextNum = 1043 + Math.max(0, cases.length - INITIAL_CASES.length);
    const now = new Date();
    const dateStr = now.toISOString().slice(0, 10);
    const timeStr = `${dateStr} ${now.toTimeString().slice(0, 5)}`;
    const item = {
      ...record,
      id: `INV-${nextNum}`,
      date: dateStr,
      analyst: "Analyst (Demo)",
      notes: [],
      auditLog: [{ time: timeStr, event: `Auto-logged from Ensemble ${record.type} Engine (Score ${record.score}/100)` }]
    };
    setCases((prev) => [item, ...prev]);
    return item;
  };

  const runEmailAnalysis = (payload) => {
    const result = analyzeEmail(payload, policy);
    const ensemble = scoreWithEnsemble("Email", payload, result, ensembleBundle, ensembleWeights);
    const enriched = {
      ...result,
      heuristicScore: result.score,
      score: ensemble.ensembleScore,
      classification: ensemble.ensembleScore >= 70 ? "Phishing" : ensemble.ensembleScore >= 42 ? "Suspicious" : "Likely Safe",
      severity: ensemble.ensembleScore >= 85 ? "Critical" : ensemble.ensembleScore >= 70 ? "High" : ensemble.ensembleScore >= 42 ? "Medium" : "Low",
      ensemble
    };
    setEmailResult(enriched);
    addCase({
      type: "Email",
      subject: enriched.subject,
      indicator: enriched.sender,
      severity: enriched.severity,
      status: enriched.score >= 70 ? "Open" : enriched.score >= 42 ? "Reviewing" : "Closed",
      score: enriched.score,
      confidence: enriched.confidence,
      threatCategory: enriched.threatCategory,
      mitre: `${enriched.mitre.id} · ${enriched.mitre.name}`,
      summary: `${enriched.classification} · ${ensemble.consensus} — ${enriched.indicators[0]}`,
      indicators: enriched.indicators
    });
    notify(`Ensemble scored email ${enriched.score}/100 (${ensemble.consensus}).`);
  };

  const handleEmailSubmit = (e) => {
    e.preventDefault();
    if (!email.sender.trim() || !email.body.trim()) {
      notify("Enter a sender address and email body.");
      return;
    }
    runEmailAnalysis(email);
  };

  const handleLoadEmailPreset = (preset) => {
    const next = {
      sender: preset.sender,
      subject: preset.subject,
      rawHeaders: preset.rawHeaders,
      body: preset.body
    };
    setEmail(next);
    runEmailAnalysis(next);
  };

  const runUrlAnalysis = (targetUrl, saveToHistory = true) => {
    const trimmed = (targetUrl || "").trim();
    if (!trimmed) {
      notify("Enter a URL or domain to inspect.");
      return;
    }
    setUrl(trimmed);
    const result = analyzeUrl(trimmed, policy);
    const ensemble = scoreWithEnsemble("URL", trimmed, result, ensembleBundle, ensembleWeights);
    const enriched = {
      ...result,
      heuristicScore: result.score,
      score: ensemble.ensembleScore,
      classification: ensemble.ensembleScore >= 70 ? "Malicious / Phishing" : ensemble.ensembleScore >= 42 ? "Suspicious" : "Likely Safe",
      severity: ensemble.ensembleScore >= 85 ? "Critical" : ensemble.ensembleScore >= 70 ? "High" : ensemble.ensembleScore >= 42 ? "Medium" : "Low",
      ensemble
    };
    setUrlResult(enriched);
    if (saveToHistory) {
      const triggered = enriched.features.filter((f) => f.points > 0).map((f) => `${f.name}: ${f.evidence}`);
      addCase({
        type: "URL",
        subject: `URL Inspection (${enriched.classification})`,
        indicator: enriched.raw,
        severity: enriched.severity,
        status: enriched.score >= 70 ? "Open" : enriched.score >= 42 ? "Reviewing" : "Closed",
        score: enriched.score,
        confidence: enriched.confidence,
        threatCategory: enriched.score >= 70 ? "Malicious URL" : enriched.score >= 42 ? "Suspicious Redirect" : "Benign URL",
        mitre: enriched.score >= 42 ? "T1566.002 · Spearphishing Link" : "None",
        summary: `${ensemble.consensus} · Entropy ${enriched.entropy.host} b/c · ${enriched.parts.registrable}`,
        indicators: triggered.length ? triggered : ["No lexical or structural threats triggered"]
      });
      notify(`Ensemble scored URL ${enriched.score}/100 (${ensemble.consensus}).`);
    }
  };

  const handleUrlSubmit = (e) => {
    e.preventDefault();
    runUrlAnalysis(url, true);
  };

  const handleSimulateWave = () => {
    const emailSample = EMAIL_PRESETS[Math.floor(Math.random() * 3)];
    const urlSample = URL_PRESETS[Math.floor(Math.random() * 3)];
    const eRes = analyzeEmail(emailSample, policy);
    const eEns = scoreWithEnsemble("Email", emailSample, eRes, ensembleBundle, ensembleWeights);
    const uRes = analyzeUrl(urlSample.url, policy);
    const uEns = scoreWithEnsemble("URL", urlSample.url, uRes, ensembleBundle, ensembleWeights);
    const now = new Date();
    const dateStr = now.toISOString().slice(0, 10);
    const timeStr = `${dateStr} ${now.toTimeString().slice(0, 5)}`;
    const base = 1043 + Math.max(0, cases.length - INITIAL_CASES.length);
    setCases((prev) => [
      {
        id: `INV-${base + 1}`,
        type: "URL",
        subject: `Simulated Threat: ${urlSample.label}`,
        indicator: uRes.raw,
        severity: uEns.ensembleScore >= 85 ? "Critical" : "High",
        status: "Open",
        score: uEns.ensembleScore,
        confidence: uRes.confidence,
        threatCategory: "Simulated URL Probe",
        mitre: "T1566.002 · Spearphishing Link",
        analyst: "Auto-Triage Bot",
        date: dateStr,
        summary: `Wave simulation · ${uEns.consensus} · Entropy ${uRes.entropy.host} b/c`,
        indicators: uRes.features.filter((f) => f.points > 0).map((f) => `${f.name}: ${f.evidence}`),
        notes: [],
        auditLog: [{ time: timeStr, event: `Auto-ingested during live Attack Wave simulation` }]
      },
      {
        id: `INV-${base}`,
        type: "Email",
        subject: `Simulated Threat: ${emailSample.label}`,
        indicator: eRes.sender,
        severity: eEns.ensembleScore >= 85 ? "Critical" : "High",
        status: "Open",
        score: eEns.ensembleScore,
        confidence: eRes.confidence,
        threatCategory: eRes.threatCategory,
        mitre: `${eRes.mitre.id} · ${eRes.mitre.name}`,
        analyst: "Auto-Triage Bot",
        date: dateStr,
        summary: `Wave simulation · ${eEns.consensus} · ${eRes.indicators[0]}`,
        indicators: eRes.indicators,
        notes: [],
        auditLog: [{ time: timeStr, event: `Auto-ingested during live Attack Wave simulation` }]
      },
      ...prev
    ]);
    notify("Simulated 2 live threats through the 3-Model Ensemble pipeline.");
  };

  const togglePolicyDomain = (listName, domain) => {
    if (!domain) return;
    const clean = domain.toLowerCase();
    setPolicy((prev) => {
      const other = listName === "allowlist" ? "blocklist" : "allowlist";
      const exists = prev[listName].includes(clean);
      const nextList = exists ? prev[listName].filter((d) => d !== clean) : [...prev[listName], clean];
      const nextOther = prev[other].filter((d) => d !== clean);
      return { ...prev, [listName]: nextList, [other]: nextOther };
    });
    notify(`Updated ${listName} policy for ${clean}.`);
  };

  const addPolicyRule = (listName, domain) => {
    const clean = domain.toLowerCase().trim();
    if (!clean) return;
    setPolicy((prev) => {
      const other = listName === "allowlist" ? "blocklist" : "allowlist";
      if (prev[listName].includes(clean)) return prev;
      return {
        ...prev,
        [listName]: [...prev[listName], clean],
        [other]: prev[other].filter((d) => d !== clean)
      };
    });
    notify(`Added ${clean} to ${listName}.`);
  };

  const removePolicyRule = (listName, domain) => {
    setPolicy((prev) => ({
      ...prev,
      [listName]: prev[listName].filter((d) => d !== domain)
    }));
  };

  const updateCaseStatus = (caseId, newStatus) => {
    const now = new Date();
    const timeStr = `${now.toISOString().slice(0, 10)} ${now.toTimeString().slice(0, 5)}`;
    setCases((prev) =>
      prev.map((c) => {
        if (c.id !== caseId) return c;
        const updated = {
          ...c,
          status: newStatus,
          auditLog: [...(c.auditLog || []), { time: timeStr, event: `Disposition changed from ${c.status} to ${newStatus}` }]
        };
        if (selectedCase?.id === caseId) setSelectedCase(updated);
        return updated;
      })
    );
    notify(`Case ${caseId} status updated to ${newStatus}.`);
  };

  const addCaseNote = (caseId, text) => {
    const now = new Date();
    const timeStr = `${now.toISOString().slice(0, 10)} ${now.toTimeString().slice(0, 5)}`;
    setCases((prev) =>
      prev.map((c) => {
        if (c.id !== caseId) return c;
        const updated = {
          ...c,
          notes: [...(c.notes || []), { time: timeStr, author: "Analyst (Demo)", text }],
          auditLog: [...(c.auditLog || []), { time: timeStr, event: "Analyst note appended" }]
        };
        if (selectedCase?.id === caseId) setSelectedCase(updated);
        return updated;
      })
    );
    notify("Analyst note recorded.");
  };

  const downloadCsv = () => {
    const rows = [
      ["ID", "Type", "Subject", "Indicator", "Category", "Score", "Severity", "Status", "MITRE", "Analyst", "Date"],
      ...filteredCases.map((c) => [
        c.id, c.type, c.subject, c.indicator, c.threatCategory || "", c.score, c.severity, c.status, c.mitre || "", c.analyst, c.date
      ])
    ];
    const csv = rows.map((r) => r.map((v) => `"${String(v).replaceAll('"', '""')}"`).join(",")).join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "phishguard-investigations.csv";
    a.click();
    URL.revokeObjectURL(a.href);
    notify("CSV export downloaded.");
  };

  const downloadJson = () => {
    const payload = {
      exportedAt: new Date().toISOString(),
      threshold,
      ensembleWeights,
      trainConfig,
      benchmarkSummary: liveBenchmark.modelComparison,
      policy,
      investigations: filteredCases
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "phishguard-ai-soc-export.json";
    a.click();
    URL.revokeObjectURL(a.href);
    notify("JSON evidence & model bundle downloaded.");
  };

  const resetDemoWorkspace = () => {
    setCases(INITIAL_CASES);
    setPolicy(INITIAL_POLICY);
    setThreshold(55);
    setEnsembleWeights(DEFAULT_ENSEMBLE_WEIGHTS);
    setTrainConfig({ learningRate: 0.9, epochs: 60, l2: 0.03 });
    setEmailResult(null);
    setUrlResult(null);
    notify("Workspace reset to clean semester demo state.");
  };

  const handlePresentationDemo = (demoTarget) => {
    setShowDeck(false);
    setPage(demoTarget.page);
    if (demoTarget.presetId) {
      const preset = EMAIL_PRESETS.find((p) => p.id === demoTarget.presetId);
      if (preset) handleLoadEmailPreset(preset);
    } else if (demoTarget.urlPreset) {
      runUrlAnalysis(demoTarget.urlPreset, true);
    }
  };

  const pageTitle = {
    "Overview": "Security Operations Overview",
    "Email Analyzer": "Email & Header Threat Analyzer",
    "URL & Domain Analysis": "URL & Domain Lexical Inspector",
    "Architecture & Model Lab": "ML Ensemble & Architecture Lab",
    "Investigation History": "Investigation Queue & Casefiles",
    "Reports": "Security & Academic Reports"
  }[page];

  const pageSubtitle = {
    "Overview": "Real-time queue telemetry, 3-model ensemble posture, and active threat triage.",
    "Email Analyzer": "Inspect SMTP headers, spoofing, NLP coercion, EML files, and SHAP-style token attributions.",
    "URL & Domain Analysis": "Evaluate URLs via Shannon entropy histograms, Levenshtein brand similarity, and Punycode checks.",
    "Architecture & Model Lab": "Train L2 Logistic Regression live, inspect ROC-AUC curves, 4-fold CV, and tune ensemble weights.",
    "Investigation History": "Search, filter, audit, and update case dispositions with persisted analyst notes.",
    "Reports": "Generate live academic evaluation summaries with model comparisons and print-ready PDFs."
  }[page];

  return (
    <div className={`app-shell theme-${theme} ${projectorMode ? "projector-mode" : ""}`}>
      <AmbientBackground theme={theme} enabled={true} />

      <aside className={`sidebar ${mobileNav ? "open" : ""}`}>
        <div className="brand">
          <div className="brand-mark"><ShieldCheck size={22} /></div>
          <div>
            <b>PHISHGUARD AI</b>
            <small>HYBRID ENSEMBLE SOC</small>
          </div>
          <button className="mobile-close" onClick={() => setMobileNav(false)}><X size={18} /></button>
        </div>

        <div className="nav-label">SECURITY WORKSPACE</div>
        <nav>
          {NAV_ITEMS.map(([name, Icon]) => (
            <button
              key={name}
              className={`nav-item ${page === name ? "active" : ""}`}
              onClick={() => { setPage(name); setMobileNav(false); }}
            >
              <Icon size={18} />
              <span>{name}</span>
              {name === "Investigation History" && <span className="nav-count">{cases.length}</span>}
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <button className="deck-cta" onClick={() => { setShowDeck(true); setMobileNav(false); }}>
            <Presentation size={16} />
            <div>
              <b>Presentation Deck</b>
              <small>6 slides + Viva Q&A + Live Demos</small>
            </div>
          </button>

          <div className="system-status">
            <span className="live-dot" />
            <div>
              <b>Ensemble Engine Live</b>
              <small>F1 {liveBenchmark.f1}% · AUC {liveBenchmark.auc.toFixed(3)}</small>
            </div>
          </div>

          <div className="profile">
            <div className="avatar">PG</div>
            <div>
              <b>Advanced ML Project</b>
              <small>τ = {threshold}/100 · {THEME_LABELS[theme]}</small>
            </div>
            <MoreHorizontal size={18} />
          </div>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <button className="menu-button" onClick={() => setMobileNav(true)}><Menu size={20} /></button>
          <div className="crumb">PhishGuard AI <ChevronRight size={14} /> <b>{page}</b></div>

          <div className="top-actions">
            <button
              className="cmd-trigger"
              onClick={() => setShowCmd(true)}
              title="Open Command Palette (Ctrl+K)"
            >
              <Search size={13} />
              <span>Quick Actions...</span>
              <kbd>Ctrl+K</kbd>
            </button>
            <button
              className="icon-button"
              title={`Switch backdrop theme (${THEME_LABELS[theme]})`}
              onClick={cycleTheme}
            >
              <Palette size={17} />
            </button>
            <button
              className={`btn btn-secondary top-pill-btn ${projectorMode ? "active-policy" : ""}`}
              onClick={() => {
                setProjectorMode((v) => !v);
                notify(!projectorMode ? "Projector Mode enabled (larger text for presentation)." : "Standard display density restored.");
              }}
              title="Toggle larger text for classroom projector"
            >
              <MonitorPlay size={14} />
              <span>{projectorMode ? "Projector: ON" : "Projector"}</span>
            </button>
            <button className="btn btn-primary top-pill-btn" onClick={() => setShowDeck(true)}>
              <Presentation size={14} />
              <span>Slides & Viva</span>
            </button>
            <button className="icon-button" title="Reset demo workspace" onClick={resetDemoWorkspace}>
              <RotateCcw size={17} />
            </button>
            <button className="icon-button" title="Notifications" onClick={() => notify(`${cases.filter((c) => c.status === "Open").length} open investigation(s) in queue.`)}>
              <Bell size={17} /><i />
            </button>
          </div>
        </header>

        <div className="content">
          <div className="page-heading">
            <div>
              <div className="eyebrow">PHISHGUARD AI / {page.toUpperCase()}</div>
              <h1>{pageTitle}</h1>
              <p>{pageSubtitle}</p>
            </div>
            <div className="heading-actions">
              <button className="btn btn-secondary" onClick={() => setPage("Architecture & Model Lab")}>
                <Cpu size={15} /> ML Model Lab
              </button>
              <button className="btn btn-primary" onClick={() => setPage("Email Analyzer")}>
                <Plus size={16} /> New Email Scan
              </button>
            </div>
          </div>

          <div key={page} className="view-stage">
            {page === "Overview" && (
              <OverviewView
                cases={cases}
                liveBenchmark={liveBenchmark}
                setPage={setPage}
                setSelectedCase={setSelectedCase}
                onOpenLab={() => setPage("Architecture & Model Lab")}
                onSimulateWave={handleSimulateWave}
              />
            )}

            {page === "Email Analyzer" && (
              <EmailAnalyzerView
                email={email}
                setEmail={setEmail}
                result={emailResult}
                onSubmit={handleEmailSubmit}
                onClear={() => { setEmail({ sender: "", subject: "", rawHeaders: "", body: "" }); setEmailResult(null); }}
                onLoadPreset={handleLoadEmailPreset}
                onNotify={notify}
                onInspectUrl={(target) => {
                  setPage("URL & Domain Analysis");
                  runUrlAnalysis(target, false);
                }}
              />
            )}

            {page === "URL & Domain Analysis" && (
              <UrlAnalyzerView
                url={url}
                setUrl={setUrl}
                result={urlResult}
                onSubmit={handleUrlSubmit}
                onQuickAnalyze={(u, save = true) => runUrlAnalysis(u, save)}
                policy={policy}
                onTogglePolicy={togglePolicyDomain}
                onNotify={notify}
              />
            )}

            {page === "Architecture & Model Lab" && (
              <DetectionLabView
                threshold={threshold}
                setThreshold={setThreshold}
                policy={policy}
                ensembleBundle={ensembleBundle}
                ensembleWeights={ensembleWeights}
                setEnsembleWeights={setEnsembleWeights}
                trainConfig={trainConfig}
                setTrainConfig={setTrainConfig}
                onAddPolicyRule={addPolicyRule}
                onRemovePolicyRule={removePolicyRule}
                onNotify={notify}
              />
            )}

            {page === "Investigation History" && (
              <HistoryView
                cases={filteredCases}
                query={query}
                setQuery={setQuery}
                typeFilter={typeFilter}
                setTypeFilter={setTypeFilter}
                severity={severityFilter}
                setSeverity={setSeverityFilter}
                status={statusFilter}
                setStatus={setStatusFilter}
                onSelect={setSelectedCase}
                onExportCsv={downloadCsv}
                onExportJson={downloadJson}
              />
            )}

            {page === "Reports" && (
              <ReportsView
                cases={cases}
                policy={policy}
                threshold={threshold}
                ensembleBundle={ensembleBundle}
                ensembleWeights={ensembleWeights}
                reportType={reportType}
                setReportType={setReportType}
                period={reportPeriod}
                setPeriod={setReportPeriod}
                generated={reportGenerated}
                onGenerate={() => { setReportGenerated(true); notify("Report preview compiled from live workspace data."); }}
                onExportCsv={downloadCsv}
                onExportJson={downloadJson}
              />
            )}
          </div>
        </div>

        <footer className="footer">
          <span>© 2026 PhishGuard AI · Hybrid Ensemble Phishing Detection Platform (Heuristic + Logistic Regression + Naive Bayes)</span>
          <span><LockKeyhole size={12} /> Local static sandbox · Zero outbound URL fetching</span>
        </footer>
      </main>

      {mobileNav && <div className="scrim" onClick={() => setMobileNav(false)} />}

      {selectedCase && (
        <CaseModal
          item={selectedCase}
          onClose={() => setSelectedCase(null)}
          onUpdateStatus={(newStatus) => updateCaseStatus(selectedCase.id, newStatus)}
          onAddNote={addCaseNote}
        />
      )}

      {showDeck && (
        <PresentationModal
          onClose={() => setShowDeck(false)}
          onRunDemo={handlePresentationDemo}
        />
      )}

      <CommandPalette
        open={showCmd}
        onClose={() => setShowCmd(false)}
        onNavigate={(p) => setPage(p)}
        onRunEmailPreset={(p) => { setPage("Email Analyzer"); handleLoadEmailPreset(p); }}
        onRunUrlPreset={(u) => { setPage("URL & Domain Analysis"); runUrlAnalysis(u, true); }}
        onOpenDeck={() => setShowDeck(true)}
        onToggleProjector={() => setProjectorMode((v) => !v)}
        onCycleTheme={cycleTheme}
        theme={THEME_LABELS[theme]}
      />

      {toast && (
        <div className="toast">
          <CheckCircle2 size={17} />
          {toast}
        </div>
      )}
    </div>
  );
}
