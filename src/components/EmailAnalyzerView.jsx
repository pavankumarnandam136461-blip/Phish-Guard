import React, { useState } from "react";
import {
  CheckCircle2, ChevronDown, ChevronUp, FileCode2, Link2, LockKeyhole,
  Mail, Radar, ShieldAlert, ShieldCheck, Sparkles, UploadCloud, Zap
} from "lucide-react";
import {
  Legend, PolarAngleAxis, PolarGrid, Radar as ReRadar, RadarChart,
  ResponsiveContainer, Tooltip
} from "recharts";
import { EMAIL_PRESETS } from "../data/samples";
import { Card, EmptyState, EnsembleStrip, Pill, ScoreGauge, toneFromScore } from "./ui";

function HighlightedBody({ text, terms }) {
  if (!terms || terms.length === 0) return <pre className="highlighted-body">{text}</pre>;
  const cleaned = terms
    .filter((t) => t.length >= 3)
    .sort((a, b) => b.length - a.length);
  if (!cleaned.length) return <pre className="highlighted-body">{text}</pre>;

  const lowerSet = new Set(cleaned.map((t) => t.toLowerCase()));
  const escaped = cleaned.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const splitRegex = new RegExp(`(${escaped.join("|")})`, "gi");
  const parts = text.split(splitRegex);
  return (
    <pre className="highlighted-body">
      {parts.map((part, idx) =>
        lowerSet.has(part.toLowerCase()) ? <mark key={idx}>{part}</mark> : <React.Fragment key={idx}>{part}</React.Fragment>
      )}
    </pre>
  );
}

function parseEmlText(raw) {
  const splitIdx = raw.search(/\r?\n\r?\n/);
  const headers = splitIdx >= 0 ? raw.slice(0, splitIdx) : "";
  const body = splitIdx >= 0 ? raw.slice(splitIdx).trim() : raw.trim();
  const fromMatch = headers.match(/^From:\s*(.+)$/im);
  const subjMatch = headers.match(/^Subject:\s*(.+)$/im);
  return {
    sender: fromMatch ? fromMatch[1].trim() : "",
    subject: subjMatch ? subjMatch[1].trim() : "",
    rawHeaders: headers,
    body
  };
}

export default function EmailAnalyzerView({
  email,
  setEmail,
  result,
  onSubmit,
  onClear,
  onLoadPreset,
  onInspectUrl,
  onNotify
}) {
  const [showHeaders, setShowHeaders] = useState(Boolean(email.rawHeaders));
  const [dragging, setDragging] = useState(false);

  const applyPreset = (preset) => {
    setShowHeaders(true);
    onLoadPreset(preset);
  };

  const handleFile = (file) => {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const parsed = parseEmlText(String(reader.result || ""));
      setEmail({
        sender: parsed.sender || email.sender,
        subject: parsed.subject || email.subject,
        rawHeaders: parsed.rawHeaders,
        body: parsed.body
      });
      setShowHeaders(true);
      onNotify?.(`Loaded ${file.name} into analyzer. Click Run Ensemble Analysis to score.`);
    };
    reader.readAsText(file);
  };

  const maxLogOdds = result?.ensemble?.models?.naiveBayes?.topDrivers?.length
    ? Math.max(...result.ensemble.models.naiveBayes.topDrivers.map((d) => Math.abs(d.logOdds)), 0.5)
    : 1;

  return (
    <div className="work-grid">
      <div className="stack">
        <Card className="form-card">
          <div className="card-head">
            <div>
              <h3><Mail size={17} /> Email Threat Analyzer</h3>
              <p>Hybrid 3-model inspection: SMTP headers, spoofing, NLP coercion & embedded links.</p>
            </div>
            <Pill tone="purple">Ensemble AI</Pill>
          </div>

          <div className="preset-bar">
            <span className="preset-label"><Sparkles size={13} /> Live Demo Presets:</span>
            <div className="preset-chips">
              {EMAIL_PRESETS.map((p) => (
                <button
                  type="button"
                  key={p.id}
                  className="preset-chip"
                  onClick={() => applyPreset(p)}
                >
                  <span>{p.label}</span>
                  <Pill tone={p.badge === "Safe" ? "success" : p.badge === "High" ? "warning" : "danger"}>{p.badge}</Pill>
                </button>
              ))}
            </div>
          </div>

          <div
            className={`dropzone ${dragging ? "dragover" : ""}`}
            onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
            onDragLeave={() => setDragging(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragging(false);
              handleFile(e.dataTransfer.files?.[0]);
            }}
          >
            <div className="dropzone-left">
              <UploadCloud size={16} />
              <span>Drag & drop a raw <b>.eml</b> / <b>.txt</b> file to auto-parse headers & body</span>
            </div>
            <label>
              Browse file
              <input type="file" accept=".eml,.txt" onChange={(e) => handleFile(e.target.files?.[0])} />
            </label>
          </div>

          <form onSubmit={onSubmit} className="form">
            <label>
              Sender address / Display name
              <input
                type="text"
                placeholder='e.g. "PayPal Security <alerts@paypa1-verify.xyz>"'
                value={email.sender}
                onChange={(e) => setEmail({ ...email, sender: e.target.value })}
                required
              />
            </label>
            <label>
              Email subject <span className="optional">Recommended</span>
              <input
                placeholder="Enter email subject line"
                value={email.subject}
                onChange={(e) => setEmail({ ...email, subject: e.target.value })}
              />
            </label>

            <div>
              <button
                type="button"
                className="text-button header-toggle"
                onClick={() => setShowHeaders((v) => !v)}
              >
                <FileCode2 size={14} />
                {showHeaders ? "Hide raw SMTP headers (SPF / DKIM / DMARC)" : "Add raw SMTP headers (SPF / DKIM / DMARC)"}
                {showHeaders ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
              </button>
              {showHeaders && (
                <label style={{ marginTop: 8 }}>
                  Raw Email Headers <span className="optional">Optional</span>
                  <textarea
                    rows="4"
                    className="mono-input"
                    placeholder={"From: ...\nReply-To: ...\nAuthentication-Results: spf=fail; dkim=fail; dmarc=fail"}
                    value={email.rawHeaders || ""}
                    onChange={(e) => setEmail({ ...email, rawHeaders: e.target.value })}
                  />
                </label>
              )}
            </div>

            <label>
              Email body content
              <textarea
                rows="8"
                placeholder="Paste email text or HTML body (do not paste real passwords or sensitive data)."
                value={email.body}
                onChange={(e) => setEmail({ ...email, body: e.target.value })}
                required
              />
            </label>

            <div className="form-note">
              <LockKeyhole size={14} /> Runs locally in sandboxed static mode — no external mail relay or remote link fetch.
            </div>
            <div className="form-actions">
              <button type="button" className="btn btn-secondary" onClick={onClear}>Clear</button>
              <button className="btn btn-primary" type="submit"><Zap size={16} /> Run Ensemble Analysis</button>
            </div>
          </form>
        </Card>

        {result && (
          <Card>
            <div className="card-head">
              <div>
                <h3>Highlighted Trigger Evidence</h3>
                <p>Matched psychological lures and risky attachments highlighted in message text</p>
              </div>
              <Pill tone="blue">{result.highlightedTerms.length} token(s)</Pill>
            </div>
            <HighlightedBody text={result.body} terms={result.highlightedTerms} />
          </Card>
        )}

        {result?.ensemble?.models?.naiveBayes?.topDrivers?.length > 0 && (
          <Card>
            <div className="card-head">
              <div>
                <h3>SHAP-Style NLP Token Attribution</h3>
                <p>Naive Bayes log-odds push: green pulls Safe, red pushes Phishing</p>
              </div>
              <Pill tone="purple">Log-Odds</Pill>
            </div>
            <div className="shap-list">
              {result.ensemble.models.naiveBayes.topDrivers.map((d, i) => {
                const pct = Math.min(100, (Math.abs(d.logOdds) / maxLogOdds) * 100);
                return (
                  <div key={i} className="shap-row">
                    <span className="shap-token mono-text" title={d.token}>{d.token}</span>
                    <div className="shap-track">
                      <div className="shap-half-left">
                        {d.direction === "safe" && <span className="shap-bar-safe" style={{ width: `${pct}%` }} />}
                      </div>
                      <div className="shap-half-right">
                        {d.direction === "phishing" && <span className="shap-bar-phish" style={{ width: `${pct}%` }} />}
                      </div>
                    </div>
                    <span className={`shap-val ${d.direction === "phishing" ? "phish" : "safe"}`}>
                      {d.logOdds >= 0 ? `+${d.logOdds}` : d.logOdds}
                    </span>
                  </div>
                );
              })}
            </div>
          </Card>
        )}
      </div>

      <div className="stack">
        <Card>
          <div className="card-head">
            <div>
              <h3>Explainable Ensemble Verdict</h3>
              <p>Weighted consensus across Expert, Logistic Regression & Naive Bayes</p>
            </div>
            {result && <Pill tone={toneFromScore(result.score)}>{result.classification}</Pill>}
          </div>

          {result ? (
            <div className="result-content">
              <ScoreGauge
                score={result.score}
                confidence={result.confidence}
                label="ENSEMBLE RISK SCORE"
                sublabel={result.ensemble?.consensus}
              />
              <div className="progress">
                <span
                  style={{
                    width: `${result.score}%`,
                    background: result.score >= 70 ? "#f43f5e" : result.score >= 42 ? "#f59e0b" : "#10b981"
                  }}
                />
              </div>

              <EnsembleStrip ensemble={result.ensemble} />

              <div className="tag-strip">
                <Pill tone="blue">{result.threatCategory}</Pill>
                <Pill tone="neutral">MITRE {result.mitre.id}</Pill>
                {result.headerInfo && (
                  <Pill tone={result.headerInfo.dmarc === "fail" || result.headerInfo.spf === "fail" ? "danger" : "success"}>
                    SPF:{result.headerInfo.spf} · DMARC:{result.headerInfo.dmarc}
                  </Pill>
                )}
              </div>

              <h4>Feature Contribution Breakdown (XAI)</h4>
              <div className="xai-list">
                {result.features.map((f) => (
                  <div key={f.id} className={`xai-item ${f.points > 0 ? "triggered" : ""}`}>
                    <div className="xai-top">
                      <b>{f.name}</b>
                      <span className={f.points > 0 ? "pts-hit" : "pts-zero"}>+{f.points} pts</span>
                    </div>
                    <div className="xai-bar">
                      <span style={{ width: `${Math.min(100, (f.points / Math.max(1, f.weight || 30)) * 100)}%` }} />
                    </div>
                    <small>{f.evidence}</small>
                  </div>
                ))}
              </div>

              <div className="result-meta">
                <span>Sender</span><b>{result.sender}</b>
                <span>Subject</span><b>{result.subject}</b>
                <span>MITRE</span><b>{result.mitre.id} — {result.mitre.name}</b>
              </div>
            </div>
          ) : (
            <EmptyState
              icon={ShieldCheck}
              title="Ready for multi-model analysis"
              text="Select a Demo Preset, drop a .eml file, or paste an email + headers to inspect Ensemble AI scoring."
            />
          )}
        </Card>

        {result?.ensemble?.radarData && (
          <Card>
            <div className="card-head">
              <div>
                <h3><Radar size={16} /> 10D Feature Radar Profile</h3>
                <p>This sample vs. dataset Phishing & Benign centroids</p>
              </div>
            </div>
            <div className="chart">
              <ResponsiveContainer width="100%" height="100%">
                <RadarChart data={result.ensemble.radarData}>
                  <PolarGrid stroke="rgba(148, 184, 232, 0.18)" />
                  <PolarAngleAxis dataKey="feature" stroke="#a6bad4" fontSize={10} />
                  <Tooltip contentStyle={{ background: "rgba(10, 17, 32, 0.94)", border: "1px solid rgba(125,178,255,0.3)", borderRadius: 10 }} />
                  <Legend />
                  <ReRadar name="This Email" dataKey="sample" stroke="#38bdf8" fill="#38bdf8" fillOpacity={0.28} strokeWidth={2} />
                  <ReRadar name="Phishing Avg" dataKey="phishingAvg" stroke="#f43f5e" fill="#f43f5e" fillOpacity={0.12} strokeWidth={1.6} />
                  <ReRadar name="Benign Avg" dataKey="benignAvg" stroke="#10b981" fill="#10b981" fillOpacity={0.10} strokeWidth={1.4} />
                </RadarChart>
              </ResponsiveContainer>
            </div>
          </Card>
        )}

        {result && result.extractedUrls.length > 0 && (
          <Card>
            <div className="card-head">
              <div>
                <h3><Link2 size={16} /> Extracted URLs ({result.extractedUrls.length})</h3>
                <p>Automatically passed through the URL Lexical Engine</p>
              </div>
            </div>
            <div className="extracted-list">
              {result.extractedUrls.map((u, i) => (
                <div key={i} className="extracted-row">
                  <div>
                    <b className="mono-text">{u.host}</b>
                    <small>{u.raw}</small>
                  </div>
                  <div className="extracted-actions">
                    <Pill tone={toneFromScore(u.score)}>{u.score}/100</Pill>
                    <button type="button" className="text-button" onClick={() => onInspectUrl(u.raw)}>
                      Inspect URL
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </Card>
        )}

        {result && (
          <Card>
            <div className="card-head">
              <div>
                <h3><ShieldAlert size={16} /> SOC Remediation Playbook</h3>
                <p>Recommended analyst containment steps</p>
              </div>
            </div>
            <ul className="playbook-list">
              {result.playbook.map((step, i) => (
                <li key={i}><CheckCircle2 size={14} /><span>{step}</span></li>
              ))}
            </ul>
          </Card>
        )}
      </div>
    </div>
  );
}
