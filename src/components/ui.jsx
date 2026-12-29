import React from "react";
import { ArrowUpRight, Search, Sparkles } from "lucide-react";

export function Pill({ children, tone = "neutral" }) {
  return <span className={`pill ${tone}`}>{children}</span>;
}

export function Card({ children, className = "" }) {
  return <section className={`card ${className}`}>{children}</section>;
}

export function Metric({ label, value, change, icon: Icon, tone }) {
  return (
    <Card className="metric">
      <div className="metric-top">
        <div className={`metric-icon ${tone}`}>
          <Icon size={19} />
        </div>
        <span className="metric-glow-dot" />
      </div>
      <div className="metric-label">{label}</div>
      <div className="metric-value">{value}</div>
      <div className="metric-foot">
        <ArrowUpRight size={13} />
        {change}
      </div>
    </Card>
  );
}

export function EmptyState({ icon: Icon = Search, title, text }) {
  return (
    <div className="empty">
      <div className="empty-icon-wrap">
        <Icon size={26} />
      </div>
      <b>{title}</b>
      <span>{text}</span>
    </div>
  );
}

export function ScoreGauge({ score, confidence, label = "RISK SCORE", sublabel }) {
  const color = score >= 70 ? "#f43f5e" : score >= 42 ? "#f59e0b" : "#10b981";
  const cls = score >= 70 ? "red" : score >= 42 ? "amber" : "green";
  return (
    <div className="score-row">
      <div>
        <span className="muted-label">{label}</span>
        <div className={`score-number ${cls}`}>
          {score}
          <small>/100</small>
        </div>
        {confidence != null && (
          <div className="confidence-tag">
            Engine confidence: <b>{confidence}%</b>
            {sublabel ? ` · ${sublabel}` : ""}
          </div>
        )}
      </div>
      <div
        className={`score-ring ring-${cls}`}
        style={{
          "--score": `${score * 3.6}deg`,
          "--ring-color": color
        }}
      >
        <b>{score}</b>
      </div>
    </div>
  );
}

export function EnsembleStrip({ ensemble }) {
  if (!ensemble) return null;
  const items = [
    { key: "heuristic", ...ensemble.models.heuristic, accent: "#38bdf8" },
    { key: "logistic", ...ensemble.models.logistic, accent: "#a78bfa" },
    { key: "naiveBayes", ...ensemble.models.naiveBayes, accent: "#34d399" }
  ];
  return (
    <div className="ensemble-strip">
      <div className="ensemble-strip-head">
        <span><Sparkles size={13} /> 3-Model Ensemble Consensus</span>
        <Pill tone={ensemble.phishVotes >= 2 ? "danger" : "success"}>{ensemble.consensus}</Pill>
      </div>
      <div className="ensemble-bars">
        {items.map((m) => (
          <div key={m.key} className="ensemble-mini">
            <div className="ensemble-mini-top">
              <b>{m.name}</b>
              <span className="mono-text">{m.score}/100 <small>({Math.round(m.weight * 100)}%)</small></span>
            </div>
            <div className="ensemble-mini-track">
              <span
                style={{
                  width: `${m.score}%`,
                  background: m.score >= 70 ? "#f43f5e" : m.score >= 42 ? "#f59e0b" : m.accent
                }}
              />
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function toneFromScore(score) {
  if (score >= 70) return "danger";
  if (score >= 42) return "warning";
  return "success";
}
