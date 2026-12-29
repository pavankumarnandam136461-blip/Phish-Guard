import React, { useMemo } from "react";
import {
  Activity, CheckCircle2, Download, FileChartColumn, FileJson, FileText,
  Mail, Shield, ShieldAlert
} from "lucide-react";
import {
  Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis
} from "recharts";
import { evaluateAtThreshold, evaluateCrossValidation } from "../engines/benchmarkEngine";
import { TREND_7D } from "../data/samples";
import { Card, EmptyState, Metric, Pill } from "./ui";

export default function ReportsView({
  cases,
  policy,
  threshold,
  ensembleBundle,
  ensembleWeights,
  reportType,
  setReportType,
  period,
  setPeriod,
  generated,
  onGenerate,
  onExportCsv,
  onExportJson
}) {
  const reportStats = useMemo(() => {
    const total = cases.length;
    const highRisk = cases.filter((c) => c.score >= 70).length;
    const resolved = cases.filter((c) => c.status === "Closed" || c.status === "Contained").length;
    const avgScore = total ? Math.round(cases.reduce((s, c) => s + c.score, 0) / total) : 0;
    const phishingRate = total ? ((highRisk / total) * 100).toFixed(1) : "0.0";
    const benchmark = evaluateAtThreshold(threshold, policy, ensembleBundle, ensembleWeights);
    const cv = evaluateCrossValidation(threshold, policy, ensembleWeights, 4);

    const bySeverity = ["Critical", "High", "Medium", "Low"].map((sev) => ({
      name: sev,
      count: cases.filter((c) => c.severity === sev).length
    }));

    return { total, highRisk, resolved, avgScore, phishingRate, benchmark, cv, bySeverity };
  }, [cases, policy, threshold, ensembleBundle, ensembleWeights]);

  return (
    <div className="reports-page">
      <Card>
        <div className="card-head">
          <div>
            <h3><FileChartColumn size={18} /> Security & Academic Report Builder</h3>
            <p>Compiles live workspace investigations, ensemble comparisons & 4-fold CV into a printable report.</p>
          </div>
          <Pill tone="blue">Live Aggregates</Pill>
        </div>
        <div className="report-controls">
          <label>
            Report template
            <select value={reportType} onChange={(e) => setReportType(e.target.value)}>
              {[
                "Semester Project Technical Evaluation Report",
                "Hybrid Ensemble ML Model Evaluation Summary",
                "Overall Security Operations Summary",
                "Email & BEC Phishing Analysis"
              ].map((x) => <option key={x}>{x}</option>)}
            </select>
          </label>
          <label>
            Scope / Window
            <select value={period} onChange={(e) => setPeriod(e.target.value)}>
              {["Current Workspace Session", "Last 7 days", "Last 30 days", "Semester Evaluation Run"].map((x) => <option key={x}>{x}</option>)}
            </select>
          </label>
          <button className="btn btn-primary" onClick={onGenerate}><FileText size={16} /> Generate Report Preview</button>
        </div>
      </Card>

      <div className="metrics-grid report-metrics">
        <Metric label="Recorded cases" value={reportStats.total} change="Active workspace queue" icon={Mail} tone="blue" />
        <Metric label="High-risk rate" value={`${reportStats.phishingRate}%`} change={`${reportStats.highRisk} flagged cases`} icon={ShieldAlert} tone="red" />
        <Metric label="Contained / closed" value={reportStats.resolved} change="Tracked resolutions" icon={CheckCircle2} tone="green" />
        <Metric label="Ensemble F1 / AUC" value={`${reportStats.benchmark.f1}%`} change={`AUC ${reportStats.benchmark.auc.toFixed(3)} at τ=${threshold}`} icon={Activity} tone="purple" />
      </div>

      <div className="charts-grid">
        <Card>
          <div className="card-head">
            <div>
              <h3>Detection trend (Baseline Telemetry)</h3>
              <p>Daily scanned vs. flagged distribution</p>
            </div>
          </div>
          <div className="chart">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={TREND_7D}>
                <CartesianGrid stroke="rgba(148,184,232,0.12)" strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="day" stroke="#8aa0bd" tickLine={false} axisLine={false} />
                <YAxis stroke="#8aa0bd" tickLine={false} axisLine={false} />
                <Tooltip contentStyle={{ background: "rgba(10,17,32,0.94)", border: "1px solid rgba(125,178,255,0.3)", borderRadius: 10 }} />
                <Legend />
                <Bar dataKey="scanned" name="Scanned" fill="#38bdf8" radius={[4, 4, 0, 0]} />
                <Bar dataKey="phishing" name="Phishing" fill="#f43f5e" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card>
          <div className="card-head">
            <div>
              <h3>Live Severity Breakdown</h3>
              <p>Computed from current Investigation History</p>
            </div>
          </div>
          <div className="legend-list report-legend">
            {reportStats.bySeverity.map((s) => (
              <div key={s.name}>
                <span>{s.name} severity</span>
                <b>{s.count} case(s)</b>
              </div>
            ))}
          </div>
          <div className="report-callout">
            <Shield size={18} />
            <span>
              4-Fold Out-of-Sample CV (40 samples): Ensemble F1 <b>{reportStats.cv.ensemble.f1}%</b> (AUC <b>{reportStats.cv.ensemble.auc.toFixed(3)}</b>), computed live without external servers.
            </span>
          </div>
        </Card>
      </div>

      <Card className="report-preview">
        <div className="card-head">
          <div>
            <h3>Printable Report Preview</h3>
            <p>{generated ? `${reportType} · ${period}` : "Generate a preview to export CSV/JSON or print as PDF."}</p>
          </div>
          {generated && <Pill tone="success">Ready for Print / PDF</Pill>}
        </div>

        {generated ? (
          <>
            <div className="preview-paper">
              <div className="preview-brand"><Shield /> PHISHGUARD AI <span>HYBRID ENSEMBLE TECHNICAL REPORT</span></div>
              <h2>{reportType}</h2>
              <p>Scope: {period} · Generated on {new Date().toISOString().slice(0, 10)}</p>

              <div className="preview-stats">
                <div><b>{reportStats.total}</b><small>Investigations Logged</small></div>
                <div><b>{reportStats.highRisk}</b><small>High / Critical Flags</small></div>
                <div><b>{reportStats.benchmark.f1}%</b><small>Ensemble F1-Score</small></div>
                <div><b>{reportStats.benchmark.auc.toFixed(3)}</b><small>ROC-AUC Score</small></div>
              </div>

              <div className="preview-section">
                <h4>Model Architecture Comparison (Threshold τ = {threshold}/100 · {reportStats.benchmark.total} Samples)</h4>
                <table style={{ marginTop: 8, fontSize: 11, color: "#1e293b" }}>
                  <thead>
                    <tr style={{ borderBottom: "1px solid #cbd5e1" }}>
                      <th style={{ color: "#334155", padding: "6px 8px" }}>Model</th>
                      <th style={{ color: "#334155", padding: "6px 8px" }}>Accuracy</th>
                      <th style={{ color: "#334155", padding: "6px 8px" }}>Precision</th>
                      <th style={{ color: "#334155", padding: "6px 8px" }}>Recall</th>
                      <th style={{ color: "#334155", padding: "6px 8px" }}>F1</th>
                      <th style={{ color: "#334155", padding: "6px 8px" }}>AUC</th>
                    </tr>
                  </thead>
                  <tbody>
                    {reportStats.benchmark.modelComparison.map((m) => (
                      <tr key={m.key} style={{ borderBottom: "1px solid #e2e8f0" }}>
                        <td style={{ color: "#0f172a", padding: "6px 8px" }}><b>{m.name}</b></td>
                        <td style={{ color: "#334155", padding: "6px 8px" }}>{m.accuracy}%</td>
                        <td style={{ color: "#334155", padding: "6px 8px" }}>{m.precision}%</td>
                        <td style={{ color: "#334155", padding: "6px 8px" }}>{m.recall}%</td>
                        <td style={{ color: "#0f172a", padding: "6px 8px" }}><b>{m.f1}%</b></td>
                        <td style={{ color: "#334155", padding: "6px 8px" }}>{m.auc.toFixed(3)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="preview-section">
                <h4>4-Fold Out-of-Sample Cross-Validation Summary</h4>
                <p>
                  Hybrid Ensemble unseen-fold performance: Accuracy <b>{reportStats.cv.ensemble.accuracy}%</b> ·
                  Precision <b>{reportStats.cv.ensemble.precision}%</b> · Recall <b>{reportStats.cv.ensemble.recall}%</b> ·
                  F1-Score <b>{reportStats.cv.ensemble.f1}%</b> · AUC <b>{reportStats.cv.ensemble.auc.toFixed(3)}</b>.
                </p>
              </div>

              <div className="preview-section">
                <h4>Top Recent Investigations</h4>
                <ul className="preview-list">
                  {cases.slice(0, 5).map((c) => (
                    <li key={c.id}>
                      <b>{c.id}</b> [{c.severity}] {c.subject} — <code>{c.indicator}</code> (Score {c.score}/100, {c.status})
                    </li>
                  ))}
                </ul>
              </div>
            </div>

            <div className="form-actions">
              <button className="btn btn-secondary" onClick={onExportJson}><FileJson size={15} /> Export JSON</button>
              <button className="btn btn-secondary" onClick={onExportCsv}><Download size={15} /> Export CSV</button>
              <button className="btn btn-primary" onClick={() => window.print()}><FileText size={15} /> Print / Save PDF</button>
            </div>
          </>
        ) : (
          <EmptyState icon={FileChartColumn} title="No report preview generated" text="Select a report template and click Generate Report Preview." />
        )}
      </Card>
    </div>
  );
}
