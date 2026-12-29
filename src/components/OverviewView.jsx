import React, { useMemo, useState } from "react";
import {
  Activity, ChevronRight, Cpu, Mail, ShieldAlert, Sparkles, Zap
} from "lucide-react";
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Legend, Pie,
  PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis
} from "recharts";
import { Card, Metric, Pill } from "./ui";
import { TREND_14D, TREND_7D } from "../data/samples";

const TOOLTIP_STYLE = {
  background: "rgba(10, 17, 32, 0.94)",
  border: "1px solid rgba(125, 178, 255, 0.3)",
  borderRadius: 10,
  color: "#e8f0fc",
  boxShadow: "0 12px 30px rgba(0, 0, 0, 0.5)"
};

export default function OverviewView({
  cases,
  liveBenchmark,
  setPage,
  setSelectedCase,
  onOpenLab,
  onSimulateWave
}) {
  const [windowDays, setWindowDays] = useState("7d");
  const trendData = windowDays === "7d" ? TREND_7D : TREND_14D;

  const stats = useMemo(() => {
    const openCount = cases.filter((c) => c.status !== "Closed").length;
    const highCrit = cases.filter((c) => c.score >= 70).length;
    const med = cases.filter((c) => c.score >= 42 && c.score < 70).length;
    const low = cases.filter((c) => c.score < 42).length;
    const totalCases = Math.max(1, cases.length);

    const distribution = [
      { name: "Likely Safe", value: Math.round((low / totalCases) * 100), count: low, color: "#10b981" },
      { name: "Suspicious", value: Math.round((med / totalCases) * 100), count: med, color: "#f59e0b" },
      { name: "Phishing / High Risk", value: Math.round((highCrit / totalCases) * 100), count: highCrit, color: "#f43f5e" }
    ];

    const categoryMap = new Map();
    for (const c of cases) {
      const cat = c.threatCategory || "Other";
      categoryMap.set(cat, (categoryMap.get(cat) || 0) + 1);
    }
    const categories = Array.from(categoryMap.entries())
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 5);

    const emailCount = cases.filter((c) => c.type === "Email").length;
    const urlCount = cases.filter((c) => c.type === "URL" || c.type === "Domain").length;
    const avgScore = Math.round(cases.reduce((s, c) => s + c.score, 0) / totalCases);

    return { openCount, highCrit, emailCount, urlCount, avgScore, distribution, categories };
  }, [cases]);

  const recent = cases.slice(0, 5);
  const nonEmptySlices = stats.distribution.filter((d) => d.count > 0);

  return (
    <>
      {/* Tactical AI Command Hero Banner */}
      <div className="hero-banner">
        <div>
          <span className="hero-eyebrow"><Sparkles size={12} /> HYBRID 3-MODEL ENSEMBLE ENGINE ACTIVE</span>
          <h2>Explainable AI Phishing Defense & SOC Command</h2>
          <p>
            Combining deterministic <b>Rule Expert (XAI)</b>, in-browser <b>L2 Logistic Regression</b>, and <b>Multinomial Naive Bayes NLP</b> with live ROC-AUC benchmarking, Shannon entropy inspection, and interactive neural telemetry.
          </p>
          <div className="heading-actions" style={{ marginTop: 14 }}>
            <button className="btn btn-primary" onClick={onSimulateWave}>
              <Zap size={14} /> Simulate Attack Wave
            </button>
            <button className="btn btn-secondary" onClick={onOpenLab}>
              <Cpu size={14} /> Inspect Model Lab
            </button>
          </div>
        </div>
        <div className="hero-stats-strip">
          <div className="hero-stat-pill">
            <small>BENCHMARK F1</small>
            <b>{liveBenchmark.f1}%</b>
            <span>{liveBenchmark.total} labeled samples</span>
          </div>
          <div className="hero-stat-pill">
            <small>ROC-AUC SCORE</small>
            <b>{liveBenchmark.auc.toFixed(3)}</b>
            <span>Live computed</span>
          </div>
          <div className="hero-stat-pill">
            <small>MODEL STACK</small>
            <b>3-in-1</b>
            <span>XAI + LR + NB</span>
          </div>
        </div>
      </div>

      <div className="metrics-grid">
        <Metric
          label="Total workspace scans"
          value={2444 + cases.length}
          change={`${stats.emailCount} email · ${stats.urlCount} URL in queue`}
          icon={Mail}
          tone="blue"
        />
        <Metric
          label="High-risk threats flagged"
          value={stats.highCrit}
          change={`Avg queue risk ${stats.avgScore}/100`}
          icon={ShieldAlert}
          tone="red"
        />
        <Metric
          label="Active open cases"
          value={stats.openCount}
          change={`${cases.length - stats.openCount} resolved in workspace`}
          icon={Activity}
          tone="purple"
        />
        <Metric
          label="Detection features active"
          value="10D Vector"
          change="Entropy + NLP + Auth + Policy"
          icon={Cpu}
          tone="amber"
        />
      </div>

      <div className="charts-grid">
        <Card>
          <div className="card-head">
            <div>
              <h3>Detection telemetry</h3>
              <p>Scanned volume vs. flagged phishing & suspicious traffic</p>
            </div>
            <div className="segmented">
              <button className={windowDays === "7d" ? "active" : ""} onClick={() => setWindowDays("7d")}>7 days</button>
              <button className={windowDays === "14d" ? "active" : ""} onClick={() => setWindowDays("14d")}>14 days</button>
            </div>
          </div>
          <div className="chart">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trendData}>
                <defs>
                  <linearGradient id="scanFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#38bdf8" stopOpacity={0.32} />
                    <stop offset="100%" stopColor="#38bdf8" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="phishFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#f43f5e" stopOpacity={0.22} />
                    <stop offset="100%" stopColor="#f43f5e" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="rgba(148, 184, 232, 0.12)" strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="day" stroke="#8aa0bd" tickLine={false} axisLine={false} fontSize={11} />
                <YAxis stroke="#8aa0bd" tickLine={false} axisLine={false} fontSize={11} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend />
                <Area type="monotone" dataKey="scanned" name="Scanned" stroke="#38bdf8" fill="url(#scanFill)" strokeWidth={2.2} />
                <Area type="monotone" dataKey="suspicious" name="Suspicious" stroke="#f59e0b" fill="transparent" strokeWidth={2} />
                <Area type="monotone" dataKey="phishing" name="Phishing" stroke="#f43f5e" fill="url(#phishFill)" strokeWidth={2.2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card>
          <div className="card-head">
            <div>
              <h3>Active queue distribution</h3>
              <p>Live share from {cases.length} tracked cases</p>
            </div>
            <Pill tone="blue">Live Queue</Pill>
          </div>
          <div className="donut-wrap">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={nonEmptySlices} dataKey="count" nameKey="name" innerRadius={60} outerRadius={86} paddingAngle={4} stroke="none">
                  {nonEmptySlices.map((d, i) => <Cell key={i} fill={d.color} />)}
                </Pie>
                <Tooltip contentStyle={TOOLTIP_STYLE} />
              </PieChart>
            </ResponsiveContainer>
            <div className="donut-center">
              <b>{cases.length}</b>
              <small>Cases</small>
            </div>
          </div>
          <div className="legend-list">
            {stats.distribution.map((d) => (
              <div key={d.name}>
                <span><i style={{ background: d.color }} />{d.name}</span>
                <b>{d.count} ({d.value}%)</b>
              </div>
            ))}
          </div>
        </Card>
      </div>

      <div className="lower-grid">
        <Card>
          <div className="card-head">
            <div>
              <h3>Attack categories & MITRE mapping</h3>
              <p>Breakdown across active workspace cases</p>
            </div>
            <button className="text-button" onClick={onOpenLab}>
              Inspect engine <ChevronRight size={14} />
            </button>
          </div>
          <div className="bar-chart">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={stats.categories} layout="vertical" margin={{ left: 10, right: 16 }}>
                <defs>
                  <linearGradient id="catBar" x1="0" y1="0" x2="1" y2="0">
                    <stop offset="0%" stopColor="#38bdf8" />
                    <stop offset="100%" stopColor="#818cf8" />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="rgba(148, 184, 232, 0.12)" strokeDasharray="3 3" horizontal={false} />
                <XAxis type="number" allowDecimals={false} stroke="#8aa0bd" tickLine={false} axisLine={false} />
                <YAxis dataKey="name" type="category" width={145} stroke="#c2d3e9" tickLine={false} axisLine={false} fontSize={11} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Bar dataKey="count" name="Cases" fill="url(#catBar)" radius={[0, 6, 6, 0]} barSize={16} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card>
          <div className="card-head">
            <div>
              <h3>Priority triage queue</h3>
              <p>Click any investigation for XAI evidence & audit log</p>
            </div>
            <button className="text-button" onClick={() => setPage("Investigation History")}>
              View all <ChevronRight size={14} />
            </button>
          </div>
          <div className="priority-list">
            {recent.map((c) => (
              <button className="priority-row" key={c.id} onClick={() => setSelectedCase(c)}>
                <span className={`priority-dot ${c.severity.toLowerCase()}`} />
                <span className="priority-main">
                  <b>{c.subject}</b>
                  <small>{c.id} · {c.type} · Score {c.score}/100 · {c.status}</small>
                </span>
                <Pill tone={c.severity.toLowerCase()}>{c.severity}</Pill>
              </button>
            ))}
          </div>
        </Card>
      </div>

      <div className="notice">
        <Sparkles size={17} />
        <span>
          <b>Pro Tip:</b> Press <b>Ctrl+K</b> anywhere to open the Command Palette, jump between labs, simulate attacks, or switch between <i>Aurora SOC</i>, <i>Obsidian Cyber</i>, and <i>Emerald Matrix</i> backdrops.
        </span>
      </div>
    </>
  );
}
