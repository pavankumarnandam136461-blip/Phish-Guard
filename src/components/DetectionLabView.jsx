import React, { useMemo, useState } from "react";
import {
  Activity, ArrowRight, CheckCircle2, Cpu, Database, GitBranch, Layers,
  Plus, ShieldBan, ShieldCheck, SlidersHorizontal, Sparkles, Trash2, XCircle
} from "lucide-react";
import {
  Bar, BarChart, CartesianGrid, Cell, Legend, Line, LineChart,
  ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis
} from "recharts";
import {
  computeThresholdCurve,
  evaluateAtThreshold,
  evaluateCrossValidation
} from "../engines/benchmarkEngine";
import { Card, Metric, Pill } from "./ui";

const TOOLTIP_STYLE = {
  background: "rgba(10, 17, 32, 0.94)",
  border: "1px solid rgba(125, 178, 255, 0.3)",
  borderRadius: 10,
  color: "#e8f0fc"
};

const PIPELINE_STAGES = [
  {
    id: "ingest", step: "01", title: "Ingestion & Parser", icon: Layers,
    summary: "Parses raw SMTP headers (SPF, DKIM, DMARC, Reply-To), .eml files, HTML anchor mismatches, and single or batch URLs.",
    formula: "extract(From, Reply-To, Return-Path, Auth-Results, <a href>)",
    output: "Normalized tokens, registrable domain, path & query segments"
  },
  {
    id: "extract", step: "02", title: "10D Feature Vectorizer", icon: Cpu,
    summary: "Maps emails and URLs into a unified 10-dimensional normalized feature vector [0..1] plus n-gram token sequences.",
    formula: "x ∈ [0,1]¹⁰  |  H(X) = -Σ p(x)log₂p(x)  |  d_lev(SLD, Brand)",
    output: "Entropy, edit distance, auth risk, urgency, cred, BEC & TLD vector"
  },
  {
    id: "ensemble", step: "03", title: "3-Model Ensemble Core", icon: SlidersHorizontal,
    summary: "Blends deterministic Rule Expert (XAI), L2-regularized Logistic Regression, and Laplace-smoothed Multinomial Naive Bayes.",
    formula: "S = (w₁·Rule + w₂·σ(wᵀx+b) + w₃·P_NB(y=1|t)) / Σwᵢ",
    output: "Consensus vote (3/3), probability score (0–100) & policy override"
  },
  {
    id: "xai", step: "04", title: "XAI & SHAP Attribution", icon: GitBranch,
    summary: "Computes per-feature points, Naive Bayes log-odds push/pull bars, radar centroid overlays, and MITRE ATT&CK tags.",
    formula: "logOdds(t) = log(P(t|Phish) / P(t|Benign))",
    output: "Highlighted body evidence, T1566.001 / T1566.002 / T1656 mapping"
  },
  {
    id: "soc", step: "05", title: "Evaluation & Case Queue", icon: Database,
    summary: "Validates generalization via 4-fold CV, ROC-AUC integration, threshold sweeping, and persisted SOC case audit trails.",
    formula: "AUC = ∫₀¹ TPR(FPR⁻¹(u)) du  |  F1 = 2PR / (P + R)",
    output: "Print/PDF technical report, JSON/CSV model bundles & audit log"
  }
];

export default function DetectionLabView({
  threshold,
  setThreshold,
  policy,
  ensembleBundle,
  ensembleWeights,
  setEnsembleWeights,
  trainConfig,
  setTrainConfig,
  onAddPolicyRule,
  onRemovePolicyRule,
  onNotify
}) {
  const [tab, setTab] = useState("ensemble"); // 'ensemble' | 'trainer' | 'pipeline' | 'samples'
  const [activeStage, setActiveStage] = useState(PIPELINE_STAGES[2]);
  const [sampleFilter, setSampleFilter] = useState("all");
  const [newAllow, setNewAllow] = useState("");
  const [newBlock, setNewBlock] = useState("");

  const evaluation = useMemo(
    () => evaluateAtThreshold(threshold, policy, ensembleBundle, ensembleWeights),
    [threshold, policy, ensembleBundle, ensembleWeights]
  );

  const cvMetrics = useMemo(
    () => evaluateCrossValidation(threshold, policy, ensembleWeights, 4),
    [threshold, policy, ensembleWeights]
  );

  const curveData = useMemo(
    () => computeThresholdCurve(policy, ensembleBundle, ensembleWeights),
    [policy, ensembleBundle, ensembleWeights]
  );

  const visibleSamples = useMemo(() => {
    return evaluation.results.filter((r) => {
      if (sampleFilter === "errors") return !r.correct;
      if (sampleFilter === "phishing") return r.actual === 1;
      if (sampleFilter === "benign") return r.actual === 0;
      return true;
    });
  }, [evaluation, sampleFilter]);

  const finalLoss = ensembleBundle.logistic.lossHistory[ensembleBundle.logistic.lossHistory.length - 1]?.loss ?? 0;

  return (
    <div className="lab-page">
      {/* Lab Sub-navigation */}
      <Card>
        <div className="lab-tabs">
          <div>
            <h3><Sparkles size={17} /> Hybrid Ensemble ML Workbench</h3>
            <p>Live client-side training, 4-fold cross-validation, ROC-AUC comparison & architecture explorer.</p>
          </div>
          <div className="segmented">
            <button className={tab === "ensemble" ? "active" : ""} onClick={() => setTab("ensemble")}>Ensemble & ROC</button>
            <button className={tab === "trainer" ? "active" : ""} onClick={() => setTab("trainer")}>Live Trainer</button>
            <button className={tab === "pipeline" ? "active" : ""} onClick={() => setTab("pipeline")}>Architecture</button>
            <button className={tab === "samples" ? "active" : ""} onClick={() => setTab("samples")}>Dataset & Policy</button>
          </div>
        </div>
      </Card>

      {tab === "ensemble" && (
        <>
          <Card>
            <div className="card-head">
              <div>
                <h3>Interactive Meta-Ensemble Weights & Threshold</h3>
                <p>Adjust how much each model contributes to the final 0–100 consensus score in real time.</p>
              </div>
              <Pill tone="success">AUC {evaluation.auc.toFixed(3)}</Pill>
            </div>

            <div className="threshold-bar">
              <div className="threshold-info">
                <b>Classification Threshold (τ): <span className="text-blue">{threshold}/100</span></b>
                <small>Items scoring ≥ {threshold} are classified as Phishing/Malicious. Drag to optimize Precision vs. Recall.</small>
              </div>
              <input
                type="range"
                min="25"
                max="85"
                step="1"
                value={threshold}
                onChange={(e) => setThreshold(Number(e.target.value))}
              />
            </div>

            <div className="weights-grid">
              <div className="weight-box">
                <div className="weight-box-top">
                  <b>Rule Expert (XAI)</b>
                  <span className="mono-text text-blue">{Math.round(ensembleWeights.heuristic * 100)}%</span>
                </div>
                <input
                  type="range" min="0" max="1" step="0.05"
                  value={ensembleWeights.heuristic}
                  onChange={(e) => setEnsembleWeights({ ...ensembleWeights, heuristic: Number(e.target.value) })}
                />
              </div>
              <div className="weight-box">
                <div className="weight-box-top">
                  <b>Logistic Regression (L2)</b>
                  <span className="mono-text text-blue">{Math.round(ensembleWeights.logistic * 100)}%</span>
                </div>
                <input
                  type="range" min="0" max="1" step="0.05"
                  value={ensembleWeights.logistic}
                  onChange={(e) => setEnsembleWeights({ ...ensembleWeights, logistic: Number(e.target.value) })}
                />
              </div>
              <div className="weight-box">
                <div className="weight-box-top">
                  <b>Naive Bayes (NLP)</b>
                  <span className="mono-text text-blue">{Math.round(ensembleWeights.naiveBayes * 100)}%</span>
                </div>
                <input
                  type="range" min="0" max="1" step="0.05"
                  value={ensembleWeights.naiveBayes}
                  onChange={(e) => setEnsembleWeights({ ...ensembleWeights, naiveBayes: Number(e.target.value) })}
                />
              </div>
            </div>

            <div className="metrics-grid" style={{ marginTop: 16, marginBottom: 0 }}>
              <Metric label="Ensemble Accuracy" value={`${evaluation.accuracy}%`} change={`${evaluation.tp + evaluation.tn}/${evaluation.total} correct`} icon={CheckCircle2} tone="blue" />
              <Metric label="Precision" value={`${evaluation.precision}%`} change={`${evaluation.fp} false positive(s)`} icon={ShieldCheck} tone="green" />
              <Metric label="Recall (TPR)" value={`${evaluation.recall}%`} change={`${evaluation.fn} false negative(s)`} icon={Activity} tone="amber" />
              <Metric label="F1-Score" value={`${evaluation.f1}%`} change={`FPR: ${evaluation.fpr}% · AUC ${evaluation.auc.toFixed(3)}`} icon={SlidersHorizontal} tone="purple" />
            </div>
          </Card>

          <div className="charts-grid" style={{ marginBottom: 0 }}>
            <Card>
              <div className="card-head">
                <div>
                  <h3>ROC Curve Comparison (All Models)</h3>
                  <p>True Positive Rate vs. False Positive Rate across thresholds</p>
                </div>
                <Pill tone="purple">Trapezoidal AUC</Pill>
              </div>
              <div className="chart-tall">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={evaluation.rocComparison}>
                    <CartesianGrid stroke="rgba(148,184,232,0.12)" strokeDasharray="3 3" />
                    <XAxis dataKey="fprPct" type="number" domain={[0, 100]} unit="%" stroke="#8aa0bd" fontSize={11} />
                    <YAxis domain={[0, 100]} unit="%" stroke="#8aa0bd" fontSize={11} />
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                    <Legend />
                    <Line type="monotone" dataKey="baseline" name="Random (0.50)" stroke="#64748b" strokeDasharray="5 5" dot={false} strokeWidth={1.3} />
                    <Line type="monotone" dataKey="ensemble" name={`Ensemble (${evaluation.auc.toFixed(2)})`} stroke="#38bdf8" strokeWidth={2.8} dot={{ r: 2.5 }} />
                    <Line type="monotone" dataKey="logistic" name="Logistic Reg." stroke="#a78bfa" strokeWidth={2} dot={false} />
                    <Line type="monotone" dataKey="naiveBayes" name="Naive Bayes" stroke="#34d399" strokeWidth={1.8} dot={false} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </Card>

            <Card>
              <div className="card-head">
                <div>
                  <h3>Confusion Matrix (τ = {threshold})</h3>
                  <p>Actual Ground Truth vs. Ensemble Prediction</p>
                </div>
              </div>
              <div className="cm-grid">
                <div className="cm-corner" />
                <div className="cm-head">Predicted: Phishing</div>
                <div className="cm-head">Predicted: Benign</div>

                <div className="cm-side">Actual: Phishing</div>
                <div className="cm-cell cm-tp">
                  <b>{evaluation.tp}</b>
                  <small>True Positive (TP)</small>
                </div>
                <div className="cm-cell cm-fn">
                  <b>{evaluation.fn}</b>
                  <small>False Negative (FN)</small>
                </div>

                <div className="cm-side">Actual: Benign</div>
                <div className="cm-cell cm-fp">
                  <b>{evaluation.fp}</b>
                  <small>False Positive (FP)</small>
                </div>
                <div className="cm-cell cm-tn">
                  <b>{evaluation.tn}</b>
                  <small>True Negative (TN)</small>
                </div>
              </div>
            </Card>
          </div>

          <div className="charts-grid" style={{ marginBottom: 0 }}>
            <Card>
              <div className="card-head">
                <div>
                  <h3>Precision / Recall / F1 Tradeoff Curve</h3>
                  <p>Live sweep across thresholds τ = 25 to 85</p>
                </div>
              </div>
              <div className="chart">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={curveData}>
                    <CartesianGrid stroke="rgba(148,184,232,0.12)" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="threshold" stroke="#8aa0bd" fontSize={11} />
                    <YAxis domain={[0, 100]} stroke="#8aa0bd" fontSize={11} />
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                    <Legend />
                    <Line type="monotone" dataKey="precision" name="Precision %" stroke="#10b981" strokeWidth={2.2} dot={{ r: 3 }} />
                    <Line type="monotone" dataKey="recall" name="Recall %" stroke="#f59e0b" strokeWidth={2.2} dot={{ r: 3 }} />
                    <Line type="monotone" dataKey="f1" name="F1-Score %" stroke="#38bdf8" strokeWidth={2.6} dot={{ r: 4 }} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </Card>

            <Card>
              <div className="card-head">
                <div>
                  <h3>4-Fold Out-of-Sample Cross-Validation</h3>
                  <p>Honest unseen-data generalization metrics across 4 stratified folds</p>
                </div>
                <Pill tone="blue">Unseen Folds</Pill>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Model</th>
                      <th>Acc</th>
                      <th>Prec</th>
                      <th>Recall</th>
                      <th>F1</th>
                      <th>AUC</th>
                    </tr>
                  </thead>
                  <tbody>
                    {[
                      ["Hybrid Ensemble", cvMetrics.ensemble],
                      ["Logistic Regression", cvMetrics.logistic],
                      ["Rule Expert (XAI)", cvMetrics.heuristic],
                      ["Naive Bayes NLP", cvMetrics.naiveBayes]
                    ].map(([name, m]) => (
                      <tr key={name}>
                        <td><b>{name}</b></td>
                        <td>{m.accuracy}%</td>
                        <td>{m.precision}%</td>
                        <td>{m.recall}%</td>
                        <td><b className="text-blue">{m.f1}%</b></td>
                        <td className="mono-text">{m.auc.toFixed(3)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          </div>
        </>
      )}

      {tab === "trainer" && (
        <>
          <Card>
            <div className="card-head">
              <div>
                <h3>Live Gradient Descent Hyperparameters</h3>
                <p>Tune L2-regularized Logistic Regression in real time — loss curve and weights retrain instantaneously.</p>
              </div>
              <Pill tone="success">Final Loss: {finalLoss}</Pill>
            </div>
            <div className="weights-grid">
              <div className="weight-box">
                <div className="weight-box-top">
                  <b>Learning Rate (α)</b>
                  <span className="mono-text text-blue">{trainConfig.learningRate}</span>
                </div>
                <input
                  type="range" min="0.1" max="2.0" step="0.1"
                  value={trainConfig.learningRate}
                  onChange={(e) => {
                    setTrainConfig({ ...trainConfig, learningRate: Number(e.target.value) });
                    onNotify?.("Model retrained with updated learning rate.");
                  }}
                />
              </div>
              <div className="weight-box">
                <div className="weight-box-top">
                  <b>Training Epochs</b>
                  <span className="mono-text text-blue">{trainConfig.epochs}</span>
                </div>
                <input
                  type="range" min="15" max="120" step="5"
                  value={trainConfig.epochs}
                  onChange={(e) => setTrainConfig({ ...trainConfig, epochs: Number(e.target.value) })}
                />
              </div>
              <div className="weight-box">
                <div className="weight-box-top">
                  <b>L2 Regularization (λ)</b>
                  <span className="mono-text text-blue">{trainConfig.l2}</span>
                </div>
                <input
                  type="range" min="0" max="0.5" step="0.01"
                  value={trainConfig.l2}
                  onChange={(e) => setTrainConfig({ ...trainConfig, l2: Number(e.target.value) })}
                />
              </div>
            </div>
          </Card>

          <div className="charts-grid" style={{ marginBottom: 0 }}>
            <Card>
              <div className="card-head">
                <div>
                  <h3>Training Loss Convergence Curve</h3>
                  <p>Binary Cross-Entropy + L2 penalty across epochs 1 → {trainConfig.epochs}</p>
                </div>
              </div>
              <div className="chart">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={ensembleBundle.logistic.lossHistory}>
                    <CartesianGrid stroke="rgba(148,184,232,0.12)" strokeDasharray="3 3" />
                    <XAxis dataKey="epoch" stroke="#8aa0bd" fontSize={11} />
                    <YAxis stroke="#8aa0bd" fontSize={11} />
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                    <Legend />
                    <Line type="monotone" dataKey="loss" name="Cross-Entropy Loss" stroke="#f43f5e" strokeWidth={2.4} dot={false} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </Card>

            <Card>
              <div className="card-head">
                <div>
                  <h3>Learned Logistic Regression Weights</h3>
                  <p>Positive weights push risk toward Phishing; bias = {ensembleBundle.logistic.bias}</p>
                </div>
              </div>
              <div className="chart">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={ensembleBundle.logistic.featureWeights} layout="vertical" margin={{ left: 10, right: 16 }}>
                    <CartesianGrid stroke="rgba(148,184,232,0.12)" strokeDasharray="3 3" horizontal={false} />
                    <XAxis type="number" stroke="#8aa0bd" fontSize={11} />
                    <YAxis dataKey="short" type="category" width={72} stroke="#c2d3e9" fontSize={10.5} />
                    <ReferenceLine x={0} stroke="rgba(255,255,255,0.28)" />
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                    <Bar dataKey="weight" name="Learned Weight" radius={[0, 4, 4, 0]}>
                      {ensembleBundle.logistic.featureWeights.map((entry, idx) => (
                        <Cell key={idx} fill={entry.weight >= 0 ? "#38bdf8" : "#10b981"} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Card>
          </div>

          <div className="lower-grid">
            <Card>
              <div className="card-head">
                <div>
                  <h3>Top Learned Phishing Tokens (Naive Bayes)</h3>
                  <p>Highest positive log-odds ratios across {ensembleBundle.naiveBayes.totalVocab} vocabulary terms</p>
                </div>
              </div>
              <div className="token-cloud">
                {ensembleBundle.naiveBayes.topPhishTokens.map((t) => (
                  <span key={t.token} className="token-pill phish">
                    {t.token.replace(/_/g, " ")} <b>+{t.logOdds}</b>
                  </span>
                ))}
              </div>
            </Card>

            <Card>
              <div className="card-head">
                <div>
                  <h3>Top Learned Benign Tokens (Naive Bayes)</h3>
                  <p>Strongest safe-class indicators lowering phishing log-odds</p>
                </div>
              </div>
              <div className="token-cloud">
                {ensembleBundle.naiveBayes.topBenignTokens.map((t) => (
                  <span key={t.token} className="token-pill safe">
                    {t.token.replace(/_/g, " ")} <b>{t.logOdds}</b>
                  </span>
                ))}
              </div>
            </Card>
          </div>
        </>
      )}

      {tab === "pipeline" && (
        <Card>
          <div className="card-head">
            <div>
              <h3>5-Stage Hybrid Detection Architecture</h3>
              <p>Click any stage to inspect its exact algorithm, mathematical formulation, and output.</p>
            </div>
            <Pill tone="blue">Interactive Spec</Pill>
          </div>

          <div className="pipeline-strip">
            {PIPELINE_STAGES.map((st, idx) => {
              const Icon = st.icon;
              const isSelected = activeStage.id === st.id;
              return (
                <React.Fragment key={st.id}>
                  <button
                    type="button"
                    className={`pipeline-node ${isSelected ? "selected" : ""}`}
                    onClick={() => setActiveStage(st)}
                  >
                    <div className="pipeline-top">
                      <span>STAGE {st.step}</span>
                      <Icon size={16} />
                    </div>
                    <b>{st.title}</b>
                  </button>
                  {idx < PIPELINE_STAGES.length - 1 && <ArrowRight className="pipeline-arrow" size={16} />}
                </React.Fragment>
              );
            })}
          </div>

          <div className="pipeline-detail">
            <div>
              <small className="eyebrow">STAGE {activeStage.step} · {activeStage.title.toUpperCase()}</small>
              <h4>{activeStage.summary}</h4>
            </div>
            <div className="pipeline-meta">
              <div>
                <small>ALGORITHM / FORMULATION</small>
                <code className="mono-text">{activeStage.formula}</code>
              </div>
              <div>
                <small>STAGE OUTPUT</small>
                <span>{activeStage.output}</span>
              </div>
            </div>
          </div>
        </Card>
      )}

      {tab === "samples" && (
        <div className="lower-grid">
          <Card>
            <div className="card-head">
              <div>
                <h3>40-Sample Multi-Model Benchmark</h3>
                <p>Compare Rule Expert, Logistic Reg., Naive Bayes & Ensemble scores side-by-side</p>
              </div>
              <div className="segmented">
                <button className={sampleFilter === "all" ? "active" : ""} onClick={() => setSampleFilter("all")}>All ({evaluation.total})</button>
                <button className={sampleFilter === "errors" ? "active" : ""} onClick={() => setSampleFilter("errors")}>Errors ({evaluation.fp + evaluation.fn})</button>
                <button className={sampleFilter === "phishing" ? "active" : ""} onClick={() => setSampleFilter("phishing")}>Phish</button>
                <button className={sampleFilter === "benign" ? "active" : ""} onClick={() => setSampleFilter("benign")}>Benign</button>
              </div>
            </div>
            <div className="table-wrap" style={{ maxHeight: 420 }}>
              <table className="history-table" style={{ minWidth: 620 }}>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Sample</th>
                    <th>Rule</th>
                    <th>LR</th>
                    <th>NB</th>
                    <th>Ens</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleSamples.map((s) => (
                    <tr key={s.id}>
                      <td><b className="case-id">{s.id}</b></td>
                      <td>
                        <b>{s.title}</b>
                        <small className="cell-sub">{s.kind} · {s.actual === 1 ? "Phishing" : "Benign"}</small>
                      </td>
                      <td className="mono-text">{s.heuristicScore}</td>
                      <td className="mono-text">{s.logisticScore}</td>
                      <td className="mono-text">{s.nbScore}</td>
                      <td><b>{s.score}</b></td>
                      <td>
                        {s.correct
                          ? <span className="status-ok"><CheckCircle2 size={14} /> Pass</span>
                          : <span className="status-err"><XCircle size={14} /> Miss</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>

          <Card>
            <div className="card-head">
              <div>
                <h3>Enterprise Policy Rules (Live Overrides)</h3>
                <p>Domains here immediately adjust scoring across all analyzers & benchmarks</p>
              </div>
            </div>
            <div className="policy-columns">
              <div>
                <h4 className="policy-title text-green"><ShieldCheck size={14} /> Trusted Allowlist</h4>
                <form
                  className="policy-form"
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (newAllow.trim()) {
                      onAddPolicyRule("allowlist", newAllow.trim());
                      setNewAllow("");
                    }
                  }}
                >
                  <input value={newAllow} onChange={(e) => setNewAllow(e.target.value)} placeholder="e.g. university.edu" />
                  <button className="btn btn-secondary" type="submit"><Plus size={14} /></button>
                </form>
                <div className="policy-chips">
                  {policy.allowlist.map((d) => (
                    <span key={d} className="policy-chip allow">
                      {d}
                      <button type="button" onClick={() => onRemovePolicyRule("allowlist", d)} title="Remove"><Trash2 size={12} /></button>
                    </span>
                  ))}
                </div>
              </div>

              <div>
                <h4 className="policy-title text-red"><ShieldBan size={14} /> Blocked Domains</h4>
                <form
                  className="policy-form"
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (newBlock.trim()) {
                      onAddPolicyRule("blocklist", newBlock.trim());
                      setNewBlock("");
                    }
                  }}
                >
                  <input value={newBlock} onChange={(e) => setNewBlock(e.target.value)} placeholder="e.g. evil-login.xyz" />
                  <button className="btn btn-secondary" type="submit"><Plus size={14} /></button>
                </form>
                <div className="policy-chips">
                  {policy.blocklist.map((d) => (
                    <span key={d} className="policy-chip block">
                      {d}
                      <button type="button" onClick={() => onRemovePolicyRule("blocklist", d)} title="Remove"><Trash2 size={12} /></button>
                    </span>
                  ))}
                </div>
              </div>
            </div>
          </Card>
        </div>
      )}
    </div>
  );
}
