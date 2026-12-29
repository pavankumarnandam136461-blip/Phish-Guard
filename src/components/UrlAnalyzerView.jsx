import React, { useMemo, useState } from "react";
import {
  CheckCircle2, Copy, Globe, Layers, LockKeyhole, Search,
  ShieldBan, ShieldCheck, Sparkles
} from "lucide-react";
import {
  Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis
} from "recharts";
import { URL_PRESETS } from "../data/samples";
import {
  analyzeUrlBatch,
  defangUrl,
  getBrandSimilarityList,
  getCharFrequencyDistribution
} from "../engines/urlEngine";
import { Card, EmptyState, EnsembleStrip, Pill, ScoreGauge, toneFromScore } from "./ui";

export default function UrlAnalyzerView({
  url,
  setUrl,
  result,
  onSubmit,
  onQuickAnalyze,
  policy,
  onTogglePolicy,
  onNotify
}) {
  const [mode, setMode] = useState("single"); // 'single' | 'batch'
  const [batchText, setBatchText] = useState(
    URL_PRESETS.map((p) => p.url).join("\n")
  );
  const [batchResults, setBatchResults] = useState([]);

  const runBatch = (e) => {
    e.preventDefault();
    setBatchResults(analyzeUrlBatch(batchText, policy));
  };

  const charDist = useMemo(
    () => (result ? getCharFrequencyDistribution(result.host) : []),
    [result]
  );
  const brandSims = useMemo(
    () => (result ? getBrandSimilarityList(result.host) : []),
    [result]
  );

  const isAllow = result && policy.allowlist.includes(result.parts.registrable);
  const isBlock = result && policy.blocklist.includes(result.parts.registrable);

  const copyDefanged = () => {
    if (!result) return;
    const defanged = defangUrl(result.raw);
    navigator.clipboard?.writeText(defanged).catch(() => {});
    onNotify?.(`Copied defanged IOC: ${defanged}`);
  };

  return (
    <div className="url-page">
      <Card className="url-hero">
        <div className="url-hero-top">
          <div className="url-hero-title">
            <div className="url-icon"><Globe size={24} /></div>
            <div>
              <h3>URL & Domain Lexical Inspector</h3>
              <p>Entropy histogram, Levenshtein brand similarity, Punycode IDN & Hybrid Ensemble verdict.</p>
            </div>
          </div>
          <div className="segmented">
            <button className={mode === "single" ? "active" : ""} onClick={() => setMode("single")}>Single URL</button>
            <button className={mode === "batch" ? "active" : ""} onClick={() => setMode("batch")}>Batch Scanner</button>
          </div>
        </div>

        {mode === "single" ? (
          <>
            <form className="url-form" onSubmit={onSubmit}>
              <input
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://paypa1-security-check.xyz/login/verify"
                aria-label="URL or domain"
              />
              <button className="btn btn-primary"><Search size={16} /> Inspect URL</button>
            </form>
            <div className="preset-bar compact">
              <span className="preset-label"><Sparkles size={13} /> Demo URLs:</span>
              <div className="preset-chips">
                {URL_PRESETS.map((p) => (
                  <button
                    key={p.url}
                    type="button"
                    className="preset-chip"
                    onClick={() => onQuickAnalyze(p.url)}
                  >
                    <span>{p.label}</span>
                    <Pill tone={p.tag === "Safe" ? "success" : p.tag === "Medium" ? "warning" : "danger"}>{p.tag}</Pill>
                  </button>
                ))}
              </div>
            </div>
          </>
        ) : (
          <form onSubmit={runBatch} className="form">
            <label>
              Paste up to 25 URLs (one per line)
              <textarea
                rows="5"
                className="mono-input"
                value={batchText}
                onChange={(e) => setBatchText(e.target.value)}
              />
            </label>
            <div className="form-actions">
              <button className="btn btn-primary" type="submit"><Layers size={15} /> Scan Batch</button>
            </div>
          </form>
        )}

        <div className="form-note" style={{ marginTop: 12 }}>
          <LockKeyhole size={14} /> Zero-network static sandbox: never fetches, resolves DNS, or executes target links.
        </div>
      </Card>

      {mode === "batch" ? (
        batchResults.length > 0 ? (
          <Card>
            <div className="card-head">
              <div>
                <h3>Batch Scan Results ({batchResults.length} URLs)</h3>
                <p>Click any row to open full lexical, entropy & ensemble breakdown</p>
              </div>
            </div>
            <div className="table-wrap">
              <table className="history-table">
                <thead>
                  <tr>
                    <th>URL / Host</th>
                    <th>Registrable Domain</th>
                    <th>Entropy (SLD)</th>
                    <th>Classification</th>
                    <th>Score</th>
                    <th>Top Trigger</th>
                  </tr>
                </thead>
                <tbody>
                  {batchResults.map((r, idx) => {
                    const topHit = r.features.find((f) => f.points > 0);
                    return (
                      <tr
                        key={idx}
                        className="click-row"
                        onClick={() => {
                          setMode("single");
                          onQuickAnalyze(r.raw, false);
                        }}
                      >
                        <td className="mono-text">{r.host}</td>
                        <td>{r.parts.registrable}</td>
                        <td>{r.entropy.host} b/c</td>
                        <td><Pill tone={toneFromScore(r.score)}>{r.classification}</Pill></td>
                        <td><b>{r.score}/100</b></td>
                        <td>{topHit ? topHit.name : "Clean"}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Card>
        ) : (
          <Card>
            <EmptyState icon={Layers} title="Ready for batch inspection" text="Click Scan Batch above to score multiple URLs side-by-side." />
          </Card>
        )
      ) : result ? (
        <>
          <Card>
            <div className="card-head">
              <div>
                <h3>URL Structural Anatomy</h3>
                <p>Color-coded syntactic tokens decomposed safely without network requests</p>
              </div>
              <div className="policy-actions">
                <button type="button" className="btn btn-secondary" onClick={copyDefanged}>
                  <Copy size={14} /> Copy Defanged
                </button>
                <button
                  type="button"
                  className={`btn btn-secondary ${isAllow ? "active-policy" : ""}`}
                  onClick={() => onTogglePolicy("allowlist", result.parts.registrable)}
                >
                  <ShieldCheck size={14} /> {isAllow ? "Allowlisted" : "Allowlist"}
                </button>
                <button
                  type="button"
                  className={`btn btn-secondary ${isBlock ? "active-policy-danger" : ""}`}
                  onClick={() => onTogglePolicy("blocklist", result.parts.registrable)}
                >
                  <ShieldBan size={14} /> {isBlock ? "Blocklisted" : "Blocklist"}
                </button>
              </div>
            </div>

            <div className="url-ribbon" aria-label="Color-coded URL anatomy">
              <span className={`seg-token seg-scheme ${result.parts.protocol === "http" ? "warn" : ""}`} title="Scheme">
                {result.parts.protocol}://
              </span>
              {result.parts.subdomain && (
                <span className="seg-token seg-sub" title="Subdomain">{result.parts.subdomain}.</span>
              )}
              <span className="seg-token seg-domain" title="Registrable domain">
                {result.parts.registrable.split(".")[0]}
              </span>
              {result.parts.tld && (
                <span className="seg-token seg-tld" title="Top-level domain">.{result.parts.tld}</span>
              )}
              {result.parts.port && <span className="seg-token seg-path">:{result.parts.port}</span>}
              <span className="seg-token seg-path" title="Path & query">{result.parts.pathname}{result.parts.search}</span>
            </div>

            <div className="anatomy-grid">
              <div className="anatomy-cell">
                <small>SCHEME</small>
                <b className={result.parts.protocol === "http" ? "text-amber" : "text-green"}>{result.parts.protocol}://</b>
              </div>
              <div className="anatomy-cell">
                <small>SUBDOMAIN</small>
                <b>{result.parts.subdomain || "(none)"}</b>
              </div>
              <div className="anatomy-cell">
                <small>REGISTRABLE DOMAIN</small>
                <b className="mono-text">{result.parts.registrable}</b>
              </div>
              <div className="anatomy-cell">
                <small>TLD</small>
                <b>.{result.parts.tld || "n/a"}</b>
              </div>
              <div className="anatomy-cell">
                <small>SHANNON ENTROPY</small>
                <b>{result.entropy.host} bits/char</b>
              </div>
              <div className="anatomy-cell">
                <small>FULL URL ENTROPY</small>
                <b>{result.entropy.full} bits/char</b>
              </div>
            </div>
          </Card>

          <div className="url-results">
            <Card>
              <div className="card-head">
                <div>
                  <h3>Ensemble Verdict & Confidence</h3>
                  <p className="mono-text">{result.host}</p>
                </div>
                <Pill tone={toneFromScore(result.score)}>{result.classification}</Pill>
              </div>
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
              <h4>Recommended Analyst Actions</h4>
              <ul className="playbook-list">
                {result.recommendations.map((rec, i) => (
                  <li key={i}><CheckCircle2 size={14} /><span>{rec}</span></li>
                ))}
              </ul>
            </Card>

            <Card>
              <div className="card-head">
                <div>
                  <h3>Feature Attribution Matrix</h3>
                  <p>Weighted lexical, statistical & deception signals</p>
                </div>
              </div>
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
            </Card>

            <Card>
              <div className="card-head">
                <div>
                  <h3>Shannon Entropy Character Histogram</h3>
                  <p>Host character frequency distribution — flat spread indicates higher randomness / DGA</p>
                </div>
                <Pill tone={result.entropy.host >= 3.65 ? "warning" : "blue"}>H = {result.entropy.host} b/c</Pill>
              </div>
              <div className="bar-chart">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={charDist}>
                    <CartesianGrid stroke="rgba(148,184,232,0.12)" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="char" stroke="#9eb3cd" fontSize={11} />
                    <YAxis allowDecimals={false} stroke="#9eb3cd" fontSize={11} />
                    <Tooltip contentStyle={{ background: "rgba(10,17,32,0.94)", border: "1px solid rgba(125,178,255,0.3)", borderRadius: 10 }} />
                    <Bar dataKey="count" name="Frequency" fill="#38bdf8" radius={[5, 5, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Card>

            <Card>
              <div className="card-head">
                <div>
                  <h3>Levenshtein Brand Similarity</h3>
                  <p>Closest protected brands vs. token <code className="mono-text">{result.parts.registrable}</code></p>
                </div>
              </div>
              <div className="brand-sim-list">
                {brandSims.map((b) => (
                  <div key={b.brand} className={`brand-sim-row ${b.suspicious ? "alert" : ""}`}>
                    <div>
                      <b style={{ textTransform: "capitalize" }}>{b.brand}</b>
                      <small style={{ display: "block", fontSize: 9.5, color: "#7f95b3" }}>dist = {b.distance}</small>
                    </div>
                    <div className="brand-sim-bar">
                      <span
                        style={{
                          width: `${b.similarity}%`,
                          background: b.isOfficial ? "#10b981" : b.suspicious ? "#f43f5e" : "#60a5fa"
                        }}
                      />
                    </div>
                    <div style={{ textAlign: "right" }}>
                      <Pill tone={b.isOfficial ? "success" : b.suspicious ? "danger" : "neutral"}>
                        {b.isOfficial ? "Official" : `${b.similarity}%`}
                      </Pill>
                    </div>
                  </div>
                ))}
              </div>
            </Card>

            <Card className="full-span">
              <h3>Static Safety & Verification Checks</h3>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Inspection Stage</th>
                      <th>Observation</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.checks.map(([k, v, st]) => (
                      <tr key={k}>
                        <td>{k}</td>
                        <td>{v}</td>
                        <td>
                          <Pill tone={st === "Flagged" || st === "Insecure" ? "danger" : st === "Elevated" ? "warning" : st === "Simulated" ? "neutral" : "success"}>
                            {st}
                          </Pill>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          </div>
        </>
      ) : (
        <Card>
          <EmptyState
            icon={Globe}
            title="No URL analyzed yet"
            text="Enter a URL above or click any Demo URL chip to inspect Shannon entropy histograms, brand similarity, and Ensemble AI scoring."
          />
        </Card>
      )}
    </div>
  );
}
