import React, { useState } from "react";
import {
  AlertTriangle, CheckCircle2, ChevronRight, Clock3, Download,
  FileJson, ListFilter, MessageSquarePlus, Search, X
} from "lucide-react";
import { Card, EmptyState, Pill, toneFromScore } from "./ui";

export function HistoryView({
  cases,
  query,
  setQuery,
  severity,
  setSeverity,
  status,
  setStatus,
  typeFilter,
  setTypeFilter,
  onSelect,
  onExportCsv,
  onExportJson
}) {
  return (
    <Card className="history-card">
      <div className="card-head">
        <div>
          <h3>Investigation records <span className="count-badge">{cases.length}</span></h3>
          <p>Persisted triage queue with XAI indicators, analyst notes & audit trail.</p>
        </div>
        <div className="heading-actions">
          <button className="btn btn-secondary" onClick={onExportJson}><FileJson size={15} /> Export JSON</button>
          <button className="btn btn-secondary" onClick={onExportCsv}><Download size={15} /> Export CSV</button>
        </div>
      </div>

      <div className="filters">
        <div className="search-box">
          <Search size={16} />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search ID, subject, indicator, MITRE or analyst..."
          />
        </div>
        <select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)}>
          <option>All types</option>
          {["Email", "URL", "Domain"].map((x) => <option key={x}>{x}</option>)}
        </select>
        <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
          <option>All severities</option>
          {["Critical", "High", "Medium", "Low"].map((x) => <option key={x}>{x}</option>)}
        </select>
        <select value={status} onChange={(e) => setStatus(e.target.value)}>
          <option>All statuses</option>
          {["Open", "Reviewing", "Escalated", "Contained", "Closed"].map((x) => <option key={x}>{x}</option>)}
        </select>
      </div>

      {cases.length ? (
        <div className="table-wrap">
          <table className="history-table">
            <thead>
              <tr>
                <th>Case ID</th>
                <th>Type</th>
                <th>Subject & Indicator</th>
                <th>Category</th>
                <th>Score</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Analyst</th>
                <th>Date</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {cases.map((c) => (
                <tr key={c.id} onClick={() => onSelect(c)} className="click-row">
                  <td><b className="case-id">{c.id}</b></td>
                  <td>{c.type}</td>
                  <td>
                    <b>{c.subject}</b>
                    <small className="cell-sub mono-text">{c.indicator}</small>
                  </td>
                  <td><Pill tone="blue">{c.threatCategory || "General"}</Pill></td>
                  <td><b>{c.score}/100</b></td>
                  <td><Pill tone={c.severity.toLowerCase()}>{c.severity}</Pill></td>
                  <td>
                    <Pill tone={c.status === "Closed" || c.status === "Contained" ? "success" : c.status === "Escalated" ? "danger" : "warning"}>
                      {c.status}
                    </Pill>
                  </td>
                  <td>{c.analyst}</td>
                  <td>{c.date}</td>
                  <td><ChevronRight size={16} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <EmptyState icon={ListFilter} title="No matching investigations" text="Try clearing search keywords or adjusting severity/status filters." />
      )}
      <div className="table-foot">Showing {cases.length} record(s) · Stored locally in browser workspace · Click any row to inspect evidence & add notes.</div>
    </Card>
  );
}

export function CaseModal({ item, onClose, onUpdateStatus, onAddNote }) {
  const [noteText, setNoteText] = useState("");

  const submitNote = (e) => {
    e.preventDefault();
    if (!noteText.trim()) return;
    onAddNote(item.id, noteText.trim());
    setNoteText("");
  };

  return (
    <div className="modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="modal modal-wide">
        <div className="modal-head">
          <div>
            <span className="eyebrow">INVESTIGATION CASEFILE</span>
            <h2>{item.id} · {item.type}</h2>
          </div>
          <button className="icon-button" onClick={onClose}><X size={19} /></button>
        </div>

        <div className="modal-subject">
          <b>{item.subject}</b>
          <span className="mono-text">{item.indicator}</span>
          {item.summary && <p className="modal-summary">{item.summary}</p>}
        </div>

        <div className="modal-grid three-col">
          <div><small>Risk Score</small><b className={item.score >= 70 ? "text-red" : item.score >= 42 ? "text-amber" : "text-green"}>{item.score}/100</b></div>
          <div><small>Severity</small><Pill tone={item.severity.toLowerCase()}>{item.severity}</Pill></div>
          <div><small>Status</small><Pill tone={toneFromScore(item.status === "Closed" ? 10 : item.status === "Escalated" ? 90 : 50)}>{item.status}</Pill></div>
          <div><small>Threat Category</small><b>{item.threatCategory || "Unclassified"}</b></div>
          <div><small>MITRE ATT&CK</small><b>{item.mitre || "None"}</b></div>
          <div><small>Analyst · Date</small><b>{item.analyst} · {item.date}</b></div>
        </div>

        {item.indicators && item.indicators.length > 0 && (
          <div className="modal-section">
            <h4>Detected Evidence Signals</h4>
            <ul className="indicator-list">
              {item.indicators.map((ind, i) => (
                <li key={i}><AlertTriangle size={14} /><span>{ind}</span></li>
              ))}
            </ul>
          </div>
        )}

        <div className="modal-split">
          <div className="modal-section">
            <h4>Analyst Notes ({(item.notes || []).length})</h4>
            <div className="notes-list">
              {(item.notes || []).length === 0 ? (
                <p className="small-muted">No analyst notes recorded yet.</p>
              ) : (
                item.notes.map((n, idx) => (
                  <div key={idx} className="note-card">
                    <small>{n.author} · {n.time}</small>
                    <p>{n.text}</p>
                  </div>
                ))
              )}
            </div>
            <form className="note-form" onSubmit={submitNote}>
              <input
                value={noteText}
                onChange={(e) => setNoteText(e.target.value)}
                placeholder="Add triage observation or remediation note..."
              />
              <button className="btn btn-secondary" type="submit"><MessageSquarePlus size={14} /> Add</button>
            </form>
          </div>

          <div className="modal-section">
            <h4>Audit Trail</h4>
            <div className="audit-list">
              {(item.auditLog || []).map((a, idx) => (
                <div key={idx} className="audit-item">
                  <Clock3 size={13} />
                  <div>
                    <small>{a.time}</small>
                    <span>{a.event}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        <label className="status-select">
          Update investigation disposition
          <select value={item.status} onChange={(e) => onUpdateStatus(e.target.value)}>
            {["Open", "Reviewing", "Escalated", "Contained", "Closed"].map((x) => <option key={x}>{x}</option>)}
          </select>
        </label>

        <div className="form-actions">
          <button className="btn btn-secondary" onClick={onClose}>Close</button>
        </div>
      </div>
    </div>
  );
}
