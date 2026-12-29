import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity, Cpu, FileChartColumn, Globe, LayoutDashboard, Mail,
  MonitorPlay, Palette, Presentation, Search, Sparkles, X, Zap
} from "lucide-react";
import { EMAIL_PRESETS, URL_PRESETS } from "../data/samples";

export default function CommandPalette({
  open,
  onClose,
  onNavigate,
  onRunEmailPreset,
  onRunUrlPreset,
  onOpenDeck,
  onToggleProjector,
  onCycleTheme,
  theme
}) {
  const [query, setQuery] = useState("");
  const inputRef = useRef(null);

  useEffect(() => {
    if (open) {
      setQuery("");
      setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  const commands = useMemo(() => [
    { group: "Navigate", label: "Security Operations Overview", hint: "Dashboard", icon: LayoutDashboard, run: () => onNavigate("Overview") },
    { group: "Navigate", label: "Email & Header Threat Analyzer", hint: "Ensemble", icon: Mail, run: () => onNavigate("Email Analyzer") },
    { group: "Navigate", label: "URL & Domain Lexical Inspector", hint: "Entropy", icon: Globe, run: () => onNavigate("URL & Domain Analysis") },
    { group: "Navigate", label: "Architecture & ML Model Lab", hint: "ROC / Train", icon: Cpu, run: () => onNavigate("Architecture & Model Lab") },
    { group: "Navigate", label: "Investigation Queue & Casefiles", hint: "Triage", icon: Activity, run: () => onNavigate("Investigation History") },
    { group: "Navigate", label: "Security & Academic Reports", hint: "PDF / CSV", icon: FileChartColumn, run: () => onNavigate("Reports") },
    ...EMAIL_PRESETS.slice(0, 3).map((p) => ({
      group: "Quick Attack Simulation",
      label: `Scan Email: ${p.label}`,
      hint: p.badge,
      icon: Zap,
      run: () => onRunEmailPreset(p)
    })),
    ...URL_PRESETS.slice(0, 2).map((u) => ({
      group: "Quick Attack Simulation",
      label: `Inspect URL: ${u.label}`,
      hint: u.tag,
      icon: Sparkles,
      run: () => onRunUrlPreset(u.url)
    })),
    { group: "Workspace Controls", label: `Switch Backdrop Theme (current: ${theme})`, hint: "Visual", icon: Palette, run: onCycleTheme },
    { group: "Workspace Controls", label: "Toggle Projector Presentation Mode", hint: "Display", icon: MonitorPlay, run: onToggleProjector },
    { group: "Workspace Controls", label: "Open Slides Deck & Viva Q&A Bank", hint: "6 Slides", icon: Presentation, run: onOpenDeck }
  ], [onNavigate, onRunEmailPreset, onRunUrlPreset, onCycleTheme, onToggleProjector, onOpenDeck, theme]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return commands;
    return commands.filter(
      (c) => c.label.toLowerCase().includes(q) || c.group.toLowerCase().includes(q) || c.hint.toLowerCase().includes(q)
    );
  }, [commands, query]);

  if (!open) return null;

  const grouped = filtered.reduce((acc, item) => {
    (acc[item.group] ||= []).push(item);
    return acc;
  }, {});

  return (
    <div className="modal-backdrop cmd-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="cmd-palette">
        <div className="cmd-input-row">
          <Search size={18} />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to view, run live threat simulation, or switch theme..."
            onKeyDown={(e) => {
              if (e.key === "Escape") onClose();
              if (e.key === "Enter" && filtered[0]) {
                filtered[0].run();
                onClose();
              }
            }}
          />
          <button className="icon-button" onClick={onClose} title="Close"><X size={16} /></button>
        </div>

        <div className="cmd-list">
          {Object.keys(grouped).length === 0 ? (
            <div className="cmd-empty">No commands match "{query}"</div>
          ) : (
            Object.entries(grouped).map(([group, items]) => (
              <div key={group} className="cmd-group">
                <div className="cmd-group-label">{group}</div>
                {items.map((item) => {
                  const Icon = item.icon;
                  return (
                    <button
                      key={item.label}
                      className="cmd-item"
                      onClick={() => {
                        item.run();
                        onClose();
                      }}
                    >
                      <Icon size={15} />
                      <span>{item.label}</span>
                      <kbd>{item.hint}</kbd>
                    </button>
                  );
                })}
              </div>
            ))
          )}
        </div>

        <div className="cmd-foot">
          <span><kbd>Enter</kbd> to run top result</span>
          <span><kbd>Esc</kbd> to dismiss</span>
        </div>
      </div>
    </div>
  );
}
