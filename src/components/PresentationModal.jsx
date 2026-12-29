import React, { useState } from "react";
import {
  ChevronLeft, ChevronRight, HelpCircle, Play, Presentation, Sparkles, X
} from "lucide-react";
import { PRESENTATION_SLIDES, VIVA_QA } from "../data/samples";
import { Pill } from "./ui";

export default function PresentationModal({ onClose, onRunDemo }) {
  const [slideIdx, setSlideIdx] = useState(0);
  const [showViva, setShowViva] = useState(false);

  const slide = PRESENTATION_SLIDES[slideIdx];

  return (
    <div className="modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="modal presentation-modal">
        <div className="modal-head">
          <div>
            <span className="eyebrow"><Presentation size={12} style={{ verticalAlign: "middle", marginRight: 5 }} /> SEMESTER PROJECT PRESENTATION DECK</span>
            <h2>Slide {slide.step} of {PRESENTATION_SLIDES.length}: {slide.title}</h2>
            <p className="slide-subtitle">{slide.subtitle}</p>
          </div>
          <button className="icon-button" onClick={onClose}><X size={19} /></button>
        </div>

        <div className="slide-dots">
          {PRESENTATION_SLIDES.map((s, idx) => (
            <button
              key={s.step}
              className={`slide-dot ${idx === slideIdx ? "active" : ""}`}
              onClick={() => setSlideIdx(idx)}
            >
              {s.step}. {s.title.split(" ")[0]}
            </button>
          ))}
        </div>

        {!showViva ? (
          <div className="slide-body">
            <ul className="slide-points">
              {slide.points.map((pt, i) => (
                <li key={i}><span>{i + 1}</span><p>{pt}</p></li>
              ))}
            </ul>

            <div className="viva-tip">
              <Sparkles size={15} />
              <div>
                <b>Presenter Tip:</b> {slide.vivaTip}
              </div>
            </div>
          </div>
        ) : (
          <div className="viva-list">
            {VIVA_QA.map((item, idx) => (
              <div key={idx} className="viva-card">
                <b>Q{idx + 1}: {item.q}</b>
                <p>{item.a}</p>
              </div>
            ))}
          </div>
        )}

        <div className="presentation-footer">
          <div className="presentation-nav">
            <button
              className="btn btn-secondary"
              disabled={slideIdx === 0}
              onClick={() => setSlideIdx((i) => Math.max(0, i - 1))}
            >
              <ChevronLeft size={15} /> Prev
            </button>
            <button
              className="btn btn-secondary"
              disabled={slideIdx === PRESENTATION_SLIDES.length - 1}
              onClick={() => setSlideIdx((i) => Math.min(PRESENTATION_SLIDES.length - 1, i + 1))}
            >
              Next <ChevronRight size={15} />
            </button>
            <button
              className={`btn btn-secondary ${showViva ? "active-policy" : ""}`}
              onClick={() => setShowViva((v) => !v)}
            >
              <HelpCircle size={15} /> {showViva ? "Back to Slide" : "Viva Q&A Bank"}
            </button>
          </div>

          <button
            className="btn btn-primary"
            onClick={() => onRunDemo(slide.demoTarget)}
          >
            <Play size={15} /> {slide.demoTarget.label}
          </button>
        </div>
      </div>
    </div>
  );
}
