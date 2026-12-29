import React, { useEffect, useRef } from "react";

const THEME_PALETTES = {
  aurora: {
    node: "rgba(96, 178, 255, 0.58)",
    nodeAccent: "rgba(139, 92, 246, 0.65)",
    line: "56, 189, 248"
  },
  obsidian: {
    node: "rgba(125, 194, 255, 0.45)",
    nodeAccent: "rgba(56, 189, 248, 0.55)",
    line: "79, 143, 247"
  },
  emerald: {
    node: "rgba(52, 211, 153, 0.52)",
    nodeAccent: "rgba(45, 212, 191, 0.58)",
    line: "16, 185, 129"
  }
};

export default function AmbientBackground({ theme = "aurora", enabled = true }) {
  const canvasRef = useRef(null);

  useEffect(() => {
    if (!enabled) return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches;
    const palette = THEME_PALETTES[theme] || THEME_PALETTES.aurora;

    let rafId = null;
    let width = (canvas.width = window.innerWidth);
    let height = (canvas.height = window.innerHeight);

    const pointer = { x: -9999, y: -9999 };
    const nodeCount = Math.min(68, Math.max(28, Math.floor((width * height) / 28000)));
    const nodes = Array.from({ length: nodeCount }, (_, idx) => ({
      x: Math.random() * width,
      y: Math.random() * height,
      vx: (Math.random() - 0.5) * (reduced ? 0.04 : 0.28),
      vy: (Math.random() - 0.5) * (reduced ? 0.04 : 0.28),
      r: idx % 4 === 0 ? 2.4 : 1.5,
      accent: idx % 4 === 0
    }));

    const onResize = () => {
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
    };
    const onMove = (e) => {
      pointer.x = e.clientX;
      pointer.y = e.clientY;
    };
    const onLeave = () => {
      pointer.x = -9999;
      pointer.y = -9999;
    };

    window.addEventListener("resize", onResize);
    window.addEventListener("mousemove", onMove, { passive: true });
    window.addEventListener("mouseout", onLeave);

    const render = () => {
      ctx.clearRect(0, 0, width, height);

      // Update nodes
      for (const n of nodes) {
        n.x += n.vx;
        n.y += n.vy;
        if (n.x < -20) n.x = width + 20;
        if (n.x > width + 20) n.x = -20;
        if (n.y < -20) n.y = height + 20;
        if (n.y > height + 20) n.y = -20;
      }

      // Draw proximity links
      const maxDist = 148;
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const dist = Math.hypot(dx, dy);
          if (dist < maxDist) {
            const alpha = (1 - dist / maxDist) * 0.16;
            ctx.strokeStyle = `rgba(${palette.line}, ${alpha.toFixed(3)})`;
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.stroke();
          }
        }

        // Interactive cursor tether
        const pdx = a.x - pointer.x;
        const pdy = a.y - pointer.y;
        const pdist = Math.hypot(pdx, pdy);
        if (pdist < 165) {
          const alpha = (1 - pdist / 165) * 0.3;
          ctx.strokeStyle = `rgba(${palette.line}, ${alpha.toFixed(3)})`;
          ctx.lineWidth = 1.1;
          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(pointer.x, pointer.y);
          ctx.stroke();
        }
      }

      // Draw nodes
      for (const n of nodes) {
        ctx.fillStyle = n.accent ? palette.nodeAccent : palette.node;
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fill();
      }

      if (!reduced) {
        rafId = window.requestAnimationFrame(render);
      }
    };

    render();

    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
      window.removeEventListener("resize", onResize);
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseout", onLeave);
    };
  }, [theme, enabled]);

  return (
    <div className={`ambient-layer theme-${theme}`} aria-hidden="true">
      <div className="ambient-aurora orb-1" />
      <div className="ambient-aurora orb-2" />
      <div className="ambient-aurora orb-3" />
      <div className="ambient-grid" />
      {enabled && <canvas ref={canvasRef} className="ambient-canvas" />}
      <div className="ambient-vignette" />
    </div>
  );
}
