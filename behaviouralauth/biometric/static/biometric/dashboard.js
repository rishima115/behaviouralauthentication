/* Lightweight CSP-safe Canvas 2D charts for the Security Monitoring Dashboard. */
(function () {
  "use strict";

  function fitCanvas(canvas) {
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(300, Math.floor(rect.width));
    const h = Math.max(180, Math.floor(rect.height || 220));
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);
    return { ctx, w, h };
  }

  function drawLineSeries(ctx, points, color, maxVal, pad, pw, ph) {
    if (!points.length) return;
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.beginPath();
    points.forEach((val, idx) => {
      const x = pad.left + (points.length === 1 ? pw / 2 : (idx / (points.length - 1)) * pw);
      const y = pad.top + ph - (Math.min(maxVal, Math.max(0, val)) / maxVal) * ph;
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.stroke();
  }

  function drawRiskChart(canvas, payload) {
    const { ctx, w, h } = fitCanvas(canvas);
    const pad = { top: 24, right: 16, bottom: 32, left: 38 };
    const pw = w - pad.left - pad.right;
    const ph = h - pad.top - pad.bottom;

    ctx.fillStyle = "#111827";
    ctx.fillRect(0, 0, w, h);

    // Gridlines
    ctx.strokeStyle = "#1e293b";
    ctx.lineWidth = 1;
    ctx.font = "11px ui-monospace, monospace";
    ctx.fillStyle = "#94a3b8";
    [0, 25, 50, 75, 100].forEach((tick) => {
      const y = pad.top + ph - (tick / 100) * ph;
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(pad.left + pw, y);
      ctx.stroke();
      ctx.fillText(String(tick), 8, y + 4);
    });

    // Threshold markers
    ctx.setLineDash([4, 4]);
    ctx.strokeStyle = "rgba(245, 158, 11, 0.5)";
    const yMfa = pad.top + ph - 0.45 * ph;
    ctx.beginPath(); ctx.moveTo(pad.left, yMfa); ctx.lineTo(pad.left + pw, yMfa); ctx.stroke();
    ctx.strokeStyle = "rgba(239, 68, 68, 0.55)";
    const yKill = pad.top + ph - 0.75 * ph;
    ctx.beginPath(); ctx.moveTo(pad.left, yKill); ctx.lineTo(pad.left + pw, yKill); ctx.stroke();
    ctx.setLineDash([]);

    if (!payload.risk.length) {
      ctx.fillStyle = "#64748b";
      ctx.font = "13px system-ui, sans-serif";
      ctx.fillText("No scored behavioural samples yet.", pad.left + 20, pad.top + ph / 2);
      return;
    }

    drawLineSeries(ctx, payload.iforest, "#38bdf8", 100, pad, pw, ph);
    drawLineSeries(ctx, payload.ocsvm, "#f59e0b", 100, pad, pw, ph);
    drawLineSeries(ctx, payload.risk, "#10b981", 100, pad, pw, ph);

    // Legend
    const legend = [
      ["Risk Score", "#10b981"],
      ["IF Anomaly ×100", "#38bdf8"],
      ["SVM Anomaly ×100", "#f59e0b"],
    ];
    let lx = pad.left;
    ctx.font = "11px system-ui, sans-serif";
    legend.forEach(([label, color]) => {
      ctx.fillStyle = color;
      ctx.fillRect(lx, 7, 10, 4);
      ctx.fillStyle = "#cbd5e1";
      ctx.fillText(label, lx + 14, 13);
      lx += 120;
    });

    // Sparse x labels
    ctx.fillStyle = "#64748b";
    ctx.font = "10px ui-monospace, monospace";
    const step = Math.max(1, Math.floor(payload.labels.length / 6));
    payload.labels.forEach((lbl, idx) => {
      if (idx % step === 0 || idx === payload.labels.length - 1) {
        const x = pad.left + (payload.labels.length === 1 ? pw / 2 : (idx / (payload.labels.length - 1)) * pw);
        ctx.fillText(lbl, Math.max(pad.left, x - 14), h - 10);
      }
    });
  }

  function drawEventChart(canvas, payload) {
    const { ctx, w, h } = fitCanvas(canvas);
    const pad = { top: 14, right: 24, bottom: 14, left: 138 };
    const pw = w - pad.left - pad.right;
    const labels = payload.events_labels || [];
    const counts = payload.events_counts || [];

    ctx.fillStyle = "#111827";
    ctx.fillRect(0, 0, w, h);

    if (!labels.length) {
      ctx.fillStyle = "#64748b";
      ctx.font = "13px system-ui, sans-serif";
      ctx.fillText("No security events recorded yet.", 20, h / 2);
      return;
    }

    const maxCount = Math.max(...counts, 1);
    const rowH = Math.min(30, (h - pad.top - pad.bottom) / labels.length);
    labels.forEach((lbl, idx) => {
      const y = pad.top + idx * rowH;
      const barW = Math.max(6, (counts[idx] / maxCount) * pw);
      ctx.fillStyle = "#cbd5e1";
      ctx.font = "11px ui-monospace, monospace";
      ctx.fillText(lbl.slice(0, 18), 8, y + rowH * 0.62);
      ctx.fillStyle = idx === 0 ? "#38bdf8" : "#334155";
      ctx.fillRect(pad.left, y + 4, barW, Math.max(10, rowH - 10));
      ctx.fillStyle = "#e2e8f0";
      ctx.fillText(String(counts[idx]), pad.left + barW + 6, y + rowH * 0.62);
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    const dataEl = document.getElementById("dashboard-chart-data");
    if (!dataEl) return;
    let payload = null;
    try {
      payload = JSON.parse(dataEl.textContent);
    } catch (e) {
      return;
    }
    const riskCanvas = document.getElementById("chart-risk-trend");
    const evtCanvas = document.getElementById("chart-event-breakdown");
    if (riskCanvas) drawRiskChart(riskCanvas, payload);
    if (evtCanvas) drawEventChart(evtCanvas, payload);
  });
})();
