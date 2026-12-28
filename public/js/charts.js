// Pure SVG Cyber-Ops Data Visualizations (Zero External Dependencies)

export function tierColor(score) {
  if (score >= 80) return '#ff2a5f';
  if (score >= 60) return '#ff6b2b';
  if (score >= 35) return '#ffb000';
  return '#00ff9c';
}

export function renderRiskGauge(score = 0, size = 132) {
  const s = Math.max(0, Math.min(100, Number(score) || 0));
  const color = tierColor(s);
  const r = size * 0.39;
  const cx = size / 2;
  const cy = size / 2;
  const circumference = 2 * Math.PI * r;
  const arc = circumference * 0.75;
  const offset = arc - (s / 100) * arc;
  const tier = s >= 80 ? 'CRITICAL' : s >= 60 ? 'HIGH' : s >= 35 ? 'MEDIUM' : 'LOW';
  const ticks = [];
  for (let i = 0; i <= 12; i++) {
    const angle = (135 + (i / 12) * 270) * (Math.PI / 180);
    const x1 = cx + Math.cos(angle) * (r - size * 0.08);
    const y1 = cy + Math.sin(angle) * (r - size * 0.08);
    const x2 = cx + Math.cos(angle) * (r - size * 0.055);
    const y2 = cy + Math.sin(angle) * (r - size * 0.055);
    ticks.push(`<line x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="rgba(0,229,255,0.35)" stroke-width="1" />`);
  }

  return `
    <svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" aria-label="Overall Risk Score ${s} out of 100" style="filter:drop-shadow(0 0 8px rgba(0,255,156,0.12));">
      <defs>
        <filter id="neonGlow" x="-40%" y="-40%" width="180%" height="180%">
          <feGaussianBlur stdDeviation="2.5" result="blur" />
          <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
        </filter>
      </defs>
      <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="rgba(0,229,255,0.14)" stroke-width="${size * 0.07}"
        stroke-dasharray="${arc} ${circumference}" stroke-linecap="butt"
        transform="rotate(135 ${cx} ${cy})" />
      ${ticks.join('')}
      <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${color}" stroke-width="${size * 0.075}"
        stroke-dasharray="${arc} ${circumference}" stroke-dashoffset="${offset}" stroke-linecap="butt"
        filter="url(#neonGlow)"
        transform="rotate(135 ${cx} ${cy})" style="transition: stroke-dashoffset 0.5s ease;" />
      <text x="${cx}" y="${cy + 4}" text-anchor="middle" fill="#f1fff9" font-family="JetBrains Mono, monospace" font-size="${size * 0.24}" font-weight="800">${s}</text>
      <text x="${cx}" y="${cy + size * 0.18}" text-anchor="middle" fill="${color}" font-family="JetBrains Mono, monospace" font-size="${size * 0.08}" font-weight="700" letter-spacing="1.5">${tier}</text>
    </svg>
  `;
}

export function renderTrendChart(points = []) {
  if (!points.length) {
    return '<div class="muted mono" style="padding:40px 0;text-align:center;">&gt; NO TREND TELEMETRY AVAILABLE</div>';
  }
  const w = 640;
  const h = 215;
  const padL = 36;
  const padR = 16;
  const padT = 18;
  const padB = 30;
  const innerW = w - padL - padR;
  const innerH = h - padT - padB;
  const maxVal = 100;

  const xAt = (i) => padL + (points.length === 1 ? innerW / 2 : (i / (points.length - 1)) * innerW);
  const yAt = (v) => padT + innerH - (Math.max(0, Math.min(maxVal, v)) / maxVal) * innerH;

  const coords = points.map((p, i) => [xAt(i), yAt(p.riskIndex)]);
  const linePath = coords.map((c, i) => `${i === 0 ? 'M' : 'L'} ${c[0].toFixed(1)} ${c[1].toFixed(1)}`).join(' ');
  const areaPath = `${linePath} L ${coords[coords.length - 1][0].toFixed(1)} ${(padT + innerH).toFixed(1)} L ${coords[0][0].toFixed(1)} ${(padT + innerH).toFixed(1)} Z`;

  const gridLines = [0, 25, 50, 75, 100].map((val) => {
    const y = yAt(val).toFixed(1);
    return `
      <line x1="${padL}" y1="${y}" x2="${w - padR}" y2="${y}" stroke="rgba(0,229,255,0.12)" stroke-dasharray="2 5" />
      <text x="${padL - 8}" y="${Number(y) + 4}" text-anchor="end" fill="#556c7a" font-family="JetBrains Mono, monospace" font-size="10">${val}</text>
    `;
  }).join('');

  const bars = points.map((p, i) => {
    const bh = Math.min(innerH * 0.65, (p.alerts || 0) * 6.5);
    const x = xAt(i) - 8;
    const y = padT + innerH - bh;
    return `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="16" height="${bh.toFixed(1)}" rx="1" fill="rgba(0,229,255,0.16)" stroke="rgba(0,229,255,0.4)" stroke-width="0.8"><title>${p.label}: ${p.alerts} alerts</title></rect>`;
  }).join('');

  const dots = points.map((p, i) => {
    const [x, y] = coords[i];
    const c = tierColor(p.riskIndex);
    return `
      <circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="4" fill="${c}" stroke="#05080f" stroke-width="2">
        <title>${p.label}: Risk Index ${p.riskIndex}/100 • ${p.alerts} alerts • ${p.blocked} blocked</title>
      </circle>
      <text x="${x.toFixed(1)}" y="${h - 8}" text-anchor="middle" fill="#8ea7b5" font-family="JetBrains Mono, monospace" font-size="10">${p.label.toUpperCase()}</text>
    `;
  }).join('');

  return `
    <svg viewBox="0 0 ${w} ${h}" style="width:100%;height:auto;display:block;" role="img" aria-label="Risk Index and Alert Volume Trend">
      <defs>
        <linearGradient id="riskArea" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#00ff9c" stop-opacity="0.24" />
          <stop offset="100%" stop-color="#00e5ff" stop-opacity="0.01" />
        </linearGradient>
      </defs>
      ${gridLines}
      ${bars}
      <path d="${areaPath}" fill="url(#riskArea)" />
      <path d="${linePath}" fill="none" stroke="#00ff9c" stroke-width="2.2" stroke-linejoin="miter" stroke-linecap="square" />
      ${dots}
    </svg>
  `;
}

export function computeRiskHeatmap(risks = [], mode = 'residual') {
  const matrix = Array.from({ length: 5 }, () => Array.from({ length: 5 }, () => 0));
  for (const r of risks) {
    if (r.status === 'Mitigated') continue;
    const rawL = mode === 'inherent' ? (r.inherentLikelihood ?? r.likelihood ?? 1) : (r.residualLikelihood ?? r.likelihood ?? 1);
    const rawI = mode === 'inherent' ? (r.inherentImpact ?? r.impact ?? 1) : (r.residualImpact ?? r.impact ?? 1);
    const lIdx = Math.max(0, Math.min(4, Math.round(Number(rawL) || 1) - 1));
    const iIdx = Math.max(0, Math.min(4, Math.round(Number(rawI) || 1) - 1));
    matrix[4 - lIdx][iIdx] += 1;
  }
  return matrix;
}

export function renderHeatmap(heatmap = [], options = {}) {
  const { activeL = null, activeI = null } = options;
  const cellStyle = (l, imp, count) => {
    const score = l * imp;
    const boost = count > 0 ? 0.16 : 0;
    if (score >= 16) return { bg: `rgba(255, 42, 95, ${0.22 + boost})`, border: `rgba(255, 42, 95, ${count > 0 ? 0.72 : 0.25})` };
    if (score >= 12) return { bg: `rgba(255, 107, 43, ${0.18 + boost})`, border: `rgba(255, 107, 43, ${count > 0 ? 0.65 : 0.22})` };
    if (score >= 6) return { bg: `rgba(255, 176, 0, ${0.12 + boost})`, border: `rgba(255, 176, 0, ${count > 0 ? 0.58 : 0.2})` };
    return { bg: `rgba(0, 255, 156, ${0.09 + boost})`, border: `rgba(0, 255, 156, ${count > 0 ? 0.5 : 0.18})` };
  };

  let html = '<div class="heatmap-wrap"><div class="heatmap-grid">';
  for (let r = 0; r < 5; r++) {
    const likelihood = 5 - r;
    html += `<div class="hm-label">L${likelihood}</div>`;
    for (let c = 0; c < 5; c++) {
      const impact = c + 1;
      const count = heatmap?.[r]?.[c] || 0;
      const st = cellStyle(likelihood, impact, count);
      const isSelected = activeL === likelihood && activeI === impact;
      const isHot = count > 0 && likelihood * impact >= 16;
      html += `<button type="button" class="hm-cell ${count === 0 ? 'empty' : ''} ${isSelected ? 'selected' : ''} ${isHot ? 'active-hot' : ''}" data-hm-l="${likelihood}" data-hm-i="${impact}" style="background:${st.bg};border-color:${st.border};" title="Coordinate L${likelihood}×I${impact} (Score ${likelihood * impact}): ${count} active risk(s)"><span>${count || '·'}</span><span class="hm-coord">L${likelihood}I${impact}</span></button>`;
    }
  }
  html += '<div class="hm-label" style="color:var(--text-dim);">L/I</div>';
  for (let c = 1; c <= 5; c++) html += `<div class="hm-label">I${c}</div>`;
  html += '</div></div>';
  return html;
}
