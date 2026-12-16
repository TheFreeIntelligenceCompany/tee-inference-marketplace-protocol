// TIMP explainer: every frame is drawn from code. renderAt(t) paints second t of the film.
// Scene times and word times come from timing.js (generated from the narration's timestamps),
// so each animation lands on the word that names it. Real values are from the repo:
// protocol/deployments/base-sepolia*.json, protocol/FRONTEND_SPEC.md, protocol/timp/wire.py.
const W = 1920, H = 1080, CX = 960, CY = 500;
const C = document.getElementById('c'), X = C.getContext('2d');
const L = document.createElement('canvas'); L.width = W; L.height = H; const g = L.getContext('2d');
const B = document.createElement('canvas'); B.width = W / 4; B.height = H / 4; const bctx = B.getContext('2d');
const SANS = '"Geist", sans-serif', MONO = '"Mono", monospace';
const COL = { bg: '#04060b', ink: '#eef2f7', dim: '#7c879a', faint: '#273042', teal: '#5ff0d2', amber: '#ffb547', red: '#ff5468', blue: '#3d78ff' };
const TINT = { problem: [255, 84, 104], title: [140, 160, 200], vault: [95, 240, 210], fingerprint: [95, 240, 210], tunnel: [95, 240, 210],
  meter: [95, 240, 210], tab: [255, 181, 71], batch: [61, 120, 255], recover: [255, 84, 104], live: [61, 120, 255], close: [95, 240, 210] };

const REAL = {
  mrtd: '2a674327c50218dba880066b349b8d559d749ed68dce33fd651c184a877d084b07a9e583767a7ad5da13ed91deec2b70',
  contract: '0xA54538446Add7a6cCbb62087eA9a433eA712806e', meter: '0x205cD21c5DC3D79a78296E4Ac1461183358679fF',
  tls: '0xaffe9f788dde935df691d0d10640b0d2e458206a362309e1472ea5a04694f00f',
  tx: '0x23f6a7df5f462474a2d4c4c59949c8959be24e549127b383dfac6caf16e63135', block: 70431126, gas: 630214, gasPerJob: 78776,
};
const short = (h, a = 6, b = 4) => h.slice(0, a) + '…' + h.slice(-b);
const QUESTION = 'Here are my lab results. What do they mean?';
const ANSWER = 'Everything is in the normal range. Your iron is a little low.';

// ---------- timing
const T = window.TIMING;
const S = {};
T.scenes.forEach((s, i) => { S[s.id] = s; s.i = i; s.start = i ? s.at - 0.45 : 0; });
T.scenes.forEach((s, i) => { s.end = i + 1 < T.scenes.length ? T.scenes[i + 1].start : T.total; });
const norm = (w) => w.toLowerCase().replace(/[^a-z0-9]/g, '');
function w(id, word, n = 0, end = false) {
  const s = S[id]; let k = 0;
  for (const [txt, a, b] of s.words) if (norm(txt).startsWith(word) && k++ === n) return s.at + (end ? b : a);
  console.error('missing word', id, word); return s.at;
}

// ---------- helpers
const clamp = (v, a = 0, b = 1) => Math.max(a, Math.min(b, v));
const lerp = (a, b, p) => a + (b - a) * p;
const ramp = (t, a, d) => clamp((t - a) / d);
const eo = (p) => 1 - Math.pow(1 - p, 3);
const eio = (p) => (p < 0.5 ? 4 * p * p * p : 1 - Math.pow(-2 * p + 2, 3) / 2);
const ex = (p) => (p >= 1 ? 1 : 1 - Math.pow(2, -10 * p));
const back = (p) => { const c1 = 1.70158, c3 = c1 + 1; return 1 + c3 * Math.pow(p - 1, 3) + c1 * Math.pow(p - 1, 2); };
const hash = (a, b = 0) => { const s = Math.sin(a * 12.9898 + b * 78.233) * 43758.5453; return s - Math.floor(s); };
function rng(seed) { return () => { seed |= 0; seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
const rgba = (c, a) => `rgba(${c[0]},${c[1]},${c[2]},${a})`;
const HEX = '0123456789abcdef';
const GLY = 'ABCDEFGHJKLMNPQRSTUVWXYZ0123456789#$%&@*+=<>?';

function text(c, s, x, y, o = {}) {
  c.save(); c.globalAlpha *= o.a ?? 1;
  c.font = `${o.w || 500} ${o.size || 32}px ${o.mono ? MONO : SANS}`;
  c.fillStyle = o.color || COL.ink; c.textAlign = o.align || 'left'; c.textBaseline = o.base || 'alphabetic';
  c.letterSpacing = (o.ls || 0) + 'px';
  if (o.glow) { c.shadowColor = o.glow; c.shadowBlur = o.blur || 24; }
  c.fillText(s, x, y); c.restore();
}
function measure(c, s, o) { c.save(); c.font = `${o.w || 500} ${o.size || 32}px ${o.mono ? MONO : SANS}`; c.letterSpacing = (o.ls || 0) + 'px'; const m = c.measureText(s).width; c.restore(); return m; }
function scramble(str, p, t, seed = 1, set = HEX) {
  const n = Math.floor(p * str.length); let out = '';
  for (let i = 0; i < str.length; i++) out += i < n ? str[i] : set[Math.floor(hash(i + seed, Math.floor(t * 24)) * set.length)];
  return out;
}
function pill(c, label, x, y, color, a = 1, o = {}) {
  const size = o.size || 22; const pad = 18; const wd = measure(c, label, { size, mono: true, w: 500, ls: 2 }) + pad * 2;
  const hgt = size + 22; const x0 = o.align === 'center' ? x - wd / 2 : o.align === 'right' ? x - wd : x;
  c.save(); c.globalAlpha *= a; c.fillStyle = rgba(hexRgb(color), 0.12); c.strokeStyle = color; c.lineWidth = 1.5;
  c.beginPath(); c.roundRect(x0, y - hgt / 2, wd, hgt, hgt / 2); c.fill(); c.stroke(); c.restore();
  text(c, label, x0 + pad, y + 1, { size, mono: true, color, a, base: 'middle', ls: 2 });
  return wd;
}
function hexRgb(h) { const n = parseInt(h.slice(1), 16); return [(n >> 16) & 255, (n >> 8) & 255, n & 255]; }
function bubble(c, s, x, y, o = {}) {
  const size = o.size || 30, pad = 26, wd = Math.min(o.max || 760, measure(c, s, { size }) + pad * 2), hgt = size + 40;
  const x0 = o.right ? x - wd : x;
  c.save(); c.globalAlpha *= o.a ?? 1;
  c.fillStyle = o.bg || COL.ink; c.shadowColor = o.glow || 'rgba(0,0,0,.5)'; c.shadowBlur = 30;
  c.beginPath(); c.roundRect(x0, y - hgt / 2, wd, hgt, [hgt / 2, hgt / 2, o.right ? 8 : hgt / 2, o.right ? hgt / 2 : 8]); c.fill(); c.restore();
  if (!o.noText) text(c, s, x0 + pad, y + 1, { size, color: o.fg || '#0b0f17', base: 'middle', a: o.a ?? 1, w: 500 });
  return { x0, wd, hgt };
}
function corners(c, x, y, wd, hg, color, a = 1, len = 26) {
  c.save(); c.globalAlpha *= a; c.strokeStyle = color; c.lineWidth = 2.5; c.beginPath();
  for (const [px, py, dx, dy] of [[x, y, 1, 1], [x + wd, y, -1, 1], [x, y + hg, 1, -1], [x + wd, y + hg, -1, -1]]) {
    c.moveTo(px + dx * len, py); c.lineTo(px, py); c.lineTo(px, py + dy * len);
  }
  c.stroke(); c.restore();
}

// ---------- 3D
function camera(yaw, pitch, dist, fov, cx = CX, cy = CY) {
  const cyw = Math.cos(yaw), syw = Math.sin(yaw), cp = Math.cos(pitch), sp = Math.sin(pitch);
  return ([x, y, z]) => {
    const x1 = x * cyw - z * syw, z1 = x * syw + z * cyw;
    const y1 = y * cp - z1 * sp, z2 = y * sp + z1 * cp;
    const zz = z2 + dist, s = fov / zz; return [cx + x1 * s, cy - y1 * s, zz];
  };
}
const BOXF = [[0, 1, 2, 3], [4, 5, 6, 7], [0, 1, 5, 4], [2, 3, 7, 6], [1, 2, 6, 5], [0, 3, 7, 4]];
function boxVerts([x, y, z], [sx, sy, sz]) {
  const v = []; for (const [a, b, d] of [[-1, -1, -1], [1, -1, -1], [1, -1, 1], [-1, -1, 1], [-1, 1, -1], [1, 1, -1], [1, 1, 1], [-1, 1, 1]]) v.push([x + a * sx, y + b * sy, z + d * sz]);
  return v;
}
function box(c, P, center, size, o = {}) {
  const pv = boxVerts(center, size).map(P);
  const faces = BOXF.map((f) => ({ f, z: f.reduce((s, i) => s + pv[i][2], 0) / 4, top: f === BOXF[1] })).sort((a, b) => b.z - a.z);
  c.save(); c.globalAlpha *= o.a ?? 1; c.lineJoin = 'round';
  for (const { f, top } of faces) {
    c.beginPath(); f.forEach((i, k) => (k ? c.lineTo(pv[i][0], pv[i][1]) : c.moveTo(pv[i][0], pv[i][1]))); c.closePath();
    if (o.fill) { c.fillStyle = top && o.topFill ? o.topFill : o.fill; c.fill(); }
    if (o.stroke) { c.strokeStyle = o.stroke; c.lineWidth = o.lw || 1.5; c.stroke(); }
  }
  c.restore(); return pv;
}
const EDGES = [[0, 1], [1, 2], [2, 3], [3, 0], [4, 5], [5, 6], [6, 7], [7, 4], [0, 4], [1, 5], [2, 6], [3, 7]];
function wireCube(c, P, center, s, color, p = 1, a = 1, lw = 2.5) {
  const pv = boxVerts(center, [s, s, s]).map(P);
  c.save(); c.globalAlpha *= a; c.strokeStyle = color; c.lineWidth = lw; c.shadowColor = color; c.shadowBlur = 18; c.lineCap = 'round';
  EDGES.forEach(([i, j], k) => {
    const q = clamp(p * EDGES.length - k * 0.6); if (q <= 0) return;
    c.beginPath(); c.moveTo(pv[i][0], pv[i][1]); c.lineTo(lerp(pv[i][0], pv[j][0], q), lerp(pv[i][1], pv[j][1], q)); c.stroke();
  });
  c.restore(); return pv;
}
function glassCube(c, P, center, s, color, a) {
  const pv = boxVerts(center, [s, s, s]).map(P);
  const faces = BOXF.map((f) => ({ f, z: f.reduce((q, i) => q + pv[i][2], 0) / 4 })).sort((x, y) => y.z - x.z);
  c.save(); c.globalAlpha *= a; c.fillStyle = color;
  for (const { f } of faces) { c.beginPath(); f.forEach((i, k) => (k ? c.lineTo(pv[i][0], pv[i][1]) : c.moveTo(pv[i][0], pv[i][1]))); c.closePath(); c.fill(); }
  c.restore();
}
// The AI inside the vault: a small graph whose edges carry pulses.
const NET = (() => { const r = rng(7), n = []; for (let i = 0; i < 18; i++) n.push([(r() * 2 - 1) * 0.7, (r() * 2 - 1) * 0.7, (r() * 2 - 1) * 0.7]);
  const e = []; for (let i = 0; i < n.length; i++) for (let j = i + 1; j < n.length; j++) { const d = Math.hypot(n[i][0] - n[j][0], n[i][1] - n[j][1], n[i][2] - n[j][2]); if (d < 0.62) e.push([i, j, r()]); }
  return { n, e }; })();
function brain(c, P, center, s, t, a = 1, color = COL.teal) {
  const pts = NET.n.map(([x, y, z]) => P([center[0] + x * s, center[1] + y * s, center[2] + z * s]));
  c.save(); c.globalAlpha *= a; c.strokeStyle = rgba(hexRgb(color), 0.35); c.lineWidth = 1.2;
  for (const [i, j] of NET.e) { c.beginPath(); c.moveTo(pts[i][0], pts[i][1]); c.lineTo(pts[j][0], pts[j][1]); c.stroke(); }
  c.fillStyle = color; c.shadowColor = color; c.shadowBlur = 14;
  for (const [i, j, ph] of NET.e) { const q = (t * 0.9 + ph) % 1; c.beginPath(); c.arc(lerp(pts[i][0], pts[j][0], q), lerp(pts[i][1], pts[j][1], q), 2.6, 0, 7); c.fill(); }
  pts.forEach((p, k) => { c.beginPath(); c.arc(p[0], p[1], 3.5 + 1.5 * Math.sin(t * 3 + k), 0, 7); c.fill(); });
  c.restore();
}
function chip(c, P, a, glow = 0) {
  box(c, P, [0, -0.32, 0], [2.6, 0.12, 2.6], { fill: '#0d1320', topFill: '#141c2c', stroke: 'rgba(124,135,154,.55)', a });
  // pins
  c.save(); c.globalAlpha *= a; c.strokeStyle = 'rgba(180,190,205,.55)'; c.lineWidth = 2;
  for (let k = -9; k <= 9; k++) {
    const u = k * 0.26;
    for (const [p, q] of [[[u, -0.4, 2.6], [u, -0.4, 2.9]], [[u, -0.4, -2.6], [u, -0.4, -2.9]], [[2.6, -0.4, u], [2.9, -0.4, u]], [[-2.6, -0.4, u], [-2.9, -0.4, u]]]) {
      const A = P(p), Bp = P(q); c.beginPath(); c.moveTo(A[0], A[1]); c.lineTo(Bp[0], Bp[1]); c.stroke();
    }
  }
  c.restore();
  box(c, P, [0, -0.15, 0], [1.3, 0.06, 1.3], { fill: '#18233a', topFill: rgba([95, 240, 210], 0.08 + glow * 0.25), stroke: rgba([95, 240, 210], 0.35 + glow * 0.5), a });
  // circuit traces on the die
  c.save(); c.globalAlpha *= a * (0.4 + glow * 0.6); c.strokeStyle = COL.teal; c.lineWidth = 1;
  const r = rng(3);
  for (let k = 0; k < 14; k++) { const x0 = (r() * 2 - 1) * 1.2, z0 = (r() * 2 - 1) * 1.2, x1 = x0 + (r() - 0.5) * 0.8; const A = P([x0, -0.085, z0]), Bp = P([x1, -0.085, z0]), Cc = P([x1, -0.085, z0 + (r() - 0.5) * 0.8]);
    c.beginPath(); c.moveTo(A[0], A[1]); c.lineTo(Bp[0], Bp[1]); c.lineTo(Cc[0], Cc[1]); c.stroke(); }
  c.restore();
}

// ---------- icons
function eye(c, x, y, r, open, color) {
  c.save(); c.strokeStyle = color; c.fillStyle = color; c.lineWidth = 4; c.shadowColor = color; c.shadowBlur = 20;
  c.beginPath(); c.moveTo(x - r, y); c.quadraticCurveTo(x, y - r * 0.9 * open, x + r, y); c.quadraticCurveTo(x, y + r * 0.9 * open, x - r, y); c.stroke();
  c.beginPath(); c.arc(x, y, r * 0.3 * open, 0, 7); c.fill(); c.restore();
}
function padlock(c, x, y, s, open, color, a = 1) {
  c.save(); c.globalAlpha *= a; c.strokeStyle = color; c.fillStyle = color; c.lineWidth = s * 0.14; c.shadowColor = color; c.shadowBlur = 16;
  c.beginPath(); c.arc(x, y - s * 0.35 - open * s * 0.35, s * 0.36, Math.PI, 0); c.lineTo(x + s * 0.36, y - s * 0.1 - open * s * 0.35); c.moveTo(x - s * 0.36, y - s * 0.35 - open * s * 0.35); c.lineTo(x - s * 0.36, y - s * 0.1 - (open > 0.01 ? open * s * 0.6 : 0)); c.stroke();
  c.beginPath(); c.roundRect(x - s * 0.55, y - s * 0.2, s * 1.1, s * 0.85, s * 0.14); c.fill();
  c.fillStyle = COL.bg; c.beginPath(); c.arc(x, y + s * 0.18, s * 0.11, 0, 7); c.fill(); c.restore();
}
function keyIcon(c, x, y, s, color, rot = 0) {
  c.save(); c.translate(x, y); c.rotate(rot); c.strokeStyle = color; c.lineWidth = s * 0.16; c.shadowColor = color; c.shadowBlur = 18; c.lineCap = 'round';
  c.beginPath(); c.arc(-s * 0.55, 0, s * 0.32, 0, 7); c.moveTo(-s * 0.23, 0); c.lineTo(s * 0.75, 0); c.moveTo(s * 0.45, 0); c.lineTo(s * 0.45, s * 0.3); c.moveTo(s * 0.7, 0); c.lineTo(s * 0.7, s * 0.22); c.stroke(); c.restore();
}
function cursor(c, x, y, s, color) {
  c.save(); c.translate(x, y); c.fillStyle = color; c.strokeStyle = COL.bg; c.lineWidth = 2; c.beginPath();
  c.moveTo(0, 0); c.lineTo(0, s); c.lineTo(s * 0.28, s * 0.74); c.lineTo(s * 0.48, s * 1.12); c.lineTo(s * 0.62, s * 1.04); c.lineTo(s * 0.43, s * 0.68); c.lineTo(s * 0.78, s * 0.68); c.closePath(); c.fill(); c.stroke(); c.restore();
}
function coin(c, x, y, r, spin, a = 1) {
  const sx = Math.max(0.12, Math.abs(Math.cos(spin)));
  c.save(); c.globalAlpha *= a; c.translate(x, y); c.scale(sx, 1);
  const gr = c.createLinearGradient(-r, -r, r, r); gr.addColorStop(0, '#ffd27d'); gr.addColorStop(1, '#e08a12');
  c.fillStyle = gr; c.shadowColor = COL.amber; c.shadowBlur = 24; c.beginPath(); c.arc(0, 0, r, 0, 7); c.fill();
  c.shadowBlur = 0; c.strokeStyle = 'rgba(255,255,255,.55)'; c.lineWidth = 2; c.beginPath(); c.arc(0, 0, r * 0.78, 0, 7); c.stroke();
  c.fillStyle = '#5a3500'; c.font = `700 ${r * 1.1}px ${SANS}`; c.textAlign = 'center'; c.textBaseline = 'middle'; c.fillText('$', 0, r * 0.05); c.restore();
}
function laptop(c, x, y, s, color, a = 1) {
  c.save(); c.globalAlpha *= a; c.strokeStyle = color; c.lineWidth = 4; c.shadowColor = color; c.shadowBlur = 14; c.lineJoin = 'round';
  c.beginPath(); c.roundRect(x - s * 0.8, y - s * 0.6, s * 1.6, s * 1.0, 8); c.stroke();
  c.beginPath(); c.moveTo(x - s * 1.05, y + s * 0.5); c.lineTo(x + s * 1.05, y + s * 0.5); c.stroke(); c.restore();
}
function receipt(c, x, y, wd, rows, o = {}) {
  const hg = 70 + rows.length * 42 + (o.extra || 0);
  c.save(); c.globalAlpha *= o.a ?? 1; c.translate(x, y); c.rotate(o.rot || 0);
  c.shadowColor = 'rgba(0,0,0,.6)'; c.shadowBlur = 40; c.fillStyle = '#eef2f7';
  c.beginPath(); c.moveTo(0, 0); c.lineTo(wd, 0); c.lineTo(wd, hg);
  for (let k = 0; k < 12; k++) c.lineTo(wd - (k + 0.5) * wd / 12, hg + (k % 2 ? 0 : -10)); c.lineTo(0, hg); c.closePath(); c.fill(); c.shadowBlur = 0;
  text(c, o.title || 'RECEIPT', 28, 46, { size: 22, mono: true, color: '#0b0f17', ls: 4, w: 700 });
  rows.forEach(([k, v, col], i) => {
    const yy = 96 + i * 42; text(c, k, 28, yy, { size: 22, color: '#4a5468' }); text(c, v, wd - 28, yy, { size: 22, mono: true, color: col || '#0b0f17', align: 'right' });
  });
  c.restore(); return hg;
}
function stamp(c, x, y, r, p, label, color) {
  if (p <= 0) return; const s = lerp(2.2, 1, back(clamp(p)));
  c.save(); c.translate(x, y); c.rotate(-0.22); c.scale(s, s); c.globalAlpha *= clamp(p * 3);
  c.strokeStyle = color; c.lineWidth = 4; c.beginPath(); c.arc(0, 0, r, 0, 7); c.stroke(); c.lineWidth = 1.5; c.beginPath(); c.arc(0, 0, r - 8, 0, 7); c.stroke();
  c.fillStyle = color; c.font = `700 ${r * 0.38}px ${MONO}`; c.textAlign = 'center'; c.textBaseline = 'middle'; c.letterSpacing = '3px'; c.fillText(label, 0, 1); c.restore();
}

// ---------- background
const DUST = (() => { const r = rng(11), a = []; for (let i = 0; i < 260; i++) a.push([r() * W, r() * H, 0.2 + r() * 0.8, r() * 6.28]); return a; })();
const GRAIN = [0, 1, 2, 3].map((k) => { const o = document.createElement('canvas'); o.width = o.height = 256; const c = o.getContext('2d'); const d = c.createImageData(256, 256); const r = rng(100 + k);
  for (let i = 0; i < d.data.length; i += 4) { const v = r() * 255; d.data[i] = d.data[i + 1] = d.data[i + 2] = v; d.data[i + 3] = 255; } c.putImageData(d, 0, 0); return o; });
function background(c, t, tint, tintA) {
  c.fillStyle = COL.bg; c.fillRect(0, 0, W, H);
  const gr = c.createRadialGradient(CX, CY, 0, CX, CY, 1100); gr.addColorStop(0, rgba(tint, 0.16 * tintA)); gr.addColorStop(0.55, rgba(tint, 0.04 * tintA)); gr.addColorStop(1, 'rgba(0,0,0,0)');
  c.fillStyle = gr; c.fillRect(0, 0, W, H);
  // dot grid with slow parallax
  c.fillStyle = 'rgba(124,135,154,.10)'; const off = (t * 6) % 48;
  for (let y = -48; y < H + 48; y += 48) for (let x = -48; x < W + 48; x += 48) c.fillRect(x + off, y + off * 0.5, 2, 2);
  for (const [x, y, z, ph] of DUST) {
    const xx = (x + t * 14 * z) % W, yy = (y - t * 6 * z + H) % H;
    c.fillStyle = rgba(tint, 0.15 + 0.35 * z * (0.5 + 0.5 * Math.sin(t * 1.3 + ph))); c.beginPath(); c.arc(xx, yy, 0.6 + z * 1.6, 0, 7); c.fill();
  }
}

// ---------- particle text (title + close)
let TITLE_PTS = [];
function textPoints(str, size, step) {
  const o = document.createElement('canvas'); o.width = W; o.height = 420; const c = o.getContext('2d');
  c.font = `700 ${size}px ${SANS}`; c.letterSpacing = size * 0.06 + 'px'; c.textAlign = 'center'; c.textBaseline = 'middle'; c.fillStyle = '#fff'; c.fillText(str, W / 2, 210);
  const d = c.getImageData(0, 0, W, 420).data, pts = [], r = rng(5);
  for (let y = 0; y < 420; y += step) for (let x = 0; x < W; x += step) if (d[(y * W + x) * 4 + 3] > 140) pts.push([x - W / 2, y - 210, r() * 6.28, r(), r()]);
  return pts;
}
function particleWord(c, cx, cy, p, t, color, spread = 900) {
  c.save(); c.fillStyle = color; c.shadowColor = color; c.shadowBlur = 8;
  for (const [x, y, ang, d, d2] of TITLE_PTS) {
    const q = eio(clamp((p - d * 0.35) / 0.65)); const rad = spread * (0.4 + d2);
    const sx = cx + Math.cos(ang) * rad, sy = cy + Math.sin(ang) * rad * 0.6;
    const px = lerp(sx, cx + x, q) + Math.sin(t * 2 + d * 20) * 2 * (1 - q), py = lerp(sy, cy + y, q);
    c.globalAlpha = 0.25 + 0.75 * q; c.fillRect(px - 1.6, py - 1.6, 3.2, 3.2);
  }
  c.restore();
}

// ======================= scenes =======================
const SC = {};

SC.problem = (c, t) => {
  const s = S.problem, tGo = w('problem', 'go'), tCant = w('problem', 'cant'), tRead = w('problem', 'read'), tSwap = w('problem', 'swap'), tCharge = w('problem', 'charge');
  // the person's question
  const bx = 150, by = 470; const ba = eo(ramp(t, 0.4, 0.6)) * (1 - ramp(t, tGo + QUESTION.length * 0.022 + 0.1, 0.5));
  c.save(); c.translate(0, (1 - ba) * 30);
  const bb = bubble(c, QUESTION, bx, by, { a: ba, noText: true, size: 30, max: 900 });
  const chars = [...QUESTION]; let xx = bx + 26; const pos = [];
  c.font = `500 30px ${SANS}`; for (const ch of chars) { pos.push(xx); xx += c.measureText(ch).width; }
  c.restore();
  text(c, 'you', bx + 8, by - 64, { size: 20, mono: true, color: COL.dim, ls: 3, a: ba });
  // the server: someone else's computer
  const mx = 1440, my = 210, mw = 360, mh = 520, ma = eo(ramp(t, 1.0, 0.8));
  c.save(); c.globalAlpha *= ma; c.translate(0, (1 - ma) * 40);
  const gr = c.createLinearGradient(mx, my, mx + mw, my + mh); gr.addColorStop(0, '#161d2b'); gr.addColorStop(1, '#090c13');
  c.fillStyle = gr; c.strokeStyle = 'rgba(124,135,154,.4)'; c.lineWidth = 2; c.beginPath(); c.roundRect(mx, my, mw, mh, 14); c.fill(); c.stroke();
  for (let k = 0; k < 9; k++) {
    const yy = my + 30 + k * 54; c.fillStyle = '#0d121c'; c.beginPath(); c.roundRect(mx + 22, yy, mw - 44, 38, 6); c.fill();
    for (let j = 0; j < 4; j++) { const on = hash(k * 7 + j, Math.floor(t * 7)) > 0.45; c.fillStyle = on ? (j === 0 ? '#5ff0d2' : '#3d78ff') : '#1d2535'; c.beginPath(); c.arc(mx + 44 + j * 20, yy + 19, 4, 0, 7); c.fill(); }
    c.fillStyle = '#1a2130'; c.fillRect(mx + 140, yy + 16, mw - 190, 6);
  }
  // fog of not knowing
  const fog = eo(ramp(t, tCant, 0.8));
  c.fillStyle = `rgba(4,6,11,${0.78 * fog})`; c.beginPath(); c.roundRect(mx, my, mw, mh, 14); c.fill();
  text(c, '?', mx + mw / 2, my + mh / 2 + 50, { size: 200, w: 700, color: COL.dim, align: 'center', a: fog * (1 - ramp(t, tRead - 0.2, 0.4)) * 0.8 });
  c.restore();
  text(c, "someone else's computer", mx + mw / 2, my + mh + 50, { size: 22, mono: true, color: COL.dim, align: 'center', ls: 2, a: ma });
  // the words fly over, letter by letter
  const fly = 1.15;
  chars.forEach((ch, i) => {
    const t0 = tGo - 0.15 + i * 0.022, q = clamp((t - t0) / fly);
    if (q <= 0) { text(c, ch, pos[i], by + 1, { size: 30, color: '#0b0f17', base: 'middle', a: eo(ramp(t, 0.4, 0.6)) }); return; }
    if (q >= 1) return;
    const e = eio(q), tx = mx + 60 + hash(i) * (mw - 120), ty = my + 80 + hash(i, 3) * (mh - 160);
    const x = (1 - e) * (1 - e) * pos[i] + 2 * (1 - e) * e * lerp(pos[i], tx, 0.5) + e * e * tx;
    const y = (1 - e) * (1 - e) * by + 2 * (1 - e) * e * (by - 260 - hash(i, 9) * 160) + e * e * ty;
    text(c, ch, x, y, { size: 30, color: COL.ink, base: 'middle', a: 1 - q * q, glow: COL.ink, blur: 14 });
  });
  // the bubble empties after the words leave
  // threats, one per word
  const threat = (t0, label, y, draw) => {
    const p = eo(ramp(t, t0, 0.5)); if (p <= 0) return;
    draw(p); pill(c, label, 1400 - (1 - p) * 40, y, COL.red, p, { size: 22, align: 'right' });
  };
  threat(tRead, 'THEY READ IT', 300, (p) => eye(c, mx + mw / 2, my + 140, 70, p, COL.red));
  threat(tSwap, 'THEY SWAP THE MODEL', 470, (p) => {
    const lbl = t < tSwap + 0.7 ? scramble('deepseek-v4.1', 1 - ramp(t, tSwap, 0.7), t, 4, GLY) : scramble('cheaper-7b', ramp(t, tSwap + 0.7, 0.6), t, 9, GLY);
    c.fillStyle = 'rgba(4,6,11,.85)'; c.beginPath(); c.roundRect(mx + 30, my + 238, mw - 60, 56, 8); c.fill();
    text(c, lbl, mx + mw / 2, my + 268, { size: 24, mono: true, color: t < tSwap + 0.7 ? COL.ink : COL.red, align: 'center', base: 'middle' });
  });
  threat(tCharge, 'THEY SET THE PRICE', 640, (p) => {
    const v = 0.0009 * Math.pow(10, 4 * eo(ramp(t, tCharge, 1.8)));
    c.fillStyle = 'rgba(4,6,11,.85)'; c.beginPath(); c.roundRect(mx + 30, my + 360, mw - 60, 80, 8); c.fill();
    text(c, '$' + v.toFixed(v < 1 ? 4 : 2), mx + mw / 2, my + 402, { size: 46, mono: true, color: COL.red, align: 'center', base: 'middle', glow: COL.red, blur: 18 });
  });
};

SC.title = (c, t) => {
  const s = S.title, lt = t - s.start, tCheck = w('title', 'check'), tTrust = w('title', 'trust');
  // shockwave from the collapse
  const sw = ramp(lt, 0, 1.2);
  if (sw < 1) { c.save(); c.strokeStyle = rgba([95, 240, 210], 0.8 * (1 - sw)); c.lineWidth = 3 + 20 * (1 - sw); c.beginPath(); c.arc(CX, 420, 40 + 1100 * eo(sw), 0, 7); c.stroke(); c.restore();
    c.save(); c.fillStyle = `rgba(255,255,255,${0.9 * (1 - ramp(lt, 0, 0.35))})`; c.beginPath(); c.arc(CX, 420, 60 * (1 - sw) + 4, 0, 7); c.fill(); c.restore(); }
  const p = ramp(lt, 0.15, 1.9);
  particleWord(c, CX, 400, p, t, COL.ink);
  const solid = ramp(lt, 1.8, 0.6);
  text(c, 'TIMP', CX, 400, { size: 300, w: 700, align: 'center', base: 'middle', ls: 18, a: solid, glow: 'rgba(95,240,210,.55)', blur: 40 });
  const sub = 'TEE Inference Marketplace Protocol';
  text(c, scramble(sub, ramp(lt, 1.2, 1.2), t, 2, GLY).slice(0, Math.ceil(sub.length * ramp(lt, 1.0, 0.4))), CX, 595, { size: 28, mono: true, color: COL.dim, align: 'center', ls: 6 });
  text(c, 'a marketplace for private AI', CX, 660, { size: 34, color: COL.ink, align: 'center', a: eo(ramp(t, w('title', 'marketplace'), 0.5)) });
  // check, instead of trust
  const pc = eo(ramp(t, tCheck, 0.45)), pt = eo(ramp(t, tTrust, 0.45));
  pill(c, 'CHECK ✓', CX - 40, 760, COL.teal, pc, { size: 30 });
  if (pt > 0) {
    const wd = measure(c, 'TRUST', { size: 30, mono: true, ls: 2 }) + 36, x0 = CX - 40 - wd - 30 - (1 - pt) * 20;
    pill(c, 'TRUST', x0, 760, COL.dim, pt * 0.8, { size: 30 });
    const k = eo(ramp(t, tTrust + 0.25, 0.4)); c.save(); c.strokeStyle = COL.red; c.lineWidth = 4; c.beginPath(); c.moveTo(x0 + 8, 760); c.lineTo(x0 + 8 + (wd - 16) * k, 760); c.stroke(); c.restore();
  }
};

SC.vault = (c, t) => {
  const s = S.vault, lt = t - s.start, tVault = w('vault', 'vault'), tIntel = w('vault', 'intel'), tNot = w('vault', 'not'), tSee = w('vault', 'see');
  const zoom = lerp(1, 1.18, eio(ramp(t, tVault, 2.5)));
  const P = camera(0.6 + lt * 0.07, 0.5, 11, 760 * zoom, CX, 560);
  const ca = eo(ramp(lt, 0, 1));
  chip(c, P, ca, ramp(t, tVault - 0.5, 1.5));
  // the vault rises out of the die
  const vp = ramp(t, tVault - 0.2, 1.3), lift = lerp(0, 1.2, eo(vp));
  if (vp > 0) {
    // hit test pulse
    const hit = Math.max(0, 1 - Math.abs(t - (tSee + 0.15)) / 0.5);
    glassCube(c, P, [0, lift, 0], 1.05, rgba(hit > 0 ? [255, 84, 104] : [95, 240, 210], 0.05 + hit * 0.18), vp);
    brain(c, P, [0, lift, 0], 1.05, t, ramp(t, tVault + 0.6, 0.8));
    wireCube(c, P, [0, lift, 0], 1.05, hit > 0.3 ? COL.red : COL.teal, vp, 1, 2.5 + hit * 3);
    // light beam from die
    const A = P([0, -0.09, 0]), Bt = P([0, lift, 0]);
    const gr = c.createLinearGradient(A[0], A[1], Bt[0], Bt[1]); gr.addColorStop(0, rgba([95, 240, 210], 0.4 * vp)); gr.addColorStop(1, 'rgba(95,240,210,0)');
    c.fillStyle = gr; c.fillRect(A[0] - 120, Bt[1], 240, A[1] - Bt[1]);
  }
  // label
  const la = eo(ramp(t, tIntel, 0.5)); const anchor = P([1.05, lift + 1.05, 1.05]);
  if (la > 0) {
    c.save(); c.globalAlpha *= la; c.strokeStyle = COL.teal; c.lineWidth = 1.5; c.beginPath(); c.moveTo(anchor[0], anchor[1]); c.lineTo(anchor[0] + 120, anchor[1] - 80); c.lineTo(anchor[0] + 380, anchor[1] - 80); c.stroke(); c.restore();
    text(c, 'Intel secure enclave', anchor[0] + 130, anchor[1] - 96, { size: 30, w: 600, a: la });
    text(c, 'TDX · TRUST DOMAIN', anchor[0] + 130, anchor[1] - 50, { size: 20, mono: true, color: COL.teal, ls: 3, a: la });
  }
  text(c, 'the AI runs in here', CX, 140, { size: 44, w: 600, align: 'center', a: eo(ramp(t, tVault + 0.3, 0.6)) * (1 - ramp(t, tNot - 0.4, 0.4)) });
  // the machine's owner tries to look in
  const op = ramp(t, tNot - 0.1, tSee + 0.15 - tNot + 0.1), opBack = eo(ramp(t, tSee + 0.15, 0.9));
  if (op > 0) {
    const cc = P([0, lift, 0]); const tgt = [cc[0] - 190, cc[1] + 10]; const sx = 260, sy = 760;
    const q = eio(op); const x = lerp(sx, tgt[0] - 20, q) - opBack * 220, y = lerp(sy, tgt[1], q) + opBack * 120;
    cursor(c, x, y, 54, op >= 1 ? COL.red : COL.ink);
    text(c, 'the machine’s owner', x + 46, y + 92, { size: 22, mono: true, color: COL.dim, ls: 1 });
    const na = ramp(t, tSee + 0.15, 0.3);
    if (na > 0) {
      text(c, 'NO ACCESS', CX, 140, { size: 44, mono: true, w: 700, color: COL.red, align: 'center', ls: 10, a: na, glow: COL.red, blur: 26 });
      for (let k = 0; k < 3; k++) { const rp = ramp(t, tSee + 0.15 + k * 0.12, 0.9); if (rp > 0 && rp < 1) { c.save(); c.strokeStyle = rgba([255, 84, 104], 1 - rp); c.lineWidth = 3; c.beginPath(); c.arc(tgt[0], tgt[1], 20 + rp * 160, 0, 7); c.stroke(); c.restore(); } }
    }
  }
};

SC.fingerprint = (c, t) => {
  const s = S.fingerprint, lt = t - s.start;
  const tFp = w('fingerprint', 'fingerprint'), tChecks = w('fingerprint', 'checks'), tChanged = w('fingerprint', 'changed'), tMatch = w('fingerprint', 'match'), tNever = w('fingerprint', 'never');
  const P = camera(0.6 + lt * 0.1, 0.45, 11, 520, 380, 470);
  const va = eo(ramp(lt, 0, 0.8));
  glassCube(c, P, [0, 0, 0], 1.05, 'rgba(95,240,210,.06)', va); brain(c, P, [0, 0, 0], 1.05, t, va); wireCube(c, P, [0, 0, 0], 1.05, COL.teal, 1, va);
  // fingerprint glyph emerges
  const fp = ramp(t, tFp - 0.3, 1.4); const fx = 380, fy = 470;
  if (fp > 0) {
    c.save(); c.strokeStyle = COL.teal; c.lineWidth = 2.6; c.lineCap = 'round'; c.shadowColor = COL.teal; c.shadowBlur = 14;
    const r = rng(21); const fade = 1 - ramp(t, tChecks, 0.6) * 0.6;
    c.globalAlpha = fade;
    for (let k = 0; k < 11; k++) {
      const rad = 14 + k * 9, q = clamp(fp * 1.6 - k * 0.06); const a0 = r() * 6.28, gap = 0.3 + r() * 0.6;
      c.beginPath(); c.ellipse(fx, fy, rad, rad * 1.3, 0.15, a0, a0 + (6.28 - gap) * q); c.stroke();
    }
    c.restore();
    text(c, 'signed by the hardware', fx, 720, { size: 24, mono: true, color: COL.teal, align: 'center', ls: 2, a: eo(ramp(t, w('fingerprint', 'signed'), 0.5)) });
  }
  // the comparison panel
  const px = 820, py = 250, pa = eo(ramp(t, tFp + 0.2, 0.6));
  if (pa <= 0) return;
  const rows = [REAL.mrtd.slice(0, 48), REAL.mrtd.slice(48)];
  const scan = ramp(t, tChecks + 0.1, 1.6), bad = 61; // the char that flips in the tamper demo
  const tampered = t > tChanged + 0.2;
  const label = (s2, y, col) => text(c, s2, px, y, { size: 20, mono: true, color: col || COL.dim, ls: 3, a: pa });
  label('FROM THE CHIP', py);
  label('EXPECTED · base-sepolia-registry.json', py + 210);
  const cw = 19.2;
  const drawHex = (str, y0, isChip) => {
    for (let i = 0; i < str.length; i++) {
      const row = Math.floor(i / 48), col = i % 48, x = px + col * cw, y = y0 + 52 + row * 44;
      let ch = str[i];
      const checked = scan * 96 > i;
      let color = checked ? COL.teal : COL.ink;
      if (isChip && i === bad && tampered) { ch = 'f'; color = COL.red; }
      if (!isChip && i === bad && tampered) color = COL.red;
      text(c, ch, x, y, { size: 30, mono: true, color, a: pa, glow: checked ? (color === COL.red ? COL.red : COL.teal) : null, blur: 10 });
    }
  };
  const chipStr = scramble(REAL.mrtd, ramp(t, tFp + 0.2, 1.2), t, 5);
  drawHex(chipStr, py, true); drawHex(REAL.mrtd, py + 210, false);
  if (scan > 0 && scan < 1) { const i = Math.floor(scan * 96), x = px + (i % 48) * cw; c.save(); c.fillStyle = 'rgba(95,240,210,.25)'; c.fillRect(x - 4, py + 22, cw + 4, 330); c.restore(); }
  // verdict
  const ok = eo(ramp(t, tChecks + 1.75, 0.4)) * (tampered ? 0 : 1);
  if (ok > 0) pill(c, 'MATCH ✓  VERIFIED', px, py + 450, COL.teal, ok, { size: 30 });
  if (tampered) {
    const m = eo(ramp(t, tChanged + 0.2, 0.4));
    pill(c, 'NO MATCH ✗  BLOCKED', px, py + 450, COL.red, m, { size: 30 });
    // the message stays home
    const na = eo(ramp(t, tNever - 0.3, 0.5));
    if (na > 0) {
      const bounce = Math.abs(Math.sin(ramp(t, tNever - 0.3, 0.8) * Math.PI)) * 40;
      const bx = 1290 + bounce;
      bubble(c, 'your words', bx, py + 452, { size: 26, a: na, right: false });
      padlock(c, bx - 40, py + 462, 34, 0, COL.red, na);
    }
  }
};

SC.tunnel = (c, t) => {
  const s = S.tunnel, lt = t - s.start, tTalk = w('tunnel', 'talk'), tSealed = w('tunnel', 'sealed'), tOnly = w('tunnel', 'only');
  const speed = 6 + 10 * ramp(t, tTalk, 1.5);
  const ox = CX, oy = 470, N = 26, sp = 1.2;
  const dist = (lt * 6 + Math.max(0, t - tTalk) * speed * 0.6);
  const lockGlow = eo(ramp(t, tSealed, 0.6));
  // vault glow at the far end
  const core = c.createRadialGradient(ox, oy, 0, ox, oy, 240); core.addColorStop(0, `rgba(190,255,240,${0.9})`); core.addColorStop(0.2, 'rgba(95,240,210,.45)'); core.addColorStop(1, 'rgba(95,240,210,0)');
  c.fillStyle = core; c.beginPath(); c.arc(ox, oy, 240, 0, 7); c.fill();
  for (let k = N - 1; k >= 0; k--) {
    const z = ((k * sp - dist % sp) + sp * 0.2); if (z < 0.08) continue; const sc = 520 / z; if (sc > 3000) continue;
    const r = 1.6 * sc, a = clamp(1 - z / (N * sp)) * clamp(z * 1.5);
    c.save(); c.translate(ox, oy); c.rotate(k * 0.06 + lt * 0.05);
    c.strokeStyle = rgba(lockGlow > 0 ? [95, 240, 210] : [140, 160, 200], a * (0.35 + 0.5 * lockGlow)); c.lineWidth = Math.max(1, sc * 0.006);
    c.beginPath(); c.roundRect(-r * 1.25, -r, r * 2.5, r * 2, r * 0.35); c.stroke();
    if (lockGlow > 0 && k % 5 === 0) padlock(c, 0, -r - 0.05 * r, Math.max(6, sc * 0.08), 0, COL.teal, a * lockGlow * 0.8);
    c.restore();
  }
  // streaks
  for (let k = 0; k < 70; k++) {
    const ang = hash(k) * 6.28, z = ((hash(k, 2) * 30 - dist * 2) % 30 + 30) % 30 + 0.5, z2 = z + 0.6 + speed * 0.05;
    const r1 = 900 / z, r2 = 900 / z2; c.strokeStyle = `rgba(95,240,210,${clamp(0.6 - z / 40) * 0.8})`; c.lineWidth = 1.5;
    c.beginPath(); c.moveTo(ox + Math.cos(ang) * r1 * 1.25, oy + Math.sin(ang) * r1); c.lineTo(ox + Math.cos(ang) * r2 * 1.25, oy + Math.sin(ang) * r2); c.stroke();
  }
  // the question flies in
  const fq = ramp(t, tTalk - 0.1, 1.6);
  if (fq > 0 && fq < 1) {
    const e = Math.pow(fq, 1.6), sc = lerp(1.6, 0.02, e);
    c.save(); c.translate(lerp(CX, ox, e), lerp(820, oy, e)); c.scale(sc, sc); bubble(c, QUESTION, -440, 0, { size: 30, a: 1 - fq * fq * 0.5, max: 900 }); c.restore();
  }
  if (lockGlow > 0) {
    text(c, 'sealed end to end', CX, 150, { size: 44, w: 600, align: 'center', a: lockGlow, glow: 'rgba(95,240,210,.6)', blur: 30 });
    text(c, 'only the vault holds the key  ·  ' + short(REAL.tls, 8, 4), CX, 200, { size: 20, mono: true, color: COL.teal, align: 'center', ls: 2, a: lockGlow });
  }
  // the reply streams back fast
  const rp = ramp(t, tOnly + 0.2, 1.4);
  if (rp > 0) {
    const n = Math.ceil(ANSWER.length * rp); const a = eo(ramp(t, tOnly + 0.1, 0.3));
    c.save(); c.globalAlpha *= a; c.fillStyle = 'rgba(10,16,26,.92)'; c.strokeStyle = 'rgba(95,240,210,.55)'; c.lineWidth = 1.5; c.beginPath(); c.roundRect(CX - 560, 760, 1120, 92, 46); c.fill(); c.stroke(); c.restore();
    text(c, ANSWER.slice(0, n) + (rp < 1 ? '▍' : ''), CX - 520, 807, { size: 32, base: 'middle', a, color: COL.ink });
  }
};

function odometer(c, x, y, value, p, size, color) {
  const v = value * eo(p), digits = Math.round(v).toLocaleString('en-US');
  text(c, digits, x, y, { size, mono: true, w: 500, color, align: 'right', glow: color, blur: 18 });
}
SC.meter = (c, t) => {
  const s = S.meter, lt = t - s.start;
  const tMeter = w('meter', 'meter'), tReads = w('meter', 'reads'), tWrites = w('meter', 'writes'), tSigns = w('meter', 'signs'), tLimit = w('meter', 'limit'), tNever = w('meter', 'never');
  const fa = eo(ramp(lt, 0, 0.6));
  const px = 210, py = 210, pw = 760, ph = 470;
  corners(c, px, py, pw, ph, COL.teal, fa, 34);
  text(c, 'INSIDE THE VAULT', px + 30, py + 50, { size: 20, mono: true, color: COL.teal, ls: 4, a: fa });
  brain(c, camera(lt * 0.3, 0.4, 6, 300, px + pw - 120, py + 110), [0, 0, 0], 0.9, t, fa * 0.8);
  text(c, 'words read', px + 30, py + 170, { size: 30, color: COL.dim, a: fa });
  text(c, 'words written', px + 30, py + 290, { size: 30, color: COL.dim, a: fa });
  c.save(); c.globalAlpha *= fa; odometer(c, px + pw - 40, py + 180, 1000, ramp(t, tReads - 0.2, 1.2), 84, COL.ink); odometer(c, px + pw - 40, py + 300, 284, ramp(t, tWrites - 0.2, 1.4), 84, COL.ink); c.restore();
  text(c, 'MeterCounts(uncached=1000, cached=0, visible=284, reasoning=0)', px + 30, py + ph - 36, { size: 18, mono: true, color: COL.dim, a: fa * eo(ramp(t, tMeter, 0.6)) });
  // the signed receipt slides out
  const rp = eo(ramp(t, tSigns - 0.3, 0.9));
  if (rp > 0) {
    const rx = lerp(px + pw - 380, 1080, rp), ry = 170;
    receipt(c, rx, ry, 560, [['words read', '1,000'], ['words written', '284'], ['price', '$0.50 / $1.50 per 1M'], ['charge', '926 µUSDC', '#0a7a62'], ['signed by vault', short(REAL.meter)]], { a: clamp(rp * 2), rot: lerp(0.08, -0.02, rp) });
    stamp(c, rx + 440, ry + 330, 62, ramp(t, tSigns + 0.5, 0.45), 'SIGNED', '#0a7a62');
  }
  // spending limit bar
  const la = eo(ramp(t, tLimit - 0.4, 0.5));
  if (la > 0) {
    const bx = 210, by = 800, bw = 1500, cap = 0.8; // limit 2,000 µUSDC at 80% of the track
    c.save(); c.globalAlpha *= la; c.fillStyle = '#121a28'; c.beginPath(); c.roundRect(bx, by - 14, bw, 28, 14); c.fill();
    const want = 0.463 * cap + (t > tNever ? 0.4 * Math.sin(ramp(t, tNever, 0.9) * Math.PI) : 0);
    const fill = Math.min(cap, lerp(0, want, eo(ramp(t, tLimit, 0.9)))), hitCap = want > cap - 0.002 && t > tNever;
    const gr = c.createLinearGradient(bx, 0, bx + bw, 0); gr.addColorStop(0, '#2bb89c'); gr.addColorStop(1, COL.teal);
    c.fillStyle = gr; c.shadowColor = COL.teal; c.shadowBlur = 16; c.beginPath(); c.roundRect(bx, by - 14, Math.max(28, bw * fill), 28, 14); c.fill(); c.shadowBlur = 0;
    const kx = bx + bw * cap; c.fillStyle = hitCap ? '#fff' : COL.amber; c.shadowColor = COL.amber; c.shadowBlur = hitCap ? 40 : 14; c.fillRect(kx - 3, by - 34, 6, 68); c.restore();
    text(c, 'your limit', kx, by - 52, { size: 24, color: COL.amber, align: 'center', a: la });
    text(c, 'charged', bx, by - 38, { size: 24, color: COL.teal, a: la });
  }
};

SC.tab = (c, t) => {
  const s = S.tab, lt = t - s.start;
  const tPay = w('tab', 'pay'), tBase = w('tab', 'base'), tFill = w('tab', 'fill'), tNo = w('tab', 'theres');
  // the tank
  const tx = 260, ty = 230, tw = 420, th = 520, fa = eo(ramp(lt, 0, 0.6));
  const level = eo(ramp(t, tFill, 1.6));
  c.save(); c.globalAlpha *= fa;
  c.save(); c.beginPath(); c.roundRect(tx, ty, tw, th, 40); c.clip();
  const surf = ty + th - level * th * 0.78;
  const gr = c.createLinearGradient(0, surf, 0, ty + th); gr.addColorStop(0, 'rgba(255,181,71,.65)'); gr.addColorStop(1, 'rgba(224,138,18,.25)');
  c.fillStyle = gr; c.beginPath(); c.moveTo(tx, ty + th);
  for (let x = 0; x <= tw; x += 10) c.lineTo(tx + x, surf + Math.sin(x * 0.03 + t * 3) * 8 * (0.3 + level));
  c.lineTo(tx + tw, ty + th); c.closePath(); c.fill(); c.restore();
  c.strokeStyle = 'rgba(238,242,247,.45)'; c.lineWidth = 3; c.beginPath(); c.roundRect(tx, ty, tw, th, 40); c.stroke();
  c.restore();
  text(c, 'your prepaid tab', tx + tw / 2, ty - 60, { size: 34, w: 600, align: 'center', a: fa });
  text(c, 'DeliveryChannel · ' + short(REAL.contract), tx + tw / 2, ty + th + 50, { size: 20, mono: true, color: COL.dim, align: 'center', ls: 1, a: fa });
  text(c, '$' + (10 * level).toFixed(2), tx + tw / 2, ty + th / 2 + 40, { size: 76, mono: true, w: 500, align: 'center', a: fa * clamp(level * 3), glow: COL.amber, blur: 24 });
  pill(c, 'USDC', tx + tw / 2 - 120, ty + th / 2 + 110, COL.amber, eo(ramp(t, tPay + 0.4, 0.5)), { size: 22 });
  pill(c, 'BASE', tx + tw / 2 + 20, ty + th / 2 + 110, COL.blue, eo(ramp(t, tBase, 0.5)), { size: 22 });
  // coins drop in
  for (let k = 0; k < 6; k++) {
    const t0 = tFill - 0.4 + k * 0.18, q = ramp(t, t0, 0.8); if (q <= 0 || q >= 1) continue;
    coin(c, tx + tw / 2 + (hash(k) - 0.5) * 200, lerp(60, ty + th - level * th * 0.6, q * q), 38, t * 6 + k, 1 - ramp(q, 0.85, 0.15));
  }
  // answers fly by, nothing touches the chain
  const ra = eo(ramp(t, tNo - 0.6, 0.6));
  if (ra > 0) {
    const n = Math.floor(Math.max(0, t - (tNo - 0.6)) * 7);
    c.save(); c.beginPath(); c.rect(860, 170, 900, 520); c.clip();
    for (let k = Math.max(0, n - 9); k <= n; k++) {
      const age = (t - (tNo - 0.6)) * 7 - k; const y = 660 - age * 64;
      bubble(c, k % 2 ? 'answer ' + (k + 1) : 'question ' + (k + 1), k % 2 ? 900 : 1700, y, { size: 24, right: !(k % 2), a: ra * clamp(1 - age / 9), bg: k % 2 ? '#1a2436' : COL.ink, fg: k % 2 ? COL.ink : '#0b0f17' });
    }
    c.restore();
    text(c, 'blockchain transactions per answer', 1310, 790, { size: 26, color: COL.dim, align: 'center', a: ra });
    text(c, '0', 1310, 900, { size: 110, mono: true, w: 500, color: COL.teal, align: 'center', base: 'alphabetic', a: ra, glow: COL.teal, blur: 30 });
  }
};

SC.batch = (c, t) => {
  const s = S.batch, lt = t - s.start;
  const tGather = w('batch', 'gathers'), tEight = w('batch', 'eight'), tTenth = w('batch', 'tenth'), tProvider = w('batch', 'provider'), tMeasured = w('batch', 'measured'), tApproved = w('batch', 'approved');
  const P = camera(-0.22 + lt * 0.03, 0.38, 16, 900, 1300, 700), SP = 3.6;
  // chain of earlier blocks sliding left
  const slide = eo(ramp(t, tEight + 0.3, 1.0));
  for (let k = -4; k <= 0; k++) {
    const x = k * SP - slide * SP; if (k === 0) continue;
    box(c, P, [x, 0, 0], [0.9, 0.9, 0.9], { fill: 'rgba(30,60,140,.35)', topFill: 'rgba(61,120,255,.30)', stroke: 'rgba(61,120,255,.7)', a: clamp(1 + (x + 10) / 4) });
    const A = P([x + 0.9, 0, 0]), Bp = P([x + SP - 0.9, 0, 0]); c.strokeStyle = rgba([61, 120, 255], 0.6 * clamp(1 + (x + 10) / 4)); c.lineWidth = 2; c.beginPath(); c.moveTo(A[0], A[1]); c.lineTo(Bp[0], Bp[1]); c.stroke();
  }
  // the new block
  const nb = [-slide * SP, 0, 0], fillB = ramp(t, tGather + 0.4, 1.6);
  box(c, P, nb, [0.9, 0.9, 0.9], { fill: rgba([30, 60, 140], 0.25 + 0.45 * fillB), topFill: rgba([61, 120, 255], 0.2 + 0.5 * fillB), stroke: COL.blue, lw: 2.5, a: eo(ramp(lt, 0, 0.6)) });
  const bc = P(nb);
  // eight receipts gather into the block
  for (let k = 0; k < 8; k++) {
    const sx = 170 + (k % 4) * 150, sy = 300 + Math.floor(k / 4) * 230;
    const t0 = tGather + 0.1 + k * 0.12, q = eio(ramp(t, t0, 0.9));
    const appear = eo(ramp(lt, 0.2 + k * 0.08, 0.5));
    if (q >= 1) continue;
    const x = lerp(sx, bc[0] - 50, q), y = lerp(sy, bc[1] - 60, q) - Math.sin(q * Math.PI) * 180;
    c.save(); c.translate(x, y); c.scale(lerp(1, 0.25, q), lerp(1, 0.25, q));
    c.globalAlpha *= appear; c.fillStyle = COL.ink; c.beginPath(); c.roundRect(0, 0, 110, 150, 8); c.fill();
    for (let j = 0; j < 4; j++) { c.fillStyle = '#9aa4b5'; c.fillRect(14, 22 + j * 24, 82 - (j % 2) * 26, 6); }
    c.strokeStyle = '#0a7a62'; c.lineWidth = 3; c.beginPath(); c.arc(78, 120, 16, 0, 7); c.stroke(); c.restore();
  }
  if (lt < 2.2 || t < tGather) text(c, 'signed receipts', 470, 230, { size: 26, mono: true, color: COL.dim, align: 'center', ls: 2, a: eo(ramp(lt, 0.3, 0.5)) * (1 - ramp(t, tGather, 0.4)) });
  // labels
  const ea = eo(ramp(t, Math.max(tEight, tGather + 1.6), 0.5));
  text(c, '8 answers', 200, 250, { size: 80, w: 700, a: ea });
  text(c, '1 transaction', 200, 340, { size: 80, w: 700, color: COL.blue, a: ea, glow: COL.blue, blur: 26 });
  text(c, `block ${REAL.block.toLocaleString('en-US')} · tx ${short(REAL.tx, 8, 4)}`, 200, 392, { size: 20, mono: true, color: COL.dim, a: ea });
  const ta = eo(ramp(t, tTenth - 0.2, 0.5));
  text(c, '≈ $0.0012 each', 200, 490, { size: 64, mono: true, w: 500, color: COL.amber, a: ta, glow: COL.amber, blur: 24 });
  text(c, `${REAL.gas.toLocaleString('en-US')} gas ÷ 8 = ${REAL.gasPerJob.toLocaleString('en-US')} per answer`, 200, 536, { size: 20, mono: true, color: COL.dim, a: ta });
  // provider is paid only with both signatures
  const pa = eo(ramp(t, tProvider - 0.3, 0.5));
  if (pa > 0) {
    const px = 1660, py = 300;
    c.save(); c.globalAlpha *= pa; c.strokeStyle = COL.ink; c.lineWidth = 2; c.beginPath(); c.roundRect(px - 90, py - 60, 180, 120, 14); c.stroke(); c.restore();
    text(c, 'provider', px, py + 8, { size: 28, w: 600, align: 'center', base: 'middle', a: pa });
    pill(c, 'MEASURED BY THE VAULT ✓', 1520, py - 30, COL.teal, eo(ramp(t, tMeasured, 0.4)), { size: 20, align: 'right' });
    pill(c, 'APPROVED BY YOU ✓', 1520, py + 30, COL.teal, eo(ramp(t, tApproved, 0.4)), { size: 20, align: 'right' });
    const ca = ramp(t, tApproved + 0.3, 1.5);
    for (let k = 0; k < 5; k++) { const q = clamp(ca * 1.6 - k * 0.15); if (q <= 0 || q >= 1) continue; coin(c, lerp(bc[0], px, eio(q)), lerp(bc[1] + 60, py - 10, eio(q)) - Math.sin(q * Math.PI) * 80, 22, t * 8 + k, 1 - q * q); }
  }
};

SC.recover = (c, t) => {
  const s = S.recover, lt = t - s.start;
  const tDrops = w('recover', 'drops'), tLocked = w('recover', 'locked'), tKey = w('recover', 'key'), tOpen = w('recover', 'open');
  const ux = 300, uy = 360, vx = 1620, vy = 360, fa = eo(ramp(lt, 0, 0.5));
  laptop(c, ux, uy, 80, COL.ink, fa); text(c, 'you', ux, uy + 110, { size: 22, mono: true, color: COL.dim, align: 'center', ls: 3, a: fa });
  const P = camera(0.6 + lt * 0.12, 0.45, 11, 360, vx, vy);
  wireCube(c, P, [0, 0, 0], 1.05, COL.teal, 1, fa); brain(c, P, [0, 0, 0], 1.05, t, fa);
  // the connection, then the break
  const br = ramp(t, tDrops, 0.6), mid = (ux + vx) / 2;
  c.save(); c.lineWidth = 3; c.setLineDash([14, 12]); c.lineDashOffset = -t * 60;
  if (br <= 0) { c.strokeStyle = 'rgba(95,240,210,.7)'; c.beginPath(); c.moveTo(ux + 110, uy); c.lineTo(vx - 130, vy); c.stroke(); }
  else {
    const rec = eo(br) * 120; c.strokeStyle = rgba([255, 84, 104], 0.8);
    c.beginPath(); c.moveTo(ux + 110, uy); c.lineTo(mid - 20 - rec, uy + Math.sin(br * 9) * 20 * (1 - br)); c.stroke();
    c.beginPath(); c.moveTo(vx - 130, vy); c.lineTo(mid + 20 + rec, vy - Math.sin(br * 9) * 20 * (1 - br)); c.stroke();
    c.setLineDash([]);
    for (let k = 0; k < 18; k++) { const a = hash(k) * 6.28, d = br * (60 + hash(k, 1) * 140); c.fillStyle = rgba([255, 200, 120], 1 - br); c.beginPath(); c.arc(mid + Math.cos(a) * d, uy + Math.sin(a) * d, 3, 0, 7); c.fill(); }
  }
  c.restore();
  text(c, 'connection lost', mid, uy - 50, { size: 26, mono: true, color: COL.red, align: 'center', ls: 2, a: eo(br) * (1 - ramp(t, tKey + 0.6, 0.4)) });
  // the chain with the sealed copy
  const ca = eo(ramp(t, tLocked - 0.4, 0.6)), cy = 690;
  for (let k = 0; k < 7; k++) {
    const x = CX - 3 * 170 + k * 170, focus = k === 3;
    c.save(); c.globalAlpha *= ca * (focus ? 1 : 0.5); c.strokeStyle = focus ? COL.blue : 'rgba(61,120,255,.6)'; c.lineWidth = focus ? 3 : 2; c.fillStyle = focus ? 'rgba(61,120,255,.18)' : 'rgba(61,120,255,.06)';
    c.beginPath(); c.roundRect(x - 60, cy - 60, 120, 120, 12); c.fill(); c.stroke();
    if (k < 6) { c.beginPath(); c.moveTo(x + 60, cy); c.lineTo(x + 110, cy); c.stroke(); } c.restore();
  }
  const unlock = eo(ramp(t, tOpen - 0.2, 0.5));
  if (ca > 0) {
    padlock(c, CX, cy + 6, 50, unlock, unlock > 0.5 ? COL.teal : COL.amber, ca);
    text(c, 'a sealed copy, saved with the payment', CX, cy + 110, { size: 24, mono: true, color: COL.dim, align: 'center', ls: 1, a: ca });
    if (unlock < 1) text(c, scramble(ANSWER, 0, t, 3, GLY).slice(0, 34), CX, cy - 110, { size: 26, mono: true, color: COL.amber, align: 'center', a: ca * (1 - unlock) * 0.8 });
  }
  // your key opens it
  const kq = ramp(t, tKey - 0.2, 1.0);
  if (kq > 0 && unlock < 1) keyIcon(c, lerp(ux, CX - 10, eio(kq)), lerp(uy + 60, cy + 10, eio(kq)) - Math.sin(kq * Math.PI) * 120, 60, COL.teal, lerp(-0.4, 0, kq));
  if (unlock > 0) {
    const fq = eio(ramp(t, tOpen + 0.3, 1.0));
    const n = Math.ceil(ANSWER.length * ramp(t, tOpen, 0.6));
    text(c, scramble(ANSWER, n / ANSWER.length, t, 3, GLY), lerp(CX, ux + 170, fq), lerp(cy - 110, uy + 200, fq), { size: 28, color: COL.ink, align: fq > 0.5 ? 'left' : 'center', a: unlock, glow: COL.teal, blur: 16 });
  }
};

SC.live = (c, t) => {
  const s = S.live, lt = t - s.start;
  const tIntel = w('live', 'intel'), tDeep = w('live', 'deepseek'), tDollars = w('live', 'dollars'), tDev = w('live', 'developers'), tOne = w('live', 'one');
  const shrink = eio(ramp(t, tDev - 0.3, 1.0));
  const ox = lerp(CX, 520, shrink), oy = lerp(470, 440, shrink), sc = lerp(1, 0.72, shrink);
  const nodes = [
    { x: 0, y: -230, t0: tIntel, col: COL.teal, rgb: [95, 240, 210], name: 'Intel TDX enclave', sub: 'Phala Cloud · fingerprint verified' },
    { x: -330, y: 170, t0: tDeep, col: COL.ink, rgb: [238, 242, 247], name: 'DeepSeek', sub: 'deepseek-v4.1-flash' },
    { x: 330, y: 170, t0: tDollars, col: COL.blue, rgb: [61, 120, 255], name: 'Base', sub: 'USDC · chain 84532' },
  ];
  const pos = nodes.map((n) => [ox + n.x * sc, oy + n.y * sc]);
  // links with pulses
  [[0, 1], [0, 2], [1, 2]].forEach(([i, j], k) => {
    const a = Math.min(eo(ramp(t, nodes[i].t0, 0.6)), eo(ramp(t, nodes[j].t0, 0.6))); if (a <= 0) return;
    c.save(); c.globalAlpha *= a; c.strokeStyle = 'rgba(124,135,154,.5)'; c.lineWidth = 2; c.beginPath(); c.moveTo(...pos[i]); c.lineTo(...pos[j]); c.stroke();
    for (let m = 0; m < 3; m++) { const q = (t * 0.5 + m / 3 + k * 0.2) % 1; c.fillStyle = COL.teal; c.shadowColor = COL.teal; c.shadowBlur = 12; c.beginPath(); c.arc(lerp(pos[i][0], pos[j][0], q), lerp(pos[i][1], pos[j][1], q), 4, 0, 7); c.fill(); }
    c.restore();
  });
  nodes.forEach((n, k) => {
    const a = eo(ramp(t, n.t0 - 0.1, 0.6)); if (a <= 0) return; const [x, y] = pos[k];
    const gr = c.createRadialGradient(x, y, 0, x, y, 120 * sc); gr.addColorStop(0, rgba(n.rgb, 0.55 * a)); gr.addColorStop(1, rgba(n.rgb, 0)); c.fillStyle = gr; c.beginPath(); c.arc(x, y, 120 * sc, 0, 7); c.fill();
    c.save(); c.globalAlpha *= a; c.fillStyle = n.col; c.shadowColor = n.col; c.shadowBlur = 24; c.beginPath(); c.arc(x, y, (18 + 3 * Math.sin(t * 3 + k)) * sc, 0, 7); c.fill(); c.restore();
    c.save(); c.globalAlpha *= a * (1 - ramp(t, n.t0, 1.4)); c.strokeStyle = n.col; c.lineWidth = 2; c.beginPath(); c.arc(x, y, 20 + ramp(t, n.t0, 1.4) * 140, 0, 7); c.stroke(); c.restore();
    text(c, n.name, x, y + 70 * sc + 10, { size: 34 * sc, w: 600, align: 'center', a });
    text(c, n.sub, x, y + 70 * sc + 44, { size: 19 * sc + 2, mono: true, color: COL.dim, align: 'center', ls: 1, a });
  });
  // LIVE marker
  const la = eo(ramp(lt, 0.2, 0.5));
  c.save(); c.globalAlpha *= la * (0.6 + 0.4 * Math.round((Math.sin(t * 5) + 1) / 2)); c.fillStyle = COL.red; c.shadowColor = COL.red; c.shadowBlur = 16; c.beginPath(); c.arc(lerp(CX - 70, 120, shrink), 140, 9, 0, 7); c.fill(); c.restore();
  text(c, 'RUNNING TODAY', lerp(CX - 48, 142, shrink), 148, { size: 24, mono: true, ls: 4, a: la });
  // one line of code
  const ea = eo(ramp(t, tDev - 0.1, 0.6));
  if (ea > 0) {
    const ex0 = 1000, ey = 250, ew = 800, eh = 420;
    c.save(); c.globalAlpha *= ea; c.translate((1 - ea) * 60, 0); c.fillStyle = '#0a0f18'; c.strokeStyle = 'rgba(124,135,154,.35)'; c.lineWidth = 1.5; c.shadowColor = 'rgba(0,0,0,.6)'; c.shadowBlur = 50;
    c.beginPath(); c.roundRect(ex0, ey, ew, eh, 18); c.fill(); c.shadowBlur = 0; c.stroke();
    ['#ff5f57', '#febc2e', '#28c840'].forEach((col, k) => { c.fillStyle = col; c.beginPath(); c.arc(ex0 + 30 + k * 24, ey + 30, 7, 0, 7); c.fill(); });
    text(c, 'app.py', ex0 + ew / 2, ey + 36, { size: 18, mono: true, color: COL.dim, align: 'center' });
    const lh = 46, x = ex0 + 40; let y = ey + 110;
    const swap = ramp(t, tOne - 0.2, 0.7);
    // removed line
    c.fillStyle = rgba([255, 84, 104], 0.12 * swap); c.fillRect(ex0, y - 32, ew, lh);
    text(c, (swap > 0 ? '- ' : '  ') + 'from openai import OpenAI', x, y, { size: 26, mono: true, color: swap > 0 ? COL.red : COL.ink });
    if (swap > 0) { c.strokeStyle = COL.red; c.lineWidth = 2; c.beginPath(); c.moveTo(x + 30, y - 9); c.lineTo(x + 30 + 400 * eo(swap), y - 9); c.stroke(); }
    y += lh;
    if (swap > 0) {
      c.fillStyle = rgba([95, 240, 210], 0.14); c.fillRect(ex0, y - 32, ew, lh);
      const line = '+ from timp import OpenAI'; text(c, line.slice(0, Math.ceil(line.length * ramp(t, tOne + 0.2, 0.6))), x, y, { size: 26, mono: true, color: COL.teal, glow: COL.teal, blur: 14 });
      y += lh;
    }
    y += 20;
    text(c, 'client = OpenAI()', x, y, { size: 26, mono: true, color: COL.ink }); y += lh;
    text(c, 'client.chat.completions.create(', x, y, { size: 26, mono: true, color: COL.ink }); y += lh;
    text(c, '    model="deepseek/deepseek-v4.1-flash-1017", ...)', x, y, { size: 22, mono: true, color: COL.dim });
    c.restore();
  }
};

SC.close = (c, t) => {
  const s = S.close, lt = t - s.start, tPrivate = w('close', 'private'), tProven = w('close', 'proven'), tPaid = w('close', 'paid');
  particleWord(c, CX, 360, ramp(lt, 0, 1.2), t, COL.ink, 600);
  const solid = ramp(lt, 1.0, 0.5);
  text(c, 'TIMP', CX, 360, { size: 300, w: 700, align: 'center', base: 'middle', ls: 18, a: solid, glow: 'rgba(95,240,210,.5)', blur: 40 });
  const lines = [['Private AI.', tPrivate, COL.ink], ['Proven by the chip.', tProven, COL.teal], ['Paid by the word.', tPaid, COL.amber]];
  let x = CX - 640;
  lines.forEach(([str, t0, col]) => { const a = eo(ramp(t, t0 - 0.05, 0.45)); text(c, str, x, 640 + (1 - a) * 20, { size: 52, w: 600, color: col, a }); x += measure(c, str, { size: 52, w: 600 }) + 30; });
  const ul = eio(ramp(lt, 0.8, 1.2)); c.save(); c.strokeStyle = COL.teal; c.lineWidth = 2; c.shadowColor = COL.teal; c.shadowBlur = 12; c.beginPath(); c.moveTo(CX - 300 * ul, 520); c.lineTo(CX + 300 * ul, 520); c.stroke(); c.restore();
  text(c, 'TEE Inference Marketplace Protocol', CX, 760, { size: 22, mono: true, color: COL.dim, align: 'center', ls: 6, a: eo(ramp(t, tPaid + 0.8, 0.8)) });
};

// ---------- chrome: chapter, code anchor, captions
const CHAPTER = { problem: '01  THE PROBLEM', vault: '02  A SEALED ROOM', fingerprint: '03  PROOF FIRST', tunnel: '04  A PRIVATE LINE', meter: '05  COUNTED INSIDE', tab: '06  A PREPAID TAB', batch: '07  SETTLED IN BULK', recover: '08  NEVER LOST', live: '09  LIVE' };
const ANCHOR = {
  vault: 'protocol/enclave · measured boundary',
  fingerprint: 'deployments/base-sepolia-registry.json · expected_mrtd',
  tunnel: 'registry · expected_tls_pubkey_sha256',
  meter: 'timp/wire.py · MeterCounts → FinalReceipt',
  tab: 'contracts · DeliveryChannel.open(salt, terms, deposit)',
  batch: 'keeper · DeliveryChannel.settleMany(entries)',
  recover: 'buyer · RecoveryReader ← RecoveryData logs',
  live: 'registry · phala-tdx-base-sepolia-1',
};
function chrome(c, id, a) {
  if (CHAPTER[id]) { text(c, CHAPTER[id].slice(0, 2), 80, 86, { size: 20, mono: true, color: COL.teal, ls: 3, a }); text(c, CHAPTER[id].slice(4), 124, 86, { size: 20, mono: true, color: COL.ink, ls: 4, a: a * 0.85 }); }
  if (ANCHOR[id]) text(c, ANCHOR[id], W - 80, 86, { size: 18, mono: true, color: COL.dim, align: 'right', ls: 1, a: a * 0.9 });
}
const CAPS = [];
T.scenes.forEach((s) => {
  let cur = []; const flush = () => { if (cur.length) CAPS.push({ text: cur.map((x) => x[0]).join(' '), a: s.at + cur[0][1], b: s.at + cur[cur.length - 1][2] }); cur = []; };
  s.words.forEach((wd, i) => { cur.push(wd); const end = /[.,:?!]$/.test(wd[0]); if ((end && cur.length >= 3) || cur.length >= 9 || i === s.words.length - 1) flush(); });
});
CAPS.forEach((cp, i) => { const nx = CAPS[i + 1]; cp.b2 = nx && nx.a - cp.b < 0.9 ? nx.a : cp.b + 0.4; });
function captions(c, t) {
  const cp = CAPS.find((x) => t >= x.a - 0.05 && t < x.b2); if (!cp) return;
  const a = Math.min(ramp(t, cp.a - 0.05, 0.12), 1 - ramp(t, cp.b2 - 0.1, 0.1));
  const wd = measure(c, cp.text, { size: 36, w: 500 });
  c.save(); c.globalAlpha = a * 0.55; c.fillStyle = '#000'; c.filter = 'blur(18px)'; c.beginPath(); c.roundRect(CX - wd / 2 - 30, 950, wd + 60, 72, 30); c.fill(); c.restore();
  text(c, cp.text, CX, 998, { size: 36, w: 500, align: 'center', a: a * 0.95 });
}

// ---------- frame
window.renderAt = (t) => {
  const act = T.scenes.filter((s) => t >= s.start - 0.01 && t < s.end + 0.6);
  // background tinted by the scenes on screen
  let tint = [0, 0, 0], ta = 0;
  const weights = act.map((s) => (s.i === 0 ? 1 : ramp(t, s.start, 0.6)) * (1 - ramp(t, s.end, 0.6)));
  act.forEach((s, k) => { const tt = TINT[s.id]; tint = tint.map((v, j) => v + tt[j] * weights[k]); ta += weights[k]; });
  tint = tint.map((v) => Math.round(v / Math.max(ta, 1e-3)));
  const fadeAll = ramp(t, 0, 1.0) * (1 - ramp(t, T.total - 1.6, 1.5));
  background(X, t, tint, Math.min(1, ta));
  act.forEach((s, k) => {
    const a = weights[k]; if (a <= 0) return;
    g.setTransform(1, 0, 0, 1, 0, 0); g.clearRect(0, 0, W, H);
    const inn = s.i === 0 ? 1 : eo(ramp(t, s.start, 0.6)), out = ramp(t, s.end, 0.6);
    const scale = lerp(1.035, 1, inn) * lerp(1, 0.97, eo(out)) * (1 + (t - s.start) * 0.0025);
    g.translate(CX, H / 2); g.scale(scale, scale); g.translate(-CX, -H / 2);
    g.globalAlpha = 1; SC[s.id](g, t); g.setTransform(1, 0, 0, 1, 0, 0);
    chrome(g, s.id, 1);
    X.globalAlpha = a; X.drawImage(L, 0, 0); X.globalAlpha = 1;
  });
  // bloom
  bctx.clearRect(0, 0, B.width, B.height); bctx.filter = 'blur(5px)'; bctx.drawImage(C, 0, 0, B.width, B.height); bctx.filter = 'none';
  X.save(); X.globalCompositeOperation = 'screen'; X.globalAlpha = 0.55; X.drawImage(B, 0, 0, W, H); X.restore();
  captions(X, t);
  // vignette, grain, fade
  const vg = X.createRadialGradient(CX, H / 2, 500, CX, H / 2, 1250); vg.addColorStop(0, 'rgba(0,0,0,0)'); vg.addColorStop(1, 'rgba(0,0,0,.6)'); X.fillStyle = vg; X.fillRect(0, 0, W, H);
  X.save(); X.globalAlpha = 0.045; X.globalCompositeOperation = 'overlay'; const gt = GRAIN[Math.floor(t * 24) % 4];
  for (let y = 0; y < H; y += 256) for (let x = 0; x < W; x += 256) X.drawImage(gt, x, y); X.restore();
  if (fadeAll < 1) { X.fillStyle = `rgba(0,0,0,${1 - fadeAll})`; X.fillRect(0, 0, W, H); }
};

window.ready = (async () => {
  await document.fonts.load(`700 300px ${SANS}`); await document.fonts.load(`500 30px ${SANS}`); await document.fonts.load(`400 30px ${MONO}`); await document.fonts.ready;
  TITLE_PTS = textPoints('TIMP', 300, 5);
  return true;
})();
