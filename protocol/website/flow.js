// The picture: blue threads are sealed words, orange threads are money.
// Everything is laid out in (u, v): u runs along the journey, v across it. Narrow screens swap the axes.
(() => {
  const GATE = 0.5, KNOT = 0.755, BASE = [0.835, 0.905], SEG = 56;
  let seed = 7;
  const rand = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  const lerp = (a, b, t) => a + (b - a) * t, ease = t => t * t * (3 - 2 * t);
  const clamp = (x, a, b) => Math.max(a, Math.min(b, x));

  window.Flow = class {
    constructor(canvas) {
      this.c = canvas; this.g = canvas.getContext('2d');
      this.time = 0; this.pulses = []; this.level = 1; this.focus = null; this.hover = null; this.batch = 0;
      this.still = matchMedia('(prefers-reduced-motion: reduce)');
      this.still.addEventListener('change', () => this.kick());
      new ResizeObserver(() => this.size()).observe(canvas);
      new IntersectionObserver(([e]) => { this.seen = e.isIntersecting; this.kick(); }).observe(canvas);
      document.addEventListener('visibilitychange', () => this.kick());
    }
    size() {
      const r = this.c.getBoundingClientRect(), d = Math.min(devicePixelRatio || 1, 2);
      if (!r.width) return;
      this.w = r.width; this.h = r.height; this.c.width = r.width * d; this.c.height = r.height * d;
      this.g.setTransform(d, 0, 0, d, 0, 0);
      this.tall = r.width < 720;
      this.build(); this.draw(); this.onlayout?.();
    }
    xy(u, v) { return this.tall ? [v * this.w, u * this.h] : [u * this.w, v * this.h]; }
    set(state) { this.s = state; this.pulses = []; this.build(); this.draw(); this.kick(); }

    // state: { machines: [{id, share, open}], words: 0..1, money: 'flow'|'pile'|'stop', known: bool }
    build() {
      if (!this.s || !this.w) return;
      seed = 7;
      const ms = this.s.machines, n = ms.length, pad = this.tall ? 0.05 : 0.09;
      this.gates = ms.map((m, i) => {
        const slot = (1 - 2 * pad) / Math.max(n, 1);
        const room = slot / 2 - (this.tall ? 0.012 + 8 / this.w : 0.014 + 8 / this.h); // Neighbours never touch.
        const half = Math.max(0.002, Math.min(room, m.open ? clamp(0.012 + m.share * 0.11, 0.012, slot * 0.3) : 0.012));
        return { ...m, v: pad + slot * (i + (this.tall ? 0.5 : 0.62)), half };
      });
      const total = this.tall ? 130 : 230;
      this.blue = []; this.orange = [];
      const open = this.gates.filter(g => g.open), sum = open.reduce((a, g) => a + g.share, 0) || 1;
      const wave = () => ({ p: rand() * 6.28, q: rand() * 6.28, a: 0.006 + rand() * 0.02, f: 0.7 + rand() * 0.9 });
      const add = (g, count) => {
        for (let k = 0; k < count; k++) {
          const t = count > 1 ? k / (count - 1) : 0.5;
          // people arrive from everywhere, so the far end is spread over the whole edge
          this.blue.push({ g, v0: clamp(0.5 * g.v + 0.5 * (rand() * 1.24 - 0.12) + (g.v - 0.5) * 0.32, -0.04, 1.04), v1: g.v + (t - 0.5) * 2 * g.half, end: g.open ? 1 : 0.86 + rand() * 0.09, ...wave() });
          if (g.open) this.orange.push({ g, v0: g.v + (t - 0.5) * 2 * g.half, v1: 0.5 + (rand() - 0.5) * 0.085, fee: rand() < 0.07, v2: 0.5 + (rand() - 0.5) * 0.76, ...wave() });
        }
      };
      this.gates.forEach(g => add(g, g.open ? Math.max(5, Math.round(total * g.share / sum)) : 7));
      if (!n) for (let k = 0; k < 46; k++) this.blue.push({ v0: rand(), v1: 0.12 + rand() * 0.76, end: 0.55 + rand() * 0.3, ...wave() });
    }
    // position on a blue thread, t from 0 (person) to 1 (machine)
    bluePt(b, t) {
      const e = ease(t), sway = Math.sin(t * Math.PI) * b.a * (Math.sin(this.time * 0.35 * b.f + b.p + t * 4) + 0.6 * Math.sin(this.time * 0.22 + b.q + t * 7));
      return this.xy(lerp(-0.01, GATE, t), lerp(b.v0, b.v1, e) + sway);
    }
    // position on an orange thread, t from 0 (machine) to 1 (paid)
    orangePt(o, t) {
      const u = lerp(GATE, 1.01, t), k = (KNOT - GATE) / (1.01 - GATE);
      const pile = this.s.money === 'pile';
      let v, sway;
      if (t < k) {
        const s = t / k, bulge = pile ? Math.sin(clamp((s - 0.42) / 0.58, 0, 1) * Math.PI) ** 2 * (o.q / 6.28 - 0.5) * 0.62 : 0;
        v = lerp(o.v0, o.v1, ease(s)) + bulge;
        sway = Math.sin(s * Math.PI) * o.a * Math.sin(this.time * 0.35 * o.f + o.p + s * 4);
      } else {
        const s = (t - k) / (1 - k), hold = ease(clamp((s - 0.3) / 0.7, 0, 1));
        v = lerp(o.v1, o.fee ? 0.94 : o.v2 * 0.86 + 0.02, hold);
        sway = hold * o.a * 0.8 * Math.sin(this.time * 0.3 * o.f + o.q + s * 3);
      }
      return this.xy(u, v + sway);
    }
    stroke(at, item, a, b, steps) {
      const g = this.g; g.beginPath();
      for (let i = 0; i <= steps; i++) { const [x, y] = at.call(this, item, lerp(a, b, i / steps)); i ? g.lineTo(x, y) : g.moveTo(x, y); }
      g.stroke();
    }
    grad(stops) {
      const [x, y] = this.xy(1, 0), [x0, y0] = [0, 0];
      const g = this.g.createLinearGradient(x0, y0, this.tall ? 0 : x, this.tall ? y : 0);
      stops.forEach(([o, c]) => g.addColorStop(o, c)); return g;
    }
    draw() {
      if (!this.s || !this.w || !this.gates) return;
      const g = this.g, css = getComputedStyle(document.documentElement), v = n => css.getPropertyValue(n).trim();
      const known = this.s.known, B = known ? v('--words') : v('--unknown'), O = known ? v('--money') : v('--unknown'), dark = v('--scheme') === 'dark';
      const rgba = (rgb, a) => `rgba(${rgb},${a})`;
      g.clearRect(0, 0, this.w, this.h);
      g.globalCompositeOperation = dark ? 'lighter' : 'multiply';
      g.lineCap = 'round'; g.lineJoin = 'round';
      const dim = this.focus ? 0.34 : 1, base = dark ? 0.42 : 0.4;
      const on = x => this.hover == null || x.g?.id === this.hover ? 1 : 0.16;
      // blue
      const bg = k => this.grad([[0, rgba(B, 0)], [0.1, rgba(B, base * 0.5 * k)], [0.34, rgba(B, base * 0.8 * k)], [GATE, rgba(B, base * 1.5 * k)], [1, rgba(B, 0)]]);
      const bs = { 1: bg(dim), 0.16: bg(dim * 0.16) };
      g.lineWidth = 0.9;
      for (const b of this.blue) { g.strokeStyle = bs[on(b)]; this.stroke(this.bluePt, b, 0, b.end, SEG); }
      // orange
      const stop = this.s.money === 'stop', thin = this.s.money === 'pile';
      const og = k => this.grad([[0, rgba(O, 0)], [GATE, rgba(O, base * 1.5 * k)], [0.62, rgba(O, base * k)], [KNOT, rgba(O, base * 0.62 * k)], [KNOT + 0.03, rgba(O, base * k * (thin ? 0.22 : 1))], [0.93, rgba(O, base * 0.9 * k * (thin ? 0.22 : 1))], [1, rgba(O, 0)]]);
      const os = { 1: og(dim), 0.16: og(dim * 0.16) };
      const k2 = stop ? (BASE[0] - GATE) / (1.01 - GATE) : 1;
      for (const o of this.orange) { g.strokeStyle = os[on(o)]; this.stroke(this.orangePt, o, 0, k2, SEG); }
      // pulses: a small bead of light with a fading tail
      for (const p of this.pulses) {
        const at = p.kind === 'o' ? this.orangePt : this.bluePt, c = p.kind === 'o' ? O : B;
        const fade = dim * on(p.item) * clamp(p.kind === 'o' ? (1 - p.t) * 5 : Math.min(p.t * 4, p.dir < 0 ? 1 : (p.max - p.t) * 14 + 0.2), 0, 1);
        if (fade < 0.02) continue;
        for (let i = 0; i < 6; i++) {
          const a = clamp(p.t - p.dir * p.len * (1 - i / 6), 0, p.max), b = clamp(p.t - p.dir * p.len * (1 - (i + 1) / 6), 0, p.max);
          if (a === b) continue;
          g.strokeStyle = rgba(c, 0.05 + 0.42 * (i / 5) ** 2 * fade); g.lineWidth = 0.9 + i * 0.12;
          this.stroke(at, p.item, a, b, 3);
        }
        if (p.t > 0 && p.t < p.max) { const [x, y] = at.call(this, p.item, p.t); g.fillStyle = rgba(c, 0.9 * fade); g.beginPath(); g.arc(x, y, p.dir < 0 ? 1.5 : 2, 0, 7); g.fill(); }
      }
      g.globalCompositeOperation = 'source-over';
      this.drawBase(g, v, rgba, O, dim, stop);
      this.drawGates(g, v, rgba, B, dim);
      if (this.focus) this.drawFocus(g, v, rgba, B, O);
    }
    drawBase(g, v, rgba, O, dim, stop) {
      const n = 8;
      for (let i = 0; i < n; i++) {
        const u = lerp(BASE[0], BASE[1], i / (n - 1)), half = 0.085, lit = this.s.known && !stop ? clamp(1 - Math.abs(this.batch - i / n) * 5, 0, 1) : 0;
        const [x0, y0] = this.xy(u, 0.5 - half), [x1, y1] = this.xy(u, 0.5 + half);
        g.lineWidth = 3; g.lineCap = 'round';
        g.strokeStyle = v('--bg'); g.lineWidth = 5; g.beginPath(); g.moveTo(x0, y0); g.lineTo(x1, y1); g.stroke();
        g.strokeStyle = stop ? v('--faint') : rgba(O, (0.45 + lit * 0.55) * (dim < 1 ? 0.5 : 1)); g.lineWidth = 1.75; g.beginPath(); g.moveTo(x0, y0); g.lineTo(x1, y1); g.stroke();
      }
    }
    drawGates(g, v, rgba, B, dim) {
      for (const m of this.gates) {
        const pad = this.tall ? 0.012 : 0.014, [x0, y0] = this.xy(GATE, m.v - m.half - pad), [x1, y1] = this.xy(GATE, m.v + m.half + pad);
        g.globalAlpha = (dim < 1 ? 0.6 : 1) * (this.hover == null || this.hover === m.id ? 1 : 0.35);
        g.lineCap = 'round';
        g.strokeStyle = v('--bg'); g.lineWidth = 15; g.beginPath(); g.moveTo(x0, y0); g.lineTo(x1, y1); g.stroke();
        g.strokeStyle = m.open && this.s.known ? v('--ink') : v('--faint'); g.lineWidth = 9; g.stroke();
        if (m.open) { g.strokeStyle = v('--bg'); g.lineWidth = 5.5; g.stroke(); }
        g.globalAlpha = 1;
      }
    }
    // guided tour: one thread, one bead. focus = {kind:'b'|'o', t, reach}
    drawFocus(g, v, rgba, B, O) {
      const f = this.focus, m = this.gates.find(x => x.open); if (!m) return;
      const mid = a => a.filter(x => x.g === m).sort((p, q) => Math.abs(p.v1 - m.v) - Math.abs(q.v1 - m.v))[0];
      this.fb ??= null;
      const b = { ...mid(this.blue), v0: 0.5 }, o = { ...this.orange.find(x => x.g === m), v1: 0.5, v2: 0.5, fee: false };
      b.v1 = o.v0 = m.v;
      g.lineCap = 'round'; g.lineWidth = 2.5;
      const pos = this.fpos ?? 0, tb = clamp(pos, 0, 1), to = clamp(pos - 1, 0, 1);
      g.strokeStyle = rgba(B, 1); this.stroke(this.bluePt, b, 0, Math.max(tb, f.trail ?? 0), SEG);
      if (to > 0) { g.strokeStyle = rgba(O, 1); this.stroke(this.orangePt, o, 0, to, SEG); }
      this.drawGates(g, v, rgba, B, 1);
      const [x, y] = to > 0 ? this.orangePt(o, to) : this.bluePt(b, tb), c = to > 0 ? O : B;
      g.fillStyle = rgba(c, 0.16); g.beginPath(); g.arc(x, y, 17 + Math.sin(this.time * 2) * 2, 0, 7); g.fill();
      g.fillStyle = v('--bg'); g.beginPath(); g.arc(x, y, 9, 0, 7); g.fill();
      g.fillStyle = rgba(c, 1); g.beginPath(); g.arc(x, y, 6, 0, 7); g.fill();
    }
    step(dt) {
      this.time += dt;
      const s = this.s;
      if (this.focus) { const d = this.focus.at - (this.fpos ?? 0); this.fpos = (this.fpos ?? 0) + d * Math.min(1, dt * 3.2); }
      if (!s.known) return;
      this.batch = s.money === 'flow' ? (this.time % 3.2) / 2 : -1;
      const pick = a => a[Math.floor(Math.random() * a.length)];
      const rate = s.words * (this.tall ? 9 : 16);
      if (this.blue.length && Math.random() < rate * dt) {
        const item = pick(this.blue);
        this.pulses.push({ kind: 'b', item, t: 0, dir: 1, len: 0.12, max: item.end, sp: 0.2 + Math.random() * 0.12 });
      }
      for (const p of this.pulses) p.t += p.dir * p.sp * dt;
      const more = [];
      this.pulses = this.pulses.filter(p => {
        if (p.kind === 'b' && p.dir > 0 && p.t >= p.max) {
          if (p.item.g?.open) {
            more.push({ ...p, dir: -1, t: 1, len: 0.2, sp: 0.16 });
            const mine = this.orange.filter(o => o.g === p.item.g);
            if (mine.length) more.push({ kind: 'o', item: pick(mine), t: 0, dir: 1, len: 0.05, max: 1, sp: 0.1 + Math.random() * 0.05 });
          }
          return false;
        }
        const knot = (KNOT - GATE) / (1.01 - GATE);
        if (p.kind === 'o' && s.money === 'pile' && p.t > knot * 0.8) return false;
        if (p.kind === 'o' && s.money === 'stop' && p.t > (BASE[0] - GATE) / (1.01 - GATE)) return false;
        return p.dir > 0 ? p.t < 1.05 : p.t > -0.1;
      }).concat(more).slice(-260);
    }
    settle(sec) { if (!this.w) this.size(); for (let i = 0; i < sec * 20; i++) this.step(0.05); }
    kick() {
      cancelAnimationFrame(this.raf);
      if (!this.s) return;
      const live = this.seen && !document.hidden && !this.paused && (this.s.known || this.focus);
      if (this.still.matches || !live) { if (this.focus) this.fpos = this.focus.at; this.draw(); return; }
      let last = performance.now();
      const tick = now => { this.raf = requestAnimationFrame(tick); if (now - last < 30) return; this.step(Math.min(0.05, (now - last) / 1000)); last = now; this.draw(); };
      this.raf = requestAnimationFrame(tick);
    }
  };
  Flow.GATE = GATE;
})();
