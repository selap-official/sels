"use strict";
// 주의: 로그에는 공격 문자열(XSS 등)이 그대로 들어 있다. 화면에 넣을 때는 반드시 textContent 만 사용한다.

const SEV = { 1: "낮음", 2: "보통", 3: "높음", 4: "심각" };
const SEV_N = { low: 1, medium: 2, high: 3, critical: 4 };
const LLM_ST = { none: "-", queued: "대기", running: "분석 중…", done: "완료", error: "오류", skipped: "건너뜀" };
const ST = { open: "미처리", ack: "확인함", closed: "종결", false_positive: "오탐" };
const SRC_COLORS = ["#4e8fd2", "#3b71ad", "#6d7bc4", "#36a37a", "#cfa83a", "#df8638", "#e04856"];
const FONT = "Pretendard, 'Malgun Gothic', 'Apple SD Gothic Neo', sans-serif";
let selected = null;
let lastEpm = [];
let lastSources = {};
let lastThreat = { score: 0, label: "정상", color: "#36a37a" };
let lastMapActors = [];
let miniLon = 96 * Math.PI / 180;
let epmHover = -1;

function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  if (props) for (const [k, v] of Object.entries(props)) {
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = v == null ? "" : String(v);
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v);
  }
  for (const c of kids) if (c != null) e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return e;
}
const $ = (id) => document.getElementById(id);
const fmt = (t) => (t ? new Date(t * 1000).toLocaleString("ko-KR", { hour12: false }) : "-");
const sevBadge = (s) => el("span", { class: `sev s${s}`, text: SEV[s] || s });

let ME = { csrf: "", role: "viewer", username: "" };
const ROLE_RANK = { viewer: 0, analyst: 1, admin: 2 };
const can = (role) => ROLE_RANK[ME.role] >= ROLE_RANK[role];

let lastInput = Date.now();
for (const ev of ["click", "keydown", "mousemove", "scroll", "touchstart"])
  window.addEventListener(ev, () => { lastInput = Date.now(); }, { passive: true });
let polling = false;

async function api(path, opts = {}) {
  const headers = { "X-CSRF-Token": ME.csrf, "Content-Type": "application/json" };
  if (polling && Date.now() - lastInput > 60000) headers["X-Background"] = "1";
  const o = { ...opts, credentials: "same-origin", headers };
  if (o.body && typeof o.body !== "string") o.body = JSON.stringify(o.body);
  let r = await fetch(path, o);
  if (r.status === 403 && o.method && o.method !== "GET") {
    // 다른 탭에서 비밀번호·2단계 인증을 바꾸면 세션이 새로 발급되어 이 화면의 CSRF 값이 옛것이 된다. 새 값을 받아 한 번만 다시 보낸다.
    const m = await fetch("/api/auth/me", { credentials: "same-origin" }).then((x) => (x.ok ? x.json() : null)).catch(() => null);
    if (m && m.csrf && m.csrf !== ME.csrf) {
      ME.csrf = m.csrf;
      headers["X-CSRF-Token"] = m.csrf;
      r = await fetch(path, o);
    }
  }
  if (r.status === 401) { location.replace("/login"); throw new Error("로그인이 필요합니다"); }
  const ct = r.headers.get("content-type") || "";
  const data = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok) throw new Error((data && (data.message || data.detail)) || r.statusText);
  return data;
}

function toast(msg) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.remove("hidden");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => t.classList.add("hidden"), 4500);
}

// ------------------------------------------------------------------ Canvas 도우미
function prepCanvas(id) {
  const c = $(id);
  if (!c) return null;
  const r = c.getBoundingClientRect();
  const d = window.devicePixelRatio || 1;
  const w = Math.max(20, Math.round(r.width)), h = Math.max(20, Math.round(r.height));
  if (c.width !== w * d || c.height !== h * d) { c.width = w * d; c.height = h * d; }
  const g = c.getContext("2d");
  g.setTransform(d, 0, 0, d, 0, 0);
  g.clearRect(0, 0, w, h);
  return { g, w, h };
}

// IGLOO-style Semicircular Tachometer Threat Gauge
function drawThreatGauge(score, label, color) {
  const ctx = prepCanvas("threat-gauge");
  if (!ctx) return;
  const { g, w, h } = ctx;
  const cx = w / 2, cy = h - 14, R = Math.min(w / 2 - 14, h - 24);
  const ticks = 36;
  const filled = Math.round((Math.min(100, Math.max(0, score)) / 100) * ticks);
  for (let i = 0; i < ticks; i++) {
    const t = i / (ticks - 1);
    const a = Math.PI + t * Math.PI;
    const col = t < 0.35 ? "#36a37a" : t < 0.6 ? "#cfa83a" : t < 0.8 ? "#df8638" : "#e04856";
    const active = i < filled || (score > 0 && i === 0);
    g.strokeStyle = col;
    g.globalAlpha = active ? 0.95 : 0.16;
    g.lineWidth = active ? 3.2 : 2.2;
    g.lineCap = "round";
    g.beginPath();
    g.moveTo(cx + Math.cos(a) * (R - 10), cy + Math.sin(a) * (R - 10));
    g.lineTo(cx + Math.cos(a) * R, cy + Math.sin(a) * R);
    g.stroke();
  }
  g.globalAlpha = 1;
  // Needle
  const na = Math.PI + (Math.min(100, Math.max(0, score)) / 100) * Math.PI;
  g.strokeStyle = color;
  g.lineWidth = 2.5;
  g.shadowColor = color;
  g.shadowBlur = 12;
  g.beginPath();
  g.moveTo(cx, cy);
  g.lineTo(cx + Math.cos(na) * (R - 16), cy + Math.sin(na) * (R - 16));
  g.stroke();
  g.shadowBlur = 0;
  g.fillStyle = "#fff";
  g.beginPath();
  g.arc(cx, cy, 4, 0, Math.PI * 2);
  g.fill();
  $("threat-score").textContent = String(score);
  $("threat-score").style.color = color;
  $("threat-label").textContent = label;
}

// 자연스러운 단조 큐빅 스플라인 파형 차트 (60분 EPM + 마우스 호버 크로스헤어)
function monotonePath(pts) {
  const n = pts.length;
  const p = new Path2D();
  if (!n) return p;
  p.moveTo(pts[0][0], pts[0][1]);
  if (n === 1) return p;
  const d = [], m = new Array(n).fill(0);
  for (let i = 0; i < n - 1; i++) {
    const dx = pts[i + 1][0] - pts[i][0] || 1;
    d.push((pts[i + 1][1] - pts[i][1]) / dx);
  }
  m[0] = d[0];
  m[n - 1] = d[n - 2];
  for (let i = 1; i < n - 1; i++) {
    if (d[i - 1] * d[i] <= 0) m[i] = 0;
    else m[i] = (d[i - 1] + d[i]) * 0.5;
  }
  for (let i = 0; i < n - 1; i++) {
    if (Math.abs(d[i]) < 1e-6) { m[i] = 0; m[i + 1] = 0; continue; }
    const a = m[i] / d[i], b = m[i + 1] / d[i], s = a * a + b * b;
    if (s > 9) { const t = 3 / Math.sqrt(s); m[i] = t * a * d[i]; m[i + 1] = t * b * d[i]; }
  }
  for (let i = 0; i < n - 1; i++) {
    const dx = (pts[i + 1][0] - pts[i][0]) / 3;
    p.bezierCurveTo(
      pts[i][0] + dx, pts[i][1] + m[i] * dx,
      pts[i + 1][0] - dx, pts[i + 1][1] - m[i + 1] * dx,
      pts[i + 1][0], pts[i + 1][1]
    );
  }
  return p;
}

function fmtShort(v) {
  return v >= 10000 ? `${(v / 1000).toFixed(0)}k` : v >= 1000 ? `${(v / 1000).toFixed(1)}k` : String(Math.round(v));
}

function drawEpmWave(series) {
  const ctx = prepCanvas("epm-wave");
  if (!ctx || !series.length) return;
  const { g, w, h } = ctx;
  const ys = series.map((x) => x[1]);
  const rawMax = Math.max(0, ...ys);
  const niceMax = Math.max(10, Math.ceil((rawMax * 1.15) / 10) * 10);
  const L = 38, R = 12, T = 14, B = 22;
  const pw = Math.max(20, w - L - R), ph = Math.max(20, h - T - B);
  const n = ys.length;
  const X = (i) => L + (i / Math.max(1, n - 1)) * pw;
  const Y = (v) => T + ph - (v / niceMax) * ph;

  // 은은한 점선 수평 그리드 (3단계)
  g.font = `10.5px ${FONT}`;
  g.lineWidth = 1;
  for (let i = 0; i <= 3; i++) {
    const y = Math.round(T + ph - (i / 3) * ph) + 0.5;
    g.save();
    g.strokeStyle = i === 0 ? "rgba(120, 152, 192, 0.18)" : "rgba(120, 152, 192, 0.08)";
    if (i > 0) g.setLineDash([3, 4]);
    g.beginPath(); g.moveTo(L, y); g.lineTo(L + pw, y); g.stroke();
    g.restore();
    g.fillStyle = "#56687e"; g.textAlign = "right";
    g.fillText(fmtShort((niceMax * i) / 3), L - 7, y + 3.5);
  }

  const pts = ys.map((v, i) => [X(i), Y(v)]);
  const curve = monotonePath(pts);

  // 부드러운 영역 그라데이션 채우기
  const area = new Path2D(curve);
  area.lineTo(X(n - 1), T + ph);
  area.lineTo(X(0), T + ph);
  area.closePath();
  const grad = g.createLinearGradient(0, T, 0, T + ph);
  grad.addColorStop(0, "rgba(82, 148, 216, 0.28)");
  grad.addColorStop(0.55, "rgba(56, 108, 174, 0.09)");
  grad.addColorStop(1, "rgba(56, 108, 174, 0)");
  g.fillStyle = grad;
  g.fill(area);

  // 메인 곡선
  g.strokeStyle = "#62a3e5";
  g.lineWidth = 2;
  g.lineJoin = "round";
  g.lineCap = "round";
  g.stroke(curve);

  // 끝점 라이브 펄스 점
  const lx = pts[n - 1][0], ly = pts[n - 1][1];
  g.fillStyle = "rgba(98, 163, 229, 0.25)";
  g.beginPath(); g.arc(lx, ly, 6, 0, Math.PI * 2); g.fill();
  g.fillStyle = "#d9ecff";
  g.beginPath(); g.arc(lx, ly, 2.8, 0, Math.PI * 2); g.fill();

  // X축 눈금 (5개 균등 배치)
  g.fillStyle = "#56687e";
  const ticks = w < 300 ? [0, Math.floor((n - 1) / 2), n - 1]
    : [0, Math.floor((n - 1) * 0.25), Math.floor((n - 1) * 0.5), Math.floor((n - 1) * 0.75), n - 1];
  for (const idx of ticks) {
    const d = new Date(series[idx][0] * 60000);
    g.textAlign = idx === 0 ? "left" : idx === n - 1 ? "right" : "center";
    g.fillText(`${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`, X(idx), h - 5);
  }

  // 호버 크로스헤어 & 툴팁
  if (epmHover >= 0 && epmHover < n) {
    const hx = pts[epmHover][0], hy = pts[epmHover][1];
    g.save();
    g.strokeStyle = "rgba(130, 188, 244, 0.35)";
    g.lineWidth = 1;
    g.setLineDash([3, 3]);
    g.beginPath(); g.moveTo(hx, T); g.lineTo(hx, T + ph); g.stroke();
    g.restore();
    g.fillStyle = "#82bcf4";
    g.beginPath(); g.arc(hx, hy, 4.2, 0, Math.PI * 2); g.fill();
    g.fillStyle = "#fff";
    g.beginPath(); g.arc(hx, hy, 2, 0, Math.PI * 2); g.fill();

    const d = new Date(series[epmHover][0] * 60000);
    const txt = `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")} · ${ys[epmHover].toLocaleString()}건`;
    g.font = `600 11px ${FONT}`;
    const tw = g.measureText(txt).width + 16;
    const bx = Math.min(w - tw - 6, Math.max(L, hx - tw / 2));
    const by = Math.max(4, hy - 28);
    g.fillStyle = "rgba(9, 14, 24, 0.94)";
    g.strokeStyle = "rgba(110, 165, 228, 0.45)";
    g.lineWidth = 1;
    g.beginPath();
    if (g.roundRect) g.roundRect(bx, by, tw, 22, 6); else g.rect(bx, by, tw, 22);
    g.fill(); g.stroke();
    g.fillStyle = "#eef3f9"; g.textAlign = "left";
    g.fillText(txt, bx + 8, by + 14.5);
  }

  // 요약 지표 갱신
  const sum = ys.reduce((a, b) => a + b, 0);
  const avg = Math.round(sum / Math.max(1, n));
  $("epm-peak").textContent = `최근 60분 · 합계 ${sum.toLocaleString()}건`;
  if ($("epm-avg")) $("epm-avg").textContent = avg.toLocaleString();
  if ($("epm-max")) $("epm-max").textContent = rawMax.toLocaleString();
  if ($("epm-now")) $("epm-now").textContent = (ys[n - 1] || 0).toLocaleString();
}

// PROM-style Segmented Tick Donut Chart (Sources)
function drawSourceDonut(bySource) {
  const ctx = prepCanvas("src-donut");
  if (!ctx) return;
  const { g, w, h } = ctx;
  const entries = Object.entries(bySource || {}).sort((a, b) => b[1] - a[1]);
  const total = entries.reduce((s, [, v]) => s + v, 0);
  const cx = w / 2, cy = h / 2, R = Math.min(w, h) / 2 - 10;
  const ticks = 44;

  // Build color map per tick
  const tickColors = [];
  if (total > 0) {
    entries.slice(0, SRC_COLORS.length).forEach(([, v], idx) => {
      const cnt = Math.max(1, Math.round((v / total) * ticks));
      for (let i = 0; i < cnt && tickColors.length < ticks; i++) tickColors.push(SRC_COLORS[idx]);
    });
  }
  while (tickColors.length < ticks) tickColors.push(total > 0 ? SRC_COLORS[0] : "rgba(34,211,238,0.14)");

  for (let i = 0; i < ticks; i++) {
    const a = -Math.PI / 2 + (i / ticks) * Math.PI * 2;
    g.strokeStyle = tickColors[i];
    g.lineWidth = 3.2;
    g.lineCap = "round";
    g.beginPath();
    g.moveTo(cx + Math.cos(a) * (R - 11), cy + Math.sin(a) * (R - 11));
    g.lineTo(cx + Math.cos(a) * R, cy + Math.sin(a) * R);
    g.stroke();
  }
  g.fillStyle = "#f8fcff";
  g.textAlign = "center";
  g.font = `800 18px ${FONT}`;
  const totTxt = total >= 10000 ? `${(total / 1000).toFixed(1)}k` : total.toLocaleString();
  g.fillText(totTxt, cx, cy + 4);
  g.fillStyle = "#7f9db8";
  g.font = `10.5px ${FONT}`;
  g.fillText("24h 로그", cx, cy + 19);

  const leg = $("src-legend");
  if (!entries.length) {
    leg.replaceChildren(el("div", { class: "muted small", text: "수집된 로그가 없습니다" }));
    return;
  }
  leg.replaceChildren(...entries.slice(0, 6).map(([k, v], i) => {
    const dot = el("i", { class: "dl-dot" });
    dot.style.color = SRC_COLORS[i % SRC_COLORS.length];
    const pct = total ? Math.round((v / total) * 100) : 0;
    return el("div", { class: "dl-row" }, dot, el("span", { class: "dl-k", text: k }),
      el("span", { class: "dl-v", text: `${v.toLocaleString()} (${pct}%)` }));
  }));
}

// 현실적인 3D 입체 지구본 (대륙 해안선 폴리곤 + 구체 명암 + 3D 공격 아크)
const D2R = Math.PI / 180;
function ll2v(lat, lon) {
  const la = lat * D2R, lo = lon * D2R, cl = Math.cos(la);
  return [cl * Math.sin(lo), Math.sin(la), cl * Math.cos(lo)];
}
const GLOBE_RAW = [
  [[-166,60],[-156,71],[-126,70],[-95,69],[-78,61],[-56,52],[-67,45],[-75,38],[-81,31],[-80,25],[-90,29],[-97,26],[-94,18],[-87,21],[-83,10],[-79,8],[-93,15],[-105,20],[-117,32],[-124,40],[-124,48],[-138,59],[-156,58]],
  [[-44,60],[-54,70],[-72,78],[-32,83],[-18,79],[-25,68]],
  [[-79,9],[-68,12],[-52,5],[-35,-6],[-41,-22],[-53,-34],[-65,-42],[-67,-55],[-75,-46],[-71,-29],[-70,-18],[-81,-5]],
  [[-17,15],[-13,28],[-6,36],[10,37],[32,31],[38,21],[51,11],[41,-2],[35,-20],[28,-33],[18,-33],[12,-17],[13,-6],[9,4],[-8,5]],
  [[-9,37],[-9,43],[-5,48],[6,53],[10,58],[28,60],[20,69],[5,61],[18,60],[36,69],[60,70],[85,74],[104,77],[136,72],[178,66],[162,60],[156,51],[143,59],[136,54],[141,51],[136,44],[129.5,38],[129,35],[126.5,34.5],[126,37.5],[124.5,39.8],[118,39],[122,31],[117,23],[108,21],[109,12],[101,13],[104,1.3],[98,16],[88,22],[77.5,8],[72,22],[57,25],[48,30],[60,22],[45,13],[35,29],[36,36],[26,40],[41,42],[31,46],[24,38],[13,45],[4,43],[-5,36]],
  [[-6,50],[-6,58],[1,53],[1,51]],
  [[130,31],[136,34],[141,38],[141.5,41],[137,37]],
  [[140,42],[142,45],[145.5,43.5],[143,42]],
  [[114,-22],[131,-12],[142,-11],[153,-26],[150,-37],[138,-35.5],[115,-34]],
  [[95.5,5.5],[105.5,-6],[97,1]],
  [[109,1.5],[117,6.5],[116,-4],[110,-3]],
  [[132,-2],[150,-10],[138,-8]],
];
const GLOBE_POLYS = GLOBE_RAW.map((pts) => {
  const out = [];
  for (let i = 0; i < pts.length; i++) {
    const a = pts[i], b = pts[(i + 1) % pts.length];
    const steps = Math.max(1, Math.ceil(Math.hypot(b[0] - a[0], b[1] - a[1]) / 6));
    for (let s = 0; s < steps; s++) out.push(ll2v(a[1] + (b[1] - a[1]) * (s / steps), a[0] + (b[0] - a[0]) * (s / steps)));
  }
  return out;
});
const CC_POS = {
  KR:[36.5,127.8], US:[39,-98], CN:[35,104], JP:[36,138], RU:[60,90], DE:[51,10], FR:[46.5,2.5], GB:[54,-2],
  NL:[52.2,5.5], IN:[22,79], BR:[-10,-52], VN:[16,107], ID:[-2,118], SG:[1.3,103.8], HK:[22.3,114.2],
  TW:[23.7,121], UA:[49,32], TR:[39,35], CA:[57,-105], AU:[-25,134], PL:[52,19], SE:[62,15],
};

function drawMiniMap(actors) {
  const ctx = prepCanvas("mini-map");
  if (!ctx) return;
  const { g, w, h } = ctx;
  const R = Math.max(66, Math.min(w * 0.42, h * 0.44));
  const cx = w / 2, cy = h / 2 + 2;
  const sLo = Math.sin(miniLon), cLo = Math.cos(miniLon), latR = 25 * D2R, sLa = Math.sin(latR), cLa = Math.cos(latR);
  const proj = (v, alt) => {
    const m = alt || 1, x0 = v[0] * m, y0 = v[1] * m, z0 = v[2] * m;
    const x1 = x0 * cLo - z0 * sLo, z1 = x0 * sLo + z0 * cLo;
    const y2 = y0 * cLa - z1 * sLa, z2 = y0 * sLa + z1 * cLa;
    return [cx + x1 * R, cy - y2 * R, z2, x1, y2];
  };

  // 대기권 외곽 림 글로우
  const atmo = g.createRadialGradient(cx, cy, R * 0.88, cx, cy, R * 1.2);
  atmo.addColorStop(0, "rgba(72, 138, 215, 0.30)");
  atmo.addColorStop(1, "rgba(5, 7, 11, 0)");
  g.fillStyle = atmo;
  g.beginPath(); g.arc(cx, cy, R * 1.2, 0, Math.PI * 2); g.fill();

  g.save();
  g.beginPath(); g.arc(cx, cy, R, 0, Math.PI * 2); g.clip();
  const ocean = g.createRadialGradient(cx - R * 0.35, cy - R * 0.35, R * 0.08, cx, cy, R * 1.06);
  ocean.addColorStop(0, "#152842"); ocean.addColorStop(0.52, "#0b1628"); ocean.addColorStop(1, "#03060d");
  g.fillStyle = ocean; g.fillRect(cx - R, cy - R, R * 2, R * 2);

  // 구면 위경도선
  g.strokeStyle = "rgba(110, 155, 210, 0.10)"; g.lineWidth = 0.8;
  for (let lat = -60; lat <= 60; lat += 30) {
    g.beginPath(); let pen = false;
    for (let lon = -180; lon <= 180; lon += 10) {
      const [px, py, z] = proj(ll2v(lat, lon), 1);
      if (z > 0) { if (pen) g.lineTo(px, py); else { g.moveTo(px, py); pen = true; } } else pen = false;
    }
    g.stroke();
  }
  for (let lon = -180; lon < 180; lon += 30) {
    g.beginPath(); let pen = false;
    for (let lat = -80; lat <= 80; lat += 10) {
      const [px, py, z] = proj(ll2v(lat, lon), 1);
      if (z > 0) { if (pen) g.lineTo(px, py); else { g.moveTo(px, py); pen = true; } } else pen = false;
    }
    g.stroke();
  }

  // 실제 대륙 입체 폴리곤
  const landGrad = g.createRadialGradient(cx - R * 0.32, cy - R * 0.32, R * 0.06, cx, cy, R * 1.05);
  landGrad.addColorStop(0, "#2b4566"); landGrad.addColorStop(0.55, "#192c44"); landGrad.addColorStop(1, "#0a1320");
  g.fillStyle = landGrad; g.strokeStyle = "rgba(128, 178, 232, 0.44)"; g.lineWidth = 0.9;
  for (const poly of GLOBE_POLYS) {
    let front = 0; const pts = [];
    for (const v of poly) {
      const [px, py, z, rx, ry] = proj(v, 1);
      if (z > -0.02) front++;
      if (z < 0) { const l = Math.hypot(rx, ry) || 1; pts.push([cx + (rx / l) * R, cy - (ry / l) * R]); }
      else pts.push([px, py]);
    }
    if (front < 2) continue;
    g.beginPath(); pts.forEach((p, i) => (i ? g.lineTo(p[0], p[1]) : g.moveTo(p[0], p[1]))); g.closePath();
    g.fill(); g.stroke();
  }

  // 음영 오버레이
  const night = g.createRadialGradient(cx - R * 0.38, cy - R * 0.34, R * 0.45, cx + R * 0.14, cy + R * 0.14, R * 1.15);
  night.addColorStop(0, "rgba(0,0,0,0)"); night.addColorStop(1, "rgba(1,3,8,0.68)");
  g.fillStyle = night; g.fillRect(cx - R, cy - R, R * 2, R * 2);
  g.restore();

  g.strokeStyle = "rgba(104, 162, 228, 0.38)"; g.lineWidth = 1.2;
  g.beginPath(); g.arc(cx, cy, R, 0, Math.PI * 2); g.stroke();

  const homeV = ll2v(36.5, 127.8);
  const [hx, hy, hz] = proj(homeV, 1);
  const by = new Map();
  for (const a of actors || []) {
    const cc = a.country && a.country.code;
    if (!cc || !CC_POS[cc]) continue;
    if (!by.has(cc)) by.set(cc, { code: cc, name: a.country.name, count: 0, rank: 0 });
    const m = by.get(cc); m.count += 1; m.rank = Math.max(m.rank, (a.exposure && a.exposure.rank) || 0);
  }
  for (const m of by.values()) {
    const mv = ll2v(CC_POS[m.code][0], CC_POS[m.code][1]);
    const col = m.rank >= 3 ? "#e04856" : m.rank >= 2 ? "#df8638" : "#5294d8";
    if (m.code !== "KR") {
      g.strokeStyle = col; g.globalAlpha = 0.55; g.lineWidth = 1.3;
      g.beginPath(); let pen = false;
      for (let i = 0; i <= 28; i++) {
        const u = i / 28, vx = mv[0] * (1 - u) + homeV[0] * u, vy = mv[1] * (1 - u) + homeV[1] * u, vz = mv[2] * (1 - u) + homeV[2] * u;
        const l = Math.hypot(vx, vy, vz) || 1;
        const [px, py, pz] = proj([vx / l, vy / l, vz / l], 1 + Math.sin(Math.PI * u) * 0.24);
        if (pz > 0 || Math.hypot(px - cx, py - cy) > R * 0.99) {
          if (pen) g.lineTo(px, py); else { g.moveTo(px, py); pen = true; }
        } else pen = false;
      }
      g.stroke(); g.globalAlpha = 1;
    }
    const [bx, by2, bz] = proj(mv, 1);
    const [tx, ty] = proj(mv, 1.09);
    if (bz > 0.04) {
      g.strokeStyle = col; g.lineWidth = 2; g.beginPath(); g.moveTo(bx, by2); g.lineTo(tx, ty); g.stroke();
      g.fillStyle = col; g.beginPath(); g.arc(tx, ty, 3.2, 0, Math.PI * 2); g.fill();
      g.font = `600 10px ${FONT}`; g.textAlign = "center"; g.strokeStyle = "rgba(3,5,10,0.9)"; g.lineWidth = 3;
      g.strokeText(`${m.name}(${m.count})`, tx, ty - 7); g.fillStyle = "#d4deea"; g.fillText(`${m.name}(${m.count})`, tx, ty - 7);
    }
  }
  if (hz > 0.02) {
    g.strokeStyle = "#d8ebff"; g.lineWidth = 1.2; g.beginPath(); g.arc(hx, hy, 5.5, 0, Math.PI * 2); g.stroke();
    g.fillStyle = "#fff"; g.beginPath(); g.arc(hx, hy, 2.8, 0, Math.PI * 2); g.fill();
  }
}

// ------------------------------------------------------------------ 요약
async function loadSummary() {
  const s = await api("/api/summary");
  const c1 = s.severity_24h[1] || 0, c2 = s.severity_24h[2] || 0, c3 = s.severity_24h[3] || 0, c4 = s.severity_24h[4] || 0;
  for (const n of [1, 2, 3, 4]) $("c" + n).textContent = s.severity_24h[n] || 0;

  const totalEvents24h = Object.values(s.events_by_source_24h || {}).reduce((a, b) => a + b, 0);
  const totalAlerts24h = c1 + c2 + c3 + c4;
  $("fn-events").textContent = totalEvents24h.toLocaleString();
  $("fn-alerts").textContent = totalAlerts24h.toLocaleString();
  $("fn-blocks").textContent = String(s.ips.active || 0);
  $("pp-crit").textContent = String(c4 + c3);
  $("pp-inc").textContent = String(s.incidents_open ?? 0);
  $("pp-blocked").textContent = String(s.ips.active || 0);

  // Threat index 0~100
  const score = Math.min(100, c4 * 25 + c3 * 8 + c2 * 2 + Math.min(10, c1));
  const label = score >= 75 ? "위험" : score >= 50 ? "경계" : score >= 25 ? "주의" : score > 0 ? "관심" : "정상";
  const color = score >= 75 ? "#e04856" : score >= 50 ? "#df8638" : score >= 25 ? "#cfa83a" : score > 0 ? "#5294d8" : "#36a37a";
  lastThreat = { score, label, color };
  drawThreatGauge(score, label, color);

  lastEpm = s.events_per_minute || [];
  drawEpmWave(lastEpm);

  lastSources = s.events_by_source_24h || {};
  drawSourceDonut(lastSources);

  const src = Object.entries(lastSources).map(([k, v]) => `${k} ${v.toLocaleString()}`).join(" · ");
  $("sources").textContent = `24h 수집: ${src || "없음"} · 수집기: ${s.collectors.join(", ") || "없음"}`;

  const p = $("llm-pill");
  const l = s.llm;
  if (!l.enabled) { p.className = "pill"; p.textContent = "LLM 꺼짐"; }
  else if (l.online && l.model_ready) { p.className = "pill ok"; p.textContent = `LLM ${l.model} · 대기 ${l.queue}`; }
  else { p.className = "pill bad"; p.textContent = "LLM 오프라인"; }
  p.title = l.error || "";

  const m = s.email || {}, mp = $("mail-pill");
  if (!m.enabled) { mp.className = "pill"; mp.textContent = "알림 꺼짐"; mp.title = m.config_error || "config.yaml 의 notify.email"; }
  else if (m.last_error) { mp.className = "pill bad"; mp.textContent = "메일 오류"; mp.title = m.last_error; }
  else {
    const parts = [];
    if (m.email_enabled) parts.push(`메일 ${m.to.length}명`);
    for (const c of m.channels || []) parts.push(c.kind || c.name);
    mp.className = "pill ok"; mp.textContent = `알림 → ${parts.join(" · ")}`;
    mp.title = `${(m.to || []).join(", ")} · 마지막 발송 ${fmt(m.last_sent)} · 대기 ${m.pending}`;
  }
  window.MODULES = s.modules || [];
  const sel = $("ips-mode");
  if (document.activeElement !== sel) sel.value = s.ips.mode;
  // 화면에서 바꾼 모드는 저장되어 다시 시작해도 유지된다. 설정 파일 값과 다르면 알려 준다.
  const modeNote = s.ips.mode_override && s.ips.config_mode && s.ips.config_mode !== s.ips.mode
    ? ` · 화면에서 바꾼 모드 (설정 파일: ${s.ips.config_mode})` : "";
  $("ips-info").textContent = `${s.ips.backend} · 차단 ${s.ips.active}개${modeNote}`;

  // Ranked Neon Progress Bars (TOP 8 Attackers)
  const top = s.top_ips || [];
  const maxA = Math.max(1, ...top.map((r) => r.alerts || 0));
  if (!top.length) {
    $("top-rank").replaceChildren(el("div", { class: "muted small center", text: "최근 24시간 공격 출발지가 없습니다." }));
  } else {
    $("top-rank").replaceChildren(...top.slice(0, 8).map((r, i) => {
      const fill = el("div", { class: "rank-fill" + (r.max_sev >= 4 ? " s4" : r.max_sev === 3 ? " s3" : "") });
      fill.style.width = Math.max(4, Math.round(((r.alerts || 0) / maxA) * 100)) + "%";
      return el("div", { class: "rank-row", title: `${r.ip} · 경보 ${r.alerts}건 · 이벤트 ${r.events}회` },
        el("span", { class: "rank-no", text: String(i + 1).padStart(2, "0") }),
        el("span", { class: "rank-ip", text: r.ip }),
        el("div", { class: "rank-track" }, fill),
        el("span", { class: "rank-cnt", text: `${r.alerts}건` }));
    }));
  }

  // Optional Geo actors for dotted world map
  if ((window.MODULES || []).includes("soc")) {
    try {
      lastMapActors = await api("/api/soc/actors?hours=24");
    } catch (e) { /* 무시 */ }
  }
  drawMiniMap(lastMapActors);
}

// ------------------------------------------------------------------ 경보 목록
async function loadAlerts() {
  const sev = $("f-sev").value, st = $("f-status").value;
  const rows = await api(`/api/alerts?min_severity=${sev}&status=${st}&hours=24&limit=300`);
  $("empty").classList.toggle("hidden", rows.length > 0);
  $("alert-rows").replaceChildren(...rows.map((a) => {
    let ai = LLM_ST[a.llm_status] || a.llm_status;
    let aiCls = "ai-chip wait";
    if (a.llm_brief) {
      ai = (a.llm_brief.likely_false_positive ? "오탐 가능 · " : "") + (a.llm_brief.attack_type || "완료");
      aiCls = a.llm_brief.likely_false_positive ? "ai-chip fp" : "ai-chip";
    }
    const srcText = a.src_ip || a.user || "-";
    const tr = el("tr", { class: "click" + (a.id === selected ? " sel" : ""), onclick: () => showAlert(a.id) },
      el("td", { class: "small mono muted nowrap", text: fmt(a.last_ts) }),
      el("td", null, sevBadge(a.severity)),
      el("td", null, el("div", { text: a.title }), el("div", { class: "muted small", text: `${a.host} · ${a.source}` })),
      el("td", null, a.src_ip ? el("span", { class: "ip-chip", text: a.src_ip }) : el("span", { class: "small", text: srcText })),
      el("td", { class: "num", text: a.count }),
      el("td", null, el("span", { class: aiCls, text: ai })));
    return tr;
  }));
}

// ------------------------------------------------------------------ 경보 상세
async function showAlert(id) {
  selected = id;
  const a = await api(`/api/alerts/${id}`);
  const box = $("detail");
  const meta = el("div", { class: "meta" });
  const kv = [["상태", ST[a.status] || a.status], ["출발지 IP", a.src_ip], ["계정", a.user], ["호스트", a.host],
    ["로그 출처", a.source], ["탐지 규칙", a.rule_id], ["MITRE", a.mitre], ["발생 횟수", a.count],
    ["최초", fmt(a.ts)], ["마지막", fmt(a.last_ts)]];
  for (const [k, v] of kv) meta.append(el("div", { class: "k", text: k }), el("div", { text: v ?? "-" }));

  const act = el("div", { class: "actions" });
  if (a.src_ip && can("analyst")) {
    if (a.ip_blocked) act.append(el("button", { class: "ghost", text: `${a.src_ip} 차단 해제`, onclick: () => unblock(a.src_ip) }));
    else act.append(el("button", { class: "danger", text: `${a.src_ip} 차단`, onclick: () => block(a.src_ip, `경보 #${a.id}: ${a.title}`, a.id) }));
  }
  for (const [s, label] of [["ack", "확인함"], ["false_positive", "오탐 처리"], ["closed", "종결"], ["open", "미처리로"]]) {
    if (a.status !== s && can("analyst")) act.append(el("button", { class: "ghost", text: label, onclick: () => setStatus(a.id, s) }));
  }
  if (can("analyst")) act.append(el("button", { class: "ghost", text: "AI 재분석", onclick: () => reanalyze(a.id) }));

  box.replaceChildren(
    el("div", { class: "panel-head" }, el("h2", null, sevBadge(a.severity), " ", a.title)),
    meta,
    a.description ? el("h3", { text: "탐지 근거" }) : null,
    a.description ? el("div", { text: a.description }) : null,
    act,
    renderPlaybook(a.playbook),
    a.src_ip || a.user ? el("div", { class: "actions" },
      a.src_ip ? el("a", { class: "btnlink", href: `/search?ip=${encodeURIComponent(a.src_ip)}&hours=168`, text: `${a.src_ip} 이(가) 한 일 전체 보기` }) : null,
      a.user ? el("a", { class: "btnlink", href: `/search?user=${encodeURIComponent(a.user)}&hours=168`, text: `계정 ${a.user} 기록 보기` }) : null) : null,
    el("h3", { text: "AI 분석 (로컬 LLM)" }),
    renderAI(a),
    a.guide ? el("h3", { text: "기본 대응 안내 (규칙 기반)" }) : null,
    a.guide ? renderGuide(a.guide) : null,
    el("h3", { text: `원본 로그 (${a.samples.length}건)` }),
    el("pre", { text: a.samples.join("\n") }),
  );
  loadAlerts();
}

function renderGuide(g) {
  const list = (items) => el("ul", null, ...(items || []).map((x) => el("li", { text: x })));
  return el("div", { class: "guide" },
    el("p", { text: g.what }),
    ...(g.notes || []).map((n) => el("div", { class: "warn small", text: n })),
    g.impact ? el("div", null, el("b", { text: "방치하면: " }), g.impact) : null,
    el("div", { class: "guide-h", text: "먼저 확인할 것" }), list(g.check),
    el("div", { class: "guide-h", text: "조치" }), list(g.actions),
    g.false_positive ? el("div", { class: "muted small", text: "정상일 수 있는 경우: " + g.false_positive }) : null);
}

function renderPlaybook(pb) {
  if (!pb) return null;
  return el("div", { class: "playbook" },
    el("h3", { text: `대응 절차 · ${pb.title}` }),
    ...pb.steps.filter((st) => st.items.length).map((st) => el("div", { class: "pb-step" },
      el("b", { text: st.phase }),
      el("ol", null, ...st.items.map((x) => el("li", { text: x }))))));
}

function renderAI(a) {
  const r = a.llm_result;
  if (a.llm_status !== "done" || !r) {
    let msg = LLM_ST[a.llm_status] || a.llm_status;
    if (a.llm_status === "none") msg = "이 등급은 자동 분석 대상이 아닙니다. 'AI 재분석'을 누르면 분석합니다.";
    if (r && r.error) msg += " - " + r.error;
    if (a.llm_status !== "running" && a.llm_status !== "queued") msg += " 아래 기본 대응 안내를 참고하세요.";
    return el("div", { class: "ai muted", text: msg });
  }
  const s = SEV_N[r.severity] || a.severity;
  const tags = el("div", null,
    el("span", { class: "tag", text: `AI 판단 등급: ${SEV[s]}` }),
    el("span", { class: "tag", text: `신뢰도 ${Math.round((r.confidence || 0) * 100)}%` }),
    r.likely_false_positive ? el("span", { class: "tag fp", text: "오탐 가능성 있음" }) : null,
    r.injection_suspected ? el("span", { class: "tag fp", text: "AI 조작 시도 감지" }) : null,
    (r.unverified || []).length ? el("span", { class: "tag fp", text: "로그에 없는 IP 언급" }) : null,
    ...(r.mitre_attack || []).map((m) => el("span", { class: "tag", text: m })));
  const ul = el("ul", null, ...(r.recommended_actions || []).map((x) => el("li", { text: x })));
  return el("div", { class: "ai" },
    el("div", null, el("b", { text: r.attack_type || "" })), tags,
    el("p", { text: r.summary }),
    r.success_likelihood ? el("div", null, el("b", { text: "성공 가능성: " }), r.success_likelihood) : null,
    r.impact ? el("div", null, el("b", { text: "예상 피해: " }), r.impact) : null,
    r.guard_note ? el("div", { class: "warn small", text: r.guard_note }) : null,
    el("h3", { text: "권장 조치" }), ul,
    el("div", { class: "muted small", text: `${r.model || ""} · ${r.elapsed_sec || "?"}초 · AI 분석은 참고용이며 최종 판단은 담당자가 합니다` }));
}

// ------------------------------------------------------------------ 동작
async function setStatus(id, status) {
  try { await api(`/api/alerts/${id}/status`, { method: "POST", body: { status } }); showAlert(id); loadSummary(); }
  catch (e) { toast("실패: " + e.message); }
}
async function reanalyze(id) {
  try { await api(`/api/alerts/${id}/analyze`, { method: "POST" }); toast("AI 분석 대기열에 넣었습니다"); showAlert(id); }
  catch (e) { toast("실패: " + e.message); }
}
async function block(ip, reason, alert_id) {
  if (!confirmLike(`${ip} 를 방화벽에서 차단합니다.`)) return;
  try { const r = await api("/api/block", { method: "POST", body: { ip, reason, alert_id } }); toast(r.message); }
  catch (e) { toast("차단 실패: " + e.message); }
  refreshAll();
}
async function unblock(ip) {
  try { const r = await api("/api/unblock", { method: "POST", body: { ip } }); toast(r.message); }
  catch (e) { toast("해제 실패: " + e.message); }
  refreshAll();
}
function confirmLike(msg) {
  const now = Date.now();
  if (confirmLike.key === msg && now - confirmLike.t < 4000) { confirmLike.key = null; return true; }
  confirmLike.key = msg; confirmLike.t = now;
  toast(msg + " 계속하려면 버튼을 한 번 더 누르세요.");
  return false;
}

async function loadBlocks() {
  const rows = await api("/api/blocks");
  $("block-rows").replaceChildren(...rows.slice(0, 50).map((b) =>
    el("tr", null,
      el("td", null, el("span", { class: "ip-chip", text: b.ip })), el("td", { class: "small mono muted nowrap", text: fmt(b.ts) }),
      el("td", { class: "small nowrap", text: b.active ? (b.expires ? fmt(b.expires) : "영구") : "해제됨" }),
      el("td", { class: "small", text: b.reason }),
      el("td", { class: "small muted", text: `${b.by} · ${b.backend}` }),
      el("td", { class: "small", text: b.result }),
      el("td", null, b.active && can("analyst") ? el("button", { class: "ghost small", text: "해제", onclick: () => unblock(b.ip) }) : null))));
}

async function loadPending() {
  const rows = await api("/api/pending");
  $("pending-count").textContent = rows.length ? `(${rows.length}건)` : "";
  $("pp-pending").textContent = String(rows.length);
  $("pending-panel").classList.toggle("hidden", rows.length === 0 && $("ips-mode").value !== "approval");
  $("pending-rows").replaceChildren(...rows.map((p) => {
    // 서버 격리 요청(agent:…)은 내부 번호 대신 서버 이름을 보여 주고, 승인은 관리자만 할 수 있다
    const iso = p.kind === "isolate" || String(p.ip || "").startsWith("agent:");
    const target = iso ? `서버 격리: ${p.hostname || "이름을 알 수 없는 서버"}` : p.ip;
    // 격리는 승인도 거부도 관리자만. 격리 승인은 한 번 누르면 확인 문구로 바뀌고, 한 번 더 눌러야 나간다.
    const approve = iso && !can("admin")
      ? el("span", { class: "muted small", text: "격리 승인은 관리자만" })
      : el("button", { class: "danger small", text: iso ? (armedIso === p.id ? "한 번 더 누르면 격리" : "승인(격리)") : "승인(차단)", onclick: () => decide(p.id, "approve", iso) });
    const reject = iso && !can("admin") ? null
      : el("button", { class: "ghost small", text: "거부", onclick: () => decide(p.id, "reject", iso) });
    if (deciding) for (const b of [approve, reject]) if (b && b.tagName === "BUTTON") b.disabled = true;
    return el("tr", null,
      el("td", { class: "small mono muted nowrap", text: fmt(p.ts) }), el("td", null, el("span", { class: "ip-chip", text: target })), el("td", null, sevBadge(p.severity)),
      el("td", { class: "small", text: p.reason }),
      el("td", null, can("analyst") ? el("div", { class: "inline" }, approve, reject)
        : el("span", { class: "muted small", text: "분석가 이상만 처리" })));
  }));
}
let armedIso = 0;       // 한 번 눌러 둔 격리 승인 항목 (한 번 더 누르면 격리)
let deciding = false;   // 승인·거부 요청이 가는 중 (겹쳐 누르지 못하게 버튼을 잠근다)
async function decide(id, what, iso) {
  if (deciding) return;
  if (what === "approve" && iso && armedIso !== id) {
    armedIso = id;
    toast("격리하면 그 서버의 통신이 끊깁니다. 맞으면 버튼을 한 번 더 누르세요.");
    loadPending().catch((e) => console.error(e));
    return;
  }
  armedIso = 0;
  deciding = true;
  for (const b of $("pending-rows").querySelectorAll("button")) b.disabled = true;
  try { const r = await api(`/api/pending/${id}/${what}`, { method: "POST" }); toast(r.message); }
  catch (e) { toast("실패: " + e.message); }
  deciding = false;
  refreshAll();
}

async function closeIncident(id) {
  try { await api(`/api/incidents/${id}/status`, { method: "POST", body: { status: "closed" } }); loadIncidents(); }
  catch (e) { toast("실패: " + e.message); }
}
async function loadIncidents() {
  if (!(window.MODULES || []).includes("incidents")) return;
  const rows = await api("/api/incidents?status=open&hours=72");
  $("pp-inc").textContent = String(rows.length);
  $("incident-panel").classList.toggle("hidden", rows.length === 0);
  $("incident-rows").replaceChildren(...rows.slice(0, 30).map((i) => el("tr", null,
    el("td", { class: "small mono muted nowrap", text: fmt(i.last_ts) }), el("td", null, sevBadge(i.severity)),
    el("td", null, el("div", { text: i.title }), el("div", { class: "muted small", text: i.stages.join(" → ") || "-" })),
    el("td", null, el("span", { class: "ip-chip", text: i.src_ip || i.key })), el("td", { class: "num", text: i.alert_count }),
    el("td", { class: "small", text: i.escalated ? "다단계 공격 의심" : "" }),
    el("td", null, can("analyst") ? el("button", { class: "ghost small", text: "종결", onclick: () => closeIncident(i.id) }) : null))));
}

async function refreshAll() {
  try {
    await loadSummary();
    await Promise.all([loadAlerts(), loadBlocks(), loadPending(), loadIncidents()]);
    if (selected) {
      const ai = document.querySelector("#detail .ai");
      if (ai && ai.classList.contains("muted")) showAlert(selected);
    }
  } catch (e) { console.error(e); }
}

function tickClock() {
  const c = $("hud-clock");
  if (!c) return;
  const d = new Date();
  const pad = (n) => String(n).padStart(2, "0");
  c.textContent = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

$("f-sev").addEventListener("change", loadAlerts);
$("f-status").addEventListener("change", loadAlerts);
$("ips-mode").addEventListener("change", async (e) => {
  try { await api("/api/ips/mode", { method: "POST", body: { mode: e.target.value } }); toast(`IPS 모드: ${e.target.selectedOptions[0].textContent}`); }
  catch (err) { toast("실패: " + err.message); }
  loadSummary();
});
$("block-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const ip = $("block-ip").value.trim();
  if (ip) block(ip, "대시보드 수동 차단", null);
});
$("report-btn").addEventListener("click", async () => {
  const b = $("report-btn"), out = $("report");
  b.disabled = true; out.className = "report muted"; out.textContent = "로컬 LLM 이 보고서를 작성하고 있습니다…";
  try {
    const r = await api("/api/report?hours=24", { method: "POST" });
    out.className = "report";
    out.textContent = r.text + (r.elapsed_sec ? `\n\n(생성: ${fmt(r.generated)} · ${r.elapsed_sec}초)` : "");
    if (r.engine === "rule") toast("LLM 을 쓸 수 없어 집계 기반 보고서로 만들었습니다");
  } catch (e) { out.textContent = "보고서 생성 실패: " + e.message; }
  b.disabled = false;
});

for (const [id, path] of [["mail-test-btn", "/api/notify/test"], ["mail-daily-btn", "/api/notify/daily"]]) {
  $(id).addEventListener("click", async (e) => {
    e.target.disabled = true;
    try { const r = await api(path, { method: "POST" }); toast(r.message); }
    catch (err) { toast("메일: " + err.message); }
    e.target.disabled = false;
    loadSummary();
  });
}

function redrawCharts() {
  drawThreatGauge(lastThreat.score, lastThreat.label, lastThreat.color);
  if (lastEpm.length) drawEpmWave(lastEpm);
  drawSourceDonut(lastSources);
  drawMiniMap(lastMapActors);
}
window.addEventListener("resize", redrawCharts);

// 60분 파형 호버 인터랙션
const waveCanvas = $("epm-wave");
if (waveCanvas) {
  waveCanvas.addEventListener("mousemove", (ev) => {
    if (!lastEpm.length) return;
    const r = waveCanvas.getBoundingClientRect();
    const L = 38, R = 12, pw = Math.max(20, r.width - L - R);
    const ratio = (ev.clientX - r.left - L) / pw;
    const idx = Math.max(0, Math.min(lastEpm.length - 1, Math.round(ratio * (lastEpm.length - 1))));
    if (idx !== epmHover) { epmHover = idx; drawEpmWave(lastEpm); }
  });
  waveCanvas.addEventListener("mouseleave", () => {
    if (epmHover !== -1) { epmHover = -1; drawEpmWave(lastEpm); }
  });
}

// 컨테이너 크기 변화 감지 (작은 화면·그리드 리플로우 시 즉시 선명하게 재렌더링)
if (typeof ResizeObserver !== "undefined") {
  const ro = new ResizeObserver(() => redrawCharts());
  for (const id of ["epm-wave", "mini-map", "threat-gauge", "src-donut"]) {
    const node = $(id);
    if (node) ro.observe(node);
  }
}

async function init() {
  tickClock();
  setInterval(tickClock, 1000);
  const r = await fetch("/api/auth/me", { credentials: "same-origin" });
  if (r.status === 401) { location.replace("/login"); return; }
  ME = await r.json();
  if (ME.must_change_pw) { location.replace("/account"); return; }
  const roleKo = { admin: "관리자", analyst: "분석가", viewer: "열람자" }[ME.role] || ME.role;
  $("me").textContent = `${ME.username} (${roleKo})`;
  $("ips-mode").disabled = !can("admin");
  $("mail-test-btn").classList.toggle("hidden", !can("admin"));
  for (const id of ["block-form", "report-btn", "mail-daily-btn"]) $(id).classList.toggle("hidden", !can("analyst"));
  $("logout-btn").addEventListener("click", async () => {
    try { await api("/api/auth/logout", { method: "POST" }); } catch (e) { /* 이미 만료된 세션 */ }
    location.replace("/login");
  });
  refreshAll();
  setInterval(async () => { polling = true; try { await refreshAll(); } finally { polling = false; } }, 4000);
  // 미니 3D 지구본 부드러운 자전
  const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!reduced) setInterval(() => { if (!document.hidden) { miniLon += 0.012; drawMiniMap(lastMapActors); } }, 60);
}
init();
