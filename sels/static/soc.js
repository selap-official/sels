"use strict";
// 관제 화면. 서버/로그에서 온 값은 모두 textContent 로만 표시한다.

const SEV = { 1: "낮음", 2: "보통", 3: "높음", 4: "심각" };
const STATUS = { open: "미확인", ack: "확인", closed: "종결", false_positive: "오탐" };
const ROLE_RANK = { viewer: 0, analyst: 1, admin: 2 };
let ME = { csrf: "", role: "viewer" };
let HOURS = 24;
let ACTORS = [];
let CURRENT = null;
let TIMES = [];
const can = (r) => ROLE_RANK[ME.role] >= ROLE_RANK[r];
const $ = (id) => document.getElementById(id);
const fmt = (t) => (t ? new Date(t * 1000).toLocaleString("ko-KR", { hour12: false }) : "-");
const ago = (t) => {
  if (!t) return "-";
  const s = Math.max(0, Date.now() / 1000 - t);
  return s < 90 ? "방금" : s < 3600 ? `${Math.round(s / 60)}분 전` : s < 86400 ? `${Math.round(s / 3600)}시간 전` : `${Math.round(s / 86400)}일 전`;
};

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
const sev = (s) => el("span", { class: `sev s${s}`, text: SEV[s] || s });
const expo = (x) => el("span", { class: "pill expo-" + x.level, text: x.label });
const none = (n, msg) => el("tr", null, el("td", { colspan: String(n), class: "muted center", text: msg }));
const country = (c) => el("span", { class: "soc-country" + (c.kind === "internal" ? " internal" : ""), title: c.code || "" },
  c.code ? el("span", { class: "cc", text: c.code }) : null, c.name);

let lastInput = Date.now();
for (const ev of ["click", "keydown", "mousemove", "scroll", "touchstart"])
  window.addEventListener(ev, () => { lastInput = Date.now(); }, { passive: true });
let polling = false;

async function api(path, opts = {}) {
  const headers = { "X-CSRF-Token": ME.csrf, "Content-Type": "application/json" };
  if (polling && Date.now() - lastInput > 60000) headers["X-Background"] = "1";
  const o = { ...opts, credentials: "same-origin", headers };
  if (o.body && typeof o.body !== "string") o.body = JSON.stringify(o.body);
  const r = await fetch(path, o);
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
  toast._t = setTimeout(() => t.classList.add("hidden"), 6000);
}
async function act(path, body) {
  try { const r = await api(path, { method: "POST", body }); toast(r.message || "완료"); return r; }
  catch (e) { toast("실패: " + e.message); return null; }
}

// ------------------------------------------------------------------ 요약 · 시간대
function renderOverview(o) {
  $("t-alerts").textContent = o.alerts_total;
  $("t-sev").textContent = `심각 ${o.alerts["4"]} · 높음 ${o.alerts["3"]} · 보통 ${o.alerts["2"]} · 낮음 ${o.alerts["1"]}`;
  $("t-exposed").textContent = o.exposed; $("t-possible").textContent = o.possible; $("t-actors").textContent = o.actors;
  $("t-countries").textContent = o.countries.slice(0, 3).map((c) => `${c.name} ${c.count}`).join(" · ");
  $("t-blocked").textContent = o.blocked;
  $("t-pending").textContent = o.pending ? `승인 대기 ${o.pending}건 (경보 대시보드에서 승인)` : "승인 대기 없음";
  const MODE = { off: "차단 끔", manual: "수동 차단", approval: "승인 후 차단", auto: "자동 차단" };
  $("mode").textContent = `차단 방식: ${MODE[o.ips_mode] || o.ips_mode || "-"}`;
  $("updated").textContent = fmt(o.now) + " 기준";
  const max = Math.max(1, ...o.timeline.map((b) => b.count));
  $("tl-meta").textContent = o.step === 3600 ? "1시간 단위" : "1일 단위";
  const n = Math.max(1, Math.round(o.hours * 3600 / o.step));
  const start = Math.floor(o.now / o.step) * o.step - (n - 1) * o.step;
  const by = new Map(o.timeline.map((b) => [b.ts, b]));
  const bars = [];
  for (let i = 0; i < n; i++) {
    const ts = start + i * o.step, b = by.get(ts);
    const label = new Date(ts * 1000).toLocaleString("ko-KR", o.step === 3600 ? { hour: "2-digit", hour12: false, day: "numeric", month: "numeric" } : { month: "numeric", day: "numeric" });
    const bar = el("div", { class: "bar" + (b ? ` s${b.severity}` : ""), title: `${label} · 경보 ${b ? b.count : 0}건` });
    bar.style.height = (b ? Math.max(6, Math.round(b.count / max * 100)) : 2) + "%";
    bars.push(el("div", { class: "col" }, bar));
  }
  $("timeline").replaceChildren(...bars);
  const g = o.geo || {};
  $("g-meta").textContent = !g.enabled ? "꺼져 있음 (config.yaml 의 geoip.enabled)"
    : g.updating ? "받는 중…" : g.ready ? `${g.ranges.toLocaleString("ko-KR")}개 대역 · ${fmt(g.updated)} 받음${g.error ? " · " + g.error : ""}`
    : "아직 받지 않아 나라가 '확인 안 됨'으로 표시됩니다" + (g.error ? " · " + g.error : "");
  renderBriefing(o.briefing, o.schedule);
}

// ------------------------------------------------------------------ 출발지 목록
function renderActors() {
  const q = $("filter").value.trim().toLowerCase();
  const rows = ACTORS.filter((a) => !q || [a.ip, a.country.name, a.country.code, a.exposure.label, ...a.categories, a.top_title].join(" ").toLowerCase().includes(q));
  $("actors").replaceChildren(...(rows.length ? rows.map((a) => {
    const tr = el("tr", { class: "pick" + (CURRENT === a.ip ? " on" : ""), tabindex: "0" },
      el("td", null, country(a.country)), el("td", { class: "mono", text: a.ip }), el("td", null, sev(a.severity)),
      el("td", null, expo(a.exposure)), el("td", { text: `${a.alerts}건${a.hits > a.alerts ? ` (${a.hits}회)` : ""}` }),
      el("td", { class: "small", text: a.categories.slice(0, 3).join(", ") }), el("td", { class: "small", text: ago(a.last) }),
      el("td", null, a.blocked ? el("span", { class: "pill ok", text: "차단 중" }) : a.pending ? el("span", { class: "pill", text: "승인 대기" })
        : can("analyst") ? el("button", { class: "ghost small", text: "차단", onclick: (e) => { e.stopPropagation(); block(a.ip); } }) : el("span", { class: "muted small", text: "-" })));
    tr.addEventListener("click", () => openActor(a.ip));
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter") openActor(a.ip); });
    return tr;
  }) : [none(8, ACTORS.length ? "조건에 맞는 출발지가 없습니다." : "이 기간에 출발지가 확인된 경보가 없습니다.")]));
}

async function block(ip, minutes) {
  const m = minutes == null ? Number($("d-minutes").value) : minutes;
  const r = await act("/api/block", { ip, minutes: m, reason: "관제 화면에서 차단" });
  if (r) { await refresh(); if (CURRENT === ip) openActor(ip); }
}
async function unblock(ip) {
  const r = await act("/api/unblock", { ip });
  if (r) { await refresh(); if (CURRENT === ip) openActor(ip); }
}

// ------------------------------------------------------------------ 출발지 상세
async function openActor(ip) {
  CURRENT = ip;
  renderActors();
  let d;
  try { d = await api(`/api/soc/actor?ip=${encodeURIComponent(ip)}&hours=${HOURS}`); }
  catch (e) { toast("불러오지 못했습니다: " + e.message); return; }
  if (CURRENT !== ip) return;
  $("detail-empty").classList.add("hidden");
  $("detail-body").classList.remove("hidden");
  $("d-title").replaceChildren(el("span", { class: "mono", text: d.ip }), " ", country(d.country));
  $("d-meta").textContent = `처음 ${fmt(d.first)} · 마지막 ${fmt(d.last)}${d.hosts.length ? " · 대상 " + d.hosts.join(", ") : ""}${d.events_stored ? "" : " · 원본 로그 보관이 꺼져 있어 경보만으로 판단합니다"}`;
  $("d-block").classList.toggle("hidden", d.blocked || !can("analyst"));
  $("d-minutes").classList.toggle("hidden", d.blocked || !can("analyst"));
  $("d-unblock").classList.toggle("hidden", !d.blocked || !can("analyst"));
  $("d-block").onclick = () => block(d.ip);
  $("d-unblock").onclick = () => unblock(d.ip);
  $("d-exposure").replaceChildren(expo(d.exposure));
  const li = (items, empty) => (items.length ? items.map((x) => el("li", { text: x })) : [el("li", { class: "muted", text: empty })]);
  $("d-reasons").replaceChildren(...li(d.exposure.reasons, "판단할 기록이 없습니다."));
  $("d-checks-wrap").classList.toggle("hidden", !d.exposure.checks.length);
  $("d-checks").replaceChildren(...li(d.exposure.checks, ""));
  $("d-actions").replaceChildren(...li(d.actions, "기록된 행동이 없습니다."));
  $("d-pages-meta").textContent = d.pages.length ? `${d.pages.length}곳` : "";
  $("d-pages").replaceChildren(...(d.pages.length ? d.pages.map((p) => el("tr", null,
    el("td", { class: "mono small wrap", text: p.path }), el("td", { text: p.count }),
    el("td", { class: "small", text: Object.entries(p.statuses).map(([s, n]) => `${s}×${n}`).join(" ") }),
    el("td", null, p.flag ? el("span", { class: "pill " + (p.flag === "민감 파일" ? "bad" : ""), text: p.flag }) : null)))
    : [none(4, "웹 접속 기록이 없습니다.")]));
  $("d-tl-meta").textContent = d.timeline_total > d.timeline.length ? `최근 ${d.timeline.length}건 (전체 ${d.timeline_total}건)` : `${d.timeline.length}건`;
  $("d-timeline").replaceChildren(...(d.timeline.length ? [...d.timeline].reverse().map((t) => el("tr", null,
    el("td", { class: "small nowrap", text: fmt(t.ts) }), el("td", { class: "small", text: t.kind }),
    el("td", { class: "mono small wrap", text: t.text }),
    el("td", null, t.flag ? el("span", { class: "pill " + (t.flag === "민감 파일" || t.flag === "로그인 성공" ? "bad" : ""), text: t.flag }) : null)))
    : [none(4, "원본 로그 기록이 없습니다.")]));
  $("d-alerts").replaceChildren(...(d.alerts.length ? d.alerts.map((a) => el("tr", null,
    el("td", { class: "small nowrap", text: fmt(a.last_ts) }), el("td", null, sev(a.severity)),
    el("td", null, el("div", { text: a.title }), el("div", { class: "muted small", text: `${a.category || ""} ${a.mitre || ""} · ${a.host || ""}` })),
    el("td", { text: a.count }), el("td", { class: "small", text: STATUS[a.status] || a.status })))
    : [none(5, "경보가 없습니다.")]));
  $("d-uas").replaceChildren(...(d.user_agents.length ? d.user_agents.map((u) => el("tr", null,
    el("td", { class: "mono small wrap", text: u.ua }), el("td", { text: u.count + "회" }),
    el("td", null, u.tool ? el("span", { class: "pill", text: "자동화 도구" }) : null)))
    : [none(3, "기록 없음")]));
  $("d-blocks").replaceChildren(...(d.blocks.length ? d.blocks.map((b) => el("tr", null,
    el("td", { class: "small nowrap", text: fmt(b.ts) }), el("td", { class: "small", text: b.by }), el("td", { class: "small", text: b.reason }),
    el("td", { class: "small", text: b.expires ? fmt(b.expires) : "기한 없음" }),
    el("td", null, el("span", { class: "pill" + (b.active ? " ok" : ""), text: b.active ? "차단 중" : "해제됨" }))))
    : [none(5, "차단한 적이 없습니다.")]));
}

// ------------------------------------------------------------------ 브리핑
function renderTimes() {
  $("b-times").replaceChildren(...(TIMES.length ? TIMES.map((t) => el("span", { class: "pill soc-time" }, t,
    can("admin") ? el("button", { class: "x", "aria-label": t + " 지우기", text: "×", onclick: () => { TIMES = TIMES.filter((x) => x !== t); renderTimes(); } }) : null))
    : [el("span", { class: "muted small", text: "예약된 시각이 없습니다." })]));
}
function renderBriefing(b, s) {
  if (b) {
    $("b-text").textContent = b.text;
    $("b-meta").textContent = `${fmt(b.ts)} · ${b.slot ? b.slot + " 예약" : b.by + " 요청"} · ${b.engine === "llm" ? "AI 의견 포함" : "규칙 기반"}${b.mailed ? " · 메일 " + b.mailed : ""}`;
  }
  if (s && !renderBriefing.dirty) {
    TIMES = [...s.times];
    $("b-mail").checked = s.mail;
    $("b-mail-note").textContent = s.mail_ready ? "" : "(알림 메일이 아직 설정되지 않아 보내지 않습니다)";
    renderTimes();
  }
}
async function loadBriefings() {
  const L = await api("/api/soc/briefings?limit=15");
  $("b-list").replaceChildren(...(L.length ? L.map((b) => el("tr", { class: "pick", tabindex: "0",
    onclick: () => renderBriefing(b, null) },
    el("td", { class: "small nowrap", text: fmt(b.ts) }),
    el("td", { class: "small", text: b.slot ? b.slot + " 예약" : "직접 요청" }),
    el("td", { class: "small", text: `경보 ${b.summary.alerts ?? "-"} · 노출 의심 ${b.summary.exposed ?? "-"}` })))
    : [none(3, "아직 없습니다.")]));
}

// ------------------------------------------------------------------ 3D 입체 지구본
const SOC_D2R = Math.PI / 180;
function socLl2v(lat, lon) {
  const la = lat * SOC_D2R, lo = lon * SOC_D2R, cl = Math.cos(la);
  return [cl * Math.sin(lo), Math.sin(la), cl * Math.cos(lo)];
}
const SOC_RAW = [
  [[-166,60],[-156,71],[-126,70],[-95,69],[-78,61],[-56,52],[-67,45],[-75,38],[-81,31],[-80,25],[-90,29],[-97,26],[-94,18],[-87,21],[-83,10],[-79,8],[-93,15],[-105,20],[-117,32],[-124,40],[-124,48],[-138,59],[-156,58]],
  [[-44,60],[-54,70],[-72,78],[-32,83],[-18,79],[-25,68]],
  [[-79,9],[-68,12],[-52,5],[-35,-6],[-41,-22],[-53,-34],[-65,-42],[-67,-55],[-75,-46],[-71,-29],[-70,-18],[-81,-5]],
  [[-17,15],[-13,28],[-6,36],[10,37],[32,31],[38,21],[51,11],[41,-2],[35,-20],[28,-33],[18,-33],[12,-17],[13,-6],[9,4],[-8,5]],
  [[-9,37],[-9,43],[-5,48],[6,53],[10,58],[28,60],[20,69],[5,61],[18,60],[36,69],[60,70],[85,74],[104,77],[136,72],[178,66],[162,60],[156,51],[143,59],[136,54],[141,51],[136,44],[129.5,38],[129,35],[126.5,34.5],[126,37.5],[124.5,39.8],[118,39],[122,31],[117,23],[108,21],[109,12],[101,13],[104,1.3],[98,16],[88,22],[77.5,8],[72,22],[57,25],[48,30],[60,22],[45,13],[35,29],[36,36],[26,40],[41,42],[31,46],[24,38],[13,45],[4,43],[-5,36]],
  [[-6,50],[-6,58],[1,53],[1,51]],
  [[130,31],[136,34],[141,38],[141.5,41],[137,37]],
  [[114,-22],[131,-12],[142,-11],[153,-26],[150,-37],[138,-35.5],[115,-34]],
];
const SOC_POLYS = SOC_RAW.map((pts) => {
  const out = [];
  for (let i = 0; i < pts.length; i++) {
    const a = pts[i], b = pts[(i + 1) % pts.length];
    const steps = Math.max(1, Math.ceil(Math.hypot(b[0] - a[0], b[1] - a[1]) / 6));
    for (let s = 0; s < steps; s++) out.push(socLl2v(a[1] + (b[1] - a[1]) * (s / steps), a[0] + (b[0] - a[0]) * (s / steps)));
  }
  return out;
});
const SOC_CC = {
  KR:[36.5,127.8], US:[39,-98], CN:[35,104], JP:[36,138], RU:[60,90], DE:[51,10], FR:[46.5,2.5], GB:[54,-2],
  NL:[52.2,5.5], IN:[22,79], BR:[-10,-52], VN:[16,107], ID:[-2,118], SG:[1.3,103.8], HK:[22.3,114.2],
  TW:[23.7,121], UA:[49,32], TR:[39,35], CA:[57,-105], AU:[-25,134], PL:[52,19], SE:[62,15],
};
let socLon = 96 * SOC_D2R;
function drawSocMap() {
  const c = $("soc-map");
  if (!c) return;
  const r = c.getBoundingClientRect(), d = window.devicePixelRatio || 1;
  const w = Math.max(20, Math.round(r.width)), h = Math.max(20, Math.round(r.height));
  if (c.width !== w * d || c.height !== h * d) { c.width = w * d; c.height = h * d; }
  const g = c.getContext("2d");
  g.setTransform(d, 0, 0, d, 0, 0);
  g.clearRect(0, 0, w, h);
  const R = Math.max(54, Math.min(w * 0.42, h * 0.44)), cx = w / 2, cy = h / 2 + 2;
  const sLo = Math.sin(socLon), cLo = Math.cos(socLon), latR = 25 * SOC_D2R, sLa = Math.sin(latR), cLa = Math.cos(latR);
  const proj = (v, alt) => {
    const m = alt || 1, x0 = v[0] * m, y0 = v[1] * m, z0 = v[2] * m;
    const x1 = x0 * cLo - z0 * sLo, z1 = x0 * sLo + z0 * cLo;
    const y2 = y0 * cLa - z1 * sLa, z2 = y0 * sLa + z1 * cLa;
    return [cx + x1 * R, cy - y2 * R, z2, x1, y2];
  };
  const atmo = g.createRadialGradient(cx, cy, R * 0.88, cx, cy, R * 1.2);
  atmo.addColorStop(0, "rgba(72, 138, 215, 0.28)"); atmo.addColorStop(1, "rgba(5, 7, 11, 0)");
  g.fillStyle = atmo; g.beginPath(); g.arc(cx, cy, R * 1.2, 0, Math.PI * 2); g.fill();
  g.save(); g.beginPath(); g.arc(cx, cy, R, 0, Math.PI * 2); g.clip();
  const ocean = g.createRadialGradient(cx - R * 0.35, cy - R * 0.35, R * 0.08, cx, cy, R * 1.06);
  ocean.addColorStop(0, "#152842"); ocean.addColorStop(0.55, "#0b1628"); ocean.addColorStop(1, "#03060d");
  g.fillStyle = ocean; g.fillRect(cx - R, cy - R, R * 2, R * 2);
  const landGrad = g.createRadialGradient(cx - R * 0.32, cy - R * 0.32, R * 0.06, cx, cy, R * 1.05);
  landGrad.addColorStop(0, "#2b4566"); landGrad.addColorStop(0.55, "#192c44"); landGrad.addColorStop(1, "#0a1320");
  g.fillStyle = landGrad; g.strokeStyle = "rgba(128, 178, 232, 0.44)"; g.lineWidth = 0.9;
  for (const poly of SOC_POLYS) {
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
  const night = g.createRadialGradient(cx - R * 0.38, cy - R * 0.34, R * 0.45, cx + R * 0.14, cy + R * 0.14, R * 1.15);
  night.addColorStop(0, "rgba(0,0,0,0)"); night.addColorStop(1, "rgba(1,3,8,0.68)");
  g.fillStyle = night; g.fillRect(cx - R, cy - R, R * 2, R * 2);
  g.restore();
  g.strokeStyle = "rgba(104, 162, 228, 0.38)"; g.lineWidth = 1.2;
  g.beginPath(); g.arc(cx, cy, R, 0, Math.PI * 2); g.stroke();

  const homeV = socLl2v(36.5, 127.8), [hx, hy, hz] = proj(homeV, 1);
  const by = new Map();
  for (const a of ACTORS) {
    const cc = a.country && a.country.code;
    if (!cc || !SOC_CC[cc]) continue;
    if (!by.has(cc)) by.set(cc, { code: cc, name: a.country.name, count: 0, rank: 0 });
    const m = by.get(cc); m.count += 1; m.rank = Math.max(m.rank, (a.exposure && a.exposure.rank) || 0);
  }
  for (const m of by.values()) {
    const mv = socLl2v(SOC_CC[m.code][0], SOC_CC[m.code][1]);
    const col = m.rank >= 3 ? "#e04856" : m.rank >= 2 ? "#df8638" : "#5294d8";
    if (m.code !== "KR") {
      g.strokeStyle = col; g.globalAlpha = 0.55; g.lineWidth = 1.2; g.beginPath(); let pen = false;
      for (let i = 0; i <= 24; i++) {
        const u = i / 24, vx = mv[0] * (1 - u) + homeV[0] * u, vy = mv[1] * (1 - u) + homeV[1] * u, vz = mv[2] * (1 - u) + homeV[2] * u;
        const l = Math.hypot(vx, vy, vz) || 1;
        const [px, py, pz] = proj([vx / l, vy / l, vz / l], 1 + Math.sin(Math.PI * u) * 0.24);
        if (pz > 0 || Math.hypot(px - cx, py - cy) > R * 0.99) { if (pen) g.lineTo(px, py); else { g.moveTo(px, py); pen = true; } } else pen = false;
      }
      g.stroke(); g.globalAlpha = 1;
    }
    const [bx, by2, bz] = proj(mv, 1), [tx, ty] = proj(mv, 1.09);
    if (bz > 0.04) {
      g.strokeStyle = col; g.lineWidth = 1.8; g.beginPath(); g.moveTo(bx, by2); g.lineTo(tx, ty); g.stroke();
      g.fillStyle = col; g.beginPath(); g.arc(tx, ty, 3, 0, Math.PI * 2); g.fill();
      g.font = "600 9.5px Pretendard, 'Malgun Gothic', sans-serif"; g.textAlign = "center"; g.fillStyle = "#d4deea";
      g.fillText(`${m.name}(${m.count})`, tx, ty - 6);
    }
  }
  if (hz > 0.02) {
    g.strokeStyle = "#d8ebff"; g.lineWidth = 1.2; g.beginPath(); g.arc(hx, hy, 5, 0, Math.PI * 2); g.stroke();
    g.fillStyle = "#fff"; g.beginPath(); g.arc(hx, hy, 2.5, 0, Math.PI * 2); g.fill();
  }
}

// ------------------------------------------------------------------ 전체
async function refresh() {
  const [o, a] = await Promise.all([api(`/api/soc/overview?hours=${HOURS}`), api(`/api/soc/actors?hours=${HOURS}`)]);
  ACTORS = a;
  renderOverview(o);
  renderActors();
  drawSocMap();
}

async function init() {
  try { ME = await api("/api/auth/me"); } catch (e) { return; }
  for (const e of document.querySelectorAll("[data-role]")) e.classList.toggle("hidden", !can(e.dataset.role));
  for (const b of document.querySelectorAll("#range button")) b.addEventListener("click", async () => {
    HOURS = Number(b.dataset.h);
    for (const x of document.querySelectorAll("#range button")) x.classList.toggle("active", x === b);
    await refresh();
    if (CURRENT) openActor(CURRENT);
  });
  $("filter").addEventListener("input", renderActors);
  $("b-add").addEventListener("click", () => {
    const v = $("b-new").value;
    if (!/^\d{2}:\d{2}$/.test(v)) { toast("시각을 골라 주세요"); return; }
    if (!TIMES.includes(v)) TIMES = [...TIMES, v].sort();
    renderBriefing.dirty = true;
    renderTimes();
  });
  $("b-mail").addEventListener("change", () => { renderBriefing.dirty = true; });
  $("b-save").addEventListener("click", async () => {
    const r = await act("/api/soc/schedule", { times: TIMES, mail: $("b-mail").checked, enabled: true });
    if (r) { renderBriefing.dirty = false; renderBriefing(null, r); }
  });
  $("b-run").addEventListener("click", async () => {
    $("b-run").disabled = true;
    const r = await act("/api/soc/briefing/run");
    $("b-run").disabled = false;
    if (r) { renderBriefing(r, null); loadBriefings(); }
  });
  $("g-update").addEventListener("click", async () => { await act("/api/soc/geo/update"); setTimeout(refresh, 20000); setTimeout(refresh, 90000); });
  await refresh();
  await loadBriefings();
  const first = ACTORS.find((a) => a.exposure.rank >= 2) || ACTORS[0];
  const want = decodeURIComponent((location.hash || "").slice(1));
  if (want && ACTORS.some((a) => a.ip === want)) openActor(want); else if (first) openActor(first.ip);
  window.addEventListener("resize", drawSocMap);
  const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!reduced) setInterval(() => { if (!document.hidden) { socLon += 0.012; drawSocMap(); } }, 60);
  setInterval(async () => {
    polling = true;
    try { await refresh(); } catch (e) { /* 다음 주기에 다시 */ } finally { polling = false; }
  }, 15000);
}
init();
