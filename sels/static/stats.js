"use strict";
// 보안 현황 통계. 서버/로그에서 온 값은 모두 textContent 로만 표시한다.

const SEV = { 1: "낮음", 2: "보통", 3: "높음", 4: "심각" };
const LEVEL = { critical: ["심각", "s4", "‼"], high: ["높음", "s3", "!"], medium: ["주의", "s2", "▲"],
                info: ["참고", "s1", "i"], ok: ["정상", "ok", "✓"] };
const $ = (id) => document.getElementById(id);
const num = (n) => Number(n || 0).toLocaleString("ko-KR");
let HOURS = Number(new URLSearchParams(location.search).get("hours")) || 24;

function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  if (props) for (const [k, v] of Object.entries(props)) {
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = v == null ? "" : String(v);
    else e.setAttribute(k, v);
  }
  for (const c of kids) if (c != null) e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return e;
}
const sev = (s) => el("span", { class: `sev s${s}`, text: SEV[s] || s });
const empty = (cols, msg) => el("tr", null, el("td", { colspan: String(cols), class: "muted center", text: msg }));

function ago(t, now) {
  if (!t) return "-";
  const m = Math.round((now - t) / 60);
  if (m < 1) return "방금";
  if (m < 60) return `${m}분 전`;
  if (m < 1440) return `${Math.floor(m / 60)}시간 전`;
  return `${Math.floor(m / 1440)}일 전`;
}
function span(h) { return h <= 48 ? `${h}시간` : `${Math.round(h / 24)}일`; }

async function api(path) {
  const r = await fetch(path, { credentials: "same-origin" });
  if (r.status === 401) { location.replace("/login"); throw new Error("로그인이 필요합니다"); }
  if (!r.ok) throw new Error(r.statusText);
  return r.json();
}

// ------------------------------------------------------------------ 툴팁
const tip = $("tip");
function bindTip(node, lines) {
  const show = (ev) => {
    tip.replaceChildren(...lines.map((l, i) => el(i ? "div" : "b", null, l)));
    tip.classList.remove("hidden");
    const r = node.getBoundingClientRect();
    const x = ev.type === "mousemove" ? ev.clientX + 12 : r.left;
    const y = ev.type === "mousemove" ? ev.clientY + 14 : r.bottom + 6;
    tip.style.left = Math.min(x, innerWidth - tip.offsetWidth - 8) + "px";
    tip.style.top = Math.min(y, innerHeight - tip.offsetHeight - 8) + "px";
  };
  const hide = () => tip.classList.add("hidden");
  node.tabIndex = 0;
  node.addEventListener("mousemove", show); node.addEventListener("focus", show);
  node.addEventListener("mouseleave", hide); node.addEventListener("blur", hide);
}

// ------------------------------------------------------------------ 그리기
function drawIssues(list) {
  $("issues").replaceChildren(...list.map((it) => {
    const [label, cls, icon] = LEVEL[it.level] || LEVEL.info;
    return el("li", { class: `issue lv-${cls}` },
      el("span", { class: `issue-badge lv-${cls}` }, el("b", { text: icon }), " ", label),
      el("div", { class: "issue-body" },
        el("div", { class: "issue-title", text: it.title }),
        el("div", { class: "muted small", text: it.detail }),
        it.where ? el("div", { class: "issue-where small", text: "→ " + it.where }) : null));
  }));
  const n = list.filter((x) => x.level !== "ok" && x.level !== "info").length;
  $("issue-count").textContent = n ? `확인할 일 ${n}건` : "";
}

function kpi(n, label, sub, cls) {
  return el("div", { class: "tile" + (cls ? " " + cls : "") },
    el("div", { class: "label", text: label }), el("div", { class: "n", text: n }),
    sub ? el("div", { class: "muted small", text: sub }) : null);
}
function drawKpis(d) {
  const s = d.summary;
  let change = "이전 기간 기록 없음";
  if (s.prev_alerts) {
    const p = Math.round((s.alerts - s.prev_alerts) / s.prev_alerts * 100);
    change = `이전 ${span(d.hours)}보다 ${p >= 0 ? "+" : ""}${p}% (${num(s.prev_alerts)}건)`;
  }
  $("kpis").replaceChildren(
    kpi(num(s.alerts), "경보", change),
    kpi(num(s.open_high), "미처리 심각·높음", `전체 미처리 ${num(s.open)}건`, s.open_high ? "sev4" : ""),
    kpi(num(s.attackers), "공격 출발지 IP", `발생 횟수 합계 ${num(s.events)}회`),
    kpi(num(s.blocks_active), "현재 차단 중인 IP", `이 기간 새 차단 ${num(s.blocks_new)} · 승인 대기 ${num(s.pending)}`),
    kpi(d.incidents ? num(d.incidents.open) : "-", "열린 사건",
      d.incidents ? `다단계 공격 ${num(d.incidents.escalated)}건` : "사건 묶기 꺼짐", d.incidents && d.incidents.escalated ? "sev4" : ""),
    kpi(d.sca && d.sca.score != null ? `${d.sca.score}점` : "-", "보안 설정 점수",
      d.sca ? `취약 항목 ${num(d.sca.failed)}개` : "점검 기록 없음", d.sca && d.sca.score < 70 ? "sev3" : ""),
  );
}

function drawTrend(d) {
  const day = d.bucket >= 86400;
  $("trend-title").textContent = `경보 추이 (${day ? "하루" : "1시간"} 단위)`;
  $("trend-legend").replaceChildren(...[4, 3, 2, 1].map((s) =>
    el("span", { class: "lg" }, el("i", { class: `sw s${s}` }), SEV[s])));
  const max = Math.max(1, ...d.trend.map((b) => b.s.reduce((a, c) => a + c, 0)));
  const fmtT = (t) => {
    const x = new Date(t * 1000);
    return day ? `${x.getMonth() + 1}/${x.getDate()}` : `${x.getHours()}시`;
  };
  $("trend").replaceChildren(...d.trend.map((b) => {
    const tot = b.s.reduce((a, c) => a + c, 0);
    const col = el("div", { class: "tcol" });
    const stack = el("div", { class: "tstack" });
    stack.style.height = (tot / max * 100) + "%";
    for (const s of [1, 2, 3, 4]) {
      if (!b.s[s - 1]) continue;
      const seg = el("div", { class: `tseg s${s}` });
      seg.style.flexGrow = String(b.s[s - 1]);
      stack.append(seg);
    }
    col.append(stack);
    const end = new Date((b.t + d.bucket) * 1000);
    const when = day ? fmtT(b.t) : `${fmtT(b.t)}~${end.getHours()}시`;
    bindTip(col, [`${when} · 경보 ${num(tot)}건`, ...[4, 3, 2, 1].filter((s) => b.s[s - 1]).map((s) => `${SEV[s]} ${num(b.s[s - 1])}`)]);
    return col;
  }));
  const n = d.trend.length, step = Math.max(1, Math.ceil(n / 8));
  $("trend-axis").replaceChildren(...d.trend.map((b, i) => el("span", { text: i % step === 0 ? fmtT(b.t) : "" })));
}

function hbars(target, rows, unit, total) {
  const max = Math.max(1, ...rows.map((r) => r.n));
  if (!rows.length) { $(target).replaceChildren(el("div", { class: "muted small", text: "기록 없음" })); return; }
  $(target).replaceChildren(...rows.map((r) => {
    const bar = el("div", { class: "hb-bar" + (r.cls ? " " + r.cls : "") });
    bar.style.width = Math.max(0.5, r.n / max * 100) + "%";
    const track = el("div", { class: "hb-track" }, bar);
    const row = el("div", { class: "hb-row" }, el("span", { class: "hb-lab", text: r.label }), track,
      el("span", { class: "hb-val", text: num(r.n) + unit }));
    bindTip(row, [r.label, `${num(r.n)}${unit}` + (total ? ` · ${Math.round(r.n / total * 100)}%` : "")]);
    return row;
  }));
}

function drawRules(d) {
  const tb = $("rules");
  if (!d.top_rules.length) { tb.replaceChildren(empty(9, "이 기간에 경보가 없습니다")); return; }
  tb.replaceChildren(...d.top_rules.map((r) => {
    let ch;
    if (r.new) ch = el("span", { class: "chip new", text: "새로 등장" });
    else if (!r.prev) ch = el("span", { class: "muted", text: "-" });
    else {
      const p = Math.round((r.alerts - r.prev) / r.prev * 100);
      ch = el("span", { class: p > 50 ? "up" : p < -30 ? "down" : "muted", text: `${p >= 0 ? "▲" : "▼"} ${Math.abs(p)}%` });
    }
    return el("tr", null, el("td", null, sev(r.sev)), el("td", { text: r.title }), el("td", { class: "muted", text: r.category_ko }),
      el("td", { class: "num", text: num(r.alerts) }), el("td", { class: "num", text: num(r.events) }),
      el("td", { class: "num" + (r.open ? " strong" : ""), text: num(r.open) }), el("td", { class: "num", text: num(r.ips) }),
      el("td", null, ch), el("td", { class: "muted", text: ago(r.last, d.now) }));
  }));
}

function drawIps(d) {
  const tb = $("ips");
  if (!d.top_ips.length) { tb.replaceChildren(empty(6, "기록 없음")); return; }
  tb.replaceChildren(...d.top_ips.map((r) => el("tr", null,
    el("td", { class: "mono", text: r.ip }), el("td", null, sev(r.sev)), el("td", { class: "num", text: num(r.alerts) }),
    el("td", { class: "num", text: num(r.kinds) }), el("td", { class: "muted", text: r.host_list.join(", ") + (r.hosts > 5 ? " 외" : "") }),
    el("td", null, r.blocked ? el("span", { class: "chip ok", text: "차단 중" })
      : r.pending ? el("span", { class: "chip", text: "승인 대기" })
      : r.sev >= 3 ? el("span", { class: "chip warn", text: "차단 안 됨" }) : el("span", { class: "muted", text: "-" })))));
}

function drawHostsUsers(d) {
  $("hosts").replaceChildren(...(d.top_hosts.length ? d.top_hosts.map((r) => el("tr", null,
    el("td", { text: r.host }), el("td", null, sev(r.sev)), el("td", { class: "num", text: num(r.alerts) }),
    el("td", { class: "num" + (r.open ? " strong" : ""), text: num(r.open) }), el("td", { class: "num", text: num(r.ips) })))
    : [empty(5, "기록 없음")]));
  $("users").replaceChildren(...(d.top_users.length ? d.top_users.map((r) => el("tr", null,
    el("td", { text: r.user }), el("td", null, sev(r.sev)), el("td", { class: "num", text: num(r.alerts) }),
    el("td", { class: "num", text: num(r.ips) })))
    : [empty(4, "기록 없음")]));
}

function drawSources(d) {
  const tb = $("sources");
  if (!d.sources.length) { tb.replaceChildren(empty(5, "수집된 로그가 없습니다. config.yaml 의 수집 설정을 확인하세요.")); return; }
  tb.replaceChildren(...d.sources.map((s) => {
    const last = s.idle_min == null ? "-" : ago(d.now - s.idle_min * 60, d.now);
    const st = s.silent ? el("span", { class: "chip warn", text: "끊김" })
      : s.idle_min == null ? el("span", { class: "muted", text: "-" }) : el("span", { class: "chip ok", text: "수신 중" });
    let prev = num(s.prev);
    if (s.prev && s.events < s.prev * 0.3) prev += " ▼";
    return el("tr", null, el("td", { text: s.label }), el("td", null, st), el("td", { class: "num", text: num(s.events) }),
      el("td", { class: "num muted", text: prev }), el("td", { class: "muted", text: last }));
  }));
}

function drawStatus(d) {
  const s = d.summary, tot = s.status.reduce((a, r) => a + r.n, 0);
  hbars("status", s.status.map((r) => ({ label: r.label, n: r.n, cls: r.key === "open" ? "hl" : "" })), "건", tot);
  $("blockinfo").replaceChildren(
    el("div", { text: `차단 중 ${num(s.blocks_active)}개 · 이 기간 새로 차단 ${num(s.blocks_new)}개 · 승인 대기 ${num(s.pending)}건` }),
    ...d.pending.slice(0, 5).map((p) => el("div", { class: "muted" }, el("span", { class: "mono", text: p.ip }), " — ", p.reason || "")));
  const inc = d.incidents;
  if (!inc) { $("incidents").replaceChildren(el("li", { class: "muted", text: "사건 묶기가 꺼져 있습니다" })); return; }
  if (!inc.top.length) { $("incidents").replaceChildren(el("li", { class: "muted", text: "열린 사건 없음" })); return; }
  $("incidents").replaceChildren(...inc.top.map((i) => el("li", null, sev(i.severity), " ", i.title || "",
    el("span", { class: "muted", text: ` · ${(i.stages || []).join(" → ")} · 경보 ${num(i.alert_count)}건 · ${ago(i.last_ts, d.now)}` }))));
}

const CAT_COLS = ["#4e8fd2", "#3b71ad", "#6d7bc4", "#36a37a", "#cfa83a", "#df8638", "#e04856"];
function drawCatDonut(rows, total) {
  const c = $("cat-donut");
  if (!c) return;
  const r = c.getBoundingClientRect(), d = window.devicePixelRatio || 1;
  const w = Math.max(20, Math.round(r.width)), h = Math.max(20, Math.round(r.height));
  if (c.width !== w * d || c.height !== h * d) { c.width = w * d; c.height = h * d; }
  const g = c.getContext("2d");
  g.setTransform(d, 0, 0, d, 0, 0);
  g.clearRect(0, 0, w, h);
  const cx = w / 2, cy = h / 2, R = Math.min(w, h) / 2 - 10, ticks = 44;
  const cols = [];
  if (total > 0) {
    rows.slice(0, CAT_COLS.length).forEach((row, idx) => {
      const cnt = Math.max(1, Math.round((row.n / total) * ticks));
      for (let i = 0; i < cnt && cols.length < ticks; i++) cols.push(CAT_COLS[idx]);
    });
  }
  while (cols.length < ticks) cols.push(total > 0 ? CAT_COLS[0] : "rgba(34,211,238,0.14)");
  for (let i = 0; i < ticks; i++) {
    const a = -Math.PI / 2 + (i / ticks) * Math.PI * 2;
    g.strokeStyle = cols[i]; g.lineWidth = 3.2; g.lineCap = "round";
    g.beginPath();
    g.moveTo(cx + Math.cos(a) * (R - 11), cy + Math.sin(a) * (R - 11));
    g.lineTo(cx + Math.cos(a) * R, cy + Math.sin(a) * R);
    g.stroke();
  }
  g.fillStyle = "#f8fcff"; g.textAlign = "center"; g.font = "800 18px Pretendard, 'Malgun Gothic', sans-serif";
  g.fillText(num(total), cx, cy + 4);
  g.fillStyle = "#7f9db8"; g.font = "10.5px Pretendard, 'Malgun Gothic', sans-serif";
  g.fillText("공격 탐지", cx, cy + 19);
}

// ------------------------------------------------------------------ 불러오기
async function load() {
  try {
    const d = await api(`/api/stats?hours=${HOURS}`);
    drawIssues(d.issues); drawKpis(d); drawTrend(d);
    const ct = d.by_category.reduce((a, r) => a + r.n, 0);
    drawCatDonut(d.by_category.slice(0, 8), ct);
    hbars("cats", d.by_category.slice(0, 10), "건", ct);
    drawRules(d); drawIps(d); drawHostsUsers(d); drawSources(d); drawStatus(d);
    $("updated").textContent = "갱신 " + new Date(d.now * 1000).toLocaleTimeString("ko-KR", { hour12: false });
  } catch (e) {
    const t = $("toast"); t.textContent = "통계를 불러오지 못했습니다: " + e.message; t.classList.remove("hidden");
  }
}
function setRange(h) {
  HOURS = h;
  document.querySelectorAll("#range button").forEach((b) => b.classList.toggle("active", Number(b.dataset.h) === h));
  history.replaceState(null, "", `/stats?hours=${h}`);
  load();
}
document.querySelectorAll("#range button").forEach((b) => b.addEventListener("click", () => setRange(Number(b.dataset.h))));
setRange([24, 168, 720].includes(HOURS) ? HOURS : 24);
setInterval(load, 60000);
