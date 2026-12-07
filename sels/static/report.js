"use strict";
// 인쇄용 보고서. 로그에서 온 값은 textContent 로만 표시한다.

const $ = (id) => document.getElementById(id);
const SEV = { 1: "낮음", 2: "보통", 3: "높음", 4: "심각" };
const ST = { open: "미처리", ack: "확인 중", closed: "종결", false_positive: "오탐" };
const LV = { critical: "심각", high: "높음", medium: "보통", info: "참고", ok: "양호" };
const fmt = (t) => (t ? new Date(t * 1000).toLocaleString("ko-KR", { hour12: false }) : "-");
const n = (x) => (x || 0).toLocaleString();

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
const td = (t, cls) => el("td", { text: t, class: cls || "" });
const sev = (s) => el("td", null, el("span", { class: `sev s${s}`, text: SEV[s] || s }));
const empty = (cols, msg) => [el("tr", null, el("td", { colspan: String(cols), class: "muted center", text: msg }))];

async function api(path) {
  const r = await fetch(path, { credentials: "same-origin" });
  if (r.status === 401) { location.replace("/login"); throw new Error("로그인이 필요합니다"); }
  const d = await r.json();
  if (!r.ok) throw new Error(d.detail || r.statusText);
  return d;
}

function span(h) { return h <= 48 ? `${h}시간` : `${Math.round(h / 24)}일`; }

async function load() {
  const h = Number($("hours").value);
  history.replaceState(null, "", "/report?hours=" + h);
  $("csv-alerts").href = "/api/export/alerts.csv?hours=" + h;
  $("csv-blocks").href = "/api/export/blocks.csv?hours=" + h;
  const d = await api("/api/report/data?hours=" + h);
  const st = d.stats, sm = st.summary;
  document.title = `SelS 보안관제 보고서 ${new Date(d.generated * 1000).toLocaleDateString("ko-KR")}`;

  $("meta").replaceChildren(
    el("tr", null, el("th", { text: "대상 기간" }), td(`${fmt(d.since)} ~ ${fmt(d.generated)} (${span(d.hours)})`)),
    el("tr", null, el("th", { text: "관제 서버" }), td(d.host)),
    el("tr", null, el("th", { text: "작성" }), td(`SelS 자동 생성 · ${fmt(d.generated)}`)));

  const k = (label, v, sub) => el("div", { class: "rp-kpi" }, el("div", { class: "n", text: v }), el("div", { text: label }),
    sub ? el("div", { class: "muted small", text: sub }) : null);
  const change = sm.prev_alerts ? Math.round((sm.alerts - sm.prev_alerts) / sm.prev_alerts * 100) : null;
  $("kpis").replaceChildren(
    k("보안 경보", n(sm.alerts), change == null ? "이전 기간 없음" : `이전 같은 기간 대비 ${change >= 0 ? "+" : ""}${change}%`),
    k("미처리 높음·심각", n(sm.open_high), `미처리 전체 ${n(sm.open)}건`),
    k("공격 출발지 IP", n(sm.attackers)),
    k("차단 중인 IP", n(sm.blocks_active), `기간 중 새 차단 ${n(sm.blocks_new)}건`),
    k("분석한 로그", n(sm.events)));
  const bad = st.issues.filter((i) => i.level === "critical" || i.level === "high").length;
  $("verdict").textContent = bad
    ? `종합: 바로 처리해야 할 문제가 ${bad}건 있습니다. 아래 '지금 확인할 일'과 중요 경보 목록의 대응 절차를 확인하세요.`
    : "종합: 기간 중 바로 처리해야 할 큰 문제는 없었습니다.";
  $("verdict").className = "rp-verdict " + (bad ? "bad" : "ok");

  $("issues").replaceChildren(...st.issues.map((i) => el("li", null,
    el("b", { text: `[${LV[i.level] || i.level}] ${i.title}` }), el("div", { class: "small", text: i.detail }))));

  $("rules").replaceChildren(...(st.top_rules.length ? st.top_rules.map((r) => el("tr", null,
    sev(r.sev), td(r.title), td(r.category_ko), td(n(r.alerts), "num"), td(n(r.events), "num"), td(n(r.open), "num")))
    : empty(6, "탐지 없음")));

  $("ips").replaceChildren(...(st.top_ips.length ? st.top_ips.map((r) => el("tr", null,
    td(r.ip), sev(r.sev), td(n(r.alerts), "num"), td((r.host_list || []).join(", ")),
    td(r.blocked ? "차단 중" : r.pending ? "승인 대기" : "차단 안 됨")))
    : empty(5, "없음")));

  $("alerts").replaceChildren(...(d.alerts.length ? d.alerts.map((a) => el("tr", null,
    td(fmt(a.ts), "nowrap"), sev(a.severity), td(a.title), td([a.src_ip, a.user].filter(Boolean).join(" / ") || "-"),
    td(a.host), td(ST[a.status] || a.status, "nowrap"), td(a.playbook)))
    : empty(7, "높음 이상이거나 미처리인 경보가 없습니다")));

  $("blocks").replaceChildren(...(d.blocks.length ? d.blocks.map((b) => el("tr", null,
    td(fmt(b.ts), "nowrap"), td(b.ip), td(b.reason), td(b.by), td(b.active ? "차단 중" : "해제됨")))
    : empty(5, "기간 중 차단 없음")));

  const sys = [];
  const row = (k2, v) => sys.push(el("tr", null, el("th", { text: k2 }), td(v)));
  for (const s of st.sources) row(`로그 수집: ${s.label}`, s.silent ? `끊김 (${Math.floor(s.idle_min / 60)}시간 ${s.idle_min % 60}분째 안 들어옴)` : `정상 · ${n(s.events)}건`);
  if (d.health) row("감시 중단 경보", d.health.open.length ? d.health.open.map((o) => o.title).join(", ") : "문제 없음");
  if (d.backup) row("자동 백업", d.backup.last_ok ? `마지막 성공 ${fmt(d.backup.last_ok)}${d.backup.last_error ? " · 경고: " + d.backup.last_error : ""}` : "아직 백업 없음");
  if (d.events) row("원본 로그 보관", `${n(d.events.events)}건 (${d.events.keep_days}일 보관, ${fmt(d.events.oldest)} 부터)`);
  if (st.sca && st.sca.score != null) row("보안 설정 점검", `${st.sca.score}점 (미흡 ${st.sca.failed}개)`);
  $("system").replaceChildren(...sys);
  $("foot").textContent = "이 보고서는 SelS 가 관제 데이터로 자동 작성했습니다. 원본 로그와 경보 기록은 관제 서버에 보관되어 있으며, 증거 제출 시 로그 검색 화면에서 CSV 로 내려받을 수 있습니다.";
}

document.addEventListener("DOMContentLoaded", () => {
  const h = new URLSearchParams(location.search).get("hours");
  if (h && [...$("hours").options].some((o) => o.value === h)) $("hours").value = h;
  $("hours").addEventListener("change", () => load().catch((e) => alertBox(e)));
  $("print").addEventListener("click", () => window.print());
  load().catch((e) => alertBox(e));
});
function alertBox(e) { $("verdict").textContent = "불러오기 실패: " + e.message; }
