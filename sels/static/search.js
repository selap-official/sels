"use strict";
// 원본 로그 검색. 로그에는 공격 문자열이 그대로 있으므로 textContent 로만 표시한다.

let ME = { csrf: "" };
const $ = (id) => document.getElementById(id);
const fmt = (t) => (t ? new Date(t * 1000).toLocaleString("ko-KR", { hour12: false }) : "-");
const SRC = { web: "웹", auth: "리눅스 인증", winevent: "Windows", firewall: "방화벽", suricata: "Suricata",
  auditd: "auditd", m365: "M365", gws: "Google", syslog: "syslog", agent: "에이전트" };
const FIELDS = ["q", "ip", "user", "host", "source", "hours"];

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
async function api(path) {
  const r = await fetch(path, { credentials: "same-origin" });
  if (r.status === 401) { location.replace("/login"); throw new Error("로그인이 필요합니다"); }
  const data = (r.headers.get("content-type") || "").includes("json") ? await r.json() : await r.text();
  if (!r.ok) throw new Error((data && (data.message || data.detail)) || r.statusText);
  return data;
}
function toast(msg) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.remove("hidden");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => t.classList.add("hidden"), 5000);
}
function params() {
  const p = new URLSearchParams();
  for (const k of FIELDS) { const v = $(k).value.trim(); if (v) p.set(k, v); }
  return p;
}
// 표의 IP·계정·서버를 누르면 그 값으로 다시 검색
function pick(field, value) {
  return value ? el("a", { href: "#", class: "link", text: value,
    onclick: (e) => { e.preventDefault(); $(field).value = value; run(); } }) : "-";
}

async function run(ev) {
  if (ev) ev.preventDefault();
  const p = params();
  history.replaceState(null, "", "/search?" + p.toString());
  $("meta").textContent = "검색 중…";
  try {
    p.set("limit", "1000");
    const d = await api("/api/events?" + p.toString());
    const rows = d.rows.map((r) => el("tr", null,
      el("td", { class: "nowrap", text: fmt(r.ts) }),
      el("td", { text: SRC[r.source] || r.source }),
      el("td", null, pick("host", r.host)),
      el("td", null, pick("ip", r.src_ip)),
      el("td", null, pick("user", r.user)),
      el("td", null, el("div", { class: "logline", text: r.message, title: r.raw }))));
    $("rows").replaceChildren(...(rows.length ? rows : [el("tr", null, el("td", { colspan: "6", class: "muted center", text: "찾은 로그가 없습니다" }))]));
    let m = `${d.count.toLocaleString()}건`;
    if (d.limited) m += " (최신 1,000건만 표시 - 조건을 더 좁히거나 CSV 로 전체를 받으세요)";
    if (d.truncated) m += " · 검색이 오래 걸려 중간까지만 보여 줍니다. 기간을 줄여 보세요";
    $("meta").textContent = m;
  } catch (e) { $("meta").textContent = "검색 실패: " + e.message; }
}

document.addEventListener("DOMContentLoaded", async () => {
  const u = new URLSearchParams(location.search);
  for (const k of FIELDS) if (u.get(k)) $(k).value = u.get(k);
  $("f").addEventListener("submit", run);
  $("csv").addEventListener("click", () => { location.href = "/api/export/events.csv?" + params().toString(); });
  try {
    const s = await api("/api/events/status");
    if (s.events != null) $("store").textContent = `저장된 로그 ${s.events.toLocaleString()}건 · ${s.keep_days}일 보관`;
  } catch (e) { toast(e.message); }
  if ([...u.keys()].length) run();
});
