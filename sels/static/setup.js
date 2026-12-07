"use strict";
// 처음 설정 화면. 서버에서 온 값은 textContent 로만 표시한다.

let ME = { csrf: "" };
const $ = (id) => document.getElementById(id);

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
async function api(path, opts = {}) {
  const o = { ...opts, credentials: "same-origin", headers: { "X-CSRF-Token": ME.csrf, "Content-Type": "application/json" } };
  if (o.body && typeof o.body !== "string") o.body = JSON.stringify(o.body);
  const r = await fetch(path, o);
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
  toast._t = setTimeout(() => t.classList.add("hidden"), 6000);
}

let guessTimer = null;
async function guess() {
  const addr = ($("sender").value || $("to").value.split(/[,;\s]+/)[0] || "").trim();
  if (!addr.includes("@")) { $("hint").textContent = ""; return; }
  try {
    const g = await api("/api/setup/guess", { method: "POST", body: { email: addr } });
    $("hint").textContent = g.smtp_host ? `자동 설정: ${g.smtp_host}:${g.smtp_port} (${g.security}) · ${g.hint}` : g.hint;
    if (!g.smtp_host) $("adv").open = true;
  } catch (e) { $("hint").textContent = ""; }
}

async function saveMail(ev) {
  ev.preventDefault();
  const btn = $("mail-save");
  btn.disabled = true;
  $("mail-result").textContent = "시험 메일을 보내는 중…";
  $("mail-result").className = "small muted";
  try {
    const body = {
      to: $("to").value, sender: $("sender").value, password: $("password").value,
      smtp_host: $("host").value, smtp_port: $("port").value ? Number($("port").value) : null,
      security: $("sec").value, min_severity: $("min-sev").value,
    };
    const r = await api("/api/setup/email", { method: "POST", body });
    $("mail-result").textContent = r.message;
    $("mail-result").className = "small ok";
    $("password").value = "";
  } catch (e) {
    $("mail-result").textContent = e.message;
    $("mail-result").className = "small bad";
  } finally { btn.disabled = false; }
}

function item(ok, text, sub) {
  return el("li", { class: ok ? "ok" : "muted" }, el("span", { class: "mark", text: ok ? "✔" : "–" }), " ", text,
    sub ? el("div", { class: "muted small", text: sub }) : null);
}

async function load() {
  ME = await api("/api/auth/me");
  const s = await api("/api/setup");
  const em = s.email;
  // config.yaml 예시 주소(example.com)는 채우지 않음
  const real = (x) => x && !/@example\.(com|org|net)$/i.test(x);
  if (em.to.filter(real).length) $("to").value = em.to.filter(real).join(", ");
  if (real(em.sender)) $("sender").value = em.sender;
  if (em.has_password) $("password").placeholder = "저장된 비밀번호 사용 (바꿀 때만 입력)";
  if (em.min_severity) $("min-sev").value = em.min_severity;
  if (em.enabled) { $("mail-result").textContent = "메일 알림이 켜져 있습니다"; $("mail-result").className = "small ok"; }
  guess();

  const list = [];
  const auto = s.auto_sources || [];
  if (auto.length) for (const a of auto) list.push(item(true, `로그 자동 연결: ${a.why || a.type}`, a.path || ""));
  const realSrc = (s.sources || []).filter((x) => x.enabled !== false && !String(x.path || "").includes("samples"));
  if (!auto.length) list.push(item(realSrc.length > 0, realSrc.length ? `수집 중인 로그 ${realSrc.length}개` :
    "이 PC 에서 자동으로 찾은 로그가 없습니다", realSrc.length ? "" : "다른 서버는 '운영 관리 → 서버 에이전트'로 연결하세요"));
  list.push(item(s.https.on, s.https.on ? "HTTPS 암호화 접속" : "HTTPS 꺼짐 (config.yaml 의 server.https)",
    s.https.fingerprint ? `인증서 지문 ${s.https.fingerprint.slice(0, 23)}… (브라우저 경고 시 이 값과 비교)` : ""));
  const has = (m) => (s.modules || []).includes(m);
  list.push(item(has("backup"), has("backup") ? `매일 ${s.backup.time} 자동 백업 (최근 ${s.backup.keep}개 보관)` : "자동 백업 꺼짐",
    has("backup") ? `저장 위치 ${s.backup.dir} · USB/NAS 에도 복사하려면 config.yaml 의 backup.copy_to` : ""));
  list.push(item(has("health"), "에이전트·로그 끊김, 디스크 부족 시 메일 알림"));
  list.push(item(has("eventlog"), "원본 로그 저장 (사고 조사용 검색, 30일 보관)"));
  list.push(item(has("sca"), "보안 설정 점검 (하루 한 번)"));
  list.push(item(has("fim"), "중요 파일 변경 감시"));
  $("auto").replaceChildren(...list);
}

async function finish() {
  try { await api("/api/setup/finish", { method: "POST" }); location.replace("/"); }
  catch (e) { toast("실패: " + e.message); }
}

document.addEventListener("DOMContentLoaded", () => {
  $("mail-form").addEventListener("submit", saveMail);
  for (const id of ["to", "sender"]) $(id).addEventListener("input", () => { clearTimeout(guessTimer); guessTimer = setTimeout(guess, 400); });
  $("finish").addEventListener("click", finish);
  $("later").addEventListener("click", finish);
  load().catch((e) => toast(e.message));
});
