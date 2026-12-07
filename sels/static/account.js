"use strict";
// 계정 관리 화면. 사용자 이름·감사 로그 등 모든 동적 텍스트는 textContent 로만 넣는다.

const ROLE = { viewer: "조회자", analyst: "분석가", admin: "관리자" };
const ACTION = {
  login: "로그인", logout: "로그아웃", "password.change": "비밀번호 변경", "totp.setup": "2단계 설정 시작",
  "totp.enable": "2단계 켜기", "totp.disable": "2단계 끄기", "user.create": "사용자 추가",
  "user.update": "사용자 변경", "user.delete": "사용자 삭제", "user.reset_sessions": "세션 종료",
  "user.bootstrap": "초기 관리자 생성",
};
const PAGE = 50;
let me = null;
let auditOffset = 0;

const $ = (id) => document.getElementById(id);
const fmt = (t) => (t ? new Date(t * 1000).toLocaleString("ko-KR", { hour12: false }) : "-");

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

async function api(path, opts = {}) {
  const o = { method: opts.method || "GET", credentials: "same-origin",
    headers: { "Content-Type": "application/json" } };
  if (o.method !== "GET" && me) o.headers["X-CSRF-Token"] = me.csrf;
  if (opts.body !== undefined) o.body = JSON.stringify(opts.body);
  const r = await fetch(path, o);
  if (r.status === 401) { location.replace("/login"); throw new Error("로그인이 필요합니다"); }
  let data = null;
  try { data = await r.json(); } catch (e) { data = null; }
  if (!r.ok) {
    const d = data && data.detail;
    throw new Error(typeof d === "string" ? d : (Array.isArray(d) ? "입력값을 확인하세요" : r.statusText));
  }
  // 비밀번호·2단계 인증을 바꾸면 서버가 세션을 새로 내주고 새 CSRF 값을 돌려준다. 받아서 이어 쓴다.
  if (me && data && typeof data.csrf === "string" && data.csrf) me.csrf = data.csrf;
  return data;
}

function toast(msg) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.remove("hidden");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => t.classList.add("hidden"), 4500);
}

// ------------------------------------------------------------ 내 정보
async function loadMe() {
  me = await api("/api/auth/me");
  $("me-info").textContent = `${me.username} (${ROLE[me.role] || me.role})`;
  $("pw-notice").classList.toggle("hidden", !me.must_change_pw);
  $("totp-status").textContent = me.totp_enabled
    ? `켜져 있음 · 남은 복구 코드 ${me.recovery_codes_left}개`
    : "꺼져 있음 · 비밀번호만으로 로그인합니다. 켜 두기를 권장합니다.";
  $("totp-off").classList.toggle("hidden", me.totp_enabled);
  $("totp-disable").classList.toggle("hidden", !me.totp_enabled);
  const isAdmin = me.role === "admin" && !me.must_change_pw;
  $("admin-area").classList.toggle("hidden", !isAdmin);
  if (isAdmin) { loadUsers().catch((e) => toast(e.message)); loadAudit().catch((e) => toast(e.message)); }
}

$("logout-btn").addEventListener("click", async () => {
  try { await api("/api/auth/logout", { method: "POST" }); } catch (e) { /* 이미 만료 */ }
  location.replace("/login");
});

$("pw-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if ($("pw-new").value !== $("pw-new2").value) { toast("새 비밀번호가 서로 다릅니다"); return; }
  try {
    await api("/api/auth/password", { method: "POST", body: { current: $("pw-cur").value, new: $("pw-new").value } });
    e.target.reset();
    toast("비밀번호를 변경했습니다");
    await loadMe();
  } catch (err) { toast(err.message); }
});

// ------------------------------------------------------------ 2단계 인증
$("totp-setup-btn").addEventListener("click", async () => {
  if (!$("totp-pw").value) { toast("현재 비밀번호를 입력하세요"); $("totp-pw").focus(); return; }
  try {
    const r = await api("/api/auth/totp/setup", { method: "POST", body: { password: $("totp-pw").value } });
    $("totp-pw").value = "";
    $("totp-secret").textContent = r.secret.replace(/(.{4})/g, "$1 ").trim();
    $("totp-uri").textContent = r.uri;
    $("totp-setup").classList.remove("hidden");
    $("totp-code").focus();
  } catch (err) { toast(err.message); }
});

// 입력 칸에서 Enter 를 누르면 바로 아래 버튼을 누른 것과 같게 한다 (버튼이 form 밖에 있어 Enter 가 듣지 않았다)
for (const [input, button] of [["totp-pw", "totp-setup-btn"], ["totp-code", "totp-enable-btn"]]) {
  $(input).addEventListener("keydown", (e) => {
    if (e.key !== "Enter" || e.isComposing) return;
    e.preventDefault();
    $(button).click();
  });
}

$("totp-enable-btn").addEventListener("click", async () => {
  try {
    const r = await api("/api/auth/totp/enable", { method: "POST", body: { code: $("totp-code").value.trim() } });
    $("codes-list").replaceChildren(...r.recovery_codes.map((c) => el("div", { text: c })));
    $("totp-codes").classList.remove("hidden");
    $("totp-setup").classList.add("hidden");
    $("totp-secret").textContent = "";
    $("totp-uri").textContent = "";
    $("totp-code").value = "";
    toast("2단계 인증을 켰습니다. 복구 코드를 꼭 보관하세요");
    await loadMe();
  } catch (err) { toast(err.message); }
});

$("totp-disable").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!confirm("2단계 인증을 끌까요? 계정 보안이 약해집니다.")) return;
  try {
    await api("/api/auth/totp/disable", { method: "POST", body: { password: $("td-pw").value, code: $("td-code").value.trim() } });
    e.target.reset();
    $("totp-codes").classList.add("hidden");
    toast("2단계 인증을 껐습니다");
    await loadMe();
  } catch (err) { toast(err.message); }
});

// ------------------------------------------------------------ 사용자 관리 (관리자)
async function userAction(fn, okMsg) {
  try { await fn(); toast(okMsg); await loadUsers(); } catch (err) { toast(err.message); }
}

function userRow(u) {
  const self = u.username === me.username;
  const sel = el("select", {});
  for (const [v, label] of Object.entries(ROLE)) {
    const o = el("option", { value: v, text: label });
    if (v === u.role) o.selected = true;
    sel.append(o);
  }
  sel.disabled = self;
  sel.addEventListener("change", () => {
    if (!confirm(`${u.username} 의 역할을 ${ROLE[sel.value]} (으)로 바꿀까요? (해당 사용자는 다시 로그인해야 합니다)`)) { sel.value = u.role; return; }
    userAction(() => api(`/api/users/${u.id}`, { method: "PATCH", body: { role: sel.value } }), "역할을 변경했습니다")
      .then(() => loadAudit());
  });

  const acts = el("div", { class: "actions" });
  if (!self) {
    acts.append(el("button", { class: "ghost", type: "button", text: u.disabled ? "활성화" : "비활성화",
      onclick: () => userAction(() => api(`/api/users/${u.id}`, { method: "PATCH", body: { disabled: !u.disabled } }),
        u.disabled ? "활성화했습니다" : "비활성화했습니다") }));
  }
  acts.append(el("button", { class: "ghost", type: "button", text: "세션 종료",
    onclick: () => userAction(() => api(`/api/users/${u.id}/reset-sessions`, { method: "POST" }), "로그인 세션을 모두 끊었습니다") }));
  if (!self) {
    acts.append(el("button", { class: "ghost", type: "button", text: "비밀번호 초기화",
      onclick: () => {
        const pw = prompt(`${u.username} 의 임시 비밀번호 (10자 이상, 다음 로그인 때 변경 필요)`);
        if (pw) userAction(() => api(`/api/users/${u.id}`, { method: "PATCH", body: { password: pw } }), "비밀번호를 초기화했습니다");
      } }));
    if (u.totp_enabled) {
      acts.append(el("button", { class: "ghost", type: "button", text: "2단계 해제",
        onclick: () => {
          if (confirm(`${u.username} 의 2단계 인증을 해제할까요? (휴대폰 분실 시)`))
            userAction(() => api(`/api/users/${u.id}`, { method: "PATCH", body: { totp_reset: true } }), "2단계 인증을 해제했습니다");
        } }));
    }
    acts.append(el("button", { class: "danger", type: "button", text: "삭제",
      onclick: () => {
        if (confirm(`${u.username} 사용자를 삭제할까요?`))
          userAction(() => api(`/api/users/${u.id}`, { method: "DELETE" }), "삭제했습니다");
      } }));
  }
  const state = u.disabled ? "비활성" : (u.must_change_pw ? "비밀번호 변경 대기" : "정상");
  return el("tr", {},
    el("td", { text: u.username + (self ? " (나)" : "") }),
    el("td", {}, sel),
    el("td", { class: u.disabled ? "badc" : "", text: state }),
    el("td", { text: u.totp_enabled ? "켜짐" : "꺼짐" }),
    el("td", { text: u.sessions }),
    el("td", { text: fmt(u.last_login) }),
    el("td", { text: fmt(u.created) }),
    el("td", {}, acts));
}

async function loadUsers() {
  const rows = await api("/api/users");
  $("user-rows").replaceChildren(...rows.map(userRow));
}

$("user-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/users", { method: "POST",
      body: { username: $("nu-name").value.trim(), password: $("nu-pw").value, role: $("nu-role").value } });
    e.target.reset();
    toast("사용자를 추가했습니다");
    await loadUsers();
    await loadAudit();
  } catch (err) { toast(err.message); }
});

// ------------------------------------------------------------ 감사 로그
async function loadAudit() {
  const q = new URLSearchParams({ limit: PAGE, offset: auditOffset });
  if ($("af-user").value.trim()) q.set("username", $("af-user").value.trim());
  if ($("af-action").value.trim()) q.set("action", $("af-action").value.trim());
  if ($("af-ok").value) q.set("ok", $("af-ok").value);
  const r = await api(`/api/audit?${q}`);
  $("audit-rows").replaceChildren(...r.items.map((a) => el("tr", {},
    el("td", { text: fmt(a.ts) }),
    el("td", { text: a.username }),
    el("td", { text: a.ip }),
    el("td", { text: ACTION[a.action] || a.action }),
    el("td", { text: a.target }),
    el("td", { class: a.ok ? "okc" : "badc", text: a.ok ? "성공" : "실패" }),
    el("td", { class: "small muted", text: a.detail && Object.keys(a.detail).length ? JSON.stringify(a.detail) : "" }))));
  const from = r.total ? auditOffset + 1 : 0;
  $("audit-page").textContent = `${from}–${auditOffset + r.items.length} / 전체 ${r.total}건`;
  $("audit-prev").disabled = auditOffset === 0;
  $("audit-next").disabled = auditOffset + r.items.length >= r.total;
}

$("audit-filter").addEventListener("submit", (e) => {
  e.preventDefault();
  auditOffset = 0;
  loadAudit().catch((err) => toast(err.message));
});
$("audit-prev").addEventListener("click", () => { auditOffset = Math.max(0, auditOffset - PAGE); loadAudit().catch((err) => toast(err.message)); });
$("audit-next").addEventListener("click", () => { auditOffset += PAGE; loadAudit().catch((err) => toast(err.message)); });

loadMe().catch((err) => toast(err.message));
