"use strict";
// 로그인 화면. 모든 텍스트는 textContent 로만 넣는다 (CSP: 인라인 스크립트/스타일 금지).

const $ = (id) => document.getElementById(id);
let csrf = "";

async function call(path, method, body) {
  const headers = { "Content-Type": "application/json" };
  if (csrf) headers["X-CSRF-Token"] = csrf;
  const r = await fetch(path, {
    method: method || "GET", credentials: "same-origin", headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  let data = {};
  try { data = await r.json(); } catch (e) { data = {}; }
  return { ok: r.ok, status: r.status, data };
}

function msg(d, fallback) {
  if (d && typeof d.detail === "string") return d.detail;
  if (d && Array.isArray(d.detail)) return "입력값을 확인하세요";
  return fallback;
}

function showChange() {
  $("login-form").classList.add("hidden");
  $("change-form").classList.remove("hidden");
  $("cur-pw").focus();
}

async function init() {
  const r = await call("/api/auth/me");
  if (r.ok) {
    csrf = r.data.csrf || "";
    if (r.data.must_change_pw) showChange();
    else location.replace("/");
  }
}

$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("login-btn");
  $("login-err").textContent = "";
  btn.disabled = true;
  try {
    const body = { username: $("username").value.trim(), password: $("password").value };
    const otp = $("otp").value.trim();
    if (otp) body.totp = otp;
    const r = await call("/api/auth/login", "POST", body);
    if (r.ok) {
      csrf = r.data.csrf || "";
      if (r.data.must_change_pw) { $("cur-pw").value = $("password").value; showChange(); $("new-pw").focus(); }
      else location.replace("/");
      return;
    }
    if (r.data && r.data.need_totp) {
      $("otp-row").classList.remove("hidden");
      $("otp").value = "";
      $("otp").focus();
      $("login-err").textContent = otp ? msg(r.data, "인증 코드가 올바르지 않습니다") : "OTP 앱에 표시된 6자리 코드를 입력하세요";
      return;
    }
    $("login-err").textContent = msg(r.data, "로그인에 실패했습니다");
    $("password").value = "";
    $("password").focus();
  } catch (err) {
    $("login-err").textContent = "서버에 연결할 수 없습니다";
  } finally {
    btn.disabled = false;
  }
});

$("change-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("change-err").textContent = "";
  const n1 = $("new-pw").value, n2 = $("new-pw2").value;
  if (n1 !== n2) { $("change-err").textContent = "새 비밀번호가 서로 다릅니다"; return; }
  try {
    const r = await call("/api/auth/password", "POST", { current: $("cur-pw").value, new: n1 });
    if (r.ok) { location.replace("/"); return; }
    if (r.status === 401) { location.reload(); return; }
    $("change-err").textContent = msg(r.data, "비밀번호를 바꾸지 못했습니다");
  } catch (err) {
    $("change-err").textContent = "서버에 연결할 수 없습니다";
  }
});

init().catch(() => {});
