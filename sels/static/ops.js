"use strict";
// 운영 관리 화면. 서버/로그에서 온 값은 모두 textContent 로만 표시한다.

const SEV = { 1: "낮음", 2: "보통", 3: "높음", 4: "심각" };
const LEVEL = { informational: 1, low: 1, medium: 2, high: 3, critical: 4 };
const ST = { pass: "양호", fail: "취약", error: "확인 불가", na: "해당 없음" };
const FIMK = { added: "추가", modified: "변경", deleted: "삭제" };
const ROLE_RANK = { viewer: 0, analyst: 1, admin: 2 };
let ME = { csrf: "", role: "viewer" };
let MODULES = [];
const can = (r) => ROLE_RANK[ME.role] >= ROLE_RANK[r];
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
const sev = (s) => el("span", { class: `sev s${s}`, text: SEV[s] || s });

// 주기적 새로 고침은 '사용 중'으로 치지 않는다 (자리를 비우면 유휴 시간 제한으로 로그아웃)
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
  toast._t = setTimeout(() => t.classList.add("hidden"), 5000);
}
async function act(path, method = "POST", body) {
  try { const r = await api(path, { method, body }); toast(r.message || "완료"); return r; }
  catch (e) { toast("실패: " + e.message); return null; }
}
function off(msg) { return el("tr", null, el("td", { colspan: "7", class: "muted center", text: msg })); }

// ------------------------------------------------------------------ 보안 설정 점검
async function loadSCA() {
  if (!MODULES.includes("sca")) { $("sca-rows").replaceChildren(off("보안 설정 점검이 꺼져 있습니다 (config.yaml 의 sca.enabled)")); return; }
  const d = await api("/api/sca/latest");
  const empty = !d || !d.results;
  $("sca-empty").classList.toggle("hidden", !empty);
  if (empty) { $("sca-rows").replaceChildren(); return; }
  $("sca-meta").textContent = `${fmt(d.ts)} · ${d.platform}${d.running ? " · 점검 중…" : ""}`;
  $("sca-score").textContent = d.score;
  $("sca-fail").textContent = d.counts.fail; $("sca-pass").textContent = d.counts.pass; $("sca-err").textContent = d.counts.error;
  const order = { fail: 0, error: 1, pass: 2, na: 3 };
  const rows = [...d.results].sort((a, b) => order[a.status] - order[b.status] || b.severity - a.severity);
  $("sca-rows").replaceChildren(...rows.map((r) => el("tr", null,
    el("td", { class: "small st-" + r.status, text: ST[r.status] || r.status }), el("td", null, sev(r.severity)),
    el("td", null, el("div", { text: r.title }), el("div", { class: "muted small", text: r.category })),
    el("td", { class: "small", text: r.evidence }),
    el("td", { class: "small", text: r.status === "pass" ? "" : r.remediation }))));
}

// ------------------------------------------------------------------ 파일 변경 감시
async function loadFIM() {
  if (!MODULES.includes("fim")) { $("fim-rows").replaceChildren(off("파일 변경 감시가 꺼져 있습니다 (config.yaml 의 fim.enabled)")); return; }
  const [s, rows] = await Promise.all([api("/api/fim/status"), api("/api/fim/changes?limit=300")]);
  $("fim-meta").textContent = `감시 파일 ${s.baseline_files}개 · 마지막 검사 ${fmt(s.last_scan)} · ${s.interval}초마다`;
  $("fim-paths").textContent = "감시 경로: " + (s.paths || []).join(", ");
  $("fim-rows").replaceChildren(...(rows.length ? rows.map((c) => el("tr", null,
    el("td", { class: "small", text: fmt(c.ts) }), el("td", null, sev(c.severity)),
    el("td", { text: FIMK[c.kind] || c.kind }), el("td", { class: "small", text: c.path }),
    el("td", { class: "small", text: c.detail || "" }))) : [off("기준선 이후 변경된 파일이 없습니다.")]));
}

// ------------------------------------------------------------------ 에이전트
async function loadAgents() {
  if (!MODULES.includes("agents")) { $("agent-rows").replaceChildren(off("에이전트 기능이 꺼져 있습니다")); return; }
  const [agents, cmds] = await Promise.all([api("/api/agents"), api("/api/agents/commands?limit=30")]);
  $("agent-rows").replaceChildren(...(agents.length ? agents.map((a) => el("tr", null,
    el("td", { class: a.disabled ? "muted" : a.online ? "ok" : "bad", text: a.disabled ? "사용 중지" : a.online ? "연결됨" : "끊김" }),
    el("td", null, el("div", { text: a.hostname }),
      a.isolated ? el("div", { class: "bad small", text: "격리 중" + (a.info && a.info.isolation_expires ? ` (~${fmt(a.info.isolation_expires)})` : "") }) : null,
      a.mode === "pull" || a.pull_url ? el("div", { class: "muted small", text: "풀 모드" }) : null),
    el("td", { class: "small", text: a.os }),
    el("td", { class: "small", text: fmt(a.last_seen) }), el("td", { class: "small", text: a.last_ip || "-" }),
    el("td", { class: "small", text: a.version || "-" }),
    el("td", null, can("admin") ? el("div", { class: "inline" },
      el("button", { class: "ghost", text: a.disabled ? "사용" : "중지",
        onclick: async () => { await act(`/api/agents/${encodeURIComponent(a.id)}/disable`, "POST", { disabled: !a.disabled }); loadAgents(); } }),
      a.isolated
        ? el("button", { class: "ghost", text: "격리 해제", onclick: () => act(`/api/agents/${encodeURIComponent(a.id)}/unisolate`, "POST", { reason: "" }).then(loadAgents) })
        : el("button", { class: "ghost", text: "격리", onclick: () => isolate(a) }),
      el("button", { class: "ghost", text: "프로세스 종료", onclick: () => killProc(a) }),
      el("button", { class: "ghost", text: "삭제", onclick: () => confirmDelete(a) })) : null)))
    : [off("등록된 에이전트가 없습니다. 오른쪽 위에서 등록 토큰을 만드세요.")]));
  $("cmd-rows").replaceChildren(...cmds.map((c) => el("tr", null,
    el("td", { class: "small", text: fmt(c.created) }), el("td", { class: "small", text: c.hostname || c.agent_id }),
    el("td", { text: `${c.type} ${c.ip || ""}` }), el("td", { text: c.status }),
    el("td", { class: "small", text: c.result || "" }))));
}
function isolate(a) {
  const m = window.prompt(`${a.hostname} 를 네트워크에서 격리합니다 (관제 서버와의 통신만 남김).
몇 분 동안 격리할까요? (시간이 지나면 자동 해제)`, "240");
  if (m == null) return;
  const minutes = Math.max(5, Math.min(10080, Number(m) || 240));
  const reason = window.prompt("격리 이유 (작업 기록에 남습니다)", "랜섬웨어 의심") || "";
  act(`/api/agents/${encodeURIComponent(a.id)}/isolate`, "POST", { minutes, reason }).then(loadAgents);
}
function killProc(a) {
  const v = (window.prompt(`${a.hostname} 에서 종료할 프로세스의 PID 또는 실행 파일 전체 경로`, "") || "").trim();
  if (!v) return;
  const body = /^\d+$/.test(v) ? { pid: Number(v) } : { image: v };
  body.reason = window.prompt("종료 이유 (작업 기록에 남습니다)", "") || "";
  act(`/api/agents/${encodeURIComponent(a.id)}/kill`, "POST", body).then(loadAgents);
}
function confirmDelete(a) {
  const key = "del:" + a.id;
  if (confirmDelete.key === key && Date.now() - confirmDelete.t < 4000) {
    confirmDelete.key = null;
    act(`/api/agents/${encodeURIComponent(a.id)}`, "DELETE").then(loadAgents);
  } else { confirmDelete.key = key; confirmDelete.t = Date.now(); toast(`${a.hostname} 에이전트를 삭제하려면 한 번 더 누르세요.`); }
}

// ------------------------------------------------------------------ Sigma
let SIGMA = [];
async function loadSigma() {
  if (!MODULES.includes("sigma")) { $("sigma-rows").replaceChildren(off("Sigma 규칙이 꺼져 있습니다")); return; }
  const d = await api("/api/sigma/rules");
  const st = d.stats || {};
  $("sigma-meta").textContent = `적용 ${st.loaded ?? d.rules.length}개 · 지원 안 함 ${st.skipped_unsupported ?? 0}개 · 오류 ${(st.errors || []).length}개`;
  SIGMA = d.rules;
  renderSigma();
}
function renderSigma() {
  const q = $("sigma-q").value.trim().toLowerCase();
  const rows = SIGMA.filter((r) => !q || `${r.title} ${r.file} ${r.id}`.toLowerCase().includes(q)).slice(0, 500);
  $("sigma-rows").replaceChildren(...rows.map((r) => el("tr", null,
    el("td", null, sev(LEVEL[r.level] || 1)), el("td", { text: r.title }), el("td", { class: "small muted", text: r.file }))));
}

// ------------------------------------------------------------------ 이상행위 / 위협 정보
async function loadIntel() {
  if (MODULES.includes("anomaly")) $("anomaly-status").textContent = JSON.stringify(await api("/api/anomaly/status"), null, 2);
  else $("anomaly-status").textContent = "꺼져 있음 (config.yaml 의 anomaly.enabled)";
  if (MODULES.includes("threatintel")) $("ti-status").textContent = JSON.stringify(await api("/api/ti/status"), null, 2);
}

// ------------------------------------------------------------------ 익히는 기간 · AI 모델
async function loadLearning() {
  const none = (n, msg) => el("tr", null, el("td", { colspan: String(n), class: "muted center", text: msg }));
  if (!MODULES.includes("learning")) {
    $("lp-meta").textContent = "꺼져 있음 (config.yaml 의 learning.enabled)";
  } else {
    const d = await api("/api/learning");
    $("lp-meta").textContent = d.active ? `${fmt(d.started)} 시작 · ${fmt(d.ends)} 까지`
      : d.skipped ? "이미 운영 중이던 설치라 건너뜀 ('다시 시작'으로 켤 수 있음)" : `마침 (${fmt(d.ended)})`;
    $("lp-day").textContent = d.active ? `${d.day} / ${d.days}일` : "마침";
    $("lp-day-label").textContent = d.active ? "진행 (자동 차단 보류 중)" : "진행";
    $("lp-alerts").textContent = d.alerts; $("lp-reviewed").textContent = d.reviewed; $("lp-pending").textContent = d.pending_blocks;
    $("lp-finish").disabled = !d.active;
    const s = d.suggest || { hide: [], review: [] };
    $("lp-suggest").replaceChildren(...(s.hide.length ? s.hide.map((r) => el("tr", null,
      el("td", null, el("input", { type: "checkbox", class: "lp-pick", value: r.key })), el("td", null, sev(r.severity)),
      el("td", null, el("div", { text: r.title }), el("div", { class: "muted small", text: r.rule_id })),
      el("td", { class: "small", text: r.subject || "-" }), el("td", { text: r.days }), el("td", { text: r.hits }),
      el("td", { text: r.false_positive })))
      : [none(7, `아직 제안이 없습니다. 같은 규칙·같은 대상을 ${d.rules.min_false_positives}번 이상 오탐으로 표시하고 ${d.rules.min_days}일 이상 울리면 나타납니다.`)]));
    $("lp-review").replaceChildren(...(s.review.length ? s.review.map((r) => el("tr", null, el("td", null, sev(r.severity)),
      el("td", null, el("div", { text: r.title }), el("div", { class: "muted small", text: r.rule_id })),
      el("td", { class: "small", text: r.subject || "-" }), el("td", { text: r.days }), el("td", { text: r.hits })))
      : [none(5, "확인을 기다리는 반복 경보가 없습니다.")]));
    $("lp-hidden").replaceChildren(...(d.hidden.length ? d.hidden.map((h) => el("tr", null,
      el("td", null, el("div", { text: h.title }), el("div", { class: "muted small", text: h.rule_id })),
      el("td", { class: "small", text: h.subject || "-" }), el("td", { class: "small", text: h.by || "-" }),
      el("td", { class: "small", text: fmt(h.until) }), el("td", { text: h.hidden_hits }),
      el("td", null, can("admin") ? el("button", { class: "ghost", text: "다시 울리기",
        onclick: () => act("/api/learning/restore", "POST", { key: h.key }).then(loadLearning) }) : null)))
      : [none(6, "숨긴 경보가 없습니다.")]));
  }
  const m = await api("/api/llm/models");
  if (!m || !m.cases) { $("lm-rows").replaceChildren(none(7, "AI 모델 정보를 가져올 수 없습니다.")); return; }
  const hw = m.hardware || {};
  $("lm-meta").textContent = `이 PC: 메모리 ${hw.ram_gb} GB · 그래픽 메모리 ${hw.vram_gb ? hw.vram_gb + " GB" : "확인 안 됨"} · 지금 쓰는 모델 ${m.enabled ? m.current : "꺼짐"}${m.auto ? " (자동 선택)" : " (직접 지정)"}`;
  $("lm-rows").replaceChildren(...m.cases.map((c) => el("tr", null,
    el("td", { text: c.name }), el("td", { class: "small", text: c.model }),
    el("td", { class: "small", text: `메모리 ${c.min_ram_gb} GB 또는 그래픽 메모리 ${c.min_vram_gb} GB` }),
    el("td", { class: "small", text: c.size_gb ? `약 ${c.size_gb} GB` : "-" }),
    el("td", null, el("span", { class: "pill " + (c.key === m.recommended ? "ok" : c.fits ? "" : "bad"),
      text: c.key === m.recommended ? "권장" : c.fits ? "가능" : "사양 부족" })),
    el("td", { class: "small", text: c.model === m.current && m.model_ready ? "사용 중" : c.installed ? "내려받음" : c.installed === false ? "없음" : "-" }),
    el("td", { class: "small muted", text: c.note }))));
  $("lm-hint").textContent = !m.enabled ? "AI 설명이 꺼져 있습니다 (config.yaml 의 llm.enabled)."
    : m.low_spec ? "이 PC 는 사양이 부족해 AI 설명 없이 규칙 기반 안내로 동작합니다."
    : m.model_ready ? "" : (m.online ? `모델이 없습니다. 이 PC 에서 실행: ollama pull ${m.current}` : "Ollama 가 실행 중이 아닙니다. 설치: https://ollama.com/download  그다음: ollama pull " + m.current);
}

// ------------------------------------------------------------------ 감시 · 백업 · HTTPS
const size = (b) => (b > 1073741824 ? (b / 1073741824).toFixed(1) + " GB" : b > 1048576 ? (b / 1048576).toFixed(1) + " MB" : Math.ceil((b || 0) / 1024) + " KB");
async function loadSystem() {
  const items = [];
  if (MODULES.includes("health")) {
    const h = await api("/api/health");
    if (!h.open.length) items.push(el("li", { class: "ok" }, el("span", { class: "mark", text: "✔" }), " 감시 중단 없음",
      el("div", { class: "muted small", text: `마지막 점검 ${fmt(h.checked)}` })));
    for (const o of h.open) items.push(el("li", { class: "bad" }, el("span", { class: "mark", text: "!" }), " " + o.title,
      el("div", { class: "muted small", text: `${fmt(o.since)} 부터` })));
  } else items.push(el("li", { class: "muted", text: "감시 상태 점검이 꺼져 있습니다 (config.yaml 의 health.enabled)" }));
  $("health-list").replaceChildren(...items);

  if (MODULES.includes("backup")) {
    const b = await api("/api/backup/status");
    $("backup-meta").textContent = b.running ? "백업 중…" : b.last_ok ? `마지막 성공 ${fmt(b.last_ok)}` : "아직 백업 없음";
    $("backup-where").textContent = `매일 ${b.time} · 최근 ${b.keep}개 보관 · ${b.dir}` +
      (b.copy_to.length ? ` · 사본: ${b.copy_to.join(", ")}` : " · 다른 위치(USB/NAS) 사본 없음: 랜섬웨어 대비로 config.yaml 의 backup.copy_to 권장") +
      (b.last_error ? ` · 오류: ${b.last_error}` : "");
    $("backup-rows").replaceChildren(...(b.files.length ? b.files.map((f) => el("tr", null,
      el("td", { text: f.name }), el("td", { text: fmt(f.mtime) }), el("td", { class: "num", text: size(f.size) })))
      : [off("백업 파일이 없습니다")]));
  } else $("backup-rows").replaceChildren(off("자동 백업이 꺼져 있습니다 (config.yaml 의 backup.enabled)"));

  const ev = await api("/api/events/status");
  $("eventlog-info").textContent = ev.events == null ? "원본 로그 저장이 꺼져 있습니다" :
    `${ev.events.toLocaleString()}건 · ${size(ev.size_bytes)} · ${ev.keep_days}일 보관 · 가장 오래된 기록 ${fmt(ev.oldest)}` +
    (ev.dropped ? ` · 처리량 초과로 저장 못한 로그 ${ev.dropped}건` : "");
  if (MODULES.includes("canary")) {
    const c = await api("/api/canary");
    $("canary-meta").textContent = c.tripped ? `변조 ${c.tripped}개!` : `정상 · 마지막 확인 ${fmt(c.last_check)}`;
    $("canary-meta").className = c.tripped ? "bad small" : "muted small";
    $("canary-info").textContent = c.files.length
      ? `${c.files.length}개 · ${c.interval}초마다 확인 · 폴더: ${c.dirs.join(", ")}` +
        (c.tripped ? ` · 변조된 파일: ${c.files.filter((f) => f.tripped).map((f) => f.path).join(", ")} (사고 처리 후 '미끼 다시 놓기')` : "")
      : "놓인 미끼 파일이 없습니다 (config.yaml 의 canary.extra_dirs 에 공유 폴더를 넣으세요)";
  } else $("canary-info").textContent = "꺼짐 (config.yaml 의 canary.enabled)";
  if (MODULES.includes("integrity")) {
    const g = await api("/api/integrity");
    const v = g.last_verify;
    // 메일 확인값을 넣었는데 대조하지 못한 검사는 '정상'이 아니라 '대조 불가'로 보여 준다
    const unver = v && v.ok && v.state === "unverified";
    $("integ-meta").textContent = v ? (unver ? `대조 불가 · ${fmt(v.ts)} 검사 (사슬은 이상 없음, 메일 확인값은 확인 못 함)`
      : v.ok ? `정상 · ${fmt(v.ts)} 검사` : "위변조 의심!") : "아직 검사 안 함";
    $("integ-meta").className = v && !v.ok ? "bad small" : unver ? "warn small" : "muted small";
    $("integ-info").textContent = `사슬 기록 ${g.head.count.toLocaleString()}개 · 최신 번호 ${g.head.seq} · 확인값 ${String(g.head.digest).slice(0, 16)}…` +
      (v && !v.ok ? " · " + v.problems.slice(0, 5).map((p) => p.problem).join(" / ") : "") +
      " · 매일 보고서 메일의 '관제 기록 확인값'을 보관해 두면, 서버가 장악돼도 고친 흔적을 찾을 수 있습니다.";
  } else $("integ-info").textContent = "꺼짐 (config.yaml 의 integrity.enabled)";

  const t = await api("/api/tls");
  $("tls-info").replaceChildren(t.https
    ? el("span", null, `켜짐 · 인증서 지문(SHA-256) ${t.fingerprint} · 만료 ${fmt(t.not_after)} · `,
      el("a", { class: "link", href: "/api/tls/cert.pem", text: "인증서 내려받기 (에이전트 ca_file 용)" }))
    : el("span", { class: "warn", text: "꺼짐 - 비밀번호가 암호화되지 않고 전송됩니다. config.yaml 의 server.https 를 auto 로 두세요" }));
}

// ------------------------------------------------------------------ 자산 목록
function shortIps(ips) {
  const v = (ips || []).filter((x) => x && !/^fe80:/i.test(x));
  return v.slice(0, 3).join(", ") + (v.length > 3 ? ` 외 ${v.length - 3}개` : "");
}
const AS_ST = { monitored: ["감시 중", "ok"], unmonitored: ["감시 안 됨", "warn"], offline: ["연락 끊김", "bad"] };
async function loadAssets() {
  const d = await api("/api/assets");
  const s = d.summary;
  $("as-mon").textContent = s.monitored; $("as-unmon").textContent = s.unmonitored;
  $("as-off").textContent = s.offline; $("as-ign").textContent = s.ignored;
  $("assets-meta").textContent = `최근 ${Math.round(d.window_hours / 24)}일 기록 기준` + (d.eventlog ? "" : " · 원본 로그 저장이 꺼져 있어 일부만 보입니다");
  $("assets-issues").replaceChildren(...(d.issues.length ? d.issues.map((i) => el("li", { class: i.level === "high" ? "bad" : "warn" },
    el("span", { class: "mark", text: "!" }), " " + i.title, el("div", { class: "muted small", text: i.detail })))
    : [el("li", { class: "ok" }, el("span", { class: "mark", text: "✔" }), " 보이는 장비가 모두 감시되고 있습니다")]));
  $("assets-rows").replaceChildren(...(d.assets.length ? d.assets.map((a) => {
    const [label, cls] = a.ignored ? ["제외", "muted"] : AS_ST[a.state];
    const btn = can("analyst") ? el("button", { class: "ghost small", text: a.ignored ? "다시 포함" : "목록에서 제외" }) : null;
    if (btn) btn.addEventListener("click", () => act("/api/assets/" + encodeURIComponent(a.key), "POST", { ignored: !a.ignored }).then(loadAssets));
    const nameBtn = can("analyst") ? el("button", { class: "ghost small", text: "이름" }) : null;
    if (nameBtn) nameBtn.addEventListener("click", () => {
      const v = window.prompt("이 장비의 이름 (예: 경리팀 PC)", a.name || "");
      if (v != null) act("/api/assets/" + encodeURIComponent(a.key), "POST", { name: v.trim() }).then(loadAssets);
    });
    return el("tr", null, el("td", { class: cls + " nowrap", text: label }),
      el("td", null, el("div", { text: a.name || a.label }), a.name ? el("div", { class: "muted small", text: a.label }) : null),
      el("td", { class: "small", text: shortIps(a.ips) }),
      el("td", { class: "small", text: (a.via || []).join(", ") }), el("td", { class: "small", text: a.os || "" }),
      el("td", { class: "small", text: fmt(a.last_seen) }), el("td", null, nameBtn, " ", btn));
  }) : [off("아직 보이는 장비가 없습니다")]));
}

// ------------------------------------------------------------------ 패치 점검
const PST = { fail: "조치 필요", review: "확인 필요", pass: "양호", na: "해당 없음" };
async function loadPatches() {
  if (!MODULES.includes("patches")) { $("patch-rows").replaceChildren(off("패치 점검이 꺼져 있습니다 (config.yaml 의 patches.enabled)")); return; }
  const d = await api("/api/patches/latest");
  if (!d || !d.results) {
    $("patch-meta").textContent = d && d.running ? "점검 중…" : "";
    $("patch-rows").replaceChildren(off(d && d.running ? "점검 중입니다 (Windows Update 검색은 몇 분 걸릴 수 있습니다)" : "아직 점검 결과가 없습니다. '지금 점검'을 누르세요."));
    return;
  }
  $("patch-meta").textContent = `${fmt(d.ts)} · ${d.host || ""}${d.running ? " · 점검 중…" : ""}`;
  $("pt-fail").textContent = d.counts.fail; $("pt-review").textContent = d.counts.review; $("pt-pass").textContent = d.counts.pass;
  $("patch-basis").textContent = d.basis || "";
  const order = { fail: 0, review: 1, pass: 2, na: 3 };
  const rows = [...d.results].sort((a, b) => order[a.status] - order[b.status] || b.severity - a.severity);
  $("patch-rows").replaceChildren(...rows.map((r) => el("tr", null,
    el("td", { class: "small st-" + (r.status === "review" ? "error" : r.status), text: PST[r.status] || r.status }), el("td", null, sev(r.severity)),
    el("td", null, el("div", { text: r.title }), el("div", { class: "muted small", text: r.cve ? `${r.category} · ${r.cve}` : r.category })),
    el("td", { class: "small", text: r.evidence }),
    el("td", { class: "small", text: r.status === "pass" ? "" : r.remediation }))));
}

async function loadCloud() {
  const d = await api("/api/cloud/status");
  const rows = Object.values(d.sources || {}).map((s) => el("tr", null,
    el("td", { text: s.label }),
    el("td", { class: s.ok ? "ok" : s.ok === false ? "bad" : "muted", text: s.ok ? "정상" : s.ok === false ? "오류" : "대기" }),
    el("td", { text: fmt(s.last_ok) }), el("td", { class: "num", text: (s.events || 0).toLocaleString() }),
    el("td", { class: "small", text: s.last_error || "" })));
  $("cloud-rows").replaceChildren(...(rows.length ? rows : [off("연결된 클라우드 서비스가 없습니다")]));
}

const LOADERS = { system: loadSystem, learning: loadLearning, assets: loadAssets, patches: loadPatches, cloud: loadCloud, sca: loadSCA, fim: loadFIM, agents: loadAgents, sigma: loadSigma, intel: loadIntel };
let current = "system";
function show(tab) {
  current = tab;
  for (const b of document.querySelectorAll("#tabs button")) b.classList.toggle("active", b.dataset.tab === tab);
  for (const s of document.querySelectorAll("section.tab")) s.classList.toggle("hidden", s.id !== "tab-" + tab);
  LOADERS[tab]().catch((e) => toast(e.message));
  history.replaceState(null, "", "#" + tab);
}

async function init() {
  const r = await fetch("/api/auth/me", { credentials: "same-origin" });
  if (r.status === 401) { location.replace("/login"); return; }
  ME = await r.json();
  if (ME.must_change_pw) { location.replace("/account"); return; }
  $("me").textContent = ME.username;
  MODULES = (await api("/api/summary")).modules || [];
  for (const e of document.querySelectorAll("[data-role]")) e.classList.toggle("hidden", !can(e.dataset.role));
  for (const b of document.querySelectorAll("#tabs button")) b.addEventListener("click", () => show(b.dataset.tab));
  $("health-check").addEventListener("click", () => act("/api/health/check").then(loadSystem));
  $("backup-run").addEventListener("click", async () => { await act("/api/backup/run"); setTimeout(loadSystem, 3000); });
  $("patch-run").addEventListener("click", async () => { await act("/api/patches/run"); setTimeout(loadPatches, 3000); });
  $("canary-rearm").addEventListener("click", () => act("/api/canary/rearm").then(loadSystem));
  $("integ-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    let seq = $("integ-seq").value.trim(), digest = $("integ-digest").value.trim();
    // 메일의 두 줄을 그대로 붙여 넣어도 번호·확인값·기록 시각·시작 번호를 골라낸다
    const raw = `${seq} ${digest}`;
    const hex = raw.match(/\b[0-9a-fA-F]{64}\b/), num = raw.match(/번호\s*(\d+)\s*\)/);
    const at = raw.match(/기록 시각\s*(\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?)?)/), st = raw.match(/시작 번호\s*(\d+)/);
    if (hex) digest = hex[0];
    if (num) seq = num[1];
    const body = seq && digest ? { seq: Number(seq), digest } : {};
    if (body.digest && at) body.head_time = at[1];
    if (body.digest && st) body.start_seq = Number(st[1]);
    try {
      const r = await api("/api/integrity/verify", { method: "POST", body });
      toast(!r.ok ? `위변조 의심 ${r.problems.length}건`
        : r.state === "unverified" ? `대조 불가: 사슬 ${r.checked}개는 이상 없지만 메일 확인값은 확인하지 못했습니다${r.anchor_note ? " · " + r.anchor_note : ""}`
          : `이상 없음 (${r.checked}개 확인${r.anchor_ok ? " · 메일 확인값 일치" : ""}${r.anchor_note ? " · " + r.anchor_note : ""})`);
    } catch (err) { toast("실패: " + err.message); }
    loadSystem();
  });
  $("cloud-poll").addEventListener("click", async () => { await act("/api/cloud/poll"); setTimeout(loadCloud, 5000); });
  $("sca-run").addEventListener("click", async () => { await act("/api/sca/run"); setTimeout(loadSCA, 3000); });
  $("fim-scan").addEventListener("click", async () => { await act("/api/fim/scan"); setTimeout(loadFIM, 3000); });
  $("fim-reset").addEventListener("click", () => act("/api/fim/baseline/reset").then(loadFIM));
  $("sigma-q").addEventListener("input", renderSigma);
  $("sigma-reload").addEventListener("click", () => act("/api/sigma/reload").then(loadSigma));
  $("anomaly-reset").addEventListener("click", () => act("/api/anomaly/reset").then(loadIntel));
  $("lp-apply").addEventListener("click", async () => {
    const keys = [...document.querySelectorAll(".lp-pick:checked")].map((c) => c.value);
    if (!keys.length) { toast("숨길 항목을 먼저 고르세요"); return; }
    await act("/api/learning/apply", "POST", { keys }); loadLearning();
  });
  $("lp-finish").addEventListener("click", () => act("/api/learning/finish").then(loadLearning));
  $("lp-restart").addEventListener("click", () => act("/api/learning/restart", "POST", {}).then(loadLearning));
  $("ti-refresh").addEventListener("click", () => act("/api/ti/refresh"));
  $("token-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const t = await act("/api/agents/tokens", "POST", { ttl_hours: 24, note: $("token-note").value.trim() });
    if (!t) return;
    const box = $("token-box");
    box.classList.remove("hidden");
    box.replaceChildren(el("b", { text: "등록 토큰 (지금 한 번만 표시됩니다 · 24시간 안에 1회 사용)" }),
      el("pre", { text: t.token }),
      el("div", { class: "small muted", text: "에이전트 설정 파일(agent.json)의 enroll_token 에 넣으세요." }));
  });
  $("pull-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const r = await act("/api/agents/pull-register", "POST", { hostname: $("pull-host").value.trim(), url: $("pull-url").value.trim(),
      fingerprint: $("pull-fp").value.trim(), os: $("pull-os").value });
    if (!r) return;
    const box = $("pull-box");
    box.classList.remove("hidden");
    box.replaceChildren(el("b", { text: "에이전트 비밀값 (지금 한 번만 표시됩니다)" }),
      el("pre", { text: `agent_id: ${r.agent_id}
secret:   ${r.secret}` }),
      el("div", { class: "small muted", text: "에이전트 agent.json 에 \"mode\": \"pull\" 과 함께 agent_id, secret 을 넣고 재시작하세요." }));
    loadAgents();
  });
  const want = (location.hash || "").slice(1);
  show(Object.prototype.hasOwnProperty.call(LOADERS, want) ? want : "system");  // '#constructor' 같은 주소로 화면이 멈추지 않게
  setInterval(async () => {
    polling = true;
    try { await LOADERS[current](); } catch (e) { /* 다음 주기에 다시 */ } finally { polling = false; }
  }, 10000);
}
init();
