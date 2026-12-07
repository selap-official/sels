"use strict";
// 관제 상황판 — 현실적 3D 입체 지구본(Sphere Projection + 대륙 해안선 + 대기권 명암 + 3D 대권 공격 아크 + 드래그 회전)
// 서버/로그에서 온 값은 모두 textContent 또는 canvas 로만 표시한다. 외부 통신 없음.

const SEV = { 1: "낮음", 2: "보통", 3: "높음", 4: "심각" };
const C = { bad: "#e04856", warn: "#df8638", mid: "#cfa83a", low: "#5294d8", ok: "#36a37a", muted: "#76879c", dim: "#4c5c70", text: "#d4deea" };
const SEV_C = { 4: C.bad, 3: C.warn, 2: C.mid, 1: C.low };
const EXPO_C = { exposed: C.bad, possible: C.warn, attempt: C.low, blocked: C.ok, none: C.muted };
const LEVELS = [["정상", C.ok], ["관심", C.low], ["주의", C.mid], ["경계", C.warn], ["위험", C.bad]];
const WHY = ["탐지된 경보가 없습니다", "높은 등급의 경보는 없습니다", "심각 등급 경보가 있습니다", "성공 여부를 확인할 공격이 있습니다", "노출·침입 의심 출발지가 있습니다"];
const FONT = "Pretendard, 'Malgun Gothic', 'Apple SD Gothic Neo', sans-serif";
const HOME = "KR";
const REFRESH = 30000;
const D2R = Math.PI / 180;

let HOURS = 24, OV = null, ACTORS = [], MARKS = [], LEVEL = 0;
let rotLon = 96 * D2R, rotLat = 26 * D2R; // 동아시아·유라시아 중심 뷰
let dragging = false, dragX = 0, dragY = 0, dragMoved = false, autoSpin = true;
const $ = (id) => document.getElementById(id);
const still = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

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
function fill(node, kids, empty) {
  node.replaceChildren(...(kids.length ? kids : [el("div", { class: "w-empty", text: empty })]));
}
async function api(path) {
  const r = await fetch(path, { credentials: "same-origin" });
  if (r.status === 401) { location.href = "/login"; throw new Error("로그인 필요"); }
  if (!r.ok) throw new Error(path + " " + r.status);
  return r.json();
}
const hm = (t) => new Date(t * 1000).toLocaleTimeString("ko-KR", { hour12: false, hour: "2-digit", minute: "2-digit" });
const actorUrl = (ip) => "/soc#" + encodeURIComponent(ip);
const worstOf = (m) => [...m.actors].sort((a, b) => b.exposure.rank - a.exposure.rank || b.hits - a.hits)[0];

// ---------------------------------------------------------------- 실제 대륙 해안선 폴리곤 ([lon, lat])
const RAW_POLYS = [
  // 북아메리카
  [[-166,60],[-162,66],[-156,71],[-140,70],[-126,70],[-112,68],[-95,69],[-82,66],[-78,61],[-82,55],[-92,57],[-94,61],[-86,63],[-79,62],[-65,60],[-56,52],[-60,46],[-67,45],[-70,42],[-75,38],[-76,35],[-81,31],[-80,25],[-82,27],[-85,30],[-90,29],[-97,26],[-97,21],[-94,18],[-87,21],[-88,16],[-83,10],[-79,8],[-84,9],[-88,13],[-93,15],[-100,17],[-105,20],[-109,24],[-114,31],[-117,32],[-121,35],[-124,40],[-124,48],[-130,54],[-138,59],[-148,61],[-156,58],[-162,55]],
  // 그린란드
  [[-44,60],[-51,64],[-54,70],[-60,76],[-72,78],[-58,82],[-32,83],[-18,79],[-20,72],[-25,68],[-36,65]],
  // 아이슬란드
  [[-24,64],[-22,66],[-15,66],[-13,64.5],[-19,63.5]],
  // 남아메리카
  [[-79,9],[-75,11],[-68,12],[-61,10],[-52,5],[-48,0],[-41,-3],[-35,-6],[-35,-10],[-39,-15],[-41,-22],[-48,-26],[-53,-34],[-58,-38],[-65,-42],[-67,-47],[-69,-52],[-67,-55],[-73,-53],[-75,-46],[-73,-37],[-71,-29],[-70,-18],[-76,-14],[-81,-5],[-80,1],[-78,5]],
  // 아프리카
  [[-17,15],[-16,21],[-13,28],[-6,36],[3,37],[10,37],[12,33],[20,32],[25,31],[32,31],[35,27],[38,21],[43,12],[51,11],[48,5],[41,-2],[40,-11],[35,-20],[32,-26],[28,-33],[20,-35],[18,-33],[15,-26],[12,-17],[13,-6],[9,4],[2,6],[-8,5],[-14,10]],
  // 마다가스카르
  [[49,-12],[50,-16],[47,-25],[44,-25],[44,-19],[46,-15]],
  // 유럽 + 아시아 + 아라비아 + 인도 + 동남아 + 한반도 + 러시아 (유라시아 대륙)
  [[-9,37],[-9,43],[-2,43],[-5,48],[2,51],[6,53],[9,55],[10,58],[15,55],[20,55],[24,57],[28,60],[22,60],[21,64],[25,65],[20,69],[12,66],[5,61],[6,58],[10,59],[18,60],[28,60],[30,66],[36,69],[42,67],[46,68],[60,70],[72,72],[85,74],[104,77],[116,74],[136,72],[158,70],[178,66],[172,62],[162,60],[160,54],[156,51],[158,56],[143,59],[136,54],[141,51],[136,44],[131,42.5],[129.5,38],[129,35],[126.5,34.5],[126,37.5],[124.5,39.8],[122,39],[118,39],[121,37],[120,34],[122,31],[120,27],[117,23],[113,22],[108,21],[109,16],[109,12],[105,9],[101,13],[103,7],[104,1.3],[101,3],[98,8],[98,16],[94,16],[92,22],[88,22],[85,19],[80,13],[77.5,8],[73,16],[72,22],[68,23],[66,25],[57,25],[51,26],[48,30],[50,26],[56,26],[60,22],[54,17],[45,13],[43,13],[39,21],[35,29],[33,31],[36,36],[27,37],[26,40],[31,41],[38,41],[41,42],[37,45],[31,46],[28,42],[24,38],[20,39],[18,41],[13,45],[15,41],[12,42],[9,44],[4,43],[0,39],[-5,36]],
  // 영국
  [[-6,50],[-3,51],[-5,55],[-6,58],[-2,58],[1,53],[1,51]],
  // 아일랜드
  [[-10,52],[-9,55],[-6,55],[-6,52]],
  // 스리랑카
  [[80,9.5],[81.8,7.5],[80.5,6],[79.8,7.5]],
  // 일본 혼슈/규슈/홋카이도
  [[130,31],[131,34],[136,34],[140,35.5],[141,38],[141.5,41],[140,41],[137,37],[132,35]],
  [[140,42],[142,45],[145.5,43.5],[143,42]],
  // 대만
  [[121.5,25],[121.8,23],[120.8,22],[120.1,23.5]],
  // 필리핀
  [[120,18],[122.5,16],[124,13],[122,12],[120,14.5]],
  [[123,10],[126,9],[125.5,6],[122,7]],
  // 인도네시아 (수마트라, 자바, 보르네오, 뉴기니)
  [[95.5,5.5],[99,3],[104,-2],[105.5,-6],[102,-4],[97,1]],
  [[105.5,-6],[114.5,-8.3],[113,-7],[107,-6]],
  [[109,1.5],[117,6.5],[119,1],[116,-4],[110,-3]],
  [[132,-2],[141,-2.5],[150,-10],[146,-9],[138,-8],[134,-4]],
  // 호주
  [[114,-22],[122,-17],[131,-12],[136,-12],[137,-15],[141,-17],[142,-11],[146,-17],[153,-26],[153,-32],[150,-37],[144,-38.5],[138,-35.5],[131,-31.5],[122,-34],[115,-34],[113,-27]],
  // 뉴질랜드
  [[173,-35],[178,-38],[175,-41.5],[173,-39]],
  [[172,-41],[171,-45.5],[167,-46.5],[168,-43.5]],
];

// 긴 세그먼트를 5도 단위로 세분화해 구체 곡면을 따라 매끄럽게 구부러지게 함
function subdividePoly(pts) {
  const out = [];
  for (let i = 0; i < pts.length; i++) {
    const a = pts[i], b = pts[(i + 1) % pts.length];
    const dist = Math.hypot(b[0] - a[0], b[1] - a[1]);
    const steps = Math.max(1, Math.ceil(dist / 5));
    for (let s = 0; s < steps; s++) {
      const t = s / steps;
      out.push(ll2v(a[1] + (b[1] - a[1]) * t, a[0] + (b[0] - a[0]) * t));
    }
  }
  return out;
}
function ll2v(lat, lon) {
  const la = lat * D2R, lo = lon * D2R, cl = Math.cos(la);
  return [cl * Math.sin(lo), Math.sin(la), cl * Math.cos(lo)];
}
const WORLD_POLYS = RAW_POLYS.map(subdividePoly);

// 나라 코드 → [위도, 경도]
const CENTER = {
  KR: [36.5, 127.8], US: [39, -98], CN: [35, 104], JP: [36, 138], RU: [60, 90], DE: [51, 10], FR: [46.5, 2.5], GB: [54, -2],
  NL: [52.2, 5.5], IN: [22, 79], BR: [-10, -52], VN: [16, 107], ID: [-2, 118], TH: [15, 101], SG: [1.3, 103.8], HK: [22.3, 114.2],
  TW: [23.7, 121], UA: [49, 32], TR: [39, 35], IR: [32, 53], KP: [40, 127], CA: [57, -105], AU: [-25, 134], IT: [42.8, 12.5],
  ES: [40, -3.5], PL: [52, 19], RO: [46, 25], BG: [42.7, 25.3], SE: [62, 15], CH: [46.8, 8.2], MX: [23, -102], AR: [-35, -65],
  ZA: [-30, 25], EG: [26.5, 30], PK: [30, 69], BD: [24, 90], PH: [13, 122], MY: [4, 102], KZ: [48, 67], IL: [31.5, 35],
  SA: [24, 45], AE: [24, 54], FI: [64, 26], NO: [61, 9], DK: [56, 9.5], IE: [53, -8], BE: [50.6, 4.6], AT: [47.5, 14],
  CZ: [49.8, 15.5], HU: [47, 19.5], PT: [39.5, -8], GR: [39, 22], LT: [55.3, 24], LV: [57, 25], EE: [58.7, 25.5], MD: [47, 28.5],
  BY: [53.5, 28], RS: [44, 21], CL: [-33, -71], CO: [4, -73], PE: [-10, -75], NG: [9.5, 8], KE: [0.5, 38], MA: [32, -6],
  NZ: [-42, 173], SC: [-4.7, 55.5], PA: [8.5, -80], LU: [49.7, 6.1], IS: [65, -18], MN: [46.5, 104], KH: [12.5, 105],
};

// 은은한 우주 별 입자 (고정 시드)
const STARS = Array.from({ length: 75 }, (_, i) => [
  ((i * 197 + 31) % 1000) / 1000,
  ((i * 353 + 71) % 1000) / 1000,
  0.5 + ((i * 17) % 10) * 0.11,
  0.12 + ((i * 29) % 10) * 0.03,
]);

// ---------------------------------------------------------------- 3D 구체 카메라 & 투영
let G = { cx: 0, cy: 0, R: 220, sLo: 0, cLo: 1, sLa: 0, cLa: 1 };
function rotVec(v, alt) {
  const m = alt || 1;
  const x0 = v[0] * m, y0 = v[1] * m, z0 = v[2] * m;
  // Y축 회전 (-rotLon)
  const x1 = x0 * G.cLo - z0 * G.sLo;
  const z1 = x0 * G.sLo + z0 * G.cLo;
  // X축 회전 (rotLat)
  const y2 = y0 * G.cLa - z1 * G.sLa;
  const z2 = y0 * G.sLa + z1 * G.cLa;
  return [x1, y2, z2];
}
function project3D(v, alt) {
  const [x, y, z] = rotVec(v, alt);
  return [G.cx + x * G.R, G.cy - y * G.R, z];
}

function canvas(id) {
  const c = $(id), r = c.getBoundingClientRect(), d = window.devicePixelRatio || 1;
  const w = Math.max(10, Math.round(r.width)), h = Math.max(10, Math.round(r.height));
  if (c.width !== w * d || c.height !== h * d) { c.width = w * d; c.height = h * d; }
  const g = c.getContext("2d");
  g.setTransform(d, 0, 0, d, 0, 0);
  g.clearRect(0, 0, w, h);
  return { g, w, h };
}

function label(g, text, x, y, size, color) {
  g.font = `600 ${size}px ${FONT}`; g.textAlign = "center"; g.lineJoin = "round";
  g.lineWidth = 4; g.strokeStyle = "rgba(3, 5, 10, .92)"; g.strokeText(text, x, y);
  g.fillStyle = color; g.fillText(text, x, y);
}

function buildMarks() {
  const by = new Map();
  let internal = 0;
  for (const a of ACTORS) {
    if (a.country.kind === "internal") { internal += 1; continue; }
    const cc = a.country.code;
    if (!cc || !CENTER[cc]) continue;
    if (!by.has(cc)) by.set(cc, { code: cc, name: a.country.name, actors: [], rank: -1, level: "none", hits: 0 });
    const m = by.get(cc);
    m.actors.push(a); m.hits += a.hits || 0;
    if (a.exposure.rank > m.rank) { m.rank = a.exposure.rank; m.level = a.exposure.level; }
  }
  MARKS = [...by.values()];
  for (const m of MARKS) {
    m.v = ll2v(CENTER[m.code][0], CENTER[m.code][1]);
    m.h = 0.08 + Math.min(0.14, Math.sqrt(m.actors.length) * 0.035);
    m.seed = (m.code.charCodeAt(0) * 7 + m.code.charCodeAt(1) * 13) % 100 / 100;
  }
  const placed = MARKS.reduce((n, m) => n + m.actors.length, 0), lost = ACTORS.length - placed - internal;
  const note = [];
  if (OV && OV.geo && !OV.geo.ready) note.push("나라 정보를 아직 받지 않아 지도에 표시할 수 없습니다");
  else if (lost > 0) note.push(`나라를 알 수 없는 출발지 ${lost}곳은 지도에 없습니다`);
  if (internal) note.push(`사내 출발지 ${internal}곳`);
  note.push("지구를 드래그해 회전할 수 있습니다");
  $("map-note").textContent = note.join("  ·  ");
}

function drawGlobePoly(g, poly) {
  let front = 0;
  const pts = [];
  for (let i = 0; i < poly.length; i++) {
    const [x, y, z] = rotVec(poly[i], 1);
    if (z > -0.02) front++;
    let px = x, py = y;
    if (z < 0) {
      const len = Math.hypot(x, y) || 1;
      px = x / len;
      py = y / len;
    }
    pts.push([G.cx + px * G.R, G.cy - py * G.R]);
  }
  if (front < 2) return false;
  g.beginPath();
  for (let i = 0; i < pts.length; i++) {
    if (i) g.lineTo(pts[i][0], pts[i][1]);
    else g.moveTo(pts[i][0], pts[i][1]);
  }
  g.closePath();
  return true;
}

function drawMap(t) {
  const { g, w, h } = canvas("map");
  if (!still && !dragging && autoSpin) {
    rotLon += 0.00055; // 천천히 우아하게 자전
  }
  const side = w > 1180 ? 372 : 0;
  const availW = Math.max(260, w - side * 2);
  const R = Math.max(140, Math.min(availW * 0.43, h * 0.34));
  const cx = w / 2, cy = h * (w > 1180 ? 0.545 : 0.48);
  G = { cx, cy, R, sLo: Math.sin(rotLon), cLo: Math.cos(rotLon), sLa: Math.sin(rotLat), cLa: Math.cos(rotLat) };

  // 1. 심우주 배경 + 은은한 별빛
  const spaceBg = g.createRadialGradient(cx, cy, R * 0.2, cx, cy, Math.max(w, h) * 0.72);
  spaceBg.addColorStop(0, "rgba(18, 34, 58, 0.42)");
  spaceBg.addColorStop(0.5, "rgba(7, 13, 24, 0.28)");
  spaceBg.addColorStop(1, "rgba(3, 5, 10, 0)");
  g.fillStyle = spaceBg;
  g.fillRect(0, 0, w, h);

  for (const [sx, sy, sr, sa] of STARS) {
    g.fillStyle = `rgba(180, 210, 245, ${sa})`;
    g.beginPath(); g.arc(sx * w, sy * h, sr, 0, Math.PI * 2); g.fill();
  }

  // 2. 외곽 궤도 링(뒤쪽) & 대기권 Fresnel 림 글로우
  g.save();
  g.strokeStyle = "rgba(82, 148, 216, 0.16)";
  g.lineWidth = 1;
  g.setLineDash([4, 8]);
  g.beginPath();
  g.ellipse(cx, cy, R * 1.24, R * 0.32, -0.22, Math.PI, Math.PI * 2);
  g.stroke();
  g.restore();

  const atmo = g.createRadialGradient(cx, cy, R * 0.90, cx, cy, R * 1.18);
  atmo.addColorStop(0, "rgba(72, 138, 215, 0.34)");
  atmo.addColorStop(0.45, "rgba(42, 92, 165, 0.14)");
  atmo.addColorStop(1, "rgba(3, 5, 10, 0)");
  g.fillStyle = atmo;
  g.beginPath(); g.arc(cx, cy, R * 1.18, 0, Math.PI * 2); g.fill();

  // 3. 지구 본체 클리핑 영역 내부 (해양 명암 + 위경선 + 실제 대륙 폴리곤 + 입체 음영)
  g.save();
  g.beginPath(); g.arc(cx, cy, R, 0, Math.PI * 2); g.clip();

  // 방향광(좌상단 태양광)이 적용된 입체 해양 구체
  const ocean = g.createRadialGradient(cx - R * 0.36, cy - R * 0.34, R * 0.08, cx, cy, R * 1.05);
  ocean.addColorStop(0, "#152842");
  ocean.addColorStop(0.48, "#0b1628");
  ocean.addColorStop(0.84, "#060c18");
  ocean.addColorStop(1, "#03060d");
  g.fillStyle = ocean;
  g.fillRect(cx - R, cy - R, R * 2, R * 2);

  // 3D 구면 위경도선(Graticule)
  g.strokeStyle = "rgba(110, 155, 210, 0.09)";
  g.lineWidth = 0.9;
  for (let lat = -60; lat <= 60; lat += 20) {
    g.beginPath();
    let pen = false;
    for (let lon = -180; lon <= 180; lon += 6) {
      const [px, py, z] = project3D(ll2v(lat, lon), 1);
      if (z > 0) { if (pen) g.lineTo(px, py); else { g.moveTo(px, py); pen = true; } }
      else pen = false;
    }
    g.stroke();
  }
  for (let lon = -180; lon < 180; lon += 20) {
    g.beginPath();
    let pen = false;
    for (let lat = -84; lat <= 84; lat += 6) {
      const [px, py, z] = project3D(ll2v(lat, lon), 1);
      if (z > 0) { if (pen) g.lineTo(px, py); else { g.moveTo(px, py); pen = true; } }
      else pen = false;
    }
    g.stroke();
  }

  // 실제 대륙 폴리곤 (입체 엠보스 그림자 + 방향광 명암 그라데이션 + 정교한 해안선)
  const landGrad = g.createRadialGradient(cx - R * 0.34, cy - R * 0.32, R * 0.05, cx, cy, R * 1.04);
  landGrad.addColorStop(0, "#2b4566");
  landGrad.addColorStop(0.52, "#1a2d46");
  landGrad.addColorStop(0.86, "#101d30");
  landGrad.addColorStop(1, "#09111d");

  // 대륙 하단 그림자(입체 두께감)
  g.save();
  g.translate(2.2, 2.6);
  g.fillStyle = "rgba(2, 5, 11, 0.65)";
  for (const poly of WORLD_POLYS) {
    if (drawGlobePoly(g, poly)) g.fill();
  }
  g.restore();

  // 대륙 본체 + 해안선 하이라이트
  g.fillStyle = landGrad;
  g.strokeStyle = "rgba(128, 178, 232, 0.42)";
  g.lineWidth = 1.05;
  g.lineJoin = "round";
  for (const poly of WORLD_POLYS) {
    if (drawGlobePoly(g, poly)) { g.fill(); g.stroke(); }
  }

  // 구면 밤/낮 그림자(Terminator) & 대기 림 하이라이트(Fresnel)
  const night = g.createRadialGradient(cx - R * 0.38, cy - R * 0.34, R * 0.45, cx + R * 0.15, cy + R * 0.15, R * 1.15);
  night.addColorStop(0, "rgba(0, 0, 0, 0)");
  night.addColorStop(0.68, "rgba(2, 5, 12, 0.25)");
  night.addColorStop(1, "rgba(1, 3, 8, 0.72)");
  g.fillStyle = night;
  g.fillRect(cx - R, cy - R, R * 2, R * 2);

  // 스페큘러 미세 반사광
  const spec = g.createRadialGradient(cx - R * 0.38, cy - R * 0.36, 0, cx - R * 0.38, cy - R * 0.36, R * 0.55);
  spec.addColorStop(0, "rgba(130, 185, 245, 0.11)");
  spec.addColorStop(1, "rgba(130, 185, 245, 0)");
  g.fillStyle = spec;
  g.fillRect(cx - R, cy - R, R * 2, R * 2);
  g.restore();

  // 구면 외곽 대기 림 라인
  g.strokeStyle = "rgba(104, 162, 228, 0.38)";
  g.lineWidth = 1.5;
  g.beginPath(); g.arc(cx, cy, R, 0, Math.PI * 2); g.stroke();

  // 외곽 궤도 링(앞쪽)
  g.save();
  g.strokeStyle = "rgba(82, 148, 216, 0.24)";
  g.lineWidth = 1.1;
  g.setLineDash([4, 8]);
  g.lineDashOffset = still ? 0 : -(t / 90);
  g.beginPath();
  g.ellipse(cx, cy, R * 1.24, R * 0.32, -0.22, 0, Math.PI);
  g.stroke();
  g.restore();

  // 4. 3D 대권(Geodesic) 공격 아크 (출발지 → 보호 대상 한국)
  const homeV = ll2v(CENTER[HOME][0], CENTER[HOME][1]);
  const [hx, hy, hz] = project3D(homeV, 1);
  const [htx, hty, htz] = project3D(homeV, 1.11);

  for (const m of MARKS) {
    if (m.code === HOME) continue;
    const col = EXPO_C[m.level] || C.muted;
    const dot = Math.max(-0.99, Math.min(0.99, m.v[0] * homeV[0] + m.v[1] * homeV[1] + m.v[2] * homeV[2]));
    const ang = Math.acos(dot);
    const lift = 0.12 + (ang / Math.PI) * 0.36;
    const pts = [];
    for (let i = 0; i <= 48; i++) {
      const u = i / 48;
      // 구면 보간
      const vx = m.v[0] * (1 - u) + homeV[0] * u;
      const vy = m.v[1] * (1 - u) + homeV[1] * u;
      const vz = m.v[2] * (1 - u) + homeV[2] * u;
      const len = Math.hypot(vx, vy, vz) || 1;
      const alt = 1 + Math.sin(Math.PI * u) * lift;
      const [px, py, pz] = project3D([vx / len, vy / len, vz / len], alt);
      const vis = pz > 0 || Math.hypot(px - cx, py - cy) > R * 0.99;
      pts.push([px, py, pz, vis]);
    }
    // 기본 궤적
    g.strokeStyle = col; g.globalAlpha = 0.28; g.lineWidth = 1.2;
    g.beginPath();
    let pen = false;
    for (const p of pts) {
      if (p[3]) { if (pen) g.lineTo(p[0], p[1]); else { g.moveTo(p[0], p[1]); pen = true; } }
      else pen = false;
    }
    g.stroke();
    // 날아가는 광선 혜성 꼬리
    if (!still) {
      const head = Math.floor((((t / 2400) + m.seed) % 1) * 60) - 6;
      g.lineWidth = 2.3; g.lineCap = "round"; g.shadowColor = col; g.shadowBlur = 10;
      for (let i = Math.max(1, head - 10); i <= Math.min(48, head); i++) {
        if (!pts[i - 1][3] || !pts[i][3]) continue;
        g.globalAlpha = Math.max(0.06, 1 - (head - i) / 11);
        g.beginPath(); g.moveTo(pts[i - 1][0], pts[i - 1][1]); g.lineTo(pts[i][0], pts[i][1]); g.stroke();
      }
      g.shadowBlur = 0;
    }
    g.globalAlpha = 1;
  }

  // 5. 3D 구면 수직 비콘 & 펄스 링 (앞면에 보이는 국가만 깊이순 정렬 후 렌더)
  const pulse = still ? 0.4 : (t / 2200) % 1;
  const visibleMarks = [];
  for (const m of MARKS) {
    const [bx, by, bz] = project3D(m.v, 1);
    const [tx, ty, tz] = project3D(m.v, 1 + m.h);
    m.sx = bz > 0.04 ? tx : null;
    m.sy = bz > 0.04 ? ty : null;
    m.bx = bz > 0.04 ? bx : null;
    m.by = bz > 0.04 ? by : null;
    if (bz > 0.04) visibleMarks.push({ m, bx, by, bz, tx, ty });
  }
  visibleMarks.sort((a, b) => a.bz - b.bz);

  for (const { m, bx, by, bz, tx, ty } of visibleMarks) {
    const col = EXPO_C[m.level] || C.muted;
    const alpha = Math.min(1, bz * 3.2);
    g.globalAlpha = alpha * 0.65 * (1 - pulse);
    g.strokeStyle = col; g.lineWidth = 1.2;
    g.beginPath(); g.arc(bx, by, 4 + pulse * 14, 0, Math.PI * 2); g.stroke();
    g.globalAlpha = alpha;
    const beam = g.createLinearGradient(bx, by, tx, ty);
    beam.addColorStop(0, col + "22"); beam.addColorStop(1, col);
    g.strokeStyle = beam; g.lineWidth = 2.6; g.lineCap = "round"; g.shadowColor = col; g.shadowBlur = 12;
    g.beginPath(); g.moveTo(bx, by); g.lineTo(tx, ty); g.stroke();
    g.fillStyle = col; g.beginPath(); g.arc(tx, ty, 4, 0, Math.PI * 2); g.fill();
    g.shadowBlur = 0; g.fillStyle = "#fff"; g.beginPath(); g.arc(tx, ty, 1.6, 0, Math.PI * 2); g.fill();
    label(g, m.name, tx, ty - 21, 11.5, C.text);
    label(g, `출발지 ${m.actors.length}`, tx, ty - 8, 10, col);
  }
  g.globalAlpha = 1;

  // 6. 보호 대상(한국) 3D 비콘
  if (hz > 0.02) {
    const alpha = Math.min(1, hz * 3.2);
    g.strokeStyle = "#d8ebff"; g.lineWidth = 1.2;
    for (const k of [0, 0.5]) {
      const u = still ? 0.3 + k / 2 : ((t / 2800) + k) % 1;
      g.globalAlpha = alpha * 0.65 * (1 - u);
      g.beginPath(); g.arc(hx, hy, 5 + u * 20, 0, Math.PI * 2); g.stroke();
    }
    g.globalAlpha = alpha;
    const hbm = g.createLinearGradient(hx, hy, htx, hty);
    hbm.addColorStop(0, "rgba(216, 235, 255, .15)"); hbm.addColorStop(1, "#eaf4ff");
    g.strokeStyle = hbm; g.lineWidth = 3; g.lineCap = "round"; g.shadowColor = "#7db8f5"; g.shadowBlur = 18;
    g.beginPath(); g.moveTo(hx, hy); g.lineTo(htx, hty); g.stroke();
    g.fillStyle = "#fff"; g.beginPath(); g.arc(htx, hty, 4.8, 0, Math.PI * 2); g.fill();
    g.shadowBlur = 0;
    label(g, "보호 대상 (KR)", htx, hty - 12, 11.5, "#fff");
    g.globalAlpha = 1;
  }
}

function drawGauge() {
  const { g, w, h } = canvas("gauge");
  const cx = w / 2, cy = h - 8, R = Math.min(w / 2 - 12, h - 18);
  g.lineWidth = 1.8;
  for (let i = 0; i <= 30; i++) {
    const a = Math.PI + (i / 30) * Math.PI;
    g.strokeStyle = "rgba(110, 155, 210, 0.22)";
    g.beginPath();
    g.moveTo(cx + Math.cos(a) * (R + 6), cy + Math.sin(a) * (R + 6));
    g.lineTo(cx + Math.cos(a) * (R + 10), cy + Math.sin(a) * (R + 10));
    g.stroke();
  }
  g.lineCap = "butt"; g.lineWidth = 10;
  for (let i = 0; i < 5; i++) {
    const a0 = Math.PI + (i / 5) * Math.PI + 0.035, a1 = Math.PI + ((i + 1) / 5) * Math.PI - 0.035;
    g.beginPath(); g.arc(cx, cy, R - 3, a0, a1);
    g.strokeStyle = LEVELS[i][1]; g.globalAlpha = i === LEVEL ? 1 : i < LEVEL ? 0.42 : 0.14;
    if (i === LEVEL) { g.shadowColor = LEVELS[i][1]; g.shadowBlur = 16; }
    g.stroke(); g.shadowBlur = 0;
  }
  g.globalAlpha = 1;
}

function drawDonut() {
  const { g, w, h } = canvas("donut");
  const total = OV.alerts_total || 0, cx = w / 2, cy = h / 2, R = Math.min(w, h) / 2 - 8;
  const ticks = 44;
  const cols = [];
  if (total > 0) {
    for (const s of [4, 3, 2, 1]) {
      const n = OV.alerts[s] || 0;
      if (!n) continue;
      const cnt = Math.max(1, Math.round((n / total) * ticks));
      for (let i = 0; i < cnt && cols.length < ticks; i++) cols.push(SEV_C[s]);
    }
  }
  while (cols.length < ticks) cols.push(total > 0 ? SEV_C[1] : "rgba(110,145,190,0.14)");
  for (let i = 0; i < ticks; i++) {
    const a = -Math.PI / 2 + (i / ticks) * Math.PI * 2;
    g.strokeStyle = cols[i];
    g.lineWidth = 3.2;
    g.lineCap = "round";
    g.beginPath();
    g.moveTo(cx + Math.cos(a) * (R - 10), cy + Math.sin(a) * (R - 10));
    g.lineTo(cx + Math.cos(a) * R, cy + Math.sin(a) * R);
    g.stroke();
  }
  g.fillStyle = "#edf2f8"; g.textAlign = "center"; g.font = `800 22px ${FONT}`;
  g.fillText(String(total), cx, cy + 5);
  g.fillStyle = C.muted; g.font = `10.5px ${FONT}`;
  g.fillText("전체 경보", cx, cy + 21);
  const kids = [];
  for (const s of [4, 3, 2, 1]) {
    const n = OV.alerts[s] || 0;
    kids.push(el("i", { class: "sv" + s }), el("span", { class: "k", text: SEV[s] }), el("span", { class: "n", text: n }),
      el("span", { class: "p", text: total ? `${Math.round((n / total) * 100)}%` : "" }));
  }
  $("donut-legend").replaceChildren(...kids);
}

function drawTrend() {
  const { g, w, h } = canvas("trend");
  const step = OV.step, end = Math.floor(OV.now / step) * step, n = Math.max(2, Math.min(96, Math.round((OV.hours * 3600) / step) + 1));
  const got = new Map(OV.timeline.map((b) => [b.ts, b.count]));
  const ys = [];
  for (let i = n - 1; i >= 0; i--) ys.push(got.get(end - i * step) || 0);
  const max = Math.max(4, ...ys), L = 28, B = 22, T = 8, pw = w - L - 4, ph = h - B - T;
  g.font = `10.5px ${FONT}`; g.lineWidth = 1;
  for (let i = 0; i <= 2; i++) {
    const y = T + ph - (i / 2) * ph;
    g.strokeStyle = "rgba(110,145,190,.09)"; g.beginPath(); g.moveTo(L, y); g.lineTo(L + pw, y); g.stroke();
    g.fillStyle = C.dim; g.textAlign = "right"; g.fillText(String(Math.round((max * i) / 2)), L - 8, y + 3.5);
  }
  const X = (i) => L + (i / (n - 1)) * pw, Y = (v) => T + ph - (v / max) * ph;
  g.beginPath(); g.moveTo(X(0), Y(ys[0]));
  for (let i = 1; i < n; i++) {
    const xm = (X(i - 1) + X(i)) / 2;
    g.bezierCurveTo(xm, Y(ys[i - 1]), xm, Y(ys[i]), X(i), Y(ys[i]));
  }
  g.strokeStyle = "#5a9ee0"; g.lineWidth = 2.1; g.lineJoin = "round"; g.shadowColor = "rgba(82, 148, 216, .55)"; g.shadowBlur = 8; g.stroke(); g.shadowBlur = 0;
  g.lineTo(X(n - 1), T + ph); g.lineTo(X(0), T + ph); g.closePath();
  const grad = g.createLinearGradient(0, T, 0, T + ph);
  grad.addColorStop(0, "rgba(82, 148, 216, .28)"); grad.addColorStop(0.65, "rgba(52, 104, 172, .09)"); grad.addColorStop(1, "rgba(52, 104, 172, 0)");
  g.fillStyle = grad; g.fill();
  g.fillStyle = "#d4deea"; g.beginPath(); g.arc(X(n - 1), Y(ys[n - 1]), 3.2, 0, Math.PI * 2); g.fill();
  g.fillStyle = C.dim;
  for (const i of [0, Math.floor((n - 1) / 2), n - 1]) {
    const d = new Date((end - (n - 1 - i) * step) * 1000);
    g.textAlign = i === 0 ? "left" : i === n - 1 ? "right" : "center";
    g.fillText(step >= 86400 ? `${d.getMonth() + 1}/${d.getDate()}` : `${String(d.getHours()).padStart(2, "0")}:00`, X(i), h - 5);
  }
  $("trend-step").textContent = step >= 86400 ? "하루 단위" : "1시간 단위";
}

function bar(labelText, n, max, color, href, mono) {
  const row = el(href ? "a" : "div", href ? { class: "w-bar", href } : { class: "w-bar" });
  const f = el("div", { class: "f" });
  f.style.width = Math.max(3, Math.round((n / Math.max(1, max)) * 100)) + "%";
  const tr = el("div", { class: "tr" }, f);
  tr.style.color = color;
  row.append(el("span", { class: "l" + (mono ? " ip" : ""), text: labelText, title: labelText }), tr, el("span", { class: "n", text: n }));
  return row;
}

function render(alerts) {
  const o = OV;
  LEVEL = o.exposed > 0 ? 4 : o.possible > 0 ? 3 : (o.alerts[4] || 0) > 0 ? 2 : o.alerts_total > 0 ? 1 : 0;
  $("level").textContent = LEVELS[LEVEL][0];
  $("level").style.color = LEVELS[LEVEL][1];
  $("level-why").textContent = WHY[LEVEL];
  [...$("steps").children].forEach((s, i) => s.classList.toggle("on", i === LEVEL));
  for (const [id, v] of [["t-alerts", o.alerts_total], ["t-actors", o.actors], ["t-exposed", o.exposed], ["t-possible", o.possible],
    ["t-blocked", o.blocked], ["t-pending", o.pending]]) $(id).textContent = v;

  fill($("issues"), ACTORS.filter((a) => a.exposure.rank >= 2).slice(0, 5).map((a) => el("a", { class: "w-row", href: actorUrl(a.ip) },
    el("i", { class: "dot expo-" + a.exposure.level }),
    el("span", null, el("span", { class: "t1 ip", text: a.ip }), el("span", { class: "t2", text: a.top_title, title: a.top_title })),
    el("span", { class: "m" }, el("b", { class: "expo-" + a.exposure.level, text: a.exposure.label }), a.blocked ? "차단 중" : a.country.name))),
  "지금 확인할 출발지가 없습니다");
  fill($("events"), alerts.slice(0, 6).map((a) => el("div", { class: "w-row" },
    el("i", { class: "dot sv" + a.severity, title: SEV[a.severity] || "" }),
    el("span", { class: "t1", text: a.title, title: a.title }),
    el("span", { class: "m", text: hm(a.last_ts || a.ts) }))), "경보가 없습니다");
  const cmax = Math.max(1, ...o.countries.map((c) => c.count));
  fill($("countries"), o.countries.slice(0, 5).map((c) => bar(c.name, c.count, cmax, C.low)), "출발지가 없습니다");
  const top = [...ACTORS].sort((a, b) => b.hits - a.hits).slice(0, 7), tmax = Math.max(1, ...top.map((a) => a.hits));
  fill($("top"), top.map((a) => bar(a.ip, a.hits, tmax, EXPO_C[a.exposure.level] || C.low, actorUrl(a.ip), true)), "출발지가 없습니다");
  buildMarks();
  drawGauge(); drawDonut(); drawTrend();
  if (still) drawMap(0);
}

async function load() {
  try {
    const [ov, actors, alerts] = await Promise.all([api(`/api/soc/overview?hours=${HOURS}`), api(`/api/soc/actors?hours=${HOURS}`),
      api(`/api/alerts?limit=12&hours=${HOURS}`)]);
    OV = ov; ACTORS = actors;
    render(alerts);
  } catch (e) {
    $("map-note").textContent = "자료를 불러오지 못했습니다. 잠시 뒤 다시 시도합니다.";
  }
}

function tick() {
  $("clock").textContent = new Date().toLocaleString("ko-KR", { hour12: false, month: "long", day: "numeric", weekday: "short",
    hour: "2-digit", minute: "2-digit", second: "2-digit" });
}
let lastFrame = 0;
function loop(t) {
  if (!document.hidden && t - lastFrame > 24) { lastFrame = t; drawMap(t); }
  requestAnimationFrame(loop);
}
function near(ev) {
  let best = null;
  for (const m of MARKS) {
    if (m.sx == null) continue;
    if (Math.hypot(m.sx - ev.clientX, m.sy - ev.clientY) <= 18 || Math.hypot(m.bx - ev.clientX, m.by - ev.clientY) <= 14) best = m;
  }
  return best;
}

$("range").addEventListener("click", (ev) => {
  const b = ev.target.closest("button");
  if (!b) return;
  for (const x of $("range").children) x.classList.toggle("active", x === b);
  HOURS = Number(b.dataset.h);
  load();
});
$("full").addEventListener("click", () => {
  if (document.fullscreenElement) document.exitFullscreen();
  else if (document.documentElement.requestFullscreen) document.documentElement.requestFullscreen();
});

// 마우스 드래그로 3D 지구본 회전
const mapEl = $("map");
mapEl.addEventListener("mousedown", (ev) => {
  dragging = true; dragMoved = false; autoSpin = false;
  dragX = ev.clientX; dragY = ev.clientY;
  mapEl.style.cursor = "grabbing";
});
window.addEventListener("mousemove", (ev) => {
  if (!dragging) return;
  const dx = ev.clientX - dragX, dy = ev.clientY - dragY;
  if (Math.abs(dx) + Math.abs(dy) > 3) dragMoved = true;
  rotLon -= dx * 0.0055;
  rotLat = Math.max(-1.1, Math.min(1.1, rotLat + dy * 0.0055));
  dragX = ev.clientX; dragY = ev.clientY;
  if (still) drawMap(0);
}, { passive: true });
window.addEventListener("mouseup", () => {
  if (!dragging) return;
  dragging = false;
  mapEl.style.cursor = "grab";
  clearTimeout(window._spinResume);
  window._spinResume = setTimeout(() => { autoSpin = true; }, 6000);
});

mapEl.addEventListener("mousemove", (ev) => {
  if (dragging) return;
  const m = near(ev), tip = $("tip");
  mapEl.style.cursor = m ? "pointer" : "grab";
  if (!m) { tip.classList.add("hidden"); return; }
  const a = worstOf(m);
  tip.replaceChildren(el("b", { text: `${m.name} · 출발지 ${m.actors.length}곳` }),
    el("span", { text: `${a.ip} · ${a.exposure.label}` }), el("br"), el("span", { text: a.top_title }));
  tip.classList.remove("hidden");
  tip.style.left = Math.min(ev.clientX + 16, window.innerWidth - 320) + "px";
  tip.style.top = (ev.clientY + 16) + "px";
});
mapEl.addEventListener("mouseleave", () => $("tip").classList.add("hidden"));
mapEl.addEventListener("click", (ev) => {
  if (dragMoved) return;
  const m = near(ev);
  if (m) location.href = actorUrl(worstOf(m).ip);
});
window.addEventListener("resize", () => { if (OV) { drawGauge(); drawDonut(); drawTrend(); } if (still) drawMap(0); });

tick(); setInterval(tick, 1000);
load(); setInterval(load, REFRESH);
if (still) drawMap(0); else requestAnimationFrame(loop);
