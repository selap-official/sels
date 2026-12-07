"""경보별 대응 절차 (보안 담당자가 없는 회사용, 쉬운 말로).

경보마다 '지금 바로 → 확인할 것 → 복구·재발 방지 → 신고'를 보여 준다.
탐지 규칙 id 에 맞는 절차가 있으면 그것을, 없으면 공격 종류(category)별 절차를, 그것도 없으면 기본 절차를 쓴다.
AI 분석과 달리 고정된 문서라 LLM 이 꺼져 있어도, 로그에 조작 문구가 있어도 그대로 나온다.
"""
from __future__ import annotations

KISA = "KISA 인터넷침해대응센터 118 (보호나라 boho.or.kr 에서 침해사고 신고)"
POLICE = "경찰청 사이버수사국 182 (ecrm.police.go.kr) - 금전 요구·협박·실제 피해가 있으면"
PRIVACY = ("개인정보(고객 이름·연락처 등)가 빠져나갔을 가능성이 있으면 개인정보보호위원회·KISA(118) 신고 대상인지 확인 "
           "(유출을 안 날부터 72시간 안에 신고해야 하는 경우가 있음)")

P = {}  # key -> playbook


def pb(key, title, now, check, fix, report=None):
    P[key] = {"key": key, "title": title, "steps": [
        {"phase": "지금 바로", "items": now},
        {"phase": "확인할 것", "items": check},
        {"phase": "복구·재발 방지", "items": fix},
    ] + ([{"phase": "신고", "items": report}] if report else [])}


# ====================================================================== 규칙별 (가장 위험한 것)
pb("ransomware", "랜섬웨어 대응",
   ["해당 PC/서버의 랜선을 뽑거나 Wi-Fi 를 끄세요 (전원은 끄지 마세요: 메모리의 증거와 복호화 단서가 사라집니다)",
    "같은 네트워크의 공유 폴더(NAS) 연결을 끊으세요",
    "이 화면에서 출발지 IP 가 있으면 '차단'을 누르세요"],
   ["다른 PC 에도 같은 경보가 있는지 대시보드에서 확인",
    "파일 확장자가 바뀌었거나 '복구 방법' 안내 파일(README, HOW_TO_DECRYPT 등)이 생겼는지 확인",
    "백업(운영 관리 → 백업)이 감염 전 날짜로 남아 있는지 확인"],
   ["감염된 PC 는 포맷 후 재설치 (복구 프로그램만 돌리고 다시 쓰지 마세요)",
    "감염 전 백업으로 복원, 모든 계정 비밀번호 변경",
    "원격 접속(RDP) 외부 노출을 끄고, 백업 사본 하나는 네트워크와 분리된 곳에 보관"],
   [KISA, POLICE, PRIVACY, "몸값은 지불하지 마세요 (복구 보장이 없고 재공격 대상이 됩니다)"])

pb("webshell", "웹셸(서버 원격 조종 파일) 대응",
   ["출발지 IP 를 차단하세요",
    "웹 서버의 업로드 폴더에 최근 올라온 .php/.jsp/.asp(x) 파일을 찾아 다른 곳으로 옮기세요 (지우지 말고 증거로 보관)"],
   ["로그 검색에서 같은 IP 로 검색해 언제부터 접속했는지, 어떤 주소를 불렀는지 확인",
    "웹 서버 계정으로 새 프로세스(cmd, powershell, sh)가 실행된 경보가 있는지 확인",
    "DB 에서 고객정보를 조회·덤프한 흔적이 있는지 확인"],
   ["업로드 기능에서 실행 가능한 확장자를 막고, 업로드 폴더는 실행 권한을 끄세요",
    "웹 프로그램(그누보드·XE·워드프레스 등)과 플러그인을 최신 버전으로",
    "DB·관리자 비밀번호 변경"],
   [KISA, PRIVACY])

pb("account_takeover", "계정 탈취 의심 (무차별 대입 후 로그인 성공)",
   ["해당 계정의 비밀번호를 바로 바꾸고, 그 계정의 접속 세션을 끊으세요",
    "출발지 IP 를 차단하세요"],
   ["로그 검색에서 이 계정·이 IP 로 로그인 후 무엇을 했는지 확인 (새 계정 생성, 프로그램 설치, 파일 다운로드)",
    "같은 IP 가 다른 서버에도 접속했는지 확인"],
   ["외부에 열린 SSH/RDP 는 VPN 뒤로 옮기거나 접속 가능 IP 를 제한",
    "관리자 계정에 2단계 인증 적용, 쉬운 비밀번호·공용 비밀번호 금지"],
   [KISA])

pb("cred_dump", "비밀번호 탈취 도구 실행",
   ["해당 PC 의 네트워크를 끊으세요", "그 PC 에서 로그인했던 모든 계정(특히 관리자)의 비밀번호를 다른 PC 에서 바꾸세요"],
   ["누가 어떤 계정으로 도구를 실행했는지 확인", "다른 PC 로 이동한 흔적(원격 접속, 공유 폴더 접근) 확인"],
   ["PC 재설치 검토, 로컬 관리자 비밀번호를 PC 마다 다르게", "백신 실시간 감시가 켜져 있는지 확인"],
   [KISA])

pb("defense_off", "백신·로그 무력화 시도",
   ["백신(Defender 등)과 로그 기록이 다시 켜졌는지 바로 확인하고 켜세요",
    "누가 껐는지 확인될 때까지 그 계정을 잠그세요"],
   ["같은 시각 전후로 다른 경보(프로그램 설치, 다운로드)가 있는지 확인", "관리자가 일부러 한 작업인지 담당자에게 확인"],
   ["일반 사용자에게 관리자 권한 주지 않기", "로그를 이 관제 서버로 실시간으로 보내 두면 지워도 남습니다"],
   [KISA])

pb("miner", "암호화폐 채굴 프로그램",
   ["해당 프로세스를 종료하고 출발지/접속 IP 를 차단하세요"],
   ["어떻게 들어왔는지(웹 취약점, 약한 SSH 비밀번호) 같은 서버의 이전 경보 확인", "crontab·시작 프로그램에 다시 실행되게 해 둔 것이 있는지 확인"],
   ["서버 재설치 검토, 비밀번호 변경, 프로그램 업데이트"], None)

pb("monitoring", "감시 중단 (에이전트·로그 끊김)",
   ["해당 서버/장비가 켜져 있고 네트워크가 되는지 확인하세요",
    "에이전트나 로그 서비스가 멈춰 있으면 다시 시작하세요"],
   ["누군가 일부러 멈춘 것인지: 같은 시각 전후 로그인·관리자 작업 경보 확인",
    "끊긴 동안의 로그가 서버에 남아 있는지 확인 (공격자가 지웠을 수 있음)"],
   ["에이전트 자동 재시작 설정 확인 (설치 스크립트가 기본으로 설정)", "서버 관리자 계정 수를 줄이고 2단계 인증 적용"], None)

pb("backup", "백업 실패",
   ["운영 관리 → 백업에서 '지금 백업'을 눌러 다시 시도하세요"],
   ["디스크 공간, 백업 폴더(USB/NAS)가 연결돼 있는지 확인"],
   ["백업 사본 하나는 네트워크와 분리된 곳에 두세요"], None)

pb("mail_forward", "메일 자동 전달 규칙 생성 (메일 계정 탈취 의심)",
   ["해당 메일 계정의 비밀번호를 바꾸고 모든 기기에서 로그아웃시키세요",
    "새로 생긴 받은편지함 규칙·자동 전달 설정을 지우세요"],
   ["거래처에 '계좌 변경' 같은 메일이 이 계정에서 나갔는지 확인 (메일 사기 BEC)",
    "규칙이 만들어진 시각 전후 로그인 IP 를 로그 검색으로 확인"],
   ["모든 메일 계정에 2단계 인증 적용", "외부 도메인으로 자동 전달을 관리자 설정에서 막기"],
   [KISA, POLICE])

pb("cloud_signin", "클라우드 메일 계정 로그인 공격",
   ["공격 대상 계정의 비밀번호가 약하면 바로 바꾸세요", "로그인 성공 기록이 있으면 그 계정의 모든 세션을 끊으세요"],
   ["같은 IP 에서 여러 계정을 시도했는지(비밀번호 뿌리기) 확인", "로그인 성공 후 메일 규칙·전달 설정이 바뀌었는지 확인"],
   ["모든 계정에 2단계 인증 적용", "오래된 인증 방식(IMAP/POP 기본 인증) 끄기"], [KISA])

# ====================================================================== 종류별
pb("web-attack", "웹 공격 시도",
   ["같은 IP 가 계속 공격하면 차단하세요 (대부분 자동 스캐너라 차단하면 끝납니다)"],
   ["응답 코드가 200(성공)인 공격 요청이 있는지 로그 검색으로 확인 - 실패(404/403)만 있으면 막힌 것입니다",
    "같은 IP 로 웹셸·명령 실행 경보가 이어졌는지 확인"],
   ["웹 프로그램·플러그인 최신 버전 유지", "가능하면 웹 방화벽(WAF) 사용"], None)

pb("recon", "정찰 (스캔·탐색)",
   ["보통은 인터넷 전체를 훑는 자동 스캐너입니다. 반복되면 차단하세요"],
   ["스캔 뒤에 로그인 시도·웹 공격 같은 다음 단계 경보가 있는지 확인"],
   ["외부에 꼭 필요한 포트만 열어 두세요 (공유기·방화벽 포트포워딩 점검)"], None)

pb("credential-access", "비밀번호 공격 (무차별 대입)",
   ["출발지 IP 를 차단하세요"],
   ["로그인 성공 기록이 있는지 확인 (있으면 '계정 탈취' 절차로)", "공격받은 계정이 실제로 있는 계정인지 확인"],
   ["외부 노출된 SSH/RDP 접속 IP 제한 또는 VPN 사용", "계정 잠금 정책, 2단계 인증"], None)

pb("persistence", "몰래 다시 실행되게 하는 설정 (계정·서비스·예약 작업)",
   ["새로 생긴 계정·서비스·예약 작업이 담당자가 만든 것인지 확인하고, 아니면 사용 중지하세요"],
   ["만든 계정과 시각, 그 직전에 어떤 경보가 있었는지 확인"],
   ["관리자 권한 계정을 최소로", "모르는 계정·서비스는 지우기 전에 기록을 남겨 두세요"], [KISA])

pb("privilege-escalation", "권한 상승 시도",
   ["관리자 그룹에 새로 들어간 계정이 있으면 담당자 확인 전까지 빼세요"],
   ["누가 어떤 계정으로 권한을 얻으려 했는지 확인"],
   ["sudo·관리자 그룹 구성원 정기 점검"], None)

pb("defense-evasion", "흔적 지우기·방어 회피", P["defense_off"]["steps"][0]["items"],
   P["defense_off"]["steps"][1]["items"], P["defense_off"]["steps"][2]["items"], [KISA])

pb("execution", "의심스러운 명령 실행",
   ["해당 PC/서버를 네트워크에서 분리할지 판단하세요 (같은 서버에 '높음' 이상 경보가 여러 개면 분리)"],
   ["실행한 계정과 명령 내용을 확인하고 담당자가 한 작업인지 물어보세요", "명령이 내려받은 파일·주소가 있으면 로그 검색으로 확인"],
   ["사용하지 않는 스크립트 실행 권한 제한, 백신 최신 유지"], None)

pb("lateral-movement", "내부 확산 시도",
   ["출발 PC 의 네트워크를 끊으세요 (내부에 이미 들어온 공격일 가능성이 높습니다)"],
   ["출발 PC 에서 다른 경보가 있는지, 어느 서버로 이동하려 했는지 확인"],
   ["공유 폴더·원격 접속 권한 최소화, 관리자 비밀번호 PC 마다 다르게"], [KISA])

pb("exfiltration", "데이터 유출 의심",
   ["출발/도착 IP 를 차단하고 해당 서버 외부 연결을 끊으세요"],
   ["어떤 파일·DB 가 나갔는지 로그 검색으로 확인"],
   ["외부로 나가는 연결 제한, DB 접근 계정 최소화"], [KISA, PRIVACY])

pb("impact", "시스템 파괴·랜섬웨어 준비", P["ransomware"]["steps"][0]["items"], P["ransomware"]["steps"][1]["items"],
   P["ransomware"]["steps"][2]["items"], P["ransomware"]["steps"][3]["items"])

pb("integrity", "중요 파일 변경",
   ["변경된 파일이 담당자가 바꾼 것인지 확인하세요"],
   ["변경 시각 전후 로그인·관리자 작업 경보 확인", "웹 폴더의 새 파일이면 '웹셸' 절차 확인"],
   ["설정 파일 백업 보관, 웹 폴더 쓰기 권한 최소화"], None)

pb("cloud_infra", "클라우드 계정·설정 공격 (AWS·Azure·GCP)",
   ["의심되는 액세스 키·계정을 바로 비활성화하세요 (지우지 말고 비활성화: 증거 보존)",
    "인터넷 전체(0.0.0.0/0)에 열린 보안그룹·방화벽 규칙과 새로 부여된 관리자 권한을 되돌리세요",
    "꺼진 감사 로그(CloudTrail·진단 설정·로그 싱크)를 다시 켜세요"],
   ["같은 키·계정으로 한 다른 작업을 로그 검색에서 확인 (수집원: AWS/Azure/GCP)",
    "평소 안 쓰는 지역에 서버·자원이 생겼는지 확인 (채굴용으로 자주 만듭니다)",
    "공개로 바뀐 저장소(S3·Blob·GCS)에 고객정보가 있었는지 확인"],
   ["루트·소유자 계정에 2단계 인증, 평소에는 루트 계정 쓰지 않기",
    "액세스 키는 꼭 필요한 권한만, 오래된 키 정기 교체", "결제 알림(예산 경보)을 켜 두면 채굴 피해를 빨리 압니다"],
   [KISA, PRIVACY])

pb("k8s", "쿠버네티스 공격",
   ["의심 파드를 네트워크 정책으로 격리하거나 중지하세요",
    "새로 생긴 cluster-admin 권한 연결(ClusterRoleBinding)을 회수하세요"],
   ["누가(사용자·서비스 계정) 어떤 파드에 exec 했는지, 시크릿을 읽었는지 확인"],
   ["읽힌 시크릿(DB 비밀번호·API 키)은 모두 교체", "익명 접근 끄기, 권한 최소화(RBAC)"], [KISA])

pb("container", "컨테이너 위험 실행",
   ["의심 컨테이너를 멈추세요 (docker stop). 지우지 말고 docker inspect 결과를 보관하세요"],
   ["어떤 이미지로, 누가 실행했는지, 호스트 폴더(/, /etc, docker.sock)를 연결했는지 확인"],
   ["특권(privileged) 실행과 docker.sock 연결 금지, 신뢰한 이미지만 사용"], None)

pb("multistage", "여러 단계로 진행된 공격",
   ["같은 공격자가 정찰부터 침투·권한 상승까지 단계를 밟고 있습니다. 출발지 IP 를 차단하세요",
    "대상 서버가 이미 뚫렸을 수 있으니 중요한 서버면 네트워크 분리를 검토하세요"],
   ["대시보드의 '사건' 목록에서 이 공격자의 경보를 시간 순서대로 확인",
    "로그 검색에서 출발지 IP 로 찾아 로그인 성공·파일 업로드·명령 실행이 있었는지 확인"],
   ["뚫린 경로(웹 취약점, 약한 비밀번호)를 막고 관련 계정 비밀번호 변경"], [KISA])

pb("misconfiguration", "보안 설정 미흡", [], ["운영 관리 → 보안 설정 점검에서 '조치 방법' 확인"],
   ["조치 후 '지금 점검'으로 다시 확인"], None)

pb("ids", "네트워크 침입 탐지 (IDS)",
   ["출발지가 외부 IP 이고 반복되면 차단하세요"],
   ["대상 서버에 같은 시각 다른 경보가 있는지 확인"], ["대상 서비스 최신 버전 유지"], None)

pb("ai_injection", "AI 분석을 속이려는 문구 (프롬프트 인젝션)",
   ["이 경보와 같은 시각·같은 출발지 경보의 AI 요약·권고는 믿지 말고 참고만 하세요",
    "경보의 '원본 로그'를 직접 열어 실제로 어떤 요청·명령이 있었는지 읽으세요"],
   ["문구가 어디에 들어 있었는지 확인 (접속 주소, 브라우저 이름(User-Agent), 계정 이름, 파일 이름 등)",
    "문구를 보낸 출발지 IP·계정이 누구인지, 같은 출발지의 다른 경보(웹 공격, 로그인 시도)가 있는지 확인",
    "응답 코드나 로그인 성공 기록으로 실제 공격이 성공했는지 원본 로그에서 확인"],
   ["외부 출발지이고 다른 공격 경보가 함께 있으면 그 IP 를 차단하세요",
    "AI·보안 관련 글을 다루는 사이트의 정상 검색어·본문이었다면 오탐으로 표시하세요"], None)

pb("anomaly", "평소와 다른 행동",
   ["해당 계정 사용자에게 직접 확인하세요 (출장·야근일 수 있습니다)"],
   ["본인이 아니면 '계정 탈취' 절차로"], ["확인 결과를 오탐/종결로 표시해 두세요"], None)

pb("default", "일반 보안 경보",
   ["위험도가 '높음' 이상이고 출발지가 외부 IP 면 차단하세요"],
   ["같은 IP·계정·서버의 다른 경보를 확인 (로그 검색에 IP 를 넣어 보세요)", "담당자가 한 정상 작업인지 확인"],
   ["확인이 끝나면 종결 또는 오탐으로 표시하세요"], None)

# 규칙 id → 절차.
# 규칙 id 의 앞부분(접두어)이 맞는 것 가운데 가장 긴 것을 쓴다. 접두어로 맞는 것이 없을 때만
# id 안 어디든 들어 있는 낱말(가장 긴 것)로 본다. 적는 순서는 결과에 영향을 주지 않는다.
#   cloud.aws.* / cloud.azure.* / cloud.gcp.* → 클라우드 계정·설정,  cloud.k8s.* → 쿠버네티스
#   그 밖의 cloud.* (Microsoft 365·Google Workspace 로그인·메일) → 클라우드 메일 계정
RULE_MAP = [
    ("win.ransomware_prep", "ransomware"), ("ransom", "ransomware"),
    ("web.webshell", "webshell"), ("webshell", "webshell"),
    ("bruteforce_success", "account_takeover"), ("success_after", "account_takeover"),
    ("win.cred_dump", "cred_dump"), ("mimikatz", "cred_dump"), ("lsass", "cred_dump"),
    ("defender_off", "defense_off"), ("log_cleared", "defense_off"), ("clear_logs", "defense_off"),
    ("linux.miner", "miner"), ("miner", "miner"),
    ("incident.multistage", "multistage"), ("multistage", "multistage"),
    ("soc.agent_offline", "monitoring"), ("soc.log_silent", "monitoring"), ("soc.disk_low", "monitoring"),
    ("soc.backup", "backup"),
    ("cloud.mail_forward", "mail_forward"), ("cloud.inbox_rule", "mail_forward"),
    ("cloud.aws.", "cloud_infra"), ("cloud.azure.", "cloud_infra"), ("cloud.gcp.", "cloud_infra"),
    ("cloud.k8s.", "k8s"), ("k8s.", "k8s"),
    ("container.", "container"),
    ("cloud.", "cloud_signin"),
    # 분류가 defense-evasion 이라 그대로 두면 '백신을 다시 켜세요' 절차가 나온다
    ("ai.prompt_injection", "ai_injection"),
    ("ids.", "ids"),
]
# id 의 맨 앞에서만 보는 것. 짧아서 다른 id 안에 우연히 들어 있을 수 있다 (예: 'uuids.' 안의 'ids.').
PREFIX_ONLY = {"ids."}
CATEGORY_ALIAS = {
    "network-ids": "ids", "network_ids": "ids",
    "web": "web-attack", "scan": "recon", "reconnaissance": "recon", "brute-force": "credential-access",
    "credential_access": "credential-access", "privilege_escalation": "privilege-escalation",
    "defense_evasion": "defense-evasion", "lateral_movement": "lateral-movement",
    "threat-intel": "recon", "incident": "default", "monitoring": "monitoring",
}


# 규칙 id 가 UUID 인 Sigma 규칙은 제목으로 본다
TITLE_MAP = [("웹셸", "webshell"), ("webshell", "webshell"), ("랜섬", "ransomware"), ("섀도 복사본", "ransomware"),
             ("채굴", "miner"), ("mimikatz", "cred_dump"), ("lsass", "cred_dump"), ("자격증명 탈취", "cred_dump"),
             ("로그인 성공", "account_takeover")]


def rule_key(rule_id) -> str | None:
    """규칙 id 에 맞는 절차 이름. 가장 구체적인(긴) 접두어가 이기고, 없으면 id 안에 든 가장 긴 낱말."""
    rid = str(rule_id or "").lower()
    if not rid:
        return None
    for match in (rid.startswith, rid.__contains__):
        hits = [(len(needle), key) for needle, key in RULE_MAP
                if match(needle) and (match == rid.startswith or needle not in PREFIX_ONLY)]
        if hits:
            return max(hits)[1]
    return None


def for_alert(a: dict) -> dict:
    key = rule_key(a.get("rule_id"))
    if key:
        return P[key]
    title = (a.get("title") or "").lower()
    for needle, key in TITLE_MAP:
        if needle in title:
            return P[key]
    cat = (a.get("category") or "").lower()
    if cat in ("initial_access", "initial-access"):  # 웹으로 들어온 것과 계정으로 들어온 것을 나눔
        return P["web-attack"] if a.get("source") == "web" else P["default"]
    cat = CATEGORY_ALIAS.get(cat, cat)
    return P.get(cat) or P.get(cat.replace("_", "-")) or P["default"]


def first_steps(a: dict, n: int = 3) -> list[str]:
    """메일 등에 넣을 '지금 바로' 항목."""
    return for_alert(a)["steps"][0]["items"][:n]


def action_steps(a: dict, n: int = 5) -> list[str]:
    """'지금 바로'와 '확인할 것'을 이어 붙인 고정 문장. AI 가 쓴 권고를 믿을 수 없을 때 대신 보여 준다."""
    steps = for_alert(a)["steps"]
    return [x for s in steps[:2] for x in s["items"]][:n]
