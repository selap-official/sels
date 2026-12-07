# SelS

**보안 담당자가 없는 회사를 위한 로컬 AI 보안관제 도구.** 로그를 실시간으로 읽어 공격을 탐지하고, 경보마다 무슨 일인지와 지금 할 일을 한국어로 설명합니다. 로그는 회사 밖으로 나가지 않습니다.

![License](https://img.shields.io/badge/license-Apache%202.0-blue) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![Sigma rules](https://img.shields.io/badge/Sigma%20rules-1%2C925-blue)

[화면과 상세 안내 (selap.co.kr)](https://selap.co.kr/support/sels/) · [문의](https://selap.co.kr/support/inquiry/)

> v0.1.0 초기 공개판(베타)입니다. 쓰기 전에 아래 [사용 전 주의사항](#사용-전-주의사항)과 [이용 조건(TERMS.md)](TERMS.md)을 읽어 주세요. 내려받거나 설치·사용하면 이용 조건에 동의한 것으로 봅니다.

![상황판](docs/img/sels-wall.webp)

| 관제 화면 | 경보 대시보드 |
|---|---|
| ![관제 화면](docs/img/sels-soc.webp) | ![경보 대시보드](docs/img/sels-dashboard.webp) |

## 무엇이 다른가

- **로그가 회사 밖으로 나가지 않습니다.** 설명은 이 PC 에서 도는 로컬 LLM(Ollama + Qwen)이 만듭니다. 클라우드 AI 로 보내지 않습니다.
- **AI 는 설명만 하고, 차단은 규칙으로만 합니다.** 로그는 공격자가 조작할 수 있는 데이터라서, 차단 결정을 AI 에 맡기지 않습니다.
- **직접 작성한 Sigma 규칙 1,925개.** 한글(HWP) 악성 문서, 공동인증서 탈취, 그누보드·영카트 웹셸 같은 한국 환경 규칙을 포함합니다.
- **AI 가 없어도 동작합니다.** 모델이 없거나 꺼져 있어도 탐지와 차단은 그대로 돌고, 경보마다 규칙별 대응 안내가 나옵니다.

## 빠른 시작 (Windows 기준)

```powershell
# 1) 로컬 LLM: Ollama 설치 후 Qwen 모델 받기
winget install Ollama.Ollama
ollama pull qwen2.5:7b        # 약 4.7GB. 저사양 PC는 qwen3:4b

# 2) 프로그램
pip install -r requirements.txt
python run.py
```

`https://127.0.0.1:8787` 에 접속합니다. 계정은 `admin`, 비밀번호는 첫 실행 때 만들어져 `data/admin_password.txt` 에 저장됩니다.

- 브라우저가 '안전하지 않음' 경고를 띄우면, 실행 창에 나온 **인증서 지문(SHA-256)** 과 브라우저의 인증서 정보가 같은지 확인하고 진행하세요. 이 PC 가 직접 만든 인증서라서 나오는 경고입니다.
- 첫 로그인 때 비밀번호를 바꿔야 하고, 바꾸면 비밀번호 파일은 지워집니다. 이어서 **알림 메일 설정 화면**이 나옵니다. 메일 주소와 앱 비밀번호를 넣고 '시험 메일 보내고 저장'을 누르면 끝입니다.
- 설정은 `config.yaml` 에서 고칩니다(없으면 첫 실행 때 `config.example.yaml` 을 복사해 만듭니다).
- Ollama 가 없어도 탐지 · 차단 · 기본 대응 안내는 동작합니다.
- 실제 운영은 아래 **설치 스크립트**를 쓰면 서비스 등록·감사 정책·브라우저 열기까지 자동으로 합니다.

공격 로그를 만들어 화면을 바로 확인해 볼 수 있습니다(실제 공격은 하지 않습니다).

```powershell
python tools/simulate.py          # samples/ 에 공격 로그를 써 넣음 (실제 공격은 하지 않음)
python tools/simulate.py --loop   # 계속 생성
```

실제 운영에 적용하는 방법은 [운영 적용](docs/operations.md)을 보세요.

## 구조

```
 [웹서버 로그] [리눅스 auth.log] [방화벽 로그] [Suricata eve.json] [Windows 이벤트] [syslog 수신]
        │              │               │                │                  │              │
        └──────────────┴───────── 수집기 (tail / UDP / PowerShell) ─────────┴──────────────┘
                                         │
                              파서 → 정규화 이벤트
                                         │
                     탐지 엔진 (시그니처 + 임계치 + 상관분석)  ← IDS
                         │                          │
                    경보 저장(SQLite)          IPS 대응 (netsh / iptables)
                         │                     · 룰 판단으로만 차단
                  Qwen (Ollama) 분석 큐         · 화이트리스트 보호 · 자동 만료
                         │
                웹 대시보드 (경보 / AI 분석 / 차단 / 일일 보고서)
```

## 탐지 항목

| 분야 | 탐지 내용 |
|---|---|
| 웹 (Apache/Nginx/IIS) | SQL 인젝션, XSS, 경로 조작, OS 명령 삽입, Log4Shell, 웹셸, 민감 파일 탐색, 스캐너(sqlmap/nikto 등), 디렉터리 스캐닝 |
| 리눅스 | SSH 무차별 대입, **실패 다발 후 로그인 성공(계정 탈취)**, sudo 실패·허용되지 않은 sudo 시도, 계정 생성/관리자 그룹 추가, `curl \| sh`, 리버스 셸, 채굴기, SUID, 로그 삭제 |
| Windows | RDP/SMB 무차별 대입과 이후 성공, 보안 로그 삭제, 계정 생성, 관리자 그룹 추가, 서비스/예약작업 생성, 랜섬웨어 전조(섀도 복사본 삭제), mimikatz, 인코딩 PowerShell, Defender 무력화 |
| 네트워크 | 포트 스캔(방화벽 로그), Suricata IDS 경보 전체 연동 |
| Sigma 규칙 | **자체 작성 1,925개**: Windows 920 (정상 도구 악용 359 · PowerShell 190 · 이벤트 ID 135 · Sysmon 236) · 리눅스 407 (auditd·sudo 249 · 서비스 로그 158) · 웹 339 · 네트워크·**한국 특화** 177 · 기본 82. 공개 Sigma 규칙도 `tools/import_sigma.py` 로 추가 가능 |
| AI 조작 시도 | 로그 속에 숨긴 "이전 지시 무시" 같은 프롬프트 인젝션 탐지, AI가 등급을 낮추지 못하게 보호 |
| 이상행위 | 평소와 다른 시간대 로그인, 처음 보는 출발지, 관리자 계정의 새 외부 IP, 로그량 급증 (7일 학습) |
| 파일 무결성 | 계정/권한 파일, 시작프로그램, 예약작업, hosts, 웹 루트 변경 감시. 웹 루트에 새 스크립트가 생기면 웹셸 의심 |
| 위협 정보 | 악성 IP 목록(Spamhaus DROP 등)과 대조, AbuseIPDB 평판 조회 (선택, 기본 꺼짐) |

규칙을 만든 방법, 시험 기준, 알려진 한계는 [자체 Sigma 규칙](docs/rules.md)에 있습니다.

## 주요 기능

- **AI 분석과 기본 대응 안내**: 경보마다 요약, 성공 가능성, 권장 조치를 씁니다. AI 가 없으면 규칙 기반 안내로 대신합니다.
- **사건 묶기**: 같은 IP·계정의 경보를 하나의 사건으로 묶고 공격 단계를 보여 줍니다.
- **IPS 4가지 모드**: 꺼짐 / 수동 / 승인 후 차단 / 자동. Windows 방화벽, nftables, iptables, ufw, firewalld 를 자동 감지합니다.
- **여러 서버 관제**: 각 서버에 에이전트(파이썬 표준 라이브러리만 사용)를 설치해 로그를 HTTPS 로 모읍니다.
- **관제 화면과 상황판**: 공격 출발지 기준으로 행동, 접속 페이지, 노출 판단, 차단을 한 화면에서 봅니다.
- **클라우드 감시**: Microsoft 365 / Google Workspace 메일 계정, AWS / Azure / GCP 감사 로그, 쿠버네티스 감사 로그.
- **보안 설정 점검과 패치 점검**: 하루 한 번 점검해 점수와 조치 방법을 보여 줍니다.
- **알림과 보고서**: 이메일, 텔레그램, 슬랙, 디스코드, 웹훅. 일일 보고서와 기간별 보고서(PDF, CSV).
- **원본 로그 저장·검색, 자동 백업과 복원, 관제 기록 위변조 방지.**

전체 목록은 [주요 기능 전체](docs/features.md)에 있습니다.

## 문서

| 문서 | 내용 |
|---|---|
| [운영 적용](docs/operations.md) | 로그 연결, 실제 차단 켜기, 서비스 등록, 백업과 복원, auditd, Docker, 격리, 풀 모드 |
| [관제 화면과 상황판](docs/soc.md) | 출발지 목록, 노출 판단 기준, 차단 지시, 브리핑, 나라 정보 |
| [익히는 기간과 AI 모델 단계](docs/learning-and-models.md) | 설치 후 14일, 모델 단계와 권장 사양 |
| [클라우드 연결](docs/cloud.md) | Microsoft 365, Google Workspace, AWS, Azure, GCP |
| [쿠버네티스 감사 로그](docs/kubernetes.md) | 감사 정책과 연결 방법 |
| [이메일 알림](docs/email.md) | 실시간 경보 메일, 일일 보고서, 발송 상한 |
| [자체 Sigma 규칙](docs/rules.md) | 규칙 작성과 검증, 알려진 한계 |
| [보안 설계 원칙](docs/security-design.md) | LLM 과 차단의 분리, 대시보드 보호 |
| [모델 바꾸기 · 학습 준비](docs/training.md) | 모델 평가, 학습 자료 내보내기 |
| [테스트와 배포](docs/development.md) | 테스트 실행, 배포본 만들기 |
| [에이전트](agent/README.md) | 다른 서버에 설치하는 수집 에이전트 |

## 사용 전 주의사항

**v0.1.0 초기 공개판(베타)입니다. 쓰기 전에 꼭 읽어 주세요.** 내려받거나 설치·사용하면 [이용 조건(TERMS.md)](TERMS.md)에 동의한 것으로 봅니다.
- **보증 없음**: Apache License 2.0 에 따라 "있는 그대로" 제공합니다. 관련 법령이 허용하는 최대 범위에서, 이 도구를 써서 생긴 손해(놓친 공격, 잘못된 차단·격리로 인한 장애 등)에 대해 배포자(SELap)는 책임지지 않습니다.
- **법적 의무를 대신하지 않습니다**: ISMS-P 인증, 개인정보 보호법·정보통신망법의 보호조치, 전자금융 감독 규정 같은 의무나 전문 보안관제 서비스를 대체하지 않습니다. 보조 도구로 쓰세요.
- **실제 장비에서 확인한 범위**: Windows 10 에서 설치·탐지·화면·백업 복원까지 확인했습니다. **리눅스 방화벽 차단(nftables·iptables·ufw·firewalld), 에이전트의 서버 격리, Windows 격리 규칙은 모의 실행으로만 시험했고 실제 장비에서 확인하지 못했습니다.** 그래서 차단은 시험 모드(`dryrun`), 에이전트의 차단·격리·프로세스 종료는 꺼짐이 기본값입니다. 켜기 전에 시험 장비에서 먼저 확인하세요.
- 탐지율·오탐율 수치는 만든 쪽이 꾸린 시험 자료 기준이며, 실제 환경에서는 다를 수 있습니다. AI 설명은 참고용이고 틀릴 수 있습니다.
- 문제를 발견하면 알려 주세요. 초기판이라 설정 형식이 바뀔 수 있습니다.

## 함께 보기

- 지금 서버에 침해 흔적이 있는지 먼저 확인하려면: [SELQ 침해 흔적 자가 점검](https://github.com/selap-official/selq-selfcheck) (읽기 전용 스크립트, 무료)
- 화면 예시와 상세 안내: https://selap.co.kr/support/sels/
- 취약점 진단이나 침해사고 원인분석이 필요하면: https://selap.co.kr/support/inquiry/

## 라이선스

Copyright 2026 SELap · **Apache License 2.0** — 무료로 쓰고, 고치고, 다른 회사에 설치해 주거나 다시 배포할 수 있습니다. 보증 없음·책임 제한과 사용자 책임은 [TERMS.md](TERMS.md) 에 있습니다.
다시 배포할 때는 `LICENSE`·`NOTICE` 파일을 함께 넣고, 고친 파일에는 고쳤다는 표시를 남겨 주세요.
자체 탐지 규칙(`rules/`)도 같은 라이선스입니다. 함께 쓰는 외부 구성 요소는 [THIRD_PARTY.md](THIRD_PARTY.md) 를 보세요.
