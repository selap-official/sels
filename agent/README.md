# SelS 에이전트

SelS 서버 한 대로 여러 리눅스/윈도우 서버를 관제하기 위한 경량 에이전트입니다.

- **파일 하나**(`sels_agent.py`), **Python 3.8 이상 표준 라이브러리만** 사용 (pip 설치 불필요)
- 수집: 로그 파일(web/auth/firewall/suricata/auditd), journald, Windows 이벤트 로그, Docker 컨테이너 이벤트
  — `sources` 를 비우거나 `"auto"` 로 두면 **이 서버에 있는 로그를 스스로 찾아** 연결
- 전송: HTTPS + gzip 묶음 전송, 서버가 꺼져 있으면 디스크에 보관(기본 50MB)했다가 순서대로 재전송
  (에이전트가 서버로 나갈 수 없는 망이면 **풀 모드**: 서버가 에이전트에 접속해 가져감)
- 대응: 서버가 **서명해서 보낸 명령만** 실행 — IP 차단/해제, **서버 격리/해제**, **프로세스 강제 종료**
  (그 밖의 임의 명령 실행 기능은 전혀 없음)

## 1. 서버에서 등록 토큰 발급

관리 화면(에이전트 메뉴) 또는 API `POST /api/agents/tokens` 로 **1회용 등록 토큰**을 발급합니다.
토큰은 발급 직후 한 번만 보이며 기본 24시간 뒤 만료됩니다.

SelS 서버는 **HTTPS** 로 열려 있어야 합니다 (uvicorn `ssl_keyfile/ssl_certfile` 또는 nginx 등 리버스 프록시).
자체 서명 인증서라면 그 인증서(CA) 파일을 에이전트 서버로 복사해 `ca_file` 에 지정하세요.

## 2. 설치 (리눅스)

```bash
sudo mkdir -p /opt/sels-agent /etc/sels-agent
sudo cp sels_agent.py /opt/sels-agent/
sudo cp agent.example.json /etc/sels-agent/agent.json
sudo chmod 600 /etc/sels-agent/agent.json
sudo vi /etc/sels-agent/agent.json        # server_url, enroll_token, sources 수정
sudo python3 /opt/sels-agent/sels_agent.py --config /etc/sels-agent/agent.json --enroll
sudo python3 /opt/sels-agent/sels_agent.py --config /etc/sels-agent/agent.json   # 시험 실행
python3 /opt/sels-agent/sels_agent.py --config /etc/sels-agent/agent.json --install-service
```

`--install-service` 는 systemd 유닛과 등록 명령을 **출력만** 합니다. 내용을 확인한 뒤 직접 실행하세요.
출력 맨 앞에는 auditd 설정 명령(`--setup-auditd`)이 들어 있습니다. 원하지 않으면 `--install-service --no-auditd`.

### auditd 자동 설정 (프로세스 실행·계정 변경 기록)

```bash
sudo python3 /opt/sels-agent/sels_agent.py --setup-auditd
```

1. auditd 가 없으면 설치 (apt-get / dnf / yum / zypper)
2. `sels.rules`(에이전트 옆 또는 `tools/auditd/`, `--rules 경로`로 지정 가능)를
   `/etc/audit/rules.d/sels.rules` 로 복사 — 이 서버에 없는 경로·계정을 가리키는 줄은 자동으로 뺌
3. `systemctl enable --now auditd` → `augenrules --load`

규칙은 다른 규칙을 지우지 않으며(-D 없음), 키는 모두 `sels_` 로 시작합니다 (`ausearch -k sels_exec`).
남기는 것: 로그인 사용자의 모든 명령, 로그인 없이 root 로 실행된 명령, 웹 서버 계정의 명령(웹셸 의심),
계정·sudo·SSH·크론·systemd·ld.so.preload 변경, 커널 모듈, 시간·호스트명 변경, ptrace, 마운트, 감사 설정 변조.
`/var/log/audit/audit.log` 가 생기면 자동 찾기(`sources: "auto"`)가 바로 수집합니다.
SelS 서버의 `tools/install_linux.sh` 도 같은 설정을 자동으로 합니다 (`--no-auditd` 로 생략).
`/var/log/auth.log` 읽기와 방화벽 변경에는 root 권한이 필요합니다.

## 3. 설치 (Windows)

관리자 PowerShell 에서:

```powershell
mkdir C:\SelS-Agent
copy sels_agent.py, agent.example.json C:\SelS-Agent\
cd C:\SelS-Agent; ren agent.example.json agent.json; notepad agent.json
python sels_agent.py --config C:\SelS-Agent\agent.json --enroll
python sels_agent.py --config C:\SelS-Agent\agent.json --install-service
```

출력된 `Register-ScheduledTask` 명령으로 부팅 시 SYSTEM 계정으로 실행되게 등록합니다.
Security 이벤트 로그 수집과 방화벽(netsh) 변경에는 관리자 권한이 필요합니다.

**폴더 권한(중요)**: 에이전트는 SYSTEM 권한으로 실행됩니다. 일반 사용자가 프로그램 파일이나 설정을 고칠 수 있으면
그 사용자가 SYSTEM 권한을 얻게 되므로, 설치 폴더 전체를 관리자/SYSTEM 만 쓸 수 있게 제한하세요.
(Windows 에서는 chmod 600 이 적용되지 않습니다. 비밀키가 든 상태 폴더도 여기에 포함됩니다.)

```powershell
icacls C:\SelS-Agent /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
```

Python 도 일반 사용자가 고칠 수 없는 위치(모든 사용자용 설치, 예: `C:\Program Files\Python312`)의 것을 쓰세요.
사용자 프로필(`AppData`) 아래에 설치된 Python 은 SYSTEM 작업에 쓰지 않는 것이 안전합니다.

## 4. 설정 (agent.json)

| 키 | 설명 | 기본값 |
|---|---|---|
| `server_url` | SelS 서버 주소 (https 필수) | - |
| `enroll_token` | 최초 등록용 1회용 토큰. 등록 후 지워도 됨 | - |
| `ca_file` | 서버 인증서 검증용 CA 파일 (자체 서명 인증서일 때) | 시스템 기본 |
| `insecure_skip_verify` | 인증서 검증 끄기. **실습용 전용**, 큰 경고가 출력됨 | false |
| `allow_insecure_http` | http 허용. **시험용 전용** | false |
| `state_dir` | 비밀키·수집 위치·스풀 저장 폴더 | `agent_state` (설정 파일 옆) |
| `send_interval` / `max_batch` | 전송 주기(초) / 묶음 최대 건수 | 5 / 2000 |
| `max_batch_mb` | 묶음 최대 크기(MB). 서버의 요청 크기 제한보다 작아야 함 | 4 |
| `spool_max_mb` | 서버 불통 시 디스크 보관 상한. 넘으면 오래된 것부터 삭제 | 50 |
| `heartbeat_interval` / `command_interval` | 상태 보고 / 명령 확인 주기(초) | 60 / 15 |
| `log_file` | 로그 파일 경로 (비우면 화면 출력만) | - |
| `sources` | 수집 대상 목록 (아래) 또는 `"auto"` | 생략 시 `"auto"` |
| `ips.enabled` | 서버의 차단 명령 적용 여부 | false |
| `ips.backend` | `dryrun`(시험) / `auto` / `nft` / `iptables` / `windows` | dryrun |
| `ips.whitelist` | 이 서버에서 절대 차단하지 않을 IP/대역 | - |
| `response.isolate` | 서버 격리(isolate_host) 명령 허용 | false |
| `response.kill` | 프로세스 종료(kill_process) 명령 허용 | false |
| `response.isolate_allow` | 격리 중에도 통신을 허용할 IP/대역 (예: 관리용 점프 서버) | - |
| `response.isolate_allow_dns` | 격리 중에도 DNS 서버와 통신 허용 (서버 이름 확인용) | true |
| `response.dryrun` | 격리·종료를 시뮬레이션만 | `ips.backend` 가 dryrun 이면 true |
| `mode` | `push`(에이전트 → 서버) / `pull`(서버 → 에이전트) | push |
| `listen.host` / `listen.port` | 풀 모드 HTTPS 수신 주소 | 0.0.0.0 / 8788 |
| `listen.cert_file` / `listen.key_file` | 풀 모드 인증서·개인키 (PEM) | - |
| `listen.allow_from` | 풀 요청을 받을 서버 IP/대역 | `server_url` 의 주소 |

수집 대상(`sources`):

- `{"type": "file", "path": "/var/log/auth.log", "kind": "auth"}` — kind: `web`, `auth`, `firewall`, `suricata`
  (재시작해도 읽던 위치부터 이어서 읽음, 로그 회전 처리)
- `{"type": "journald", "identifiers": ["sshd", "sudo", "kernel"]}` — `journalctl -f -o json`, 커서 저장
- `{"type": "winevent", "channels": {"Security": [4625, 4624]}, "interval": 10}` — RecordId 책갈피 저장
  (`channels` 를 빼면 Security·Sysmon·Defender·PowerShell 등 기본 채널 전체. EventID 는 20개씩 나눠 조회)
- `{"type": "docker"}` — `docker events` + `docker inspect`: 특권 컨테이너, docker.sock·`/`·`/etc` 마운트,
  위험 권한(SYS_ADMIN 등), 호스트 PID 공유, `docker exec` 로 root 셸 접속, 채굴 프로그램 이미지/명령을 서버가 탐지
- `{"type": "auto"}` — 목록 안에 넣으면 직접 적은 항목에 자동으로 찾은 항목을 더함

자동 찾기(`"sources": "auto"` 또는 생략):
리눅스 — `/var/log/auth.log` 또는 `/var/log/secure`(없으면 journald), nginx/apache 접속 로그, ufw, Suricata,
auditd, Docker(docker 명령과 소켓이 있을 때). Windows — 이벤트 로그 기본 채널, 방화벽 로그, XAMPP/Apache/nginx 접속 로그.

## 4-1. 서버 격리 · 프로세스 종료

관리 화면 또는 API (관리자 로그인 + CSRF, 모든 요청은 감사 로그에 기록):

| API | 본문 | 동작 |
|---|---|---|
| `POST /api/agents/{id}/isolate` | `{"minutes": 240, "reason": "..."}` | 격리 (1분~7일, 기본 240분 뒤 자동 해제) |
| `POST /api/agents/{id}/unisolate` | `{"reason": "..."}` | 격리 해제 |
| `POST /api/agents/{id}/kill` | `{"pid": 4321}` 또는 `{"image": "/tmp/xmrig"}` (둘 다 주면 일치할 때만) | 강제 종료 |

**격리**: SOC 서버 주소·루프백·`response.isolate_allow`·DNS 서버(·DHCP)만 남기고 들어오고 나가는 통신을 모두 막습니다.
SOC 서버 주소를 확인할 수 없으면 **격리하지 않습니다** (해제 명령을 못 받게 되므로).
- Windows: `SelS_Isolate_In/Out` 차단 규칙 — 허용 주소를 뺀 나머지 전체 주소 구간을 차단(차단 규칙이 허용 규칙보다 우선)
  (꼭 필요한 규칙을 먼저 걸고 결과를 알린 뒤, 프로토콜 번호별·ICMPv6 종류별 규칙 100여 개는 이어서 넣습니다)
- Linux nft: `inet sels_isolate` 테이블 (해제 = 테이블 삭제), iptables: `SELS_ISO_IN/OUT/FWD` 체인
- 정해진 시간이 지나면 에이전트가 스스로 해제. 재부팅으로 규칙이 사라져도 기간이 남았으면 다시 겁니다.
- 격리 중에는 1분마다 규칙이 그대로 있는지 확인하고, 밖에서 지워졌으면(`nft flush ruleset` 등) 다시 겁니다.
- 서버 `config.yaml` 의 `agents.isolation_allow` 에 적은 대역(IPv4 /16, IPv6 /48 보다 좁은 것)도 함께 허용됩니다.

**프로세스 종료**: PID 또는 실행 파일 전체 경로. PID 0/1/2/4, 에이전트 자신, 시스템 핵심 프로세스
(lsass, csrss, winlogon, services, svchost, systemd, sshd, auditd, dockerd 등)와 커널 스레드는 거부합니다.
경로로 지정해 여러 개가 걸리면 **하나라도 보호 대상이면 아무것도 종료하지 않습니다**.
Windows `taskkill /PID n /F`, 리눅스 `kill -KILL n` (셸 없이 실행).

## 4-2. 풀(pull) 모드 — 에이전트가 서버로 나갈 수 없는 망

DMZ 처럼 에이전트 → SOC 서버 방향이 막혀 있으면, 서버가 에이전트의 HTTPS 포트(기본 8788)로 접속해 로그를 가져갑니다.

1. 인증서 만들기 (SelS 서버 폴더에서): `python tools/make_agent_cert.py --out agent_tls --name <에이전트IP>`
   → `cert.pem`, `key.pem` 과 **SHA-256 지문** 출력. 두 파일을 에이전트 서버로 옮김
2. 관리 화면 '풀 모드 에이전트 등록' (`POST /api/agents/pull-register {"hostname","url":"https://<에이전트IP>:8788","fingerprint"}`)
   → `agent_id`, `secret` (한 번만 표시)
3. agent.json:
   ```json
   {"server_url": "https://<SOC서버>:8787", "mode": "pull", "agent_id": "ag-...", "secret": "...",
    "listen": {"port": 8788, "cert_file": "agent_tls/cert.pem", "key_file": "agent_tls/key.pem",
               "allow_from": ["<SOC서버IP>"]}}
   ```
4. 에이전트 방화벽에서 8788 포트를 SOC 서버 IP 에만 열기

보안: 서버는 인증서 **지문이 정확히 같을 때만** 접속하고(가짜 에이전트 차단), 요청은 비밀키로 서명(방향 표시 "SRV"),
응답은 에이전트가 서명("AGT", 요청마다 바뀌는 nonce 에 묶임)합니다. 에이전트는 `allow_from` 밖의 주소, 시각이 어긋나거나
재사용된 nonce 의 요청을 거부합니다. 서버가 받았다고 확인(ack)한 뒤에만 수집 위치를 저장하므로 끊겨도 유실되지 않습니다.
이미 등록된 에이전트를 풀 모드로 바꾸려면 `POST /api/agents/{id}/pull {"url","fingerprint"}` (빈 url 이면 푸시로 되돌림).

## 5. 보안 설계

- 등록 후 받은 비밀키는 `state_dir/state.json` 에 저장 (리눅스: 파일 600, 폴더 700)
- 모든 요청에 HMAC-SHA256 서명 + 시각(±300초) + 1회용 nonce → 위조·재전송 차단
  (서버와 시계가 많이 다르면 자동 보정하지만 NTP 동기화를 권장)
- 서버 명령도 같은 비밀키로 서명되고 만료 시각이 있으며, 처리한 명령 id 와 가장 높은 번호를 기록해
  같은 명령이나 지나간 번호의 명령을 다시 실행하지 않음
- 명령은 `block_ip` / `unblock_ip` / `isolate_host` / `unisolate_host` / `kill_process` 다섯 가지뿐.
  격리·종료는 설정 파일에서 켠 경우(`response.isolate` / `response.kill`)에만 실행.
  차단은 IP 형식 검증, 루프백·링크로컬·미지정·멀티캐스트,
  이 서버 자신의 주소, SelS 서버 주소, `ips.whitelist` 는 차단 거부
  (서버 주소를 DNS 로 확인하지 못한 상태에서는 차단 명령을 실행하지 않음)
- 재부팅 뒤 시작할 때 기록해 둔 차단 목록을 방화벽에 다시 적용 (nftables/iptables 규칙은 재부팅하면 사라지므로)
- 해제가 실패하면 목록에 남겨 두고 5분마다 다시 시도
- 방화벽 명령은 셸 없이 인자 목록으로만 실행
  - Windows: `netsh advfirewall firewall add rule name=SelS_Block_<IP> dir=in action=block`
  - Linux: nft 가 있으면 `inet sels_agent` 테이블의 집합(block4/block6), 없으면 iptables/ip6tables
- 차단 기간(minutes)이 지나면 에이전트가 스스로 해제 (서버와 연결이 끊겨도 해제됨)

## 6. 문제 해결

- `서버가 인증을 거부했습니다(401)` : 서버에서 에이전트가 삭제되었거나 비밀키가 바뀜 → 새 토큰으로 다시 등록.
  `state.json` 을 통째로 지우면 **차단 목록도 함께 사라져 방화벽에 걸린 차단 규칙이 풀리지 않고 남습니다.**
  파일을 지우지 말고 그 안의 `agent_id` 와 `secret` 두 줄만 지운 뒤 `enroll_token` 을 새로 넣어 다시 실행하세요.
- `403 비활성화된 에이전트` : 관리 화면에서 다시 활성화
- 전송 실패가 계속되면 `state_dir/spool` 에 배치가 쌓입니다. 연결이 돌아오면 오래된 순서로 자동 재전송됩니다.
- 차단이 실패하면 관리자(root) 권한으로 실행 중인지 확인하세요. 먼저 `backend: dryrun` 으로 시험해 보세요.
- 격리가 `SOC 서버 주소를 확인할 수 없어` 로 거부되면 `server_url` 의 이름이 이 서버에서 풀리는지 확인하세요.
- 격리 중 원격 접속이 필요하면 `response.isolate_allow` 에 관리 PC 주소를 넣거나 관리 화면에서 해제하세요.
  비상시 서버 콘솔에서 직접 해제: **먼저 에이전트를 멈춘 뒤**(실행 중이면 1분 안에 규칙을 다시 겁니다)
  Windows `netsh advfirewall firewall delete rule name=SelS_Isolate_In`(Out 도),
  Linux `nft delete table inet sels_isolate`. 에이전트를 다시 켜면 남은 격리 기간만큼 다시 격리되므로,
  완전히 풀려면 관리 화면에서 해제 명령을 보내세요.
- 풀 모드에서 서버 로그에 `인증서 지문 불일치` 가 나오면 에이전트 인증서가 바뀐 것입니다. 새 지문을 다시 등록하세요.
- `--setup-auditd` 실패: `journalctl -u auditd`, `auditctl -l | grep sels` 로 적용 여부 확인
