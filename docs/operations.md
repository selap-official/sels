# 운영 적용

[SelS README 로 돌아가기](../README.md)

## 적용 순서

1. 이 PC 의 로그는 첫 실행 때 자동으로 연결됩니다(`auto_sources: true`). 자동으로 못 찾는 경로만 `config.yaml` 의 `sources` 에 추가합니다. 예시가 주석으로 들어 있습니다.
2. **Windows 서버**: `winevent` 를 `enabled: true` 로 바꾸고 **관리자 권한**으로 실행합니다.
   프로세스 명령줄 감사를 켜야 4688 탐지가 동작합니다.
   ```powershell
   auditpol /set /subcategory:"Process Creation" /success:enable
   reg add HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
   ```
   Sysmon과 PowerShell 스크립트 블록 로깅(4104)을 함께 켜면 탐지력이 크게 올라갑니다.
3. **리눅스 서버/방화벽/공유기**: `syslog` 소스를 켜고 각 장비가 이 PC의 UDP 5514 로 로그를 보내게 합니다.
   예: rsyslog 설정에 `*.* @관제PC_IP:5514` 를 추가합니다.
4. **네트워크 IDS**: 패킷 단위 탐지는 검증된 오픈소스 [Suricata](https://suricata.io) 에 맡기고, `eve.json` 을 연동합니다.
   Suricata 를 IPS(inline) 모드로 두면 네트워크 차단도 됩니다.
5. **IPS 실제 차단**: 처음에는 `backend: dryrun` 으로 며칠 운영하면서 오탐을 확인합니다.
   그다음 `backend: auto`, `mode: auto` 로 바꾸고 **관리자 권한**으로 실행합니다.
   관리자 PC, 게이트웨이, 사내 서버는 반드시 `whitelist` 에 넣으세요.

   자동 차단은 사내(사설) 주소와 이 PC 자신의 주소 · 게이트웨이 · DNS 서버를 건드리지 않고, 시간당 횟수에 상한이 있습니다.
6. **서비스로 등록**: Windows 는 `tools/install_windows.ps1`(관리자 PowerShell, 부팅 시 자동 실행 + 감사 정책 설정),
   리눅스는 `sudo bash tools/install_linux.sh`(systemd 서비스) 를 사용합니다.
   설치 스크립트는 프로그램 폴더를 관리자만 고칠 수 있게 잠급니다(관리자 권한으로 도는 프로그램을 일반 사용자가 바꿔치기하지 못하게).
   Windows 에서 이 잠금을 원하지 않으면 `-NoLock` 을 붙입니다.
7. **첫 로그인**: 관리자 비밀번호는 `data/admin_password.txt` 에 있고, 첫 로그인 때 바꿔야 합니다. 이후 `/account` 에서 2단계 인증을 켜세요.
   비밀번호나 OTP 기기를 잃어버렸다면 이 PC 에서 `python run.py --reset-admin` 을 실행합니다
   (새 임시 비밀번호를 `data/admin_password.txt` 에 쓰고, 2단계 인증을 끄고, 로그인된 세션을 끊습니다).
8. **다른 PC 에서 접속 · 에이전트 연결**: `server.host` 를 `0.0.0.0` 으로 바꿉니다. HTTPS 는 자동입니다(자체 서명 인증서. 회사 인증서가 있으면 `server.cert_file` / `key_file`).
   에이전트는 '운영 관리 → 감시·백업 → 인증서 내려받기'로 받은 파일을 `agent.json` 의 `ca_file` 에 지정하면 인증서를 검증하며 연결합니다.
   nginx · Caddy 같은 리버스 프록시 뒤에 둘 때는 `server.trusted_proxies` 에 프록시 주소를 적어야 접속자 IP 가 올바로 기록됩니다.
   `https: off` 로 끄고 127.0.0.1 밖으로 열면 실행할 때 경고가 나옵니다.

## 백업과 복원

- 매일 `backup.time`(기본 03:00)에 `data/backups/sels-backup-날짜.zip` 을 만듭니다. '운영 관리 → 감시·백업'에서 바로 백업할 수도 있습니다.
- 랜섬웨어는 같은 PC 의 백업까지 암호화합니다. **`backup.copy_to` 에 USB 나 NAS 경로**를 넣어 다른 곳에도 사본을 두세요.
- 복원: 관제 서비스를 멈춘 뒤 `python run.py --restore data/backups/sels-backup-....zip`. 파일마다 해시를 확인한 뒤 되돌리고, 지금 파일은 `*.before-restore-날짜` 로 남깁니다.

## 랜섬웨어 미끼 파일 · 기록 위변조 검사

- 미끼 파일 기능은 사용자 폴더에 파일을 만들기 때문에 **기본으로 꺼져 있습니다**. `config.yaml` 에서 `canary.enabled: true` 로 켭니다.
  리눅스에 서비스로 설치했다면 `/home` 은 읽기 전용이라, `canary.dirs` 에 `/home` 밖의 공유 폴더를 적어야 합니다.
- 켜면 미끼 파일은 Windows 는 `C:\Users\Public\Documents`, 리눅스는 삼바 공유 폴더와 `/home/*/Documents` 에 놓습니다.
  회사 공유 폴더를 `canary.extra_dirs` 에 꼭 추가하세요. 랜섬웨어는 공유 폴더부터 암호화합니다.
  사고 처리 후에는 '운영 관리 → 감시 · 백업 → 미끼 다시 놓기'를 누릅니다.
- 매일 보고서 메일 끝의 **'관제 기록 확인값'(번호와 값)** 을 지우지 말고 두세요. 의심될 때 '기록 위변조 검사'에 그 번호와 값을 넣으면,
  공격자가 관제 서버 안에서 기록과 사슬을 통째로 다시 만들었어도 찾아냅니다.

## auditd 로 리눅스 프로세스 실행 기록하기

auth.log 에는 `sudo` 로 실행한 명령만 남습니다. 리눅스 탐지 규칙 대부분(리버스 셸, 채굴기, 로그 삭제 등)은
**모든 프로세스 실행**을 봐야 동작하므로 auditd 를 자동으로 켭니다.

- 관제 서버: `tools/install_linux.sh` 가 auditd 를 설치하고(apt/dnf/yum) SelS 규칙(`tools/auditd/sels.rules`:
  프로그램 실행, /etc/passwd·shadow·sudoers, SSH 키, cron, systemd, 커널 모듈 등)을 넣은 뒤 수집까지 연결합니다. 건너뛰려면 `--no-auditd`.
- 다른 리눅스 서버: 에이전트에서 `sudo python3 sels_agent.py --setup-auditd` (서비스 설치 때 자동으로 안내됩니다).

실행 기록은 양이 많으니 디스크 여유를 확인하고, `/etc/audit/auditd.conf` 의 `max_log_file` 을 적당히 정하세요.

## 컨테이너(Docker)

Docker 가 있는 서버는 `docker events` 를 자동으로 읽어(관제 서버는 `{type: docker}` 자동 추가, 에이전트는 자동 감지)
특권(privileged) 컨테이너, `docker.sock`·`/`·`/etc` 같은 호스트 폴더 연결, 위험한 권한(SYS_ADMIN 등), 컨테이너 안 root 셸 접속, 채굴 이미지를 탐지합니다.

## PC 격리 · 프로세스 종료 (에이전트)

랜섬웨어 등으로 PC·서버가 감염되면 '운영 관리 → 서버 에이전트'에서 **격리**를 누릅니다.
관제 서버와의 통신만 남기고 나머지 네트워크를 막으며, 정한 시간(기본 240분)이 지나면 자동으로 풀립니다(잠김 방지).
**프로세스 종료**는 PID 나 실행 파일 경로로 끕니다. 시스템 핵심 프로세스와 에이전트 자신은 거부합니다.
두 기능은 에이전트 설정(`agent.json` 의 `response`)에서 켠 서버에서만 동작하고, 모든 실행은 작업 기록에 남습니다. → `agent/README.md`

## 사무실 밖 클라우드 서버 관제 (풀 모드)

에이전트는 기본으로 관제 서버에 접속해 로그를 보냅니다(푸시). 관제 서버가 사무실 공유기 안에 있어 AWS 같은 외부 서버가 들어올 수 없으면
**풀 모드**를 씁니다. 관제 서버가 에이전트(HTTPS 8788 포트)에 접속해 로그를 가져가고 명령을 전달합니다.
에이전트 인증서 지문을 고정하고, 요청·응답 모두 서명·재전송 방지를 하므로 중간에서 엿보거나 바꿀 수 없습니다.
클라우드 보안그룹에서 8788 포트는 **사무실 공인 IP 에서만** 열어 두세요. 방법은 `agent/README.md` 의 '풀 모드'.
