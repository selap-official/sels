#!/usr/bin/env bash
# SelS Linux 설치 스크립트 (Ubuntu/Debian/RHEL/Rocky 계열, root 로 실행)
#   설치:  sudo bash tools/install_linux.sh
#   제거:  sudo bash tools/install_linux.sh --uninstall   (데이터는 /opt/sels/data 에 남김)
#   auditd(프로세스 실행·계정 변경 기록) 자동 설정을 빼려면: --no-auditd
set -euo pipefail

#   AI 설명용 모델: --with-llm 은 묻지 않고 설치, --no-llm 은 건너뜀 (기본: 물어봄. 설치하지 않아도 관제는 동작)
NO_AUDITD=0
LLM=ask
for a in "$@"; do
  [[ "$a" == "--no-auditd" ]] && NO_AUDITD=1
  [[ "$a" == "--with-llm" ]] && LLM=yes
  [[ "$a" == "--no-llm" ]] && LLM=no
done

PREFIX=/opt/sels
UNIT=/etc/systemd/system/sels.service
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ $EUID -ne 0 ]]; then echo "root 권한으로 실행하세요: sudo bash $0" >&2; exit 1; fi

if [[ "${1:-}" == "--uninstall" ]]; then
  systemctl disable --now sels 2>/dev/null || true
  rm -f "$UNIT"; systemctl daemon-reload
  echo "서비스를 제거했습니다. 데이터는 $PREFIX/data 에 남아 있습니다."
  exit 0
fi

command -v python3 >/dev/null || { echo "python3 가 필요합니다 (apt install python3 python3-venv / dnf install python3)" >&2; exit 1; }
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' \
  || { echo "Python 3.10 이상이 필요합니다" >&2; exit 1; }
python3 -c 'import venv' 2>/dev/null || { echo "python3-venv 패키지가 필요합니다" >&2; exit 1; }

echo "[1/6] 파일 복사 -> $PREFIX"
mkdir -p "$PREFIX"
# 데이터·설정은 보존하고 프로그램 파일만 갱신
tar -C "$SRC" --exclude=./data --exclude=./config.yaml --exclude=./.git --exclude='__pycache__' -cf - . \
  | tar -C "$PREFIX" --no-same-owner --no-same-permissions -xf -
# 프로그램 파일은 root 만 고칠 수 있어야 한다. 내려받은 사용자 소유로 남으면 그 계정이 root 로 도는 코드를 바꿀 수 있다.
chown -R root:root "$PREFIX"
chmod -R go-w "$PREFIX"
mkdir -p "$PREFIX/data"; chmod 700 "$PREFIX/data"

echo "[2/6] 가상환경과 의존성"
python3 -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install --disable-pip-version-check -q -r "$PREFIX/requirements.txt"

echo "[3/6] 설정 파일"
if [[ ! -f "$PREFIX/config.yaml" ]]; then
  cp "$PREFIX/config.example.yaml" "$PREFIX/config.yaml"
  echo "  $PREFIX/config.yaml 생성. 인증·웹·방화벽·Suricata·auditd 로그는 첫 실행 때 자동으로 찾아 연결합니다."
fi
chmod 600 "$PREFIX/config.yaml"

echo "[4/6] auditd 감사 규칙 (프로세스 실행·계정·자동실행 변경 기록)"
if [[ $NO_AUDITD -eq 1 ]]; then
  echo "  --no-auditd: 건너뜀"
else
  # 설치(apt/dnf/yum) -> /etc/audit/rules.d/sels.rules 복사(없는 경로는 뺌) -> augenrules --load
  python3 "$PREFIX/agent/sels_agent.py" --setup-auditd --rules "$PREFIX/tools/auditd/sels.rules"     || echo "  auditd 설정 실패 - 계속 진행합니다 (나중에: sudo python3 $PREFIX/agent/sels_agent.py --setup-auditd)"
fi

echo "[5/6] systemd 서비스 등록"
cat > "$UNIT" <<EOF
[Unit]
Description=SelS 보안관제
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$PREFIX
ExecStart=$PREFIX/venv/bin/python $PREFIX/run.py --config $PREFIX/config.yaml
Restart=always
RestartSec=10
Environment=PYTHONUNBUFFERED=1
EnvironmentFile=-/etc/sels.env
# 로그 읽기·방화벽 제어에 필요한 권한만 남기고 나머지는 제한
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=read-only
ReadWritePaths=$PREFIX/data
# ufw 는 규칙을 /etc/ufw 에 저장한다 (ProtectSystem=full 이면 /etc 가 읽기 전용이라 차단이 실패). 없으면 무시.
ReadWritePaths=-/etc/ufw
PrivateTmp=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable sels >/dev/null

# ---- AI 설명용 모델 (선택)
if [[ "$LLM" != "no" ]]; then
  INFO="$("$PREFIX/venv/bin/python" "$PREFIX/run.py" --config "$PREFIX/config.yaml" --llm-info 2>/dev/null || true)"
  echo "$INFO" | grep -v '^MODEL=' || true
  MODEL="$(echo "$INFO" | sed -n 's/^MODEL=//p' | tail -n 1)"
  if [[ -z "$MODEL" ]]; then
    echo "AI 모델 설치를 건너뜁니다 (사양 부족 또는 확인 실패)."
  else
    if [[ "$LLM" == "ask" ]]; then
      if [[ -t 0 ]]; then
        read -r -p "AI 설명용 모델 $MODEL 을 설치할까요? 인터넷에서 수 GB 를 내려받습니다 [y/N] " ans
        [[ "$ans" =~ ^[yY] ]] && LLM=yes
      else
        echo "  (입력을 받을 수 없어 건너뜁니다. 설치하려면 --with-llm)"
      fi
    fi
    if [[ "$LLM" == "yes" ]]; then
      if ! command -v ollama >/dev/null 2>&1; then
        echo "Ollama 를 설치합니다 (공식 설치 스크립트 https://ollama.com/install.sh)..."
        TMP_OLLAMA="$(mktemp)"
        if curl -fsSL https://ollama.com/install.sh -o "$TMP_OLLAMA"; then sh "$TMP_OLLAMA" || true; fi
        rm -f "$TMP_OLLAMA"
      fi
      if command -v ollama >/dev/null 2>&1; then
        echo "모델 $MODEL 을 내려받습니다 (회선에 따라 몇 분~수십 분)..."
        ollama pull "$MODEL" && echo "AI 모델 준비 완료: $MODEL" || echo "  모델을 내려받지 못했습니다. 나중에: ollama pull $MODEL"
      else
        echo "  Ollama 를 설치하지 못했습니다. 관제는 AI 설명 없이 먼저 동작합니다. 나중에: ollama pull $MODEL"
      fi
    else
      echo "  건너뜀. 나중에 설치하려면: ollama pull $MODEL"
    fi
  fi
fi

echo "[6/6] 시작"
systemctl restart sels
for i in $(seq 1 30); do (echo > /dev/tcp/127.0.0.1/8787) 2>/dev/null && break; sleep 1; done
if systemctl is-active --quiet sels; then
  echo
  echo "SelS 가 실행 중입니다. 관리 화면: https://127.0.0.1:8787"
  echo "  - 자체 서명 인증서라 브라우저 경고가 나옵니다. 지문 확인: journalctl -u sels | grep 지문"
  echo "  - 다른 PC 에서 접속하려면 config.yaml 의 server.host 를 0.0.0.0 으로 (HTTPS 는 자동)"
  echo "  - 아이디 admin / 초기 비밀번호 확인: sudo cat $PREFIX/data/admin_password.txt"
  echo "  - 로그인하면 '알림 받을 메일 주소' 설정 화면이 바로 나옵니다"
  echo "  - 설치 후 14일은 '익히는 기간'입니다. 자동 차단은 승인 대기로 올라오고, 경보에 '오탐' 표시를 해 두면 기간이 끝날 때 정리를 제안합니다"
  echo "  - SMTP/텔레그램 등 비밀값은 /etc/sels.env 에 넣으세요 (예: SELS_SMTP_PASSWORD=...; chmod 600)"
else
  echo "시작 실패. 로그 확인: journalctl -u sels -n 50" >&2; exit 1
fi
