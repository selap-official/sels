# SelS Sigma 규칙

이 폴더의 YAML 파일은 [Sigma](https://github.com/SigmaHQ/sigma-specification) 형식의 탐지 규칙이며,
`sels/sigma.py` 의 `SigmaEngine` 이 SelS 이벤트에 직접 적용합니다.

| 폴더 | 내용 | 대상 이벤트 |
|------|------|-------------|
| `windows/` | 프로세스 생성(Sysmon 1 / 보안 4688), PowerShell 4104, 보안·시스템 로그 | `winevent` |
| `linux/`   | sudo 로 실행된 명령(process_creation), auth/sshd/sudo 로그 | `auth` |
| `web/`     | 웹 서버 접근 로그 (category: webserver) | `web` |
| `network/` | 방화벽 로그 (category: firewall) | `firewall` |
| `imported/` | `tools/import_sigma.py` 로 가져온 외부 규칙 (선택) | |

## 라이선스

- `windows/`, `linux/`, `web/`, `network/` 의 규칙은 SELap 이 직접 작성한 것으로(author: SelS),
  SelS 프로젝트와 같은 라이선스 조건으로 배포됩니다. 제3자 규칙을 복사하거나 변형하지 않았습니다.
- `imported/` 에 가져온 SigmaHQ 규칙은 **Detection Rule License (DRL) 1.1** 을 따릅니다.
  DRL 1.1 은 규칙을 사용·수정·재배포할 때 원 저작자 표시(author, 출처)를 유지하도록 요구합니다.
  가져오기 도구는 파일을 수정 없이 복사하므로 `author`/`license`/`references` 필드가 그대로 보존되며,
  원본 저장소의 LICENSE 파일도 함께 복사합니다. 이 파일들을 배포할 때 저작자 표시를 지우지 마세요.

## 규칙 작성 요령

- 제목(`title`)·설명은 한국어로 작성합니다. 경보 제목은 `[Sigma] <title>` 이 됩니다.
- `level` 은 informational/low → 낮음, medium → 보통, high → 높음, critical → 심각 으로 변환됩니다.
- `tags` 의 `attack.tXXXX` 는 MITRE ATT&CK 기법으로, `attack.<전술>` 은 경보 분류로 쓰입니다.
- Sigma 규칙 경보는 **IPS 자동 차단을 절대 일으키지 않습니다** (block=False). 자동 차단은
  `sels/rules.py` 의 검증된 내장 규칙만 결정합니다.
- 집계 조건(`| count()`)과 상관(correlation) 규칙은 지원하지 않으며, 읽을 때 건너뛰고 통계에 집계됩니다.
- 새 규칙의 `id` 는 새 UUID 를 사용하세요 (`python -c "import uuid; print(uuid.uuid4())"`).

## 필드 매핑 요약

- Windows: 이벤트 Data 의 키 그대로(CommandLine, Image, ParentImage, TargetUserName, ImagePath,
  ScriptBlockText …) + `EventID`, `Channel`, `Provider_Name`, `Computer`.
  보안 4688 은 NewProcessName→Image, ParentProcessName→ParentImage 로 맞춥니다.
- Linux auth: `message`, `program`, `user`, `src_ip`, `action`; sudo 명령이면 `CommandLine`, `Image`
  (category: process_creation).
- 웹: `cs-method`, `c-uri`(디코딩된 전체 경로), `cs-uri-stem`, `cs-uri-query`, `sc-status`,
  `c-useragent`, `c-ip`, `c-uri-raw`(디코딩 전).
- 방화벽: `src_ip`, `dst_ip`, `dst_port`, `action`(BLOCK/LOG/ALLOW), `protocol`.

필드 이름 비교는 대소문자를 구분하지 않습니다.
