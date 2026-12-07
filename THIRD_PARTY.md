# 함께 쓰는 외부 구성 요소

SelS 배포본에는 아래 구성 요소의 소스나 바이너리가 **들어 있지 않습니다**.
사용자가 설치할 때 각자 내려받으며, 각 구성 요소는 자기 라이선스를 따릅니다.

| 구성 요소 | 용도 | 라이선스 | 비고 |
|---|---|---|---|
| FastAPI | 웹 서버 | MIT | `pip install -r requirements.txt` |
| Uvicorn | 웹 서버 실행 | BSD-3-Clause | 〃 |
| PyYAML | 설정·규칙 파일 읽기 | MIT | 〃 |
| Starlette | FastAPI 가 쓰는 웹 뼈대 | BSD-3-Clause | FastAPI 를 설치하면 함께 설치됨 |
| Pydantic · pydantic-core | 요청 값 검사 | MIT | 〃 |
| AnyIO · idna | 비동기 처리 | MIT / BSD-3-Clause | 〃 |
| h11 · click | Uvicorn 이 쓰는 HTTP·명령줄 처리 | MIT / BSD-3-Clause | Uvicorn 을 설치하면 함께 설치됨 |
| typing-extensions · annotated-types 등 | 위 구성 요소의 보조 라이브러리 | PSF-2.0 / MIT | 〃 |
| Python | 실행 환경 | PSF-2.0 | 사용자가 별도 설치 (3.10 이상) |
| Sysmon (Microsoft Sysinternals) | Windows 상세 이벤트 수집 (선택) | Sysinternals Software License Terms | 설치 스크립트가 **동의를 물은 뒤** Microsoft 사이트에서 내려받음. 재배포하지 않음 |
| Ollama | 로컬 AI 실행기 | MIT | 사용자가 별도 설치 |
| Qwen2.5-7B / Qwen3 계열 | AI 분석 모델 | Apache-2.0 | 사용자가 `ollama pull` 로 받음 |
| Qwen2.5-3B | (권장하지 않음) | 비상업 연구 라이선스 | 기업 환경 기본값으로 쓰지 마세요 |
| SigmaHQ 공개 규칙 | 선택 기능 | Detection Rule License 1.1 | `tools/import_sigma.py` 로 사용자가 직접 가져올 때만. 가져온 규칙의 작성자·출처 표시를 지워선 안 됩니다 |
| 지역 인터넷 등록 기관(RIR) 주소 할당 통계 | 주소의 나라 표시 (선택) | 각 기관의 이용 조건 | 관제 화면에서 관리자가 버튼을 누를 때만 APNIC · ARIN · RIPE NCC · LACNIC · AFRINIC 공개 파일을 내려받음 |

설치되는 정확한 버전과 전체 목록은 `pip list` 로, 각 라이선스 전문은 `pip show -f <이름>` 또는 해당 프로젝트에서 확인할 수 있습니다.
Sigma 는 규칙 **형식**만 사용합니다. `rules/` 의 규칙은 직접 작성했으며 SigmaHQ 규칙을 담고 있지 않습니다.

## 참고만 한 프로젝트
기능을 설계할 때 여러 오픈소스 보안관제 프로젝트의 **아이디어만 참고**했습니다.
그 프로젝트들의 코드는 복사하지 않았습니다(일부는 AGPL 라이선스).
