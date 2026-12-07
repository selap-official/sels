# 클라우드 연결 (메일 · 서버 계정)

[SelS README 로 돌아가기](../README.md)

## 클라우드 메일 연결 (Microsoft 365 / Google Workspace)

회사 메일을 Microsoft 365 나 Google Workspace 로 쓰면 연결하세요. 메일 계정 탈취는 회사 PC 로그에 보이지 않습니다.
켜면 5분마다 해당 서비스의 공식 감사 로그 API 로만 통신하고, 받은 로그는 이 PC 에만 저장합니다.

**Microsoft 365**
1. Microsoft Entra 관리 센터 → 앱 등록 → 새 등록 (이름 예: SelS).
2. API 사용 권한 → 권한 추가 → **Office 365 Management APIs** → 애플리케이션 권한 → `ActivityFeed.Read` → **관리자 동의**.
3. 인증서 및 비밀 → 새 클라이언트 비밀 → 값 복사 → 환경변수 `SELS_M365_SECRET` 에 넣기.
4. Microsoft Purview 에서 감사(Audit) 기록이 켜져 있는지 확인.
5. `config.yaml` 의 `cloud.m365` 에 `enabled: true`, `tenant_id`, `client_id` 를 넣고 재시작.

**Google Workspace**
1. Google Cloud 콘솔에서 프로젝트 → **Admin SDK API** 사용 설정 → 서비스 계정 만들기 → 키(JSON) 만들기 → `data/google-sa.json` 으로 저장.
2. Google 관리 콘솔 → 보안 → API 제어 → 도메인 전체 위임 → 서비스 계정의 클라이언트 ID 와 범위 `https://www.googleapis.com/auth/admin.reports.audit.readonly` 추가.
3. `config.yaml` 의 `cloud.google_workspace` 에 `enabled: true`, `admin_email`(보고서를 볼 수 있는 관리자 계정)을 넣고 재시작.

연결 상태는 '운영 관리 → 클라우드 메일'에서 봅니다. 네이버웍스는 아직 지원하지 않습니다.
(두 서비스 모두 공식 API 문서대로 만들고 가짜 응답으로 시험했지만, 실제 회사 계정에서는 아직 시험하지 못했습니다. 연결 후 상태 화면에 오류가 나오면 알려 주세요.)

## 클라우드 서버 계정 연결 (AWS / Azure / GCP)

클라우드 콘솔에서 **읽기 전용** 권한만 가진 계정을 만들어 연결합니다. 키는 `config.yaml` 이 아니라 환경변수에 넣습니다.

- **AWS**: IAM 사용자를 새로 만들고 아래 정책 하나만 붙입니다. 액세스 키를 만들어
  환경변수 `SELS_AWS_ACCESS_KEY_ID`, `SELS_AWS_SECRET_ACCESS_KEY` 에 넣고 `cloud.aws.enabled: true`, `regions` 에 쓰는 지역(서울은 `ap-northeast-2`)을 적습니다.
  ```json
  {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"cloudtrail:LookupEvents","Resource":"*"}]}
  ```
  `regions` 에 없는 지역에 서버가 생기면 '채굴 의심' 경보가 납니다.
- **Azure**: Entra ID 에서 앱 등록 → 클라이언트 비밀 생성 → 구독의 '액세스 제어(IAM)'에서 그 앱에 **모니터링 읽기 권한자(Monitoring Reader)** 역할을 줍니다.
  `cloud.azure` 에 `tenant_id`, `client_id`, `subscription_ids` 를 넣고 비밀은 환경변수 `SELS_AZURE_SECRET` 에 넣습니다.
- **GCP**: 서비스 계정을 만들고 프로젝트에 `roles/logging.viewer` 역할을 준 뒤 키(JSON)를 내려받아 `data/gcp-sa.json` 으로 둡니다. `cloud.gcp` 에 `project_ids` 를 넣습니다.

상태는 '운영 관리 → 클라우드 메일'에서 함께 봅니다. (공식 API 문서대로 만들고 가짜 응답으로 시험했으며, 실제 계정에서는 아직 시험하지 못했습니다.)
