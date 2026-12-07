# 쿠버네티스 감사 로그

[SelS README 로 돌아가기](../README.md)

1. 컨트롤 플레인에 감사 정책 파일 `/etc/kubernetes/audit-policy.yaml` 을 만듭니다.
   ```yaml
   apiVersion: audit.k8s.io/v1
   kind: Policy
   omitStages: [RequestReceived]
   rules:
     - level: None
       nonResourceURLs: ["/healthz*", "/livez*", "/readyz*", "/version"]
     - level: Metadata
       resources: [{group: "", resources: ["secrets", "configmaps"]}]
     - level: Request
       verbs: ["create", "update", "patch"]
     - level: Metadata
   ```
2. kube-apiserver 실행 옵션에 `--audit-policy-file=/etc/kubernetes/audit-policy.yaml --audit-log-path=/var/log/kubernetes/audit.log --audit-log-maxsize=100 --audit-log-maxbackup=5` 를 더합니다.
3. 그 서버의 에이전트(또는 관제 서버)에서 `{type: file, kind: k8s, path: /var/log/kubernetes/audit.log}` 로 읽습니다.
   EKS·AKS·GKE 같은 관리형 쿠버네티스는 감사 로그가 각 클라우드 로그로 가므로, 위의 클라우드 연결을 쓰세요.
