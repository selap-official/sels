# 테스트와 배포

[SelS README 로 돌아가기](../README.md)

## 테스트

```powershell
python -m unittest discover -s tests
```

실제 방화벽 명령이나 외부 통신 없이 돕니다(가짜 방화벽 · 가짜 메일 서버 · 가짜 Ollama 사용).

## 배포 시 참고

- 배포용 압축 파일은 `python tools/make_release.py` 로 만듭니다(`release/` 에 zip 과 SHA-256).
  운영하면서 생긴 `data/`(DB · 관리자 비밀번호 · 인증서), `config.yaml`, 에이전트 설정, 샘플 로그는 넣지 않습니다.
- 이 프로그램은 모델을 포함하지 않습니다. 사용자가 Ollama로 직접 내려받습니다.
  Qwen2.5-7B와 Qwen3 계열은 Apache 2.0 라이선스입니다. **Qwen2.5-3B는 비상업 연구 라이선스**이므로 기업 배포용 기본값으로 쓰지 마세요.
- 이 도구는 기본 관제를 돕는 보조 수단입니다. 백업, 패치, 다중 인증(MFA)을 대신하지 않습니다.
