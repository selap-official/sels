# 모델 바꾸기 · 학습 준비

[SelS README 로 돌아가기](../README.md)

기본 모델(Qwen)을 그대로 써도 동작합니다. 회사 환경에 맞춰 모델을 학습시키려는 경우를 위해 준비 도구를 넣어 두었습니다.
**학습 자체(GPU 로 미세 조정을 돌리는 일)는 이 프로그램이 하지 않습니다.** 자료를 만들고, 결과를 비교하는 부분만 돕습니다.

```powershell
# 1) 지금 모델의 점수를 먼저 재 둡니다 (고정된 시나리오 14개: 형식 · 한국어 · 등급 · 오탐 판단 · 조작 문구 방어 · 근거 · 조치)
python tools/eval_llm.py
python tools/eval_llm.py --model qwen3:8b          # 다른 모델과 비교

# 2) 담당자가 처리한 경보를 학습 자료(JSONL)로 내보냅니다
python tools/export_training.py --stats            # 몇 건 나오는지만 확인
python tools/export_training.py                    # data/training/sels_train.jsonl

# 3) 학습을 마친 모델을 Ollama 에 등록하고 (tools/Modelfile.example 참고) 같은 시나리오로 다시 잽니다
ollama create sels-qwen -f tools/Modelfile.example
python tools/eval_llm.py --model sels-qwen
```

- 학습 자료는 대시보드에서 **AI 분석이 끝난 경보를 '확인함 / 종결 / 오탐'으로 처리한 것**만 씁니다. 담당자의 오탐 판단이 정답이 되고,
  나머지 문장은 그때 AI 가 쓴 답을 그대로 씁니다. 그러니 AI 답이 틀렸던 경보는 미처리로 두거나 `--exclude-ids` 로 빼세요.
- 내보낼 때 IP · 호스트 이름 · 계정 · 메일 주소는 가명으로 바꿉니다. URL 과 명령줄 같은 나머지 로그 내용은 그대로 들어가므로,
  파일을 회사 밖으로 내보내기 전에 직접 확인해야 합니다. 도구는 파일만 만들고 어디로도 전송하지 않습니다.
- 평가 점수는 넣어 둔 시나리오에 대한 것일 뿐, 실제 환경의 정확도를 보증하지 않습니다. 모델을 바꾸기 전과 후를 비교하는 용도입니다.
- 모델이 조작 문구에 넘어가더라도 SelS 가 답을 보정하지만, 평가는 보정 전 답을 기준으로 채점합니다.
