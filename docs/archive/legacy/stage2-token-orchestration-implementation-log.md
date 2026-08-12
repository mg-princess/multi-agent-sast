# 토큰 절약 오케스트레이션 구현 기록

## 목표

hard cap 자체가 아니라 AI에 전달하는 후보·코드·역할 수를 줄이는 정책을 구현하고, 합성 입력에서 재현 가능한 수치로 확인한다. OpenAI·Gemini API backend는 선택적 비교 어댑터로 유지하고 기본 무료 시연 경로는 ChatGPT 인증 Codex CLI로 둔다.

## 구현 결정

1. **조건부 Judge**: `needs-review`, Validator 모순, critical, 불확실한 high 후보만 AI Judge에 전달한다. 충분히 검증된 `confirmed`와 `rejected`는 결정적 Reporter가 처리한다.
2. **역할별 Luna 강도**: Specification `low`, Explorer `medium`, Validator `high`, Judge `max`를 기본 정책으로 적용한다. 비교를 위해 uniform 정책도 남겼다.
3. **역할별 캐시 분리**: 한 역할의 reasoning effort만 바뀌면 그 역할의 Agent cache만 무효화한다.
4. **안전 예산의 위치**: 호출·토큰 예산은 runaway 방지용 guardrail로 유지하며 절감 성과에는 포함하지 않는다.
5. **재현 실험**: always-Judge cold, conditional-Judge cold, conditional-Judge warm을 같은 replay 계약으로 실행한다. 중복 제거 전 모든 후보 호출값은 실행값과 섞지 않고 반사실적 추정치로 표시한다.

## 합성 실험 결과

| 항목 | 결과 |
|---|---:|
| 중복 제거 전 후보 | 16 |
| 고유 후보 | 6 |
| 제거된 중복 | 10 |
| 단순 전 후보 호출 추정 | 34 calls |
| optimized cold 관측 | 14 calls |
| always-Judge 입력 | 6 candidates |
| conditional-Judge 입력 | 3 candidates |
| warm 신규 AI 호출 | 0 calls |
| warm 재사용 토큰 | 10,143 replay tokens |
| 세 실행의 finding ID 보존 | true |

Replay 사용량은 fixture에 고정되어 있어 역할별 reasoning effort와 축소된 Judge payload의 실제 모델 토큰 차이는 보여주지 않는다. 이 값은 이후 동일 입력의 Codex CLI fresh-cache 비교로 측정한다.

## 생성·수정 범위

- 조건부 Judge 정책과 결정적 Reporter
- Codex CLI 역할별 reasoning effort 및 역할 단위 cache identity
- `--judge-routing`, `--codex-role-policy` 실행 옵션
- 합성 오케스트레이션 ablation 러너와 JSON/Markdown 결과
- 정책·cache·예산 경계 회귀 테스트

## 검증 및 재현

```bash
PYTHONPATH=mvp python3 -m unittest discover -s mvp/tests -v
python3 mvp/run_orchestration_ablation.py
```

상세 실험값은 `experiments/sast-tools/results/orchestration-ablation/orchestration-ablation.json`과 같은 위치의 Markdown 파일에 저장한다.

검증 결과: 전체 단위·통합 테스트 81개 통과, Python compileall 통과, ablation의 세 실행 모두 동일한 6개 finding ID를 유지했다.

## 다음 단계 진입 조건

- 전체 회귀 테스트 통과
- ablation 세 실행의 finding ID 동일
- 실제 모델 비교 시 동일 입력·fresh cache·동일 CLI/model 기준 고정

이 조건을 만족하면 `raspberrypi/userland`를 Clang AST로 인덱싱하고 EP→CO semantic batch 후보를 생성한 뒤, 명시적 점수 기준으로 3개를 선정한다.
