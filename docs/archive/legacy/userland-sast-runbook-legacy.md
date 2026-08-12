# Userland SAST 실행 가이드

## 빠른 실행

일반 사용자는 프로젝트 루트에서 다음 명령만 실행하면 된다.

```bash
./sast
```

메뉴는 `실행 전 점검`, `C/C++ 폴더 분석`, `종료`만 보여준다. 폴더 분석을 선택하면 도구 실행, 의미 배치 최대 3개 생성과 전체 배치 분석을 자동으로 이어서 실행한다. 결과는 `analysis-results/`에 저장한다. 아래의 긴 명령은 옵션을 직접 통제해야 하는 재현 실험용이다.

## 1. 대상 코드나 규칙이 바뀐 경우

Cppcheck와 Semgrep CE를 다시 실행하고 EP→CO 의미 배치 3개를 다시 선정한다.

```bash
cd "<PROJECT_ROOT>"
python3 mvp/prepare_userland_batches.py
```

결과는 `experiments/userland/results/`의 `raw-results.json`, `semgrep-results.json`, `batch-selection.json`, `batch-selection.md`에 저장된다.

## 2. 도구 결과는 그대로 두고 선정 정책만 재검증하는 경우

```bash
python3 mvp/prepare_userland_batches.py --reuse-tool-results
```

이 명령은 Cppcheck와 Semgrep을 다시 실행하지 않는다.

## 3. 현재 가능한 Userland 결정적 기준선 실행

```bash
python3 mvp/run_mvp.py \
  --experiment-root userland-master \
  --raw-results experiments/userland/results/raw-results.json \
  --semgrep-results experiments/userland/results/semgrep-results.json \
  --agent-backend deterministic \
  --semantic-batch-mode off \
  --cache experiments/userland/results/mvp-function-cache.json \
  --output experiments/userland/results/mvp-deterministic-results.json
```

이 실행은 실제 Userland 정적 도구 후보를 정규화·중복 제거·위험도 정렬해 처리하지만 AI 세션을 호출하지 않는다. `--batch-selection`을 주지 않았으므로 전체 저장소 기준선이다. 선정 배치 제한 실행은 5절의 옵션을 사용한다.

## 4. Codex CLI Multi-Agent 연결 확인

```bash
codex login status
python3 mvp/run_mvp.py \
  --agent-backend codex-cli \
  --smoke \
  --model gpt-5.6-luna \
  --codex-role-policy efficient
```

Smoke는 합성 fixture 후보 하나로 Specification, Explorer, Validator, Judge 역할 계약과 실제 Codex 세션 호출을 확인한다. Userland 취약점 분석 결과가 아니다.

## 5. 선정 배치 1개 Canary

다음 명령은 `vchiq_test` 배치 안에서 위험도 1순위 후보 하나만 실제 네 역할로 검증한다. 새 cold 실험은 기존 cache/output과 다른 경로를 사용한다.

```bash
python3 mvp/run_mvp.py \
  --experiment-root userland-master \
  --raw-results experiments/userland/results/raw-results.json \
  --semgrep-results experiments/userland/results/semgrep-results.json \
  --batch-selection experiments/userland/results/batch-selection.json \
  --selected-batch-id batch-820562ea1ac71695 \
  --agent-backend codex-cli --smoke \
  --model gpt-5.6-luna --codex-role-policy efficient \
  --agent-cache EXPERIMENT_DIR/agent-cache.json \
  --cache EXPERIMENT_DIR/function-cache.json \
  --output EXPERIMENT_DIR/cold.json
```

Warm은 같은 두 cache 경로를 사용한다. `--smoke`는 빼고 cold가 적용한 조건을 명시한다.

```bash
python3 mvp/run_mvp.py \
  --experiment-root userland-master \
  --raw-results experiments/userland/results/raw-results.json \
  --semgrep-results experiments/userland/results/semgrep-results.json \
  --batch-selection experiments/userland/results/batch-selection.json \
  --selected-batch-id batch-820562ea1ac71695 \
  --agent-backend codex-cli \
  --model gpt-5.6-luna --codex-role-policy efficient \
  --judge-routing always --max-candidates 1 --max-functions 5 \
  --max-agent-calls 4 --max-estimated-tokens 100000 \
  --agent-max-output-tokens 512 \
  --agent-cache EXPERIMENT_DIR/agent-cache.json \
  --cache EXPERIMENT_DIR/function-cache.json \
  --output EXPERIMENT_DIR/warm.json
```

`EXPERIMENT_DIR`은 실제 새 폴더 경로로 바꾼다. 현재 연결부는 선택 batch의 property·함수·경로 밖 후보와 함수 공개를 차단한다. Canary 이후 배치 전체 실행에서는 `--smoke`를 제거하고 후보 상한을 배치 계획에 맞게 명시한다.

## 6. 확정된 3개 배치 전체 결과

현재 최종 선정 정책은 `ep-co-tool-evidence-v2`다. 정적 후보가 있는 배치가 충분하면 후보 0건인 그래프 배치가 최종 3개를 밀어내지 못한다.

- `batch-ddd3637cda8ec0c7`: unbounded-copy, 3후보
- `batch-820562ea1ac71695`: null-dereference, 9개 사이트를 2개 원인 family로 축약
- `batch-27ab9421ac1029c8`: uncontrolled-format-string, 1후보

각 배치는 5절 명령에서 `--smoke`를 빼고 ID별 `--max-functions`를 각각 11, 5, 4로 지정해 실행한다. 같은 함수·에이전트 cache 경로로 두 번째 실행을 하면 warm 검증이 된다. 현재 재현 결과와 해시는 다음 파일에 모여 있다.

- `experiments/userland/results/three-batch-summary.json`
- `experiments/userland/results/three-batch-summary.md`

결과 파일을 다시 집계하려면 다음 스크립트를 사용한다.

```bash
PYTHONPATH=mvp python3 mvp/summarize_userland_batches.py --help
```

## 결과 해석

- Cppcheck·Semgrep 결과는 후보 근거이며 후속 검증을 거쳐 기술 상태를 정한다.
- 배치는 대규모 저장소에서 과제용 MVP 실행 범위를 세 개로 제한하기 위한 분석 단위다. EP→CO 관계는 관련 보안 문맥을 보존하기 위한 근사 분할 기준이며 완전한 데이터 흐름 증명이 아니다.
- 최종 finding은 Path Validator의 조건 검증과 필요한 경우 Judge를 거쳐야 한다.
- 호출·토큰 상한은 runaway 방지 장치이며 절약 성과는 중복 제거·점진적 함수 공개·조건부 호출·cache hit로 평가한다.
- 선택 배치의 Cppcheck null 경고는 동일 함수·원인·조건이면 root-cause family로 묶되 원래 ID와 위치를 `coalesced_candidates`에 보존한다.
- Null-dereference Specification API match는 관찰 근거일 뿐 새 후보로 만들지 않는다. 독립 analyzer 근거가 필요하다.
- Semgrep format-string 원본 결과가 고정 문자열을 포함하더라도 정규화 단계가 소스 span을 확인해 제거한다.
- `needs-review`는 caller 역추적처럼 현재 공개 범위 밖의 증거가 필요한 보류 상태다. 실패와 confirmed 어느 쪽으로도 처리하지 않는다.
- Specification Agent가 제안한 프로젝트 wrapper는 실제 함수 metadata에서 하위 sink 호출이 확인된 경우에만 `ai-specification` 후보가 된다. Seed 기반 variant query도 기존 finding ID·sink·속성이 정확히 일치할 때만 `ai-variant-mining` 후보를 생성한다. 두 origin은 기존 정적 도구 후보와 분리해 집계한다.

## 7. 특정 finding의 AST·caller 재검증

기존 후보만 새 그래프 정책으로 재검증할 때는 `--candidate-id`를 반복 지정한다. 선택 배치 파일만 Clang AST로 보강하고 같은 컴파일 인자를 조건부 Analyzer에도 사용한다.

```bash
python3 mvp/run_mvp.py \
  --experiment-root userland-master \
  --raw-results experiments/userland/results/raw-results.json \
  --semgrep-results experiments/userland/results/semgrep-results.json \
  --batch-selection experiments/userland/results/batch-selection.json \
  --selected-batch-id batch-ddd3637cda8ec0c7 \
  --candidate-id SAST-7F76C9FAEB48 \
  --candidate-id SAST-A15F70E1362E \
  --candidate-id SAST-2B3FA4140454 \
  --agent-backend codex-cli --model gpt-5.6-luna \
  --codex-role-policy efficient --mapper clang --iterative-explorer \
  --max-graph-queries 3 --max-graph-functions 6 --max-caller-depth 8 \
  --max-candidates 3 --max-functions 11 \
  --enable-clang-deep-validation \
  --clang-arg=-Iopensrc/helpers/libfdt \
  --clang-arg=-Ihelpers/dtoverlay \
  --cache EXPERIMENT_DIR/function-cache.json \
  --agent-cache EXPERIMENT_DIR/agent-cache.json \
  --output EXPERIMENT_DIR/cold.json
```

Warm 실행은 동일 cache 경로와 옵션을 유지하고 output만 바꾼다. 이 실험의 해설과 실제 결과는 `docs/stage7-ast-caller-deep-validation-log.md`에 기록돼 있다.

## 8. 제출용 오프라인 재현

다음 명령은 API나 Codex 세션을 호출하지 않는다. 전체 테스트, 합성 replay ablation, 저장된 v3 실제 결과의 무결성 요약을 한 번에 실행한다.

```bash
./scripts/reproduce_offline.sh
```

합성 ablation과 v3 무결성 요약 산출물은 임시 폴더에 생성한 뒤 제거하므로 저장소 결과를 덮어쓰지 않는다.

## 9. 실제 모델 cold ablation 재실행

다음 명령은 같은 null-dereference 배치에 단순 기준선과 최적화 프로필을 각각 fresh cache로 실행한다. 실제 Codex 역할 세션을 호출하며 몇 분이 걸릴 수 있다.

```bash
./scripts/run_live_ablation.sh
```

출력 경로를 직접 지정할 수도 있다. 기존 경로 재사용은 cold 실험 오염과 결과 덮어쓰기를 막기 위해 거부한다.

```bash
./scripts/run_live_ablation.sh experiments/userland/results/my-live-run
```

현재 runner의 최적화 프로필은 `--judge-routing risk-only`와 같은 정책을 사용한다. 일반 `needs-review`는 결정적으로 `defer`하고 semantic conflict·critical·불확실한 high 후보만 AI Judge에 보낸다.

제출용 v3 결과는 기존 `conditional` 정책으로 호출 20→6회, exact agent session token 417,739→118,367을 기록했다. 두 root cause는 모두 유지됐고 최적화 프로필의 status는 더 보수적으로 바뀌었다. 자세한 설명은 `docs/live-cold-ablation.md`에 있다.

역할별 독립 세션을 반복하는 cold 실험은 token 비용이 크다. 현재 제출 결과는 실험 예산 안에서 프로필별 1회만 수행했으며, 전체 저장소 precision·recall이나 반복 분산을 뜻하지 않는다. 저장된 결과의 회귀 검증과 보고서 재생성에는 replay 및 오프라인 명령을 사용한다.

## 10. AI 후보 발굴 1-call canary

개선한 AI 후보 발굴은 `unbounded-copy` 배치에서 별도 fresh cache로 한 번 실행했다. `--max-candidates 0`과 `--max-agent-calls 1`을 함께 사용해 Specification과 후보 수집까지만 허용했다.

```bash
python3 mvp/run_mvp.py \
  --experiment-root userland-master \
  --raw-results experiments/userland/results/raw-results.json \
  --semgrep-results experiments/userland/results/semgrep-results.json \
  --batch-selection experiments/userland/results/batch-selection.json \
  --selected-batch-id batch-ddd3637cda8ec0c7 \
  --agent-backend codex-cli --model gpt-5.6-luna \
  --codex-role-policy efficient \
  --max-candidates 0 --max-functions 11 \
  --max-agent-calls 1 --max-estimated-tokens 30000 \
  --agent-max-output-tokens 512 \
  --agent-cache experiments/userland/results/ai-candidate-canary-unbounded-v1/agent-cache.json \
  --cache experiments/userland/results/ai-candidate-canary-unbounded-v1/function-cache.json \
  --output experiments/userland/results/ai-candidate-canary-unbounded-v1/discovery.json
```

이 실행은 20,038 exact session token을 사용했으며 신규 finding ID는 0건이었다. 사전에 정한 조건에 따라 2차 후보 검증은 실행하지 않았다. 상세 해석과 개선 우선순위는 [`docs/ai-candidate-canary.md`](ai-candidate-canary.md)에 있다.

저장된 Specification 응답을 현재 coverage·병합·표준 sink 정책으로 다시 처리하려면 다음 명령을 사용한다. 모델은 호출하지 않는다.

```bash
python3 mvp/replay_ai_candidate_canary.py
```

결과는 `ai-candidate-canary-unbounded-v1/policy-replay.json`에 저장된다. 현재 재생에서는 동일 variant 3개가 하나로 합쳐지고 `strcpy` 인자 번호가 1로 교정됐다. Semgrep이 성공한 파일은 제외하고 partial parsing 파일 하나만 검색했으며 추가 후보는 없었다.

### 프로젝트 wrapper 우선 정책의 두 번째 canary

최종 선정 3개를 바꾸지 않고 원본 전체 카탈로그에서 `shell-command-injection` 배치 하나를 별도 실험 selection으로 고정했다. 이 배치는 기존 `system()` 정적 후보와 프로젝트 wrapper `run_cmd()`를 함께 포함한다.

```bash
python3 mvp/run_mvp.py \
  --experiment-root userland-master \
  --raw-results experiments/userland/results/raw-results.json \
  --semgrep-results experiments/userland/results/semgrep-results.json \
  --batch-selection experiments/userland/results/ai-candidate-canary-shell-command-v1/batch-selection.json \
  --selected-batch-id batch-00c5f31c6852b519 \
  --agent-backend codex-cli --model gpt-5.6-luna \
  --codex-role-policy efficient \
  --max-candidates 0 --max-functions 4 \
  --max-agent-calls 1 --max-estimated-tokens 30000 \
  --agent-max-output-tokens 512 \
  --agent-cache experiments/userland/results/ai-candidate-canary-shell-command-v1/agent-cache.json \
  --cache experiments/userland/results/ai-candidate-canary-shell-command-v1/function-cache.json \
  --output experiments/userland/results/ai-candidate-canary-shell-command-v1/discovery.json
```

실제 실행은 18,727 exact session token을 사용했고 `run_cmd → system` wrapper를 통해 신규 고유 후보 3건을 추가했다. 후보 처리를 0으로 제한했으므로 Explorer, Validator, Judge는 호출하지 않았다. 이 결과는 후보 coverage 확장이며 검증된 취약점 증가는 아니다. 자세한 해석은 [`docs/ai-wrapper-canary-shell-command.md`](ai-wrapper-canary-shell-command.md)에 있다.

## 11. 최초 결과와 AST 재검증 통합

다음 명령은 최초 세 배치 결과와 후속 AST·caller 재검증 결과를 finding ID로 합친다. 기존 원본 JSON은 변경하지 않으며 새 모델 호출도 발생하지 않는다.

```bash
python3 mvp/finalize_userland_results.py \
  --initial-summary experiments/userland/results/three-batch-summary.json \
  --refinement ast-caller-deep-validation=experiments/userland/results/batch-ddd3637cda8ec0c7-ast-caller-v1/codex-targeted-ast-v2/cold.json \
  --output-json experiments/userland/results/final-findings.json \
  --output-md DETECTION_REPORT.md
```

`final-findings.json`은 최초 판정, 후속 판정, 최종 status·disposition, origin, 필수 조건과 가정을 보존한다. 발표와 최종 제출에서는 최초 요약보다 `DETECTION_REPORT.md`의 탐지 집계를 우선한다.
