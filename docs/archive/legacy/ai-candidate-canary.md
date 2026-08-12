# AI 후보 발굴 Userland Canary

## 목적

개선한 AI 후보 발굴 기능이 실제 Userland 의미 배치에서 정적 도구 밖의 후보를 추가하는지, 그리고 그때 얼마의 token이 드는지 확인했다. 전체 세 배치를 반복하지 않고 `unbounded-copy` 배치 하나에서 후보 발굴만 cold 실행했다.

## 통제 조건

- 배치: `batch-ddd3637cda8ec0c7`
- 범위: 선정 배치의 11개 함수와 허용된 2개 파일
- backend: Codex CLI 0.146.0, `gpt-5.6-luna`
- fresh Agent cache
- Agent 호출 상한: 1회
- session token 상한: 30,000
- output token 예약: 512
- 처리 후보 상한: 0건

`max-candidates=0`으로 두어 Repository Specification 이후 후보 수집까지만 실행했다. 따라서 Explorer, Validator, Judge는 호출되지 않았다.

## 결과

| 측정값 | 결과 |
|---|---:|
| Agent 호출 | 1회 |
| input token | 19,310 |
| output token | 728 |
| reasoning output token | 278 |
| exact Agent session token | 20,038 |
| 배치 내 기존 정적 후보 | 3건 |
| AI sink 명세가 만든 중간 후보 | 3건 |
| AI variant query가 만든 중간 후보 | 15건 |
| 병합·배치 제한 후 고유 후보 | 3건 |
| 신규 finding ID | **0건** |
| 검증된 wrapper 제안 | 0건 |

AI가 제시한 6개 variant query는 모두 같은 `strcpy` sink를 다시 검색했다. 중간 match는 발생했지만 최종적으로 기존 Semgrep finding 세 건에 `ai-specification`, `ai-variant-mining` 출처만 합쳐졌다. 새로운 위치나 새로운 finding ID는 없었다.

## 판단

이 배치에서는 AI 후보 확장이 탐지 범위를 넓히지 않았고 20,038 session token만 추가로 사용했다. 신규 후보가 있을 때만 2차 검증한다는 사전 조건에 따라 Explorer·Validator 재실행은 하지 않았다.

이 결과 하나로 AI 후보 발굴이 항상 무효라고 일반화할 수는 없다. 다만 이미 Semgrep이 `strcpy` call site를 직접 열거한 배치에서 동일 sink를 seed별로 반복 검색하는 방식은 비용 대비 가치가 없다는 근거는 된다.

## 후속 정책 적용

Canary에서 확인한 네 문제를 다음과 같이 구현에 반영했다.

| 문제 | 적용한 정책 |
|---|---|
| 이미 검사한 sink 반복 | 등록된 정적 규칙과 scanner 성공 파일이 모두 확인된 경로는 variant 검색에서 제외 |
| seed별 동일 요청 | `(sink, property, argument index)` 기준으로 병합 |
| AI의 잘못된 표준 인자 | `strcpy` 등 표준 sink는 결정적 규격이 인자 번호를 덮어씀 |
| 직접 sink에 AI 예산 소비 | Specification prompt가 프로젝트 wrapper를 최우선으로 제안하도록 변경 |

저장된 canary 응답을 새 정책으로 재생한 결과는 다음과 같다. 새 모델 호출은 없었다.

| 정책 재생 항목 | 결과 |
|---|---:|
| 배치 내부 seed | 3개 |
| 배치 밖 seed로 거부 | 3개 |
| 병합 전 유효 variant | 3개 |
| 병합 후 variant | 1개 |
| `strcpy` 인자 교정 | index 0 → 1 |
| Semgrep 정상 처리 파일 | 검색 생략 |
| Semgrep partial parsing 파일 | 1개 파일만 검색 |
| 추가 match / 후보 | 0 / 0 |

`dtoverlay_main.c`에는 Semgrep partial parsing 오류가 있었으므로 배치 전체를 covered로 간주하지 않았다. 해당 파일만 variant 검색 대상으로 유지해 비용 절감 때문에 누락 가능성을 숨기지 않았다. 반면 정상 처리된 `helpers/dtoverlay/dtoverlay.c`의 반복 검색은 제거했다.

정책 재생은 결정적 후처리 비용이 줄었음을 보여주지만 새 prompt의 실제 모델 token 절감을 측정한 것은 아니다. 이후 다른 `shell-command-injection` 배치에서 wrapper 우선 prompt를 fresh 실행했으나 배치 크기가 달라 직접적인 절감 ablation은 아니다. 기존 cold canary의 20,038 session token은 여전히 실제 비용이며, 동일 배치·동일 범위의 paired fresh 실행 전까지 Specification token 감소는 검증되지 않은 상태다.

두 번째 실행에서는 `run_cmd → system` 프로젝트 wrapper를 통해 신규 call site 후보 3건이 생성됐다. 이는 candidate coverage 증가이며 검증된 취약점 증가는 아니다. 상세 결과는 [`ai-wrapper-canary-shell-command.md`](ai-wrapper-canary-shell-command.md)에 분리해 기록했다.

구조화된 요약은 [`summary.json`](../../../experiments/archive/userland/ai-candidate-canary-unbounded-v1/summary.json), 원본 실행 결과는 [`discovery.json`](../../../experiments/archive/userland/ai-candidate-canary-unbounded-v1/discovery.json), 새 정책의 무모델 재생 결과는 [`policy-replay.json`](../../../experiments/archive/userland/ai-candidate-canary-unbounded-v1/policy-replay.json)에 보존했다.
