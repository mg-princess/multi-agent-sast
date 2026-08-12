# AI wrapper 후보 발굴 Userland Canary

## 목적

첫 `unbounded-copy` canary에서는 AI가 기존 `strcpy` 위치만 반복해 신규 finding ID가 없었다. 후속 정책의 핵심인 프로젝트 고유 wrapper 우선 탐색이 실제 Userland 범위를 넓히는지 확인하기 위해, 전체 카탈로그에서 `shell-command-injection` 배치를 하나 추가로 골라 같은 1-call discovery-only 조건으로 실행했다.

## 배치 선정

- 배치: `batch-00c5f31c6852b519`
- Entry Point: `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:110`의 `main`
- 속성: `shell-command-injection`
- 범위: 함수 4개, 589 LOC, 예상 4,299 token
- 기존 정적 후보: `utils.c:268`의 `system(cmd)` 1건
- 선정 이유: 범위 안에 `system()`을 감싼 프로젝트 함수 `run_cmd()`와 그 호출부가 함께 있어 wrapper 확장을 직접 시험할 수 있음

이 배치는 최초 제출용 3개 중 하나가 아니다. 원본 `ranked_catalog`의 76위 배치를 별도 실험용 selection 파일로 고정했으며, 원래 3개 배치 선정 결과는 변경하지 않았다.

## 실행 조건

| 조건 | 값 |
|---|---|
| backend | Codex CLI 0.146.0 |
| model | `gpt-5.6-luna` |
| Agent cache | fresh |
| Agent 호출 상한 | 1회 |
| session token 상한 | 30,000 |
| output token 예약 | 512 |
| 처리 후보 상한 | 0건 |

`max-candidates=0`으로 Repository Specification과 결정적 후보 수집까지만 수행했다. Explorer, Validator, Judge는 호출하지 않았다.

## 결과

| 측정값 | 결과 |
|---|---:|
| Agent 호출 | 1회 |
| input token | 18,326 |
| output token | 401 |
| reasoning output token | 142 |
| exact Agent session token | 18,727 |
| 기존 정적 후보 | 1건 |
| 검증된 wrapper 규격 | `run_cmd → system` 1개 |
| wrapper 원시 match | 5건 |
| 생성된 고유 wrapper 후보 | 3건 |
| 병합·배치 제한 후 전체 고유 후보 | 4건 |
| 신규 finding ID | **3건** |

신규 후보는 모두 `dtoverlay_main.c`의 `run_cmd()` 호출부다.

| Finding ID | 위치 | 호출 형태 |
|---|---|---|
| `SAST-4A8DF7E976D1` | 273 | `run_cmd("mount ... '%s'", cfg_dir)` |
| `SAST-5B260DE0CFF4` | 303 | 고정 명령 `dtoverlay-pre` 실행 |
| `SAST-FFA36BB76986` | 338 | 고정 명령 `dtoverlay-post` 실행 |

이 세 위치는 직접 `system()`만 찾는 기존 Semgrep 규칙의 finding ID와 다르다. 따라서 이 배치에서는 AI가 프로젝트 wrapper를 제안하고 결정적 수집기가 실제 호출부를 확장해 **후보 범위가 1건에서 4건으로 늘어나는 효과**가 확인됐다.

## 비판적 해석

이 결과를 “새 취약점 3건 발견”으로 표현하면 안 된다. 확인된 것은 후보 coverage의 증가이며 취약점 성립 여부는 검증하지 않았다.

첫째, 현재 wrapper 검증은 `run_cmd` 함수가 실제로 `system`을 호출한다는 call metadata만 확인한다. `run_cmd`는 `vsprintf_dup(fmt, ap)`로 variadic 인자를 명령 문자열에 합치므로, `argument_index=0` 하나만으로 값 전달 의미를 표현하는 것은 불충분하다. 프로젝트 wrapper의 인자 흐름은 아직 AI 제안에 의존하며 결정적으로 검증되지 않았다.

둘째, 303행과 338행은 고정 명령 문자열이다. 273행도 format 자체는 고정이고 `cfg_dir`가 보간된다. 자동 Path Validator를 실행하지 않았으므로 세 후보의 precision은 측정되지 않았으며, 소스만 보면 오탐 또는 낮은 위험 후보일 가능성이 크다.

셋째, 원시 wrapper match 5건 중 함수 정의를 제외한 실제 호출은 4건이지만 후보는 3건만 생성됐다. `dtoverlay_main.c:482` 호출이 여러 줄에 걸쳐 있어 현재 한 줄 단위 인자 파서가 처리하지 못했다. 즉, 이번 결과는 coverage 증가와 동시에 collector의 다중 행 호출 누락도 보여준다.

넷째, 18,727 token은 첫 canary의 20,038 token보다 1,311 token 적지만 이를 정책 개선 효과로 간주할 수 없다. 이번 배치는 함수 4개·예상 4,299 token이고 첫 배치는 함수 11개·예상 8,224 token이므로 입력 규모가 다르다.

## 결론과 다음 개선점

두 canary를 함께 보면 정책 방향은 타당하다. 이미 정적 도구가 직접 열거한 동일 sink variant 검색은 신규 후보를 만들지 못했지만, 프로젝트 고유 wrapper 탐색은 실제로 정적 규칙 밖의 고유 call site를 추가했다. 다만 아직 입증된 것은 후보 발굴 단계뿐이다.

다음 구현 우선순위는 다음 두 가지다.

1. 함수 call metadata 확인을 넘어 wrapper parameter와 하위 sink argument 사이의 전달 관계를 결정적으로 검증한다. Variadic formatter wrapper는 format 인자와 보간 인자를 별도로 표현해야 한다.
2. 한 줄 정규식 대신 Repository Map의 call span 또는 AST를 이용해 다중 행 호출 인자를 수집한다.

그 후에만 신규 후보를 제한적으로 Validator에 보내 precision과 실제 취약점 uplift를 평가하는 것이 비용과 주장 범위를 모두 통제하는 순서다.

구조화 요약은 [`summary.json`](../../../experiments/archive/userland/ai-candidate-canary-shell-command-v1/summary.json), 원본 실행은 [`discovery.json`](../../../experiments/archive/userland/ai-candidate-canary-shell-command-v1/discovery.json)에 보존했다.
