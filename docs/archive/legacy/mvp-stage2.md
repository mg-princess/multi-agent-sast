# 2단계 실행 가능한 MVP

> 후속 구현 안내: EP→CO semantic batch, Clang AST Mapper, 반복 graph query, SQLite lease, 조건부 Clang Analyzer와 Gemini backend는 `docs/semantic-batching-runtime.md`에 기록했다. 아래 제한 목록은 2단계 기준선 설명이다.

## 범위

이 MVP는 기존 합성 C 테스트만 대상으로 한다. `raspberrypi/userland`의 실제 코드 조사와 의미 배치 선정은 수행하지 않는다.

RepoAudit의 온디맨드 함수 공개·요약·캐시·경로 검증 정책과 IRIS의 후보 생성/수집/검증 역할 분리를 다음처럼 구현했다.

| 논리 역할 | MVP 구현 | 경계 |
|---|---|---|
| Orchestrator | `mvp/token_sast/pipeline.py` | 지문 소유권, 예산, 큐, 캐시, 라우팅, 종료 사유 |
| Repository Mapper | `mvp/token_sast/repository.py` | `rg` 파일 목록, 함수 위치·호출 메타데이터, 요청 함수 요약 |
| Candidate/Explorer | 함수 요약 단계 + 선택적 실제 Agent | 독립 후보 통합, cache miss일 때만 함수 공개, tracked-value direct callee만 온디맨드 확장 |
| Path Validator | 실제 Agent 또는 `mvp/token_sast/validator.py` | 라우팅된 후보의 경로·입력·barrier 판정 |
| Judge/Reporter | 실제 Agent 또는 결정적 최종 단계 | finding별 report/defer/drop 결정과 JSON 출력 |

역할은 하나의 Python 오케스트레이터가 조정한다. `--agent-backend openai`를 사용하면 네 AI 역할이 각각 별도 Responses API 호출이 되고, `--agent-backend codex-cli`를 사용하면 각각 독립된 ChatGPT-authenticated ephemeral Codex 세션이 된다. 상세 구조는 `docs/multi-agent-runtime.md`에 기록했다.

## 재현 명령

프로젝트 루트에서 다음을 실행한다.

```bash
sh experiments/sast-tools/run_semgrep.sh
python3 experiments/sast-tools/run_comparison.py
python3 mvp/run_mvp.py
python3 mvp/evaluate_mvp.py
PYTHONPATH=mvp python3 -m unittest discover -s mvp/tests -v
```

`run_comparison.py`는 Cppcheck와 선택적 Clang Analyzer 결과를 수집한다. Semgrep CE는 로컬 커스텀 규칙으로 별도 실행한다. `run_mvp.py` 안의 Repository Mapper는 `rg`를 필수로 사용한다. CodeQL은 필수 경로에 없다.

기본 결과는 다음 파일에 남는다.

- `experiments/sast-tools/results/mvp-results.json`: finding, 저장소 지도, 라우팅과 실행 통계
- `experiments/sast-tools/results/mvp-function-cache.json`: 로컬 함수 요약 캐시이며 Git 추적 제외

캐시 없는 첫 실행을 별도로 확인하려면 새로운 `--cache` 경로와 `--output` 경로를 지정한다. 같은 캐시 경로로 재실행하면 동일한 `(function + tracked value + property + body hash)` 요청이 적중하는지 통계로 확인할 수 있다.

## 현재 합성 실험 결과

- 정규화된 후보: 12개(Cppcheck 3, Clang 2, Semgrep 4, AI 후보 3)
- 중복 제거: 6개
- 최종 finding: 기대값과 일치한 6개
- 안전 대조군 finding: 0개
- 첫 실행 함수 요약 cache miss/write: 6/6
- 같은 캐시 재실행 cache hit: 6/6, Candidate/Explorer 함수 공개 호출 0회
- 종료 사유: `fixpoint_no_new_functions_or_security_facts`

Replay 경로에서는 AI Specification의 `strcpy`, `printf`, `system`, `free` 네 exact sink를 `rg`가 실제 수집한다. 속성별 형태 검사를 통과한 후보 4개가 생성되어 기존 12개와 합쳐지고, 중복 10개를 제거한 고유 finding 6개가 남는다. cold run은 네 역할을 합쳐 14회, warm run은 Agent cache 14회 적중으로 새 모델 호출 0회다. 호출·토큰 예산은 네 역할 모두 호출 전에 강제된다.

결정적 함수 요약은 `estimated_chars_div_4`, replay Agent는 fixture에 저장한 사용량, API Agent는 provider의 실제 usage, Codex CLI Agent는 JSONL session usage로 출처를 구분해 기록한다. Replay 수치는 오케스트레이션 회귀 실험용이며 실제 모델 비용으로 주장하지 않는다.

## 아직 모의 또는 제한 구현인 부분

- `ai-candidates.json`은 실제 모델 호출로 생성한 규격/후보가 아니라 합성 입력이다.
- 합성 입력의 `attacker_controlled`와 `fixture_assumptions`는 벤치마크 전제다. 실제 저장소에서는 외부 함수 인자만으로 공격자 통제를 확정하지 않는다.
- deterministic backend의 Path Validator와 replay backend는 `mocked: true`다. 완료된 OpenAI, Gemini, Codex CLI 응답은 `mocked: false`로 기록한다.
- `--mapper clang`은 Clang AST JSON으로 direct call과 C++ overload를 식별한다. 다만 함수 포인터·복잡한 매크로·조건부 컴파일은 완전한 dataflow로 해석하지 않고 edge uncertainty로 남긴다.
- 반복 Explorer는 bounded caller/callee 질의를 지원하고 direct callee의 tracked value를 인자 위치에 맞춰 재매핑한다. tracked-value caller 역추적과 간접 호출 해석은 아직 없다.
- SQLite lease queue는 같은 호스트의 여러 프로세스가 Clang 심층 작업을 중복 수행하지 않도록 소유권·만료·재시도·완료 결과 재사용을 제공한다. 여러 머신의 범용 분산 큐는 아니다.
- 조건부 Clang Analyzer 어댑터는 Validator 이후 고위험·불확실 후보만 새로 분석하고 위치가 겹치는 독립 근거만 붙인다. 실제 Userland build profile에서의 성공률 측정은 다음 단계다.
- OpenAI와 Gemini는 실제 backend와 비용 제한 smoke 모드까지 구현됐지만, 현재 환경에 API key가 없어 실제 유료 호출은 아직 실행하지 않았다. Codex CLI는 ChatGPT 로그인 기반 네 역할 cold smoke와 cache-only warm 재실행을 검증했다.

## 다음 단계 진입 조건

현재 단계의 진입 조건은 충족했다: 공통 스키마, 독립 후보 정규화, 중복 제거, 위험 큐, 함수 요약 캐시, 조건부 라우팅, 통계, 종료 조건과 합성 회귀 테스트가 모두 실행된다.

다음 단계에서는 먼저 `raspberrypi/userland`의 실제 빌드·파일·함수·입력 경계를 조사하고 정규식 Mapper의 한계를 측정한다. 그 근거로 source/sink/barrier 규격과 선택적 Clang 실행 어댑터를 조정한 뒤에만 의미 배치 3개를 선정한다.
