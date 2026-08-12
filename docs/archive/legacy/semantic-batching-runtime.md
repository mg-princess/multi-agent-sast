# Entry Point 기반 Semantic Batch와 3단계 실행부

## 범위와 현재 상태

합성 fixture에서 다음 실행 기반을 구현한 뒤 실제 `raspberrypi/userland`의 의미 배치 3개를 선정했다. 현재는 `batch-selection.json`을 파이프라인에 연결하고 선택 배치 1개의 실제 Codex CLI cold/warm canary까지 검증했다.

- 결정적 `RepositoryGraph`와 caller/callee 양방향 질의
- Entry Point와 property별 Critical Operation
- `EP forward ∩ CO reverse` Semantic Batch 계획
- 함수 수·LOC·예상 token 제한의 Execution Shard
- Clang AST JSON Mapper와 명시적 regex fallback
- 최대 질의·함수 공개 한도가 있는 반복 Explorer turn
- SQLite lease 기반 동일 호스트 작업 소유권
- Validator 이후 조건부 Clang Static Analyzer
- OpenAI Responses, Gemini GenerateContent와 ChatGPT-authenticated Codex CLI 실제 backend 및 smoke 모드

`--batch-selection`이 없으면 결과 JSON의 `semantic_batch_plan.selected_batch_ids`는 빈 배열이고 `selection_deferred: true`다. 확정 선정 JSON을 주면 mode는 `selected`, 선택 ID는 명시된 값, `selection_deferred: false`가 되며 후보·Specification 검색·함수 공개가 해당 batch로 제한된다.

## Batch 정의

```text
Semantic Batch = (Entry Point, Security Property)
                 + Entry Point에서 forward 도달 가능한 함수
                 ∩ property별 Critical Operation에서 reverse 도달 가능한 함수
```

이 그래프는 호출 구조상 가능한 trace 경계다. tracked-value dataflow나 취약점 확정은 별도 Explorer와 Path Validator의 책임이다. 하나의 의미 배치가 크면 `ExecutionShard`가 함수 수, LOC, 예상 token으로 다시 분할하며 경계를 넘는 edge ID를 보존한다.

VulnGym은 저장소 취약점을 Entry Point, Critical Operation, Vulnerability Trace로 주석화한다. 본 프로젝트의 batch 공식은 그 표현을 실행 계획에 적용한 설계 결정이며, VulnGym이 직접 규정한 batch 정의가 아니다. VulnGym은 제공된 arXiv 기록상 2026년 공개 연구다.

## 실행 명령

전체 회귀 테스트:

```bash
PYTHONPATH=mvp python3 -m unittest discover -s mvp/tests -v
```

Clang AST Mapper, batch plan, shard, lease와 조건부 Clang 심층 검증을 합성 fixture에서 함께 실행:

```bash
python3 mvp/run_mvp.py \
  --mapper clang --require-clang-ast \
  --semantic-batch-mode plan-only \
  --enable-clang-deep-validation \
  --lease-queue /private/tmp/token-sast-deep-jobs.sqlite \
  --cache /private/tmp/token-sast-function-cache.json \
  --output /private/tmp/token-sast-stage9.json
```

반복 Explorer는 실제 Agent backend에서 opt-in이다. Orchestrator가 `get_function`, `get_callers`, `get_callees` 요청을 검증하고 실행하며 모델은 그래프 상태를 변경하지 않는다.

```bash
python3 mvp/run_mvp.py --agent-backend openai --iterative-explorer \
  --max-graph-queries 3 --max-graph-functions 5
```

## 실제 API smoke

`--smoke`는 1 candidate, 3 functions, 4 agent calls, 512 output-token 예약값으로 제한한다. 직접 API backend의 사전 admission budget은 6,000 token이다. Codex CLI는 CLI 자체 에이전트 문맥과 reasoning token이 포함되며 출력 상한을 직접 강제하는 플래그가 없어 기본 100,000 token budget을 사용한다. 입력 token은 호출 전에 보수적으로 추정하므로 실제 사용량이 budget을 넘을 가능성을 완전히 제거하지는 못한다. 실제 usage가 admission budget을 넘거나 네 역할이 모두 끝나지 않으면 smoke는 실패한다. API key backend는 키가 없으면 pipeline과 출력 파일 생성 전에 종료하고, Codex CLI는 ChatGPT 로그인 검증 실패 시 첫 역할 전에 종료한다.

Smoke는 기존 cache와 결과를 재사용하지 않는다. 지정한 function cache, Agent cache 또는 output 경로가 이미 존재하면 실행을 거부하며, 실제 provider 호출이 1회 이상 기록되지 않아도 실패한다. 반복 Explorer는 여러 turn이 필요하므로 4-call smoke와 함께 사용할 수 없고 별도 실험으로 실행한다.

OpenAI Responses:

```bash
export OPENAI_API_KEY="YOUR_KEY"
export OPENAI_MODEL="PINNED_MODEL_OR_EXPERIMENT_MODEL"
python3 mvp/run_mvp.py --agent-backend openai --smoke \
  --agent-cache /private/tmp/token-sast-openai-smoke-cache.json \
  --output /private/tmp/token-sast-openai-smoke.json
```

Gemini GenerateContent:

```bash
export GEMINI_API_KEY="YOUR_KEY"
export GEMINI_MODEL="YOUR_GEMINI_MODEL"
python3 mvp/run_mvp.py --agent-backend gemini --smoke \
  --gemini-temperature 0 --gemini-seed 7 \
  --agent-cache /private/tmp/token-sast-gemini-smoke-cache.json \
  --output /private/tmp/token-sast-gemini-smoke.json
```

Codex CLI session:

```bash
codex login status
python3 mvp/run_mvp.py --agent-backend codex-cli --smoke \
  --model gpt-5.6-luna --codex-role-policy efficient \
  --agent-cache /private/tmp/token-sast-codex-cli-smoke-cache.json \
  --output /private/tmp/token-sast-codex-cli-smoke.json
```

여기서 OpenAI backend는 별도 API key로 Responses API를 호출한다. Gemini도 별도 API key와 cache identity를 사용한다. Codex CLI backend는 저장된 ChatGPT 로그인을 재사용하지만 역할마다 격리된 ephemeral 세션을 만들며 provider 간 자동 fallback은 없다.

## 안전·재현성 경계

- Clang AST는 `compile_commands.json`을 읽을 수 있지만, 현재 합성 실행은 독립 translation unit 모드다. 실제 Userland에서는 compile database와 snapshot을 먼저 고정해야 한다.
- C++ overload direct call은 AST declaration ID로 구분한다. 함수 포인터는 `indirect-call`, 매크로 호출은 `macro-direct` 또는 unresolved 근거로 남긴다.
- Entry Point의 non-static 함수 휴리스틱은 후보 카탈로그다. callback 등록은 API별 인자 위치를 정규식만으로 확정할 수 없어, 등록 인자에서 식별된 함수들을 `confidence: 0.55` 후보로 보존한다. 주석·문자열 속 가짜 등록은 제외하지만 실제 3개 선정 전 exported symbol, callback 등록, IPC 경계를 Userland AST/build 정보로 검증해야 한다.
- Clang graph의 `analysis_context_id`에는 경로를 정규화한 compile command, compiler version과 mapper policy fingerprint가 포함된다. source-only `repository_id`와 build-profile identity를 구분한다.
- `compile_commands.json`은 실행 데이터로 취급한다. AST Mapper와 Analyzer는 셸을 사용하지 않으며, native plugin 로딩(`-Xclang`, `-fplugin`, `-fpass-plugin`)과 response/config 파일 확장 옵션을 실행 전에 거부한다. 깨진 compile DB도 전체 파이프라인을 중단시키지 않고 명시적 invalid-context 근거로 남긴다.
- SQLite lease queue는 같은 호스트 또는 신뢰 가능한 공유 POSIX 파일시스템의 프로세스 소유권용이다. 여러 머신의 범용 분산 큐로 주장하지 않는다.
- Clang Analyzer warning은 독립 근거만 추가한다. warning 없음은 안전 증명이 아니며, timeout·tool error도 기존 finding 판정을 바꾸지 않는다.
- 동적 Clang 심층 검증을 켜면 저장된 Clang 결과는 초기 후보 입력에서 제외된다. 이때 기본 후보는 Cppcheck·Semgrep·독립 AI/spec 수집이고 Clang은 Validator 이후에만 실행된다.
- Gemini의 seed는 절대적인 bit-identical 재현성을 보장하지 않는다. 응답의 `modelVersion`, cache identity, role schema/prompt, token usage를 함께 기록한다.
- 현재 환경에는 `OPENAI_API_KEY`, `GEMINI_API_KEY`가 없어 실제 유료 smoke 호출은 실행하지 않았다. 요청 형식과 키 미존재 사전 차단은 오프라인 테스트로 검증했다. Codex CLI smoke는 ChatGPT 로그인 기반 별도 결과로 검증한다.

## 3배치 전체 실행 전 점검 조건

현재 선정은 regex Mapper의 한계를 명시한 재현 가능한 MVP 결과다. 3배치 전체 결과를 최종 실험으로 보고하기 전에 다음을 점검한다.

1. 대상 commit/submodule/build profile과 안전성 검사를 통과한 `compile_commands.json` 고정
2. AST parse 성공률과 unresolved indirect/macro edge 비율 측정
3. Entry Point 후보의 provenance 수동 확인
4. property별 Critical Operation registry 검토
5. 실제 배치에 사용할 provider 1개 이상에서 네 역할 smoke 성공(Codex CLI, OpenAI 또는 Gemini)
6. batch 카탈로그를 결과를 보지 않은 사전 기준으로 평가한 뒤 3개 선택

## 연구 근거

- [VulnGym: Benchmarking Coding Agents for Repository-Level Vulnerability Detection](https://arxiv.org/abs/2608.02001)
- [LocAgent: Graph-Guided LLM Agents for Code Localization](https://aclanthology.org/2025.acl-long.426/)
- [Benchmarking LLMs and LLM-based Agents in Practical Vulnerability Detection for Code Repositories](https://aclanthology.org/2025.acl-long.1490/)
- [VulAgent: Hypothesis-Validation based Multi-Agent Vulnerability Detection](https://arxiv.org/abs/2509.11523)
- [Gemini GenerateContent API](https://ai.google.dev/api/generate-content)
