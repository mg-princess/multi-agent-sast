# 실제 Multi-Agent SAST 실행부

## 현재 결과

SAST MVP에 실제 모델을 호출할 수 있는 Multi-Agent backend를 추가했다. `raspberrypi/userland`의 의미 배치 3개 선정과 선택 배치 1개 Codex CLI cold/warm canary까지 완료했으며, 실행 근거는 `docs/stage3-userland-batch-selection-log.md`와 `docs/stage4-selected-batch-canary-log.md`에 기록했다.

실행 순서는 다음과 같다.

1. 결정적 Repository Mapper가 `rg`로 파일·함수·호출 메타데이터를 만든다.
2. Repository Specification Agent가 메타데이터만 받아 프로젝트용 source/sink/barrier 규격을 제안한다.
3. 규격의 exact identifier source/sink/barrier만 안전하게 `rg` 검색으로 컴파일한다. sink match는 속성별 결정 규칙(비문자열 format, 동일 함수의 반복 free 등)을 통과할 때 낮은 신뢰도의 후보가 되며, 동일 위치의 기존 후보와 합쳐진다. 패턴 match만으로 취약점을 확정하지 않는다.
4. Cppcheck, Semgrep CE, 선택적 Clang Analyzer와 독립 AI 후보를 결정적으로 정규화·중복 제거한다.
5. 위험도 라우팅을 통과한 후보만 Candidate/Explorer Agent가 함수 요약 단위로 분석한다. tracked value가 callee 인자로 넘어갈 때만 고유 심볼을 온디맨드 확장한다.
6. 같은 후보만 별도 Path Validator Agent가 source control, sink reachability, barrier와 required condition을 검증한다. 모순된 `confirmed`는 결정적 의미 gate가 `needs-review`로 내린다.
7. 결정적 Judge 라우터가 `needs-review`, 모순, critical 또는 불확실한 high 후보만 Judge/Reporter Agent에 보낸다. 나머지는 Path Validator 결과를 결정적으로 `report` 또는 `drop` 처리한다.

Repository Mapper, Orchestrator, 큐, 캐시, 지문과 종료 결정은 AI가 아니라 결정적 코드로 유지한다. 각 AI 역할은 별도 프롬프트와 strict JSON Schema를 사용한다.

## Backend

### OpenAI Responses backend

`mvp/token_sast/agent_backend.py`는 Python 표준 라이브러리만으로 `POST /v1/responses`를 호출한다.

- 역할별 `instructions`와 bounded JSON payload 사용
- `text.format.type: json_schema`, `strict: true` 사용
- 응답의 `usage.input_tokens`, `usage.output_tokens`, `usage.total_tokens` 기록
- 코드가 응답 저장소에 남지 않도록 `store: false` 사용
- refusal, incomplete response, HTTP/network 오류를 명시적 실패로 처리
- 실제 호출 실패 시 모의 Validator로 자동 전환하지 않음

요청 형식은 OpenAI의 [Structured Outputs 공식 문서](https://developers.openai.com/api/docs/guides/structured-outputs)와 [Responses API 명세](https://developers.openai.com/api/reference/resources/responses/methods/create)를 기준으로 했다.

현재 환경에는 `OPENAI_API_KEY`가 없어 실제 네트워크 스모크 테스트는 수행하지 못했다. 키가 없으면 요청을 보내기 전에 종료하며 출력 파일도 만들지 않는다.

### Replay backend

`experiments/sast-tools/agent-replay.json`은 동일한 역할별 JSON 계약을 재생한다. 이는 실제 AI가 아니므로 결과에 `backend: replay`, `mocked: true`가 기록된다. API 비용 없이 호출 순서, 조건부 라우팅, 캐시와 통계를 회귀 테스트하는 용도다.

### Gemini GenerateContent backend

`--agent-backend gemini`는 Python 표준 라이브러리만으로 Gemini `generateContent`를 호출한다. role instructions는 `systemInstruction`, canonical payload는 user content, strict role schema는 `responseJsonSchema`로 전달한다. 요청은 `store: false`, candidate 1개로 제한하며 usage, `modelVersion`, `responseId`를 공통 Agent 결과로 정규화한다. API key는 `x-goog-api-key` header에만 넣고 cache identity와 결과에는 저장하지 않는다.

OpenAI와 Gemini는 provider별 cache identity가 달라 응답이 섞이지 않는다. 두 provider 모두 별도 API key가 필요하다.

### Codex CLI session backend

`--agent-backend codex-cli`는 저장된 ChatGPT 로그인을 재사용해 역할마다 독립적인 `codex exec` 세션을 만든다. API key 환경변수는 하위 프로세스에서 제거하며, 로그인 상태가 `Logged in using ChatGPT`가 아니면 첫 역할 호출 전에 종료한다.

- 기본 모델: `gpt-5.6-luna`
- 기본 역할 정책: Specification `low`, Explorer `medium`, Validator `high`, Judge `max`
- `--codex-role-policy uniform`일 때만 `--codex-reasoning-effort` 값을 모든 역할에 동일 적용
- 역할마다 `--ephemeral` 새 세션 사용
- 저장소를 workspace로 제공하지 않고 비어 있는 임시 디렉터리에서 `--sandbox read-only`로 도구 동작을 읽기 전용으로 제한
- `--ignore-user-config`로 응답에 영향을 주는 개인 설정 배제
- 역할 JSON Schema를 `--output-schema`로 전달하고 최종 메시지를 다시 공통 계약으로 검증
- JSONL `turn.completed.usage`의 exact input/output/cached/reasoning token 기록. reasoning token은 output token의 부분집합으로 별도 표시하며 total에 이중 합산하지 않음
- `thread.started.thread_id`를 역할 호출의 response id로 기록

`--agent-max-output-tokens`는 Codex CLI에 직접 적용되는 출력 상한이 아니다. Codex CLI가 해당 플래그를 제공하지 않으므로 호출 전 예산 예약값으로만 사용되며, 결과의 재현성 메타데이터에 `max_output_tokens_enforced: false`가 명시된다. 실제 사용량이 예산을 넘으면 기존 overrun 통계와 smoke 실패로 드러난다.

## 실행 방법

Replay Multi-Agent 전체 실행:

```bash
python3 mvp/run_mvp.py --agent-backend replay \
  --max-agent-calls 50 --max-estimated-tokens 100000 \
  --output experiments/sast-tools/results/mvp-multi-agent-results.json
python3 mvp/evaluate_mvp.py \
  --result experiments/sast-tools/results/mvp-multi-agent-results.json
```

실제 OpenAI Multi-Agent 실행:

```bash
export OPENAI_API_KEY="YOUR_KEY"
python3 mvp/run_mvp.py --agent-backend openai --model gpt-5.6 \
  --output experiments/sast-tools/results/mvp-openai-results.json
```

ChatGPT 포함 사용량을 쓰는 Codex CLI Multi-Agent 실행:

```bash
codex login status
python3 mvp/run_mvp.py --agent-backend codex-cli \
  --model gpt-5.6-luna --codex-role-policy efficient \
  --output experiments/sast-tools/results/mvp-codex-cli-results.json
```

Codex CLI 실제 최소 smoke:

```bash
python3 mvp/run_mvp.py --agent-backend codex-cli --smoke \
  --model gpt-5.6-luna --codex-role-policy efficient
```

실제 Gemini Multi-Agent smoke 실행:

```bash
export GEMINI_API_KEY="YOUR_KEY"
python3 mvp/run_mvp.py --agent-backend gemini --smoke \
  --model "$GEMINI_MODEL" --gemini-temperature 0 --gemini-seed 7 \
  --output /private/tmp/token-sast-gemini-smoke.json
```

`--smoke`는 네 역할 계약 자체를 확인하기 위해 Judge를 예외적으로 `always` 라우팅하며 candidate/function/call/output 안전 상한과 fresh cache/output을 요구한다. 직접 API backend는 6,000 token, 기본 Codex CLI session은 에이전트 기본 문맥과 reasoning token을 포함해 100,000 token admission budget을 사용한다. 이 예산은 토큰 절약 성과가 아니라 runaway 방지용 안전장치다. 네 역할이 모두 완료되지 않거나 실제 usage가 budget을 넘으면 실패한다. 상세 graph/batch/Clang 실행은 `docs/semantic-batching-runtime.md`를 참고한다.

2026-08-10 실제 Codex CLI cold smoke는 `codex-cli 0.146.0`, `gpt-5.6-luna`, reasoning `max`로 네 역할을 모두 완료했다. Agent session exact usage는 input 70,488, output 9,381(그중 reasoning 8,216), 합계 79,869 token이며 overrun은 0이었다. 해당 cold 실행과 동일한 prompt/schema/payload/cache identity로 warm 재실행했을 때 Agent cache 4/4와 함수 cache 1/1이 적중해 새 Codex 역할 세션은 0회, 절약된 session token은 79,869였다. 이 수치는 Luna alias와 당시 CLI version에 묶인 smoke 관찰값이며 실제 Userland 배치 비용 추정치로 일반화하지 않는다.

기본 모델은 provider별 `OPENAI_MODEL`, `GEMINI_MODEL` 환경 변수 또는 `--model`로 변경할 수 있다. Codex CLI backend는 `--model`, `--codex-role-policy`, `--codex-reasoning-effort`를 사용한다. API 키는 파일, 캐시, 결과 또는 로그에 저장하지 않는다.

재현성 실험에서는 날짜가 붙은 모델 snapshot을 지정해야 한다. `gpt-5.6`처럼 날짜가 없는 alias를 사용하면 실행 전 경고를 출력하고 결과의 `multi_agent.reproducibility`에 `alias-or-unversioned`와 수동 cache 무효화 정책을 기록한다. Alias 대상이 바뀐 뒤에는 Agent cache를 비우거나 새로운 cache 경로를 사용해야 이전 응답과 새 응답이 섞이지 않는다. 날짜 snapshot은 `dated-snapshot`, replay fixture는 fixture 내용 hash에 기반한 `content-addressed-replay`로 기록된다.

## 호출·캐시 결과

합성 테스트의 conditional-Judge cold replay 실행은 다음 14개 역할 호출을 수행한다.

- Repository Specification: 1회
- Candidate/Explorer: 6회
- Path Validator: 6회
- Judge/Reporter: 1회, 단 6개 중 불확실한 3개만 payload에 포함

같은 입력으로 warm replay 실행 시 함수 요약 cache hit 6/6, Agent 응답 cache hit 14/14가 발생하며 새 Agent 호출은 0회다. replay fixture가 기록한 10,143 token 상당의 호출을 재사용한다. `python3 mvp/run_orchestration_ablation.py`는 always-Judge cold, conditional-Judge cold/warm을 재현하고 `experiments/sast-tools/results/orchestration-ablation/`에 JSON과 Markdown 결과를 만든다.

Specification 기반 `rg` 수집은 합성 입력에서 sink 후보 4개를 새로 생성해 기존 12개 후보와 합친다. 중복 제거 후 고유 후보는 여전히 6개이며, 안전한 고정 format `printf`와 첫 번째 단독 `free` 등 세 관찰은 후보로 만들지 않는다.

낮은 위험·낮은 불확실성·dangerous sink 미도달 후보에 대한 별도 통합 테스트에서는 Specification Agent만 호출되고 Candidate/Explorer와 Path Validator는 모두 생략된다.

Agent 응답 캐시는 다음을 키로 사용한다.

```text
backend endpoint 또는 CLI version/model/response settings/request contract
+ role + prompt hash + schema hash + canonical payload hash
```

같은 모델이라도 `max_output_tokens`처럼 응답에 영향을 주는 요청 설정이 달라지면 기존 Agent 응답 cache를 재사용하지 않는다.

토큰 절약의 본체는 중복 제거, 위험도 라우팅, 함수 단위 공개, 조건부 Judge, 역할별 reasoning effort와 캐시다. 별도로 모든 cache miss Agent 호출은 전송 전에 호출 횟수와 토큰 안전 예산을 검사한다. 입력은 문자의 1/4로 추정하고 출력은 backend의 최대 출력 token 전체를 예약한다. 성공 후 실제 usage로 정산하며 cache hit은 예산을 소비하지 않는다. 전송 후 timeout처럼 실제 usage를 알 수 없는 실패는 시도 1회와 예약 token 전체를 차감한다. Specification이 차단되면 정적 후보는 보존하되 전부 `unprocessed_candidates`로 남기고, Judge가 차단되면 AI Judge가 필요했던 후보만 `deferred_findings`로 남긴다.

## 아직 남은 범위

- OpenAI와 Gemini backend는 요청 생성과 응답 처리를 모의 HTTP 테스트로 검증했지만 현재 환경에 두 API key가 없어 실제 유료 호출은 아직 확인하지 못했다. Codex CLI backend는 ChatGPT 로그인 기반으로 별도 smoke 결과를 기록한다.
- Repository Specification의 exact identifier source/sink/barrier는 `rg` 근거·후보 수집에 사용된다. 현재 속성별 후보 형태는 MVP의 네 sink에 한정되며, 자연어·정규식 규격과 Semgrep 규칙 자동 생성은 아직 없다.
- `--mapper clang`은 AST declaration identity로 direct call과 C++ overload를 해석하고 caller/callee graph를 만든다. 실제 Userland의 조건부 컴파일 정확도는 고정된 `compile_commands.json`에서 별도로 측정해야 한다. 함수 포인터와 해석되지 않은 매크로는 unresolved로 보존한다.
- 반복 Explorer는 caller/callee graph query를 지원하지만 tracked-value caller 역추적 전체는 아직 구현하지 않았다.
- 실제 `raspberrypi/userland` 조사와 의미 배치 3개 선정은 다음 단계다.
