# Raspberry Pi Userland용 토큰 효율적 Multi-Agent SAST

| 항목 | 내용 |
|---|---|
| 작성자 | 김민기 |
| 과정 | BoB 15기 보안컨설팅 |
| 작성일 | 2026-08-11 |
| 분석 대상 | [raspberrypi/userland](https://github.com/raspberrypi/userland) |
| 대상 commit | `a54a0dbb2b8dcf9bafdddfc9a9374fb51d97e976` |
| 프로젝트 저장소 | [mg-princess/token-efficient-multi-agent-sast](https://github.com/mg-princess/token-efficient-multi-agent-sast) |

## 핵심 차별성

이 MVP는 Cppcheck, Semgrep CE와 Clang Analyzer 위에 오케스트레이션 계층을 더한다. 각 도구의 경고를 독립적인 후보 근거로 모은 뒤 저장소 구조와 역할별 AI 검증으로 우선순위와 보고 여부를 정한다.

| 비교 대상 | 일반적인 처리 방식 | 본 MVP의 차이 |
|---|---|---|
| Cppcheck | 빠르고 결정적인 메모리·경로 경고를 생성한다. | 경고를 공통 finding으로 바꾼 뒤 같은 원인의 반복 위치를 family로 합친다. 필요한 경로 조건만 후속 검증한다. |
| Semgrep CE | 위험 API와 구문 패턴을 규칙으로 찾는다. | API 일치는 후보 생성 근거로 사용한다. tracked value, caller 경로, attacker control과 barrier까지 확인된 후보만 판정을 올린다. |
| Clang Analyzer | 컴파일 문맥을 사용해 경로 민감 진단을 생성한다. | 검증 대상을 Validator 이후의 고위험·불확실 후보로 제한하고 독립 심층 근거가 필요할 때 호출한다. |
| CodeQL | 데이터베이스와 질의 팩을 구축해 source-to-sink 흐름을 분석한다. | macOS MVP에서는 `rg`·부분 AST·온디맨드 그래프 질의로 작은 실행 경로를 구성했다. 전체 데이터 흐름 분석은 CodeQL의 영역으로 남겨뒀다. |
| 단발 LLM 분석 | 파일이나 큰 context를 한 번에 전달하고 하나의 모델이 후보 생성과 판정을 함께 수행한다. | Specification, Explorer, Validator, Judge를 분리하고 strict JSON Schema와 결정적 semantic gate로 역할 간 경계를 고정했다. |
| 단순 SAST 결과 병합 | 여러 도구의 경고를 한 목록에 모아 도구 수나 중복 횟수로 우선순위를 정한다. | root-cause 중복 제거, 위험도 큐, 조건부 역할 호출과 `report/defer/drop` 판단으로 증거 완전성을 따로 평가한다. 도구 수는 독립 근거의 개수로만 기록한다. |

코드 분할 기준은 `(Entry Point, security property)`별 EP→CO 부분 호출 그래프다. 배치 경계는 디렉터리 크기나 파일 수보다 호출 관계와 보안 속성으로 정한다. Explorer에는 후보와 연결된 함수만 점진적으로 공개한다. `function + tracked value + property + body hash`가 같은 분석은 공용 cache에서 재사용한다.

정적 도구의 탐지 공백을 보완하는 경로도 범위를 정해 구현했다. Repository Specification Agent가 프로젝트 고유 source·sink·barrier를 제안하면 결정적 수집기가 해당 symbol을 `rg`로 다시 검색해 새로운 후보를 만든다. 속성별 생성 규칙을 충족하고 파일, 함수, 행 번호와 일치 근거가 있는 관찰만 finding으로 들어간다. Explorer는 이렇게 생성된 후보와 기존 도구 후보의 함수 간 경로를 추적한다. Explorer의 권한은 근거가 있는 후보의 경로 탐색까지다. 이 경계는 토큰 사용량과 환각 후보를 억제하고 같은 입력의 재현성을 유지하려는 선택이다.

실제 cold 비교에서 이 구조는 동일한 null-dereference root cause 2개를 유지하면서 후보를 9개에서 2개로 줄였다. 역할 호출은 20회에서 6회로, 모델 세션 token은 417,739에서 118,367로 감소했다. 최적화 실행의 status는 더 보수적으로 바뀌었다. 이번 비교가 측정한 범위는 탐색 비용과 root-cause 보존이며 탐지 정확도 비교는 후속 실험 과제로 남아 있다. 확인된 차별점은 저장소 탐색 범위와 역할 호출을 제어하고 후보 근거·불확실성·비용을 함께 기록한다는 점이다.

## 1. 요약

이 프로젝트는 오래된 대규모 C/C++ 저장소인 `raspberrypi/userland`를 분석하는 실행 가능한 SAST MVP다. 정적 도구가 취약점 후보를 수집하면 Orchestrator가 분석에 필요한 함수만 골라 역할별 AI 에이전트에 전달한다. Candidate/Explorer는 보안 가설을 확장한다. Path Validator는 source-to-sink 경로와 방어 조건을 검증하고 Judge/Reporter는 최종 보고 여부를 정한다.

모델 입력 범위는 Entry Point에서 Critical Operation까지 이어지는 부분 호출 그래프와 후보 관련 코드로 제한했다. 관련 코드는 필요한 순서대로 공개한다. `function + tracked value + property` 요약 캐시와 역할 응답 캐시가 같은 함수와 값의 반복 분석을 줄인다. 최종 판정은 정적 경고와 AI 응답을 독립 근거로 함께 평가한다.

합성 fixture에서는 기대 finding 6건과 안전 대조군 0건을 재현했다. 실제 Userland에서는 EP→CO 의미 배치 3개를 선정해 6개 root-cause 후보를 분석했다. 첫 분석 결과는 confirmed 2건, needs-review 3건, rejected 1건이었다. unbounded-copy 후보 3건은 Clang AST와 caller 역추적으로 다시 확인했다. 그 결과 1건을 기각하고 1건을 보고 대상에서 제외했으며 1건만 `needs-review/report`로 남겼다.

실제 Codex CLI 모델로 실행한 cold 비교에서는 처리할 후보가 9개에서 2개로 줄었다. 역할 호출은 20회에서 6회로 70.00%, 모델 세션 토큰은 417,739에서 118,367로 71.66% 감소했다. 두 root cause는 모두 유지됐다. 최적화 실행의 판정은 더 보수적으로 바뀌었다. 이 결과는 오케스트레이션 비용 절감과 root-cause 보존을 보여준다. 판정 품질의 동등성과 저장소 전체 precision/recall은 아직 측정 전이다.

## 2. 문제와 목표

기존 SAST는 빠르고 결정적이지만 프로젝트 고유 래퍼나 긴 함수 간 흐름, 입력 통제 가능성을 놓칠 수 있다. LLM은 의미 추론에 유리하다. 저장소 전체를 읽으면 토큰 사용량과 중복 분석, 오탐이 늘어난다는 문제도 있다.

이 문제를 다음 원칙으로 풀었다.

1. 정적 도구는 후보를 넓게 모으고 경로·조건 검증을 거쳐 기술 상태를 정한다.
2. 코드 분할 기준으로 Entry Point와 보안 속성을 사용한다.
3. 후보 판단에 필요한 함수와 값의 흐름만 에이전트에 공개한다.
4. 공용 스키마와 캐시로 같은 코드의 반복 분석을 줄인다.
5. 검증이 필요한 후보에만 Validator, Judge와 Clang Analyzer를 호출한다.
6. 위치, 경로, 방어 로직, 남은 가정과 실행 통계를 JSON 결과에 남긴다.

설계는 RepoAudit의 온디맨드 탐색·함수 요약·캐시·경로 검증과 IRIS의 `AI 규격 생성 → 결정적 후보 수집 → AI 오탐 검증` 구분을 결합했다. 그래프 기반 위치 탐색은 LocAgent, EP→CO→Trace 관점은 VulnGym, 가설과 검증을 나누는 역할 구조는 VulAgent의 문제 설정과 맞닿아 있다.

## 3. 전체 구조

```mermaid
flowchart TD
    R["C/C++ repository"] --> M["Repository Mapper\nregex + optional Clang AST"]
    R --> T["rg / Cppcheck / Semgrep CE"]
    S["Repository Specification Agent"] --> D["Deterministic specification collection"]
    M --> B["EP → CO semantic batches"]
    T --> N["Common finding normalization"]
    D --> N
    N --> X["Root-cause deduplication"]
    X --> Q["Risk-prioritized queue"]
    B --> Q
    Q --> E["Candidate / Explorer"]
    E <--> C["Function + value + property cache"]
    E --> V{"Path validation needed?"}
    V -->|yes| P["Path Validator"]
    V -->|no| J["Deterministic decision"]
    P --> A{"High-risk or uncertain?"}
    A -->|yes| CA["Clang Static Analyzer"]
    A -->|no| JR["Judge / Reporter"]
    CA --> JR
    J --> O["Finding JSON + statistics"]
    JR --> O
```

Python Orchestrator 하나가 후보 소유권, 위험도 큐, 캐시, 역할 호출과 종료 조건을 관리한다. MVP에서는 논리적 역할 분리와 독립 AI 세션을 사용하며 상주 프로세스는 Orchestrator 하나다. `codex-cli` 백엔드는 Repository Specification, Explorer, Validator, Judge를 서로 독립된 ephemeral Codex 세션으로 호출하므로 역할별 컨텍스트와 출력 계약은 분리된다.

### 역할

| 역할 | 책임 | 현재 경계 |
|---|---|---|
| Orchestrator | 후보 정규화, 우선순위, 캐시, 호출 라우팅, 종료 | 실행 제어를 맡고 보안 판정은 semantic gate에 맡긴다. |
| Repository Mapper | 파일·함수·타입·호출 관계·EP·CO 색인 | AST 해석 범위는 선택한 translation unit이며 나머지는 regex 지도를 사용한다. |
| Repository Specification | 프로젝트별 source·sink·barrier 제안 | 제안 symbol은 결정적 검색을 거친 뒤 finding 후보가 된다. |
| Candidate/Explorer | tracked value와 source·sink·barrier 탐색 | 공개 범위 밖의 사실은 unresolved로 남긴다. |
| Path Validator | 공격자 통제, sink 도달, 경로와 방어 조건 검증 | 공급된 정적 증거만 검증한다. |
| Judge/Reporter | `report`, `defer`, `drop` 결정과 설명 통합 | 앞선 단계가 제공한 경로 증거를 기준으로 보고 여부를 정한다. |
| Clang Analyzer | 선택 후보의 독립 경로 진단 | 진단 0건은 독립 근거 0건으로 기록한다. |

## 4. 의미 배치

이 프로젝트의 batch는 외부 진입점 하나와 특정 보안 속성으로 묶은 부분 호출 그래프다. 진입점에서 위험 연산까지 이어질 가능성이 있는 함수만 한 배치에 포함한다.

```text
1 semantic batch
= (Entry Point, security property)
+ [EP forward reachability ∩ property-specific CO reverse reachability]
```

Entry Point에는 `main`, exported function, callback handler가 포함된다. Critical Operation은 `strcpy`, 포인터 역참조, 비고정 format처럼 속성별로 위험한 연산이다. 이 교집합은 가능 경로를 좁히는 분석 경계다. 완전한 데이터 흐름은 후속 Path Validator가 검증한다. 큰 배치는 함수 수, LOC와 예상 token을 보고 execution shard로 다시 나눌 수 있다.

Userland 지도는 654개 파일과 4,403개 함수를 포함한다. 도구 후보 존재 여부, EP 신뢰도, 보안 속성 영향, 경로 해석률, 배치 크기와 속성 다양성을 점수화해 다음 세 배치를 선정했다.

| 순위 | 배치 ID | Entry Point | 속성 | 함수 | 독립 도구 후보 |
|---:|---|---|---|---:|---:|
| 1 | `batch-ddd3637cda8ec0c7` | `dtoverlay_main.c:main` | unbounded-copy | 11 | 3 |
| 2 | `batch-820562ea1ac71695` | `vchiq_test.c:main` | null-dereference | 5 | 9 sites → 2 families |
| 3 | `batch-27ab9421ac1029c8` | `hello_fft.c:main` | uncontrolled-format-string | 4 | 1 |

선정 정책 버전은 `ep-co-tool-evidence-v2`다. 정확한 함수 목록과 점수는 `experiments/userland/results/batch-selection.json`에 고정했다.

## 5. 후보 수집과 공통 스키마

필수 후보 수집기는 `rg`, Cppcheck 2.21.0, Semgrep CE 1.172.0이다. Clang Static Analyzer 21.0.0은 위험하거나 불확실한 후보에만 쓰는 선택 검증기다. CodeQL CLI 2.26.2는 당시 macOS 번들에서 C/C++ 데이터베이스 생성에 필요한 플랫폼 파일이 빠져 있어 필수 경로에서 제외했다. 실패 원인은 해당 실행 환경의 도입 조건으로 확인했다. CodeQL 탐지 성능은 미측정 항목이다.

합성 C fixture 6종과 안전 대조군을 사용한 선행 비교 결과는 다음과 같다.

| 도구 | 탐지 범위 | 안전 대조군 경고 | 관찰 시간 |
|---|---:|---:|---:|
| Cppcheck | 3/6 | 0 | 최초 약 0.85초, 재실행 약 0.02초 |
| Clang Analyzer | 2/6 | 0 | 약 0.21초 |
| Semgrep CE + custom rules | 4/6 | 0 | 약 22초 |
| CodeQL CLI | 측정 불가 | N/A | C/C++ DB 생성 실패 |

각 도구의 출력을 공통 finding JSON으로 바꾼다. 주요 필드는 ID, 종류, 심각도, 신뢰도, 기술 상태, 위치, source, sink, path, barrier, required condition, evidence, origin과 metadata다. 엄격한 JSON Schema는 `mvp/schemas/finding.schema.json`과 `mvp/token_sast/agent_schemas/`에 있다.

도구별 후보를 정규화한 뒤 취약점 종류, 경로, 함수와 sink를 canonical fingerprint로 묶는다. 같은 원인의 반복 site는 한 family로 합치지만 원래 finding ID와 위치는 `coalesced_candidates`에 보존한다.

## 6. 토큰 절약 정책

프로젝트 전용 Skill은 `skills/token-efficient-sast/`에 구현했다. prompt 길이보다 모델에 공개하는 코드량과 역할 호출 수를 줄이는 데 초점을 뒀다.

### 점진적 코드 공개

첫 요청에는 파일 목록, 함수 signature, 위치, 호출 edge와 도구 근거만 제공한다. 판단에 더 많은 정보가 필요할 때에만 제한된 evidence line이나 다음 함수 요약을 연다. Explorer가 사용할 수 있는 도구는 한 번에 하나의 허용된 그래프 질의로 제한된다.

### 함수 보안 요약과 공용 캐시

요약에는 입력과 출력, tracked value 변화, 호출, source, sink, barrier, unresolved edge와 근거 위치가 들어간다. 함수 경계를 넘을 때는 tracked value가 실제 call argument에서 callee parameter로 전달되는지 확인한다.

함수 요약 cache key는 다음 요소를 사용한다.

```text
repository + path + function + body hash + tracked value + security property
```

함수 본문이 달라지면 body hash가 바뀌고 새 요약을 만든다. Agent 응답 cache에는 backend와 model, 역할, prompt hash, schema hash, canonical payload hash, output token 설정처럼 응답에 영향을 주는 값이 포함된다.

### 조건부 역할 호출과 종료

낮은 위험 후보는 정적 근거만 보존한다. sink 도달, 도구 간 충돌, 높은 불확실성이나 중요 조건 미확인 상태일 때 Path Validator를 호출한다. Validator 결과만으로 충분한 후보는 결정적으로 처리하고 불확실성이 큰 후보만 AI Judge에 보낸다. Clang Analyzer의 범위는 그보다 좁다.

Judge 라우팅은 세 모드를 지원한다. `always`는 모든 검증 결과를 AI Judge에 보내며 기준선 실험에 사용한다. `conditional`은 `needs-review`까지 AI에 보낸다. `risk-only`는 semantic conflict, 모델 verdict 불일치, critical 또는 불확실한 high 후보만 AI에 보내고 일반 `needs-review`는 결정적으로 `defer`한다. 논리적 Judge 역할은 유지하면서 Codex 독립 세션의 고정비를 줄이는 모드다.

새 함수나 보안 사실이 더 나오지 않는 fixpoint, 함수·후보·그래프 질의·역할 호출 한도, unresolved boundary 중 하나에 도달하면 탐색을 끝낸다. 종료 사유는 결과 JSON에 기록한다. hard cap은 runaway를 막는 안전장치다. 실제 절감은 점진 공개, 중복 제거, 조건부 호출과 cache hit에서 나온다.

## 7. 판정 정책

Path Validator의 `confirmed` 응답은 결정적 semantic gate를 한 번 더 거친다. gate는 sink 도달, 완전한 source-to-sink 경로, 유효 barrier 부재, 원본 required condition의 정확한 평가를 검사한다. 입력 기반 속성이라면 attacker control도 확인한다. 조건이 모순되거나 빠졌으면 `needs-review`로 내리거나 기각한다.

기술 상태와 보고 결정은 별개다.

| 기술 상태 | 보고 결정 | 의미 |
|---|---|---|
| `confirmed` | `report` | 현재 정책의 경로와 필수 조건을 모두 통과한 강한 판정 |
| `needs-review` | `report` | 유효한 SAST 위험 후보이며 추가 검증이 필요함 |
| `needs-review` | `defer` | 증거가 부족해 보류 결과로 보존함 |
| `needs-review` | `drop` | 증거 검토 후 해당 취약점 유형의 보고 대상에서 제외함 |
| `rejected` | `drop` | 필수 보안 조건이 코드상 거짓으로 확인됨 |

`needs-review/report`는 코드상 위험이 구체적이어서 보고하되 필수 조건 일부가 열린 상태를 뜻한다. 런타임 재현은 선택적인 강화 증거로 사용한다. 공격자 통제와 권한 경계는 기술적 메모리 결함과 분리해 심각도와 악용 가능성에 반영한다.

## 8. 합성 MVP 검증

합성 테스트는 Cppcheck 3건, Clang 2건, Semgrep 4건, 합성 AI 후보 3건을 정규화 입력으로 사용했다. 중복 제거 뒤 기대 finding 6건이 남았고 안전 대조군 finding은 0건이었다.

| 항목 | 결과 |
|---|---:|
| 기대 finding | 6/6 |
| 안전 대조군 | 0 |
| warm 함수 요약 cache | 6/6 hit |
| replay cold 역할 호출 | 14 |
| replay warm 신규 역할 호출 | 0 |
| 종료 사유 | `fixpoint_no_new_functions_or_security_facts` |

Replay는 고정 응답을 이용한 오케스트레이션 회귀 테스트다. 실제 모델 품질과 비용은 cold 실험에서 따로 측정했다. 중복 제거 전 후보 16개에 Explorer와 Validator를 모두 호출하는 단순 counterfactual은 34회로 추정된다. 이 수치는 비교용 계산값이다.

## 9. Userland 세 배치 결과

실제 역할 호출은 ChatGPT 로그인 상태의 Codex CLI 0.146.0과 `gpt-5.6-luna` 모델 별칭을 사용했다. 인증은 Codex CLI에 저장된 ChatGPT 로그인을 사용했다.

| 배치 | 원인 후보 | confirmed | needs-review | rejected | warm 신규 AI 호출 | warm 재사용 토큰 |
|---|---:|---:|---:|---:|---:|---:|
| unbounded-copy | 3 | 0 | 3 | 0 | 0 | 152,106 |
| null-dereference | 2 | 2 | 0 | 0 | 0 | 97,743 |
| uncontrolled-format-string | 1 | 0 | 0 | 1 | 0 | 53,697 |
| 합계 | 6 | 2 | 3 | 1 | 0 | 303,546 |

null-dereference 두 후보는 `vchiq_test.c:953`과 `vchiq_test.c:1068`이다. 두 경로 모두 `malloc` 실패 뒤 반환값이 `params`에 저장되고 null check 없이 역참조된다. 메모리 할당 실패 시 프로세스 crash 또는 자원 고갈로 이어지는 경로이며 severity는 medium으로 평가했다.

`hello_fft.c:63`의 `printf(Usage)` 후보는 기각했다. `Usage`의 값은 고정 문자열 리터럴이며 외부 제어 format 조건은 거짓이다. API 이름으로 생성된 후보를 값의 기원까지 추적해 제거한 사례다.

unbounded-copy 세 후보는 첫 실행에서 `strcpy` sink까지 확인했다. 대상 타입과 배열 크기, caller 입력 경로가 부족해 모두 needs-review로 남았다. 이 한계 때문에 Clang AST 타입 질의와 caller 방향 역추적을 추가했다.

## 10. AST와 caller 역추적 재검증

선정된 unbounded-copy 배치의 translation unit 두 개를 Clang AST로 다시 색인했다.

| 항목 | 값 |
|---|---|
| 대상 파일 | `helpers/dtoverlay/dtoverlay.c`, `host_applications/linux/apps/dtoverlay/dtoverlay_main.c` |
| Clang | Apple clang 21.0.0 |
| 추가 include | `-Iopensrc/helpers/libfdt`, `-Ihelpers/dtoverlay` |
| AST 성공/실패 | 2/0 translation units |
| Mapper | `clang-ast-json` |
| 분석 문맥 | `context-32d77c52c25511ba` |

함수 매개변수 타입과 배열 용량, callsite argument와 callee parameter binding을 저장하도록 Mapper를 보강했다. callee 값에서 caller 인자로 거슬러 올라가며 `param_val = strchr(arg, '=')`, `argv[i]`, `argv + offset`의 입력 기원을 보존한다. Explorer에는 범위가 제한된 `get_value_facts`와 `trace_callers` 질의를 제공했다. 명시적으로 전달된 함수 포인터의 유일 target을 해석하고 callback·macro callsite provenance도 기록한다.

### 최신 판정

| Finding | 위치 | 최신 판정 | 해석 |
|---|---|---|---|
| `SAST-7F76C9FAEB48` | `dtoverlay.c:1113` | rejected/drop, 0.90 | `target_path`는 `char[256]`이고 직전 길이 검사가 복사 범위를 막는다. |
| `SAST-A15F70E1362E` | `dtoverlay.c:1402` | needs-review/drop, 0.97 | 할당식이 `strlen(name)+1`에 해당하는 목적지 용량을 만든다. source-read 의문은 destination-overflow finding과 분리한다. |
| `SAST-2B3FA4140454` | `dtoverlay.c:1859` | needs-review/report, 0.88 | `char target_value[256]`에 길이 검사 없는 `strcpy`가 있고 caller가 `main(argv)`까지 이어진다. 유효 parameter 경로의 완전한 실행 가능성과 보안상 공격자 통제는 추가 검증 항목이다. |

마지막 후보는 정적 위험이 충분히 구체적이어서 `needs-review/report`로 남겼다. `confirmed` 판정에는 256바이트를 넘는 값의 유효 실행 경로와 신뢰 경계 밖 공격자 통제를 추가로 확인해야 한다. 메모리 손상의 런타임 재현은 선택적인 강화 증거다.

Clang Analyzer는 1402행과 1859행 후보에만 실행했다. 분석은 완료됐고 후보 위치와 겹치는 정규화 진단은 0건이었다. 결과에는 독립 경고 0건으로 기록했다.

## 11. Cold, warm과 실제 ablation

AST/caller 재검증 cold 실행은 실제 Codex 역할을 12회 호출했다. warm 실행에서는 함수 summary cache 3/3, Agent response cache 12/12가 적중해 신규 역할 호출이 0회였다. warm의 229,690 token은 캐시에 저장된 역할 세션 사용량을 재사용한 값이다.

토큰 효율성은 null-dereference 배치의 실제 cold 실행으로 비교했다. 단순 기준선과 최적화 프로필은 서로 독립적인 fresh cache를 사용했다.

| 항목 | site-level 기준선 | 최적화 | 감소율 |
|---|---:|---:|---:|
| 처리 후보 | 9 | 2 | 77.78% |
| 실제 역할 호출 | 20 | 6 | 70.00% |
| exact Agent session token | 417,739 | 118,367 | 71.66% |
| input token | 415,183 | 116,432 | 71.96% |
| 실행 시간 | 315.28초 | 106.95초 | 66.08% |

기준선은 중복 site를 유지하고 primary 함수 본문을 공개했다. 함수 요약 재사용을 끄고 모든 후보를 Validator와 Judge에 보냈다. 최적화 프로필은 root-cause family 병합, 점진적 함수 요약, 요약 공유와 조건부 Judge를 사용했다.

두 프로필은 같은 root cause 두 개를 유지했으며 판정 상태에는 차이가 있었다. 기준선은 같은 `do_ping_test` family의 중복 site 사이에서도 `confirmed`와 `needs-review`가 섞였다. 최적화는 두 family를 모두 `needs-review/defer`로 판단했다. 관측 결과는 비용 감소와 root-cause 보존까지다. 판정 품질과 precision/recall 비교에는 반복·다배치 실험이 더 필요하다. 이번 실험은 프로필당 한 번 실행했고 여러 최적화를 함께 적용했으므로 통계적 분산과 각 정책의 독립 기여도는 미측정 상태다.

후속 비용 검증에서 v3 최적화 결과의 역할별 사용량을 다시 분석했다. 총 118,367 token 중 input이 116,432였고, 일반 `needs-review` 두 건을 받은 Judge 세션 한 번이 20,010 token을 사용했다. 저장 결과에 `risk-only` 정책을 재적용하면 두 후보 모두 결정적 `defer` 대상이므로 예상 호출은 6회에서 5회, 예상 token은 118,367에서 98,357로 줄어든다. 이 값은 저장 결과를 이용한 16.90% 절감 예상치다. 새 fresh-cache 실측은 2026-08-11 Luna capacity 오류로 두 차례 중단돼 측정 대기 상태다. 전체 115개 오프라인 테스트와 충돌 후보 AI 라우팅 회귀 테스트는 통과했다.

원본 결과는 `experiments/userland/results/live-cold-ablation-null-v3/`에 있으며 SHA-256은 다음과 같다.

- site baseline: `ff782866da61f27526376b2ebcba00f55024abbd72c23eb3c64f44d6be29e0a6`
- optimized: `41510673ef5c531b9453f9aab45a684734175a3f5ff875237300765262599ece`

## 12. 모델 백엔드와 재현성

지원하는 backend는 `deterministic`, `replay`, `codex-cli`, `openai`, `gemini`다. 최종 실제 실험은 `codex-cli`를 사용했다. 자식 프로세스는 `OPENAI_API_KEY`와 `CODEX_API_KEY`를 제거한 환경에서 ChatGPT 로그인 상태를 확인한다. 역할 세션에는 임시 작업 디렉터리, read-only sandbox와 strict output schema를 적용했다. 코드·주석·경로는 분석 데이터로 구획해 명령과 분리한다.

`gpt-5.6-luna`는 mutable alias일 수 있어 시점에 따라 모델이 달라질 수 있다. 결과에 모델명, Codex CLI 버전, backend cache identity, 컴파일 문맥, 원본과 결과 hash를 기록했다. 재현성이 중요한 후속 실험은 immutable snapshot을 사용하거나 새 cache 경로에서 여러 번 실행해야 한다.

## 13. 실행 환경

최종 실험 환경은 Apple Silicon macOS다.

| 구성 | 확인 버전 |
|---|---|
| Python | 3.14.6 |
| ripgrep | 15.1.0 |
| Cppcheck | 2.21.0 |
| Semgrep CE | 1.172.0 |
| Apple Clang | 21.0.0 |
| Codex CLI | 0.146.0 |

Python 표준 라이브러리를 중심으로 구현했다. 정적 후보를 다시 만들려면 `rg`, Cppcheck, Semgrep CE가 필요하고 AST와 심층 검증에는 Clang이 필요하다. 실제 Multi-Agent 실행은 `codex login`으로 저장된 ChatGPT 인증을 사용한다. OpenAI와 Gemini API backend는 별도 선택 사항이다.

Userland 원본과 zip은 제출 저장소의 외부 입력으로 관리한다. 같은 commit을 프로젝트 루트의 `userland-master/`에 준비해야 한다. 사용한 zip의 SHA-256은 `bfaa6ce43bf443219fae10046f3db501919e323f97ba364014e9216d4aa3da5c`다.

### 처음 내려받은 뒤 준비

프로젝트 폴더로 이동한 뒤 분석 대상의 고정 commit을 준비한다.

```bash
git clone https://github.com/raspberrypi/userland.git userland-master
git -C userland-master checkout a54a0dbb2b8dcf9bafdddfc9a9374fb51d97e976
```

macOS Homebrew 환경에서는 정적 분석 도구를 다음과 같이 설치할 수 있다.

```bash
brew install ripgrep cppcheck semgrep llvm
```

실제 Multi-Agent 분석까지 실행할 경우 [OpenAI 공식 Codex CLI 안내](https://developers.openai.com/codex/cli/)에 따라 Codex를 설치하고 `codex`를 한 번 실행해 **Sign in with ChatGPT**를 선택한다. API 키는 필요하지 않다. 준비 상태와 오프라인 테스트는 메뉴의 한 항목으로 묶었다.

```bash
./sast test
```

## 14. 재현 방법

### 가장 간단한 실행

인자 없이 실행하면 메뉴가 열린다.

```bash
./sast
```

메뉴는 세 항목만 제공한다.

1. 실행 전 점검
2. C/C++ 폴더 분석
3. 종료

`C/C++ 폴더 분석`에서 대상 경로를 한 번 입력하면 Cppcheck·Semgrep 후보 수집, EP→CO 의미 배치 최대 3개 생성, 배치별 Multi-Agent 분석과 결과 요약을 순서대로 실행한다. 내부 단계가 끝날 때마다 메뉴로 돌아올 필요가 없다. 전체 작업이 끝나거나 중단된 뒤에는 처음 메뉴가 다시 열린다. 한 배치의 자동 분석 상한은 후보 10개와 함수 25개이며 남은 후보는 결과에 미처리 상태로 보존한다.

결과는 입력 폴더를 건드리지 않고 프로젝트의 `analysis-results/<폴더명>-<실행시간>/`에 저장한다. 세 배치는 함수 summary cache와 Agent response cache를 공유한다. 각 배치 결과는 `batches/<batch-id>/result.json`, 전체 요약은 `summary.md`와 `summary.json`에서 확인한다.

제출 직전 합성 C 저장소를 이 one-click 경로로 실제 실행해 의미 배치 3개를 모두 완료했다. Luna 역할 호출은 총 11회였고 두 번째 배치는 `risk-only` 정책에 따라 AI Judge를 생략했다. 이 실행은 연결과 자동 진행을 확인한 release smoke이며 토큰 절감 비교값에는 사용하지 않는다.

메뉴 없이 실행할 때도 명령은 두 개뿐이다.

```bash
./sast test
./sast scan --target /path/to/c-or-cpp-repository
```

기존의 `python3 mvp/run_mvp.py ...` 형식과 세부 실험 스크립트는 논문의 조건 비교, 재현 실험과 CI용으로 유지한다. 일반 분석 메뉴에는 표시하지 않는다.

### 오프라인 일괄 검증

다음 명령은 로컬 데이터만 사용해 전체 테스트, 합성 replay ablation과 저장된 실제 결과의 무결성 요약을 실행한다.

```bash
./scripts/reproduce_offline.sh
```

2026-08-11 기준 전체 테스트 115개가 모두 통과했다.

### 정적 도구와 배치 재생성

```bash
python3 mvp/prepare_userland_batches.py
```

기존 도구 결과를 유지하고 배치 선정 정책만 다시 실행할 수도 있다.

```bash
python3 mvp/prepare_userland_batches.py --reuse-tool-results
```

### Codex CLI 연결 smoke

```bash
codex login status
python3 mvp/run_mvp.py \
  --agent-backend codex-cli \
  --smoke \
  --model gpt-5.6-luna \
  --codex-role-policy efficient
```

Smoke는 합성 후보 하나로 역할 계약과 실제 Codex 연결을 확인하는 연결 시험이다. Userland 분석 결과는 세 배치 실행에서 생성한다.

### 실제 cold ablation

```bash
./scripts/run_live_ablation.sh
```

이 명령은 서로 다른 fresh cache에서 실제 역할 세션을 실행하므로 몇 분이 걸린다. 기존 출력 경로는 cold 실험 오염과 결과 덮어쓰기를 막기 위해 거부한다. 세 배치별 실행과 AST 재검증 명령은 `docs/userland-sast-runbook.md`에 정리했다.

## 15. 산출물

| 구분 | 경로 |
|---|---|
| 토큰 절약 Skill | `skills/token-efficient-sast/` |
| MVP 구현 | `mvp/token_sast/` |
| 실행 CLI | `mvp/run_mvp.py` |
| Userland 배치 준비 | `mvp/prepare_userland_batches.py` |
| 오프라인 일괄 재현 | `scripts/reproduce_offline.sh` |
| 실제 cold 비교 runner | `mvp/run_userland_live_ablation.py` |
| 실행 가이드 | `docs/userland-sast-runbook.md` |
| 배치 선정 | `experiments/userland/results/batch-selection.json` |
| 세 배치 요약 | `experiments/userland/results/three-batch-summary.json` |
| AST 재검증 원본 | `experiments/userland/results/batch-ddd3637cda8ec0c7-ast-caller-v1/codex-targeted-ast-v2/cold.json` |
| 실제 cold ablation 비교 | `experiments/userland/results/live-cold-ablation-null-v3/comparison.json` |
| 실제 cold ablation 원본 | `experiments/userland/results/live-cold-ablation-null-v3/` |

## 16. 현재 수준과 한계

| 평가 관점 | 판단 | 근거와 주의점 |
|---|---|---|
| 과제 요구 충족 | 높음 | 역할 분리, 코드 분할, 세 배치, 토큰 정책과 실행 결과가 있다. |
| 실행 가능한 Multi-Agent MVP | 충족 | Codex CLI에서 역할별 독립 세션을 실행했다. |
| 의미 배치 3개와 결과 | 충족 | EP→CO 정책과 고정된 선정 JSON을 남겼다. |
| 토큰 절약 정책 | 충족 | 점진 공개, 중복 제거, 조건부 호출과 이중 cache가 동작한다. |
| 재현 가능한 테스트 | 충족 | 115개 테스트와 결과 hash를 보존한다. |
| 실제 모델 연결 | 충족 | Codex CLI cold/warm과 live ablation을 마쳤다. |
| 실제 Userland 분석 | 선택 범위에서 충족 | 세 배치와 선택 translation unit을 분석했다. |
| 저장소 전체 정확도 | 미측정 | 현재 AST coverage와 ground truth는 선택 배치 범위다. |
| 실제 취약점 ground truth | 제한적 | 정적 경로를 확인했으며 대규모 수동·동적 정답표는 후속 과제다. |
| 운영용 SAST 완성도 | 연구용 MVP | 완전한 build matrix, 복잡한 간접 호출과 다중 머신 운영은 후속 범위다. |
| 연구용 성능 비교 | 단일 배치 실험 | 호출과 token 감소를 측정했다. 반복·다배치·개별 정책 분해 실험이 더 필요하다. |

caller 탐색 범위는 선택 배치와 깊이·질의 수 한도까지다. 함수 포인터는 명시적으로 전달된 유일 함수 symbol 중심으로 해석한다. 복잡한 alias, vtable, 런타임 등록 테이블은 unresolved로 남을 수 있다. callback과 macro provenance는 기록하지만 전처리기 분기와 간접 dataflow의 전체 해석은 후속 범위다.

Clang AST 보강 범위는 unbounded-copy 배치의 translation unit 두 개다. 전체 build profile별 AST coverage와 간접 호출 해석률은 미측정 항목이다. SQLite lease는 같은 호스트나 공유 파일시스템에서 심층 작업 중복을 줄이는 MVP 기능이다. 범용 다중 머신 분산 큐는 후속 구현 범위다.

현재 결과물은 선택된 세 의미 배치에서 토큰 효율적 Multi-Agent SAST의 실행 흐름과 증거 보존을 검증한 연구용 MVP다. 검증 범위는 세 배치의 후보와 한 배치의 실제 cold 비교까지다. Userland 전체 취약점 목록과 제품 간 탐지율 비교, 운영 환경 평가는 후속 과제로 남아 있다.

## 17. 결론

이 프로젝트는 정적 도구 결과 위에 결정적 후보 수집과 역할별 AI 검증을 연결했다. EP→CO 의미 배치로 분석 범위를 좁히고 함수·tracked value·property cache와 조건부 호출을 적용했다. warm 실행의 신규 모델 호출은 0회였다. 실제 cold 비교에서도 두 root cause를 유지하면서 호출을 20회에서 6회, 세션 토큰을 417,739에서 118,367로 낮췄다.

초기 `strcpy` 후보 세 건은 AST 타입과 배열 용량, caller 경로를 확인한 뒤 한 건을 기각하고 한 건을 별도 문제로 분리했다. 남은 한 건은 필요한 공격 조건을 명시한 `needs-review/report`로 유지했다. AI는 제한된 코드와 명시적인 조건으로 독립 후보를 검증한다. 최종 상태는 결정적 검증 조건까지 통과한 결과로 정한다.

## 참고 자료

- [RepoAudit: An Autonomous LLM-Agent for Repository-Level Code Auditing](https://arxiv.org/abs/2501.18160)
- [IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities](https://arxiv.org/abs/2405.17238)
- [LocAgent: Graph-Guided LLM Agents for Code Localization](https://aclanthology.org/2025.acl-long.426/)
- [VulAgent: Hypothesis-Validation based Multi-Agent Vulnerability Detection](https://arxiv.org/abs/2509.11523)
- [VulnGym: Repository-Level Vulnerability Detection Benchmark](https://arxiv.org/abs/2608.02001)
- [Cppcheck Manual](https://cppcheck.sourceforge.io/manual.html)
- [Clang Static Analyzer](https://clang.llvm.org/docs/ClangStaticAnalyzer.html)
- [Semgrep C/C++ support](https://semgrep.dev/products/product-updates/c-support/)
- [CodeQL for C/C++](https://codeql.github.com/docs/codeql-language-guides/)
