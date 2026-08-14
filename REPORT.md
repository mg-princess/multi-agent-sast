# 토큰 효율적 Multi-Agent SAST 설계 및 실험 보고서

| 항목 | 내용 |
|---|---|
| 작성자 | 김민기 |
| 과정 | BoB 15기 보안컨설팅 |
| 분석 대상 | `raspberrypi/userland` |
| 고정 커밋 | `a54a0dbb2b8dcf9bafdddfc9a9374fb51d97e976` |
| GitHub | [mg-princess/multi-agent-sast](https://github.com/mg-princess/multi-agent-sast) |

> 현재 실행 구조는 다섯 경로로 구분한다. 기본 `./sast scan`은 baseline 정적 분석과 의미 배치 생성까지만 수행하므로 AI를 호출하지 않는다. `scan --enhance`는 Security Model Agent를 최대 1회 호출한 뒤 결정적 증강 정적 분석을 수행하는 단일 Agent 경로다. `./sast hybrid`는 현재 저장소의 baseline+delta 후보로 의미 배치와 candidate family를 다시 만들고, 판정을 확정하지 못한 후보만 Explorer → Path Validator → 조건부 Judge/Reporter로 승격하는 범용 실행 경로다. `./sast compare`의 Full Multi와 Hybrid는 기존 세 배치·후보 6개를 동일하게 고정해 비용과 판정을 비교하는 별도 실험 profile이다. `--enhance` 결과는 Multi-Agent 결과로 분류하지 않는다.

## 1. 과제 개요

목표는 오래된 대규모 C/C++ 저장소를 분석하는 Multi-Agent SAST MVP를 실제로 구현하는 것이었다. 정적 도구 실행, 후보 정규화, 의미 배치 선정, 역할별 모델 검증, 결과 JSON과 비용 통계 생성을 하나의 흐름으로 연결했다.

핵심 질문은 두 가지였다. 저장소 전체를 모델에 넣지 않고도 함수 간 보안 경로를 따라갈 수 있는가, 그리고 탐지 근거를 유지하면서 모델 호출과 입력 token을 줄일 수 있는가. 이를 위해 `rg`, Cppcheck, Semgrep CE를 후보 수집의 기본 경로로 삼고 Clang Analyzer는 선택적인 심층 검증기로 배치했다. CodeQL은 당시 macOS C/C++ 데이터베이스 생성 환경 문제로 필수 실행 경로에서 제외했다.

과제 요구사항과 산출물은 다음처럼 대응한다.

| 요구사항 | 구현 결과 |
|---|---|
| 대규모 저장소 코드 분할 | Entry Point와 Critical Operation 사이의 부분 호출 그래프로 의미 배치 생성 |
| 분할한 코드 중 3개 배치 결과 | unbounded-copy, null-dereference, uncontrolled-format-string 배치 분석 |
| Multi-Agent 역할 구성 | Specification, Explorer, Validator, Judge와 Orchestrator 분리 |
| 토큰 절약 방안 | 점진 공개, 함수 요약, 이중 캐시, 중복 제거, 조건부 호출, 종료 조건 |
| 실행 가능한 결과 | `./sast` 메뉴, JSON 결과, 오프라인 테스트, 실제 Codex cold/warm 실험 |

## 2. 차별점과 참고 연구

### 2.1 기존 도구와의 차이

Cppcheck와 Semgrep은 빠르고 재현 가능한 후보 근거를 제공한다. 이 MVP는 그 위에서 경고 형식을 통일하고, 같은 원인의 반복 위치를 하나로 합친 다음, 필요한 함수와 조건만 AI 역할에 공개한다. Clang Analyzer는 모든 후보에 실행하지 않고 위험하거나 불확실한 경로의 독립 근거가 필요할 때 사용한다.

한 번의 LLM 세션으로 끝내는 분석과도 실행 방식이 다르다. 한 세션이 후보 생성부터 최종 판정까지 맡으면 입력이 커지고 판단 근거가 섞이기 쉽다. 이 프로젝트는 프로젝트 규격 제안, 경로 탐색, 필수 조건 검증, 보고 결정을 별도 계약으로 나눴다. 모델이 `confirmed`를 반환해도 결정적 semantic gate가 sink 도달, 경로 완전성, barrier와 필수 조건을 다시 검사한다.

초기 구현에서는 Specification Agent가 source·sink·barrier와 wrapper 규격을 제안하고, 별도 `rg` 수집기가 call site 후보를 직접 삽입했다. Seed 기반 variant 검색도 같은 표준 sink를 반복하는 비용이 컸다. 이를 보완한 Security Model 경로는 AI가 제안한 프로젝트 wrapper 모델을 결정적으로 검증하고 Semgrep 규칙으로 컴파일한 뒤 정적 분석기를 다시 실행한다. AI는 finding이나 자유 형식 정규식을 직접 만들지 않으며, 존재하는 wrapper symbol, 하위 표준 sink와 로컬 parameter 전달이 확인된 모델만 규칙이 된다. 다만 이 단일 Agent 경로만으로는 과제의 역할 분리 의도가 약해진다. 최종안인 Hybrid는 결정적 근거로 판정을 확정하지 못한 후보를 Explorer·Validator·Judge로 승격하고, Full Multi 구현은 비교 기준으로 유지한다. Userland에서 후보 coverage 확대는 재현했지만 추가 취약점이나 precision·recall 향상은 주장하지 않는다.

### 2.2 설계에 참고한 연구

| 연구 | 참고한 관점 | 이번 프로젝트에 적용한 내용 |
|---|---|---|
| [RepoAudit, ICML 2025](https://proceedings.mlr.press/v267/guo25n.html) | 저장소 전체를 한 번에 읽지 않는 온디맨드 탐색, 함수 요약과 경로 검증 | 후보와 연결된 함수만 차례로 공개하고 `function + tracked value + property + body hash` 요약을 캐시했다. 새 함수나 보안 사실이 없을 때 탐색을 끝낸다. |
| [IRIS, ICLR 2025](https://openreview.net/forum?id=9LdJDU7E91) | AI가 CWE별 source·sink 규격을 만들고, 정적 분석이 후보를 수집한 뒤 문맥을 검토하는 역할 분리 | `Security Model IR → 결정적 검증·규칙 컴파일 → Semgrep 재스캔`으로 후보를 확장하고, Hybrid에서는 닫히지 않은 후보만 역할별 검증으로 넘겼다. |
| [LocAgent, ACL 2025](https://aclanthology.org/2025.acl-long.426/) | 코드 요소와 관계를 그래프로 만들고 에이전트가 multi-hop으로 질의하는 방식 | 함수·호출·caller·타입 인덱스를 Repository Map으로 구성하고 Explorer에 범위가 제한된 그래프 질의를 제공했다. |
| [Practical Vulnerability Detection Benchmark, ACL 2025](https://aclanthology.org/2025.acl-long.1490/) | 함수 간 문맥과 반복적인 도구 사용을 포함한 에이전트 접근의 필요성 | Explorer가 한 번의 대형 prompt로 끝내지 않고 필요한 함수, caller, 값 정보를 제한된 횟수로 추가 요청하도록 구성했다. |
| [VulAgent, Findings of ACL 2026](https://aclanthology.org/2026.findings-acl.928/) | 취약점 가설 생성과 trigger condition·경로 검증을 분리하는 Multi-Agent 구조 | Explorer의 가설과 Validator의 필수 조건 검증을 분리하고 Judge가 보고 여부를 통합하도록 했다. 이 연구의 사전 공개본은 2025년에 나왔다. |
| [VulnGym, arXiv 2026](https://arxiv.org/abs/2608.02001) | 저장소 취약점 작업을 Entry Point, Critical Operation, Trace로 표현 | 초기의 의미 배치 개념을 `(Entry Point, property)`별 EP→CO 부분 호출 그래프로 구체화할 때 참고했다. 공개 시점은 2026년 8월이다. |

이번 설계는 RepoAudit의 탐색 비용 제어와 IRIS의 역할 순서를 중심축으로 삼았다. 여기에 LocAgent의 그래프 질의, VulAgent의 가설·검증 구분, VulnGym의 EP→CO→Trace 표현을 현재 MVP 범위에 맞게 조합했다.

## 3. 설계와 역할 구성

최종 제안인 Hybrid 흐름은 다음 순서로 진행된다.

```text
C/C++ 저장소
  ├─ Cppcheck / Semgrep baseline ─────────────────────┐
  └─ Repository Map → Security Model Agent             │
                         ↓                              │
              결정적 IR 검증·규칙 컴파일·증강 재스캔   │
                         └──────────────┬───────────────┘
                                        ↓
                         baseline + delta 후보 병합
                                        ↓
                              EP→CO 의미 배치 동적 선정
                                        ↓
                              후보별 결정적 검증·라우팅
  ├─ 근거 충분 → 결정적으로 종료
  └─ 고위험·불확실 → Candidate Explorer → Path Validator → 조건부 Judge/Reporter
```

기본 `scan`은 baseline 배치 생성까지, `--enhance`는 증강 재스캔과 신규 후보의 결정적 Validation까지만 수행한다. 범용 `hybrid`는 결합 후보로 최종 배치를 다시 선정하고 동적 candidate ID를 Router와 Multi-Agent에 전달한다. `compare`의 Full Multi는 Repository Specification 뒤 고정 후보 6개 전체를 Explorer와 Validator에 전달하며, 비교 Hybrid는 같은 6개 중 2개를 결정적으로 종료하고 4개만 Multi-Agent로 승격한다.

| 역할 | 책임 |
|---|---|
| Orchestrator | 후보 소유권, 우선순위, 캐시, 호출 라우팅과 종료 조건 관리 |
| Repository Mapper | 파일·함수·타입·호출·caller·Entry Point·Critical Operation 색인 |
| Repository Specification Agent | Full Multi에서 source·sink·barrier와 wrapper 규격 제안 |
| Security Model Agent | v2 프로젝트 wrapper·source·propagator·sanitizer IR 제안 |
| Model Validator/Compiler | symbol, 하위 sink와 로컬 parameter·variadic·return 전달을 확인하고 Semgrep 규칙 생성 |
| Delta Validator/Router | 신규 후보의 source/control/sink와 proof gap을 검토하고 결정적 종료 또는 Multi-Agent 승격 |
| Candidate/Explorer | Full Multi 전체 후보와 Hybrid 승격 후보의 tracked value·함수 간 경로를 따라 가설 확장 |
| Path Validator | source 통제, sink 도달, barrier와 필수 조건 검증 |
| Judge/Reporter | 상충 근거를 통합하고 status·disposition·비용을 구조화 |

각 AI 역할은 strict JSON Schema와 독립된 ephemeral 세션을 사용하고, 임시 작업 공간과 read-only sandbox를 적용한다. 공용 스키마와 캐시를 통해 같은 코드를 여러 역할이 처음부터 다시 읽는 일을 줄였다. 다만 fresh 비교에서는 역할들이 모두 같은 `gpt-5.6-luna` alias를 사용했으므로 역할 분리와 문맥 격리는 구현했지만 서로 다른 기반 모델의 합의로 환각을 줄였다고 주장하지 않는다. 최종 판정은 다수결이 아니라 결정적 semantic gate를 통과해야 한다.

## 4. 의미 배치와 탐색 범위

배치의 정의는 다음과 같다.

```text
1 semantic batch
= (Entry Point, security property)
+ [EP forward reachability ∩ property-specific CO reverse reachability]
```

Entry Point는 `main`, exported function, callback handler를 포함한다. Critical Operation은 `strcpy`, 포인터 역참조, 외부 제어 format처럼 보안 속성별로 정한 위험 연산이다. 이 정의는 디렉터리를 같은 크기로 자르는 방식보다 관련 보안 문맥을 보존하기 위한 MVP 분할 기준이다. 배치는 저장소 전체 탐지나 완전한 데이터 흐름 증명이 아니라 과제에서 요구한 세 개 실행 범위를 재현 가능하게 고르는 실험 단위이며, ID와 함수 목록을 JSON에 고정한다.

Userland 지도에서 654개 파일과 4,403개 함수를 찾았다. 도구 후보, 진입점 신뢰도, 보안 영향, 경로 해석률, 크기와 속성 다양성을 점수화해 세 배치를 선정했다.

| 배치 ID | Entry Point | 속성 | 함수 | 후보 |
|---|---|---|---:|---:|
| `batch-ddd3637cda8ec0c7` | `dtoverlay_main.c:main` | unbounded-copy | 11 | 3 |
| `batch-820562ea1ac71695` | `vchiq_test.c:main` | null-dereference | 5 | 9 sites → 2 families |
| `batch-27ab9421ac1029c8` | `hello_fft.c:main` | uncontrolled-format-string | 4 | 1 |

선정 정책은 `ep-co-tool-evidence-v2`이며, 세부 점수와 함수 목록은 [`batch-selection.json`](experiments/userland/results/batch-selection.json)에 남겼다.

세 배치는 과제의 MVP 범위를 줄이면서 속성과 코드 형태가 겹치지 않도록 골랐다. `unbounded-copy`는 base 74.8947, selection 88.8947로 도구 근거와 진입점 연결 점수가 가장 높았으며 함수 11개와 후보 3건을 포함한다. `null-dereference`는 base 67.5, selection 81.5로 다른 보안 속성을 추가하면서 함수 5개 안의 site 9개를 root-cause family 2개로 병합하는 효과를 검증할 수 있었다. `uncontrolled-format-string`은 base 57.4, selection 67.4로 전체 base 순위는 39위였지만, 증거가 있는 미선정 속성 중 다양성을 보완하고 함수 4개와 후보 1건으로 작은 대조군을 제공했다. 이 세 배치는 대표 표본이나 저장소 전체 상위 3개가 아니라, 배치 생성·중복 제거·서로 다른 속성의 역할별 검증을 보여 주는 과제용 표본이다. 이후 `shell-command-injection` 배치는 제출 세 배치를 바꾸지 않고 wrapper 증강 가능성만 확인하는 별도 실험으로 선택했다.

## 5. 토큰 절약 Skill 작성 시 주안점과 오케스트레이션

프로젝트 전용 Skill은 [`skills/token-efficient-sast/`](skills/token-efficient-sast/)에 있다. 주요 정책은 여섯 가지다.

1. 첫 요청에는 signature, 위치, 호출 edge와 도구 근거만 보낸다. 함수 본문은 판단에 필요할 때 연다.
2. 함수의 입력·출력, tracked value 변화, source·sink·barrier와 미해결 edge를 짧은 보안 요약으로 저장한다.
3. `repository + path + function + body hash + tracked value + property`가 같은 요약을 재사용한다.
4. 같은 원인의 반복 site는 family로 묶되 원래 ID와 위치를 보존한다.
5. sink 도달, 높은 위험, 도구 간 충돌이나 미확인 조건이 있을 때만 Validator와 Judge를 호출한다.
6. 새 함수나 보안 사실이 없는 fixpoint, 함수·후보·질의·호출 한도, unresolved boundary에서 탐색을 마친다.

Agent 응답 캐시는 backend, model, 역할, prompt·schema·payload hash와 출력 설정을 key에 포함한다. warm 실행은 저장된 판단을 재사용하며 신규 모델 호출과 재사용 token을 따로 기록한다. hard cap은 runaway 방지 장치다. 실제 비용 절감은 공개 코드 범위 축소, 중복 제거, 조건부 라우팅과 캐시에서 나온다.

범용 Hybrid에서는 이 정책을 동적으로 선정된 후보에 적용한다. 완전한 반증이 있는 후보는 결정적으로 `drop`하고, source·sink 연결이나 필수 조건이 열려 있는 고위험 후보는 안전으로 단정하지 않고 Explorer와 Validator로 보낸다. 현재 Router는 정적 근거만으로 취약점을 확정해 `report`하지 않는다. Full Multi와의 비교 실험에서는 입력 통제를 위해 같은 batch ID와 candidate ID를 고정하고, 세부 `status` 일치와 최종 `report/drop/defer` 처분 일치를 분리해 계산한다.

판정 상태와 보고 결정은 분리했다.

| 상태 | 뜻 |
|---|---|
| `confirmed` | 현재 정책의 정적 경로와 필수 조건을 모두 통과함 |
| `needs-review` | 구체적인 정적 위험이 있으나 조건 일부가 열려 있음 |
| `rejected` | 취약점 성립에 필요한 조건이 코드상 거짓으로 확인됨 |
| `report` | 보고서에 포함할 가치가 있음 |
| `defer` | 증거가 더 필요해 보류함 |
| `drop` | 해당 취약점 유형의 보고 대상에서 제외함 |

## 6. 구현 및 검증 결과

필수 수집기는 `rg`, Cppcheck 2.21.0, Semgrep CE 1.172.0이다. 선택 검증에는 Apple Clang 21.0.0을 사용했다. 공통 finding에는 종류, 심각도, 신뢰도, 위치, source, sink, path, barrier, required condition, evidence와 원본 도구를 기록한다.

합성 fixture에서는 기대 finding 6건과 안전 대조군 0건을 재현했다. 전체 오프라인 테스트 144개가 통과했다. 새 증강 경로에서는 Security Model IR의 invented symbol 거부, 로컬 parameter·variadic·return 전달 추론, 모델 인자 제안 교정, Semgrep call-shape·taint compiler, origin 분리, delta 후보 전수 receipt와 CLI opt-in을 회귀 테스트로 고정했다. 범용 Hybrid는 동적 inventory, delta suppressed 종료, 승격 ID만 Multi 전달, 결정적·Multi 결과 병합과 재개 설정 일치를 별도로 검사한다.

### 6.1 Userland 세 배치

첫 실행 결과는 confirmed 2건, needs-review 3건, rejected 1건이었다. null-dereference 두 후보는 `vchiq_test.c:953`, `vchiq_test.c:1068`에서 확인됐다. `malloc` 실패 반환값이 null check 없이 역참조되는 경로다. `hello_fft.c:63`의 format-string 후보는 `Usage`가 고정 문자열이어서 기각했다.

unbounded-copy 세 건에는 Clang AST 타입 질의와 caller 역추적을 추가로 적용했다.

| Finding | 위치 | 재검증 결과 | 핵심 근거 |
|---|---|---|---|
| `SAST-7F76C9FAEB48` | `dtoverlay.c:1113` | rejected/drop | `char[256]` 대상 앞의 길이 검사가 복사 범위를 제한함 |
| `SAST-A15F70E1362E` | `dtoverlay.c:1402` | needs-review/drop | 목적지 할당 크기가 `strlen(name)+1`에 해당함 |
| `SAST-2B3FA4140454` | `dtoverlay.c:1859` | needs-review/report | `char target_value[256]`에 제한 없는 `strcpy`가 있고 caller가 `main(argv)`까지 이어짐 |

마지막 후보는 SAST 관점에서 보고할 만한 정적 위험이다. 256바이트를 넘는 값의 유효 실행 경로와 신뢰 경계 밖 입력 통제는 추가 검증 항목으로 남겼다. 런타임 메모리 손상 재현은 판정을 보강할 수 있으나 현재 `needs-review` 상태의 필수 산출물로 두지는 않았다.

Clang Analyzer는 1402행과 1859행 후보에만 실행했다. 분석은 완료됐지만 후보 위치와 겹치는 진단은 없었다. 이 결과는 독립 경고 0건으로 기록했으며 안전 판정의 근거로 사용하지 않았다.

최초 세 배치와 AST 재검증 결과를 합친 최종 집계는 confirmed 2건, needs-review 2건, rejected 2건이며 report 3건, drop 3건이다. [`DETECTION_REPORT.md`](DETECTION_REPORT.md)와 [`final-findings.json`](experiments/userland/results/final-findings.json)은 원본 결과를 덮어쓰지 않고 단계별 status·disposition·근거와 남은 조건을 보존한다.

### 6.2 Cold와 warm 비교

null-dereference 배치에서 각자 fresh cache를 사용한 기준선과 최적화 방식을 실제 Codex 세션으로 비교했다.

| 측정값 | site 기준선 | 최적화 | 감소율 |
|---|---:|---:|---:|
| 처리 후보 | 9 | 2 | 77.78% |
| 실제 역할 호출 | 20 | 6 | 70.00% |
| exact Agent session token | 417,739 | 118,367 | 71.66% |
| input token | 415,183 | 116,432 | 71.96% |
| 실행 시간 | 315.28초 | 106.95초 | 66.08% |

기준선은 중복 site를 유지하고 모든 후보를 Validator와 Judge에 보냈다. 최적화 방식은 family 병합, 점진적 함수 요약, 요약 공유와 조건부 Judge를 사용했다. 두 root cause는 모두 유지됐지만 최적화 실행의 판정은 더 보수적이었다. 이 실험에서 확인한 범위는 호출·token 절감과 root-cause 보존까지다. 프로필당 한 번, 한 배치에서 여러 최적화를 함께 비교했으므로 전체 precision·recall과 정책별 독립 효과는 측정하지 않았다.

같은 입력의 warm 실행에서는 함수 요약과 Agent 응답 캐시가 적중해 신규 모델 호출이 0회였다.

### 6.3 AI 후보 발굴 canary

개선한 wrapper·variant 후보 발굴을 `unbounded-copy` 배치에서 실제로 한 번 실행했다. 비용을 통제하기 위해 fresh cache, Agent 호출 1회, session token 상한 30,000, 처리 후보 0건으로 설정했다. 이 실행은 Repository Specification과 결정적 후보 수집까지만 수행하며 Explorer, Validator, Judge는 호출하지 않는다.

| 측정값 | 결과 |
|---|---:|
| Agent 호출 | 1회 |
| exact Agent session token | 20,038 |
| input / output token | 19,310 / 728 |
| 기존 배치 고유 후보 | 3건 |
| 병합·배치 제한 후 고유 후보 | 3건 |
| 신규 finding ID | 0건 |
| 검증된 wrapper | 0건 |

AI sink 명세는 3개, seed 기반 variant는 15개의 중간 후보를 만들었지만 모두 기존 Semgrep finding 세 건으로 병합됐다. AI가 제시한 6개 variant query가 같은 `strcpy` sink를 반복 검색했기 때문이다. 신규 finding ID가 있을 때만 2차 검증한다는 조건에 따라 후속 Agent 호출은 하지 않았다.

이 배치에서 AI 후보 확장은 탐지 범위를 넓히지 못했고 20,038 token의 추가 비용만 들었다. 한 배치에서 한 번 실행한 결과라 일반적인 탐지 성능으로 확대해 해석할 수는 없다. 다만 정적 도구가 같은 sink를 이미 열거했다면 seed별 variant 검색을 생략해야 한다는 설계 근거는 된다. 응답이 source가 두 번째 인자인 `strcpy`에 `argument_index=0`을 제안한 사례도 있어, 표준 sink의 인자 의미는 모델 출력이 아니라 결정적 규격으로 검증해야 한다.

이 문제를 반영한 정책을 재생할 때는 실제 모델을 다시 호출하지 않고 저장된 Specification 응답을 사용했다. 배치 함수 밖의 seed 3개를 먼저 제거하고, 남은 동일 `strcpy/unbounded-copy/index 1` 요청 3개를 하나로 병합했다. `argument_index=0` 제안은 표준 sink 규격에 따라 1로 교정했다. Semgrep이 정상 처리한 `helpers/dtoverlay/dtoverlay.c`는 검색에서 제외했지만, partial parsing 오류가 있던 `dtoverlay_main.c`까지 covered로 단정하지 않고 그 파일만 검색했다. 추가 match와 후보는 모두 0건이었다. 검증되지 않은 coverage를 가정하지 않으면서 반복 검색을 6회에서 미처리 경로 1회로 줄였다.

Specification prompt와 payload도 wrapper 우선으로 바꿨다. 모델에는 표준 sink 인자 규격과 `complete/partial/none` coverage가 제공되며, complete sink variant는 제안하지 않고 partial이면 uncovered path만 다루게 한다. 다만 이 후속 확인은 저장 응답의 결정적 재생이므로 새로운 prompt가 실제 Specification token을 얼마나 줄이는지는 측정하지 않았다. 원래 cold canary의 20,038 token 비용은 그대로 유효하며, 향후 fresh run 전까지 prompt 수준 절감은 기대 효과로만 남긴다.

### 6.4 프로젝트 wrapper 우선 정책 재실행

첫 canary와 다른 `shell-command-injection` 배치를 전체 카탈로그에서 추가로 골라 개선된 prompt를 fresh 1-call로 실행했다. 이 배치는 제출용 3개를 바꾸지 않는 별도 실험 범위다. 기존 Semgrep 후보는 `utils.c:268`의 `system(cmd)` 한 건이고, 같은 배치 안에 프로젝트 wrapper `run_cmd()`와 호출부가 포함된다.

| 측정값 | 결과 |
|---|---:|
| 함수 / LOC | 4 / 589 |
| Agent 호출 | 1회 |
| exact Agent session token | 18,727 |
| input / output token | 18,326 / 401 |
| 기존 정적 후보 | 1건 |
| 검증된 wrapper 규격 | `run_cmd → system` 1개 |
| 신규 고유 후보 | 3건 |
| 최종 고유 후보 | 4건 |

신규 ID는 `dtoverlay_main.c:273`, `:303`, `:338`의 `run_cmd()` 호출부다. 이 위치들은 직접 `system()`만 찾는 기존 Semgrep finding과 다르다. 프로젝트 wrapper 우선 정책이 이 배치에서 정적 규칙 밖의 후보 coverage를 넓힌 사실은 확인됐다. 반면 `max-candidates=0`으로 Explorer와 Validator를 실행하지 않았으므로 신규 후보가 취약점인지, 탐지 정확도가 향상됐는지는 확인하지 않았다.

실행 과정에서 두 한계도 드러났다. 현재 결정적 검증은 wrapper 정의가 하위 sink를 호출한다는 사실까지만 확인하며, `run_cmd(fmt, ...) → vsprintf_dup(fmt, ap) → system(cmd)`의 variadic 값 전달 관계는 증명하지 않는다. 또한 한 줄 단위 호출 인자 파서가 여러 줄에 걸친 `dtoverlay_main.c:482`의 `run_cmd()`를 후보로 만들지 못했다. 두 문제를 해결하기 전에는 신규 후보를 곧바로 취약점 성능 향상으로 해석할 수 없다.

이번 18,727 token은 첫 canary보다 1,311 적지만, 두 실험은 배치 함수 수와 예상 token 등 입력 범위가 달라 이 차이를 정책 자체의 절감률로 사용하지 않는다.

### 6.5 Security Model IR 기반 증강 정적 분석

두 번째 canary의 저장된 `run_cmd → system` 제안을 Security Model IR v2 입력으로 확장해 새 파이프라인을 재생했다. 새 모델 세션을 호출하지 않았으므로 재생 단계의 Agent 호출과 token은 모두 0이다. 이 수치는 live IR v2 prompt의 비용을 측정한 결과가 아니다. 코드가 wrapper 정의와 하위 sink의 존재, `fmt`의 로컬 def-use, `va_start(ap, fmt)` 이후 variadic 전달, source와 return propagator를 다시 확인했고, 검증을 통과한 모델만 call-shape와 taint Semgrep 규칙으로 컴파일했다.

| 측정값 | 결과 |
|---|---:|
| 실제 호출자가 있는 wrapper 기회 | 51개 |
| 제안 / 검증 / 거부 wrapper | 1 / 1 / 0개 |
| 생성된 Semgrep 규칙 | 2개: call-shape 1, taint 1 |
| 검증된 source / propagator / sanitizer | 1 / 1 / 0개 |
| Agent 호출 / session token | 0회 / 0 |
| baseline 고유 후보 | 70건 |
| 증강 신규 고유 후보 | 4건 |
| 통합 고유 후보 | 74건 |
| taint match | 0건 |
| Validation reportable / suppressed / deferred | 0 / 4 / 0건 |

증강 후보는 `dtoverlay_main.c:273`, `:303`, `:338`, `:482`의 `run_cmd()` 호출부다. 다중 행 호출인 482행도 Semgrep이 찾았으므로 이전 canary의 단순 호출 파서 누락은 해소됐다. 증강 근거를 합쳐 배치를 다시 선정했을 때 `shell-command-injection`, `null-dereference`, `unbounded-copy`가 선택됐다.

IR v2는 `main`의 `argv`를 source, `sprintf_dup`을 return propagator로 검증했다. Shell syntax를 제거한다고 결정적으로 입증할 sanitizer는 없어 빈 목록을 유지했다. Call-shape 후보를 추적한 결과, 273행의 `cfg_dir`는 고정 macro였고 303·338행은 인자 없는 고정 명령이었다. 482행의 `overlay_file`도 `work_dir`과 literal에서 생성됐다. Command-injection source가 tracked argument에 닿지 않는다는 counterevidence가 확인돼 네 건 모두 suppressed했다. `which dtoverlay-pre/post`와 `dtc`의 PATH 검색은 별도 privileged-execution hardening 관심사이며 인자 주입의 근거로 바꾸지 않았다.

이 판정은 네 instance에만 적용된다. [Semgrep 공식 문서](https://semgrep.dev/docs/writing-rules/glossary)에 따르면 CE taint 분석은 per-file 범위이며, 이번 Userland 실행도 parse error 1건을 기록해 상태가 `completed-partial`이다. 복잡한 alias나 cross-file 흐름이 해석되지 않으면 suppress하지 않고 deferred로 남기는 정책이다. 재현 결과, 규칙과 후보별 receipt는 [`enhanced-static-replay-v1`](experiments/userland/results/enhanced-static-replay-v1/)에 보존했다.

### 6.6 Full Multi와 Security-Model-first Hybrid fresh 비교

같은 세 배치와 고정 후보 6개를 대상으로 두 profile을 각각 fresh cache로 한 번 실행했다. Full Multi는 Repository Specification 1회, Explorer 6회, Path Validator 6회, Judge/Reporter 1회로 총 14회였다. Hybrid는 Security Model 1회 뒤 후보 2개를 결정적으로 닫고, 나머지 4개에 Explorer와 Validator를 실행한 뒤 Judge/Reporter 1회를 호출해 총 10회였다.

| 측정값 | Full Multi | Hybrid | 감소율 |
|---|---:|---:|---:|
| Agent 호출 | 14 | 10 | 28.57% |
| input token | 268,025 | 196,546 | 26.67% |
| output token | 13,813 | 9,140 | 33.83% |
| exact session token | 281,838 | 205,686 | 27.02% |
| 실행 시간 | 206.06초 | 152.53초 | 25.98% |

최종 `report/drop/defer` 처분은 6/6이 같았지만, `confirmed/needs-review/rejected` 세부 상태까지 일치한 후보는 4/6이었다. 두 null-dereference 후보는 두 profile 모두 `report`였으나 Full Multi는 `needs-review`, Hybrid는 `confirmed`였다. 이번 실행에서 최종 처분을 보존했다고는 해석할 수 있지만, 판정 전체가 동일하거나 Hybrid의 정확도가 더 높다고 볼 근거는 없다. Hybrid와 기존 저장 최종 판정의 처분 일치도 4/6이었다.

Hybrid의 205,686 session token에는 fresh Security Model Agent 1회의 28,423 token이 포함된다. Security Model 호출 자체가 저렴했던 것이 아니라, 모델 규격을 재사용하고 후보 2개를 결정적으로 종료해 이후 역할 호출을 줄인 결과다. 이 수치는 세 배치·후보 6개·profile별 1회 실행에서 측정했으며 실행 순서를 무작위화하거나 반복하지 않았다. 비교 해석은 [`fresh 비교 보고서`](docs/full-multi-hybrid-comparison.md), 후보별 축약 결과는 [`full-multi-hybrid-comparison.json`](experiments/userland/results/full-multi-hybrid-comparison.json), 실행 조건과 입력 해시는 [`full-multi-hybrid-manifest.json`](experiments/userland/results/full-multi-hybrid-manifest.json)에 남겼다.

## 7. 작성 과정의 주요 요청문

아래 문장은 대화에서 설계를 결정한 요청을 짧게 정리한 것이다. 원문의 목적과 제약을 유지했으며, 실행 시 모델에 전달하는 role prompt와는 구분된다.

1. `raspberrypi/userland`를 분석하는 토큰 효율적 Multi-Agent SAST를 만들고, 보고서에 그치지 않는 실행형 MVP와 재현 실험을 준비한다.
2. RepoAudit의 온디맨드 탐색·함수 요약·캐시·경로 검증과 IRIS의 `AI 규격 생성 → 결정적 후보 수집 → AI 오탐 검증` 순서를 결합한다.
3. 점진적 코드 공개, `function + tracked value + property` 캐시, 후보 중복 제거, 조건부 검증, token·호출 통계와 탐색 종료 조건을 Skill과 오케스트레이터에 적용한다.
4. Orchestrator, Repository Mapper, Explorer, Path Validator, Judge를 논리적으로 분리하고 공용 스키마와 캐시로 같은 코드를 반복 분석하지 않게 한다.
5. 의미 배치를 Entry Point에서 Critical Operation까지 도달 가능한 부분 호출 그래프로 정의하고 실제 Userland에서 세 배치를 선정한다.
6. Codex CLI의 ChatGPT 로그인을 사용하는 역할별 독립 세션을 연결하고, fresh cache 기준선과 최적화 cold 실행을 실제 token으로 비교한다.
7. 처음 사용하는 사람도 `./sast`에서 폴더 하나를 지정하면 정적 도구, 배치 생성, Multi-Agent 분석과 결과 저장까지 실행할 수 있게 한다.

실제 역할 prompt는 다음 파일에 고정돼 있다.

- [`repository_specification.md`](mvp/token_sast/prompts/repository_specification.md)
- [`security_model_generation.md`](mvp/token_sast/prompts/security_model_generation.md)
- [`candidate_explorer.md`](mvp/token_sast/prompts/candidate_explorer.md)
- [`candidate_explorer_turn.md`](mvp/token_sast/prompts/candidate_explorer_turn.md)
- [`path_validator.md`](mvp/token_sast/prompts/path_validator.md)
- [`judge_reporter.md`](mvp/token_sast/prompts/judge_reporter.md)

[`security_model_generation.md`](mvp/token_sast/prompts/security_model_generation.md)는 `--enhance`와 Hybrid 앞단에서 사용하며, [`security_model_generation.json`](mvp/token_sast/agent_schemas/security_model_generation.json)이 출력을 제한한다. `repository_specification`, `candidate_explorer`, `path_validator`, `judge_reporter` prompt도 현재 Full Multi에서 모두 사용한다. Hybrid에서는 결정적 라우팅을 통과한 불확실 후보에만 Explorer·Path Validator·Judge를 사용한다. 증강 delta Validation과 Hybrid의 선행 라우팅은 별도 AI prompt 없이 결정적 코드로 수행한다.

### 7.1 Security Model IR v2 prompt 계약

| 구분 | 실제 계약 |
|---|---|
| 입력 | 코드가 먼저 열거한 wrapper·source·propagator·sanitizer opportunity |
| AI의 허용 작업 | 제공된 opportunity 중 프로젝트 보안 모델에 해당하는 항목 선택, 짧은 rationale 작성 |
| 금지 작업 | symbol·경로·속성·source·sanitizer·finding·정규식 발명 |
| 보수적 기본값 | 근거가 부족하면 각 배열을 비워 둠 |
| sanitizer 조건 | 해당 보안 속성을 무력화하는 계약이 결정적 opportunity에 명시된 경우만 선택 |
| 최종 권위 | wrapper 인자·variadic 전달·하위 sink·source/propagator 관계는 결정적 검증기가 재계산 |
| 후보 생성 | 검증된 IR을 compiler가 Semgrep 규칙으로 바꾸며 AI 응답 자체는 finding이 아님 |

보고서와 구현이 어긋나지 않도록 핵심 제약도 발췌해 남긴다.

```text
Produce a small project-specific static-analysis model,
not vulnerability findings and not regular expressions.

Select only from deterministic wrapper, source, propagator,
and sanitizer opportunities. Never invent a symbol, property,
source, sanitizer, finding, path, or regex.

Empty arrays are valid and are safer than a speculative model.
Return a sanitizer only when its supplied deterministic contract
defeats the selected security property.

tracked_argument_indices and variadic_start_index are proposals.
Deterministic code independently verifies parameter-to-sink flow
and may correct or reject them.
```

전체 원문은 위 prompt 파일에, 필수 필드와 enum·배열 구조는 JSON Schema에 있다. 이 설계는 AI가 후보를 발명하는 자유도를 줄이고, 프로젝트 고유 wrapper와 taint 구성요소를 선택하는 데만 모델 예산을 사용한다.

## 8. 재현 방법

일반 사용자는 프로젝트 루트에서 기본 실행과 명시적 증강 실행을 선택할 수 있다.

```bash
./sast test
./sast scan --target /path/to/c-or-cpp-repository
./sast scan --target /path/to/c-or-cpp-repository --enhance
./sast hybrid --target /path/to/c-or-cpp-repository --max-batches 3
./sast compare --target userland-master
```

저장된 모델을 `--security-model <model.json>`으로 넘기면 live Security Model 호출 없이 동일한 규칙 검증과 재스캔을 수행한다. `hybrid --plan-only`를 함께 사용하면 동적 배치·후보·라우팅까지만 확인하고 Multi-Agent 호출을 생략한다.

인자 없이 `./sast`를 실행하면 같은 기능을 메뉴에서 고를 수 있다. 오프라인 전체 재현은 다음 명령으로 실행한다.

```bash
./scripts/reproduce_offline.sh
```

현재 기본 실행, 범용 Hybrid와 세 배치 재생성 명령은 [`docs/userland-sast-runbook.md`](docs/userland-sast-runbook.md)에 정리했다. `compare`는 고정 세 배치의 Full Multi와 Hybrid를 모두 fresh 실행하므로 token 비용이 큰 선택 경로다. 제출본에는 원본 응답과 cache 대신 축약 비교 JSON, manifest와 동적 plan summary만 포함했다. 최종 판정에 사용한 AST 재검증 근거도 축약된 구조화 결과로 제공한다.

저장된 결과만 사용해 최종 통합 보고서를 재생성하는 명령도 실행 가이드에 포함했다. 이 단계는 새 모델 세션을 호출하지 않는다.

## 9. 현재 수준과 한계

현재 결과물은 연구용 MVP다. 범용 `hybrid`는 임의 C/C++ 저장소에서 동적 배치·후보·조건부 Multi 실행을 연결하지만, Userland의 새 동적 범위에서는 plan-only로 3개 배치·12개 candidate family·결정적 종료 5개·Multi 승격 7개까지 확인했다. 이 7개에 대한 fresh live 최종 판정과 범용 경로의 token·시간은 새로 측정하지 않았다. 저장소 전체 취약점 탐지율과 ground truth도 측정하지 않았다.

Clang AST 보강은 선택한 translation unit에 적용했다. 함수 포인터는 명시적으로 전달된 유일 symbol을 중심으로 해석하며, 복잡한 alias, vtable, 런타임 등록 테이블과 전처리기 분기는 unresolved가 될 수 있다. SQLite lease는 같은 호스트나 공유 파일시스템의 중복 작업을 줄이는 수준이며 범용 분산 큐는 구현 범위 밖이다.

실제 모델은 Codex CLI 0.146.0과 `gpt-5.6-luna` 별칭을 사용했다. 별칭은 시점에 따라 바뀔 수 있어 결과에 backend identity와 사용량을 기록했다. 역할별 독립 세션과 반복 cold 실행은 token 비용이 크므로, 실험 예산 안에서 세 배치 실행, 한 null-dereference 배치의 프로필별 1회 cold 비교, 두 배치의 1-call 후보 발굴 canary를 우선했다. 이 결과는 비용 제약 아래 확인한 실행·효율 범위이며 통계적 반복과 precision·recall을 대신하지 않는다. 엄밀한 후속 비교에는 모델 snapshot 고정, 여러 차례의 반복 실행, 여러 배치의 ablation과 수동 ground truth가 필요하다.

AI 기반 후보 확장 경로는 Security Model IR v2와 정적 규칙 compiler다. Userland 저장 모델 재생에서는 `run_cmd → system`, `argv` source와 `sprintf_dup` propagator를 확인하고 call-shape·taint 규칙을 생성했다. Sanitizer는 스키마가 지원하지만 property-specific 결정적 근거가 없어 0개다. Delta Validation은 신규 4개 instance에만 적용했으며 모두 source 부재로 suppressed됐다. 저장 응답 재생 비용은 0이었고, 이후 fresh Hybrid 비교에서 live Security Model 1회는 28,423 session token을 사용했다. 다만 같은 prompt를 반복 실행하지 않아 비용 분산은 측정하지 못했다. 후속 평가는 `static-tool`, `ai-generated-static-rule`, `ai-generated-taint-rule` origin을 같은 ground truth에서 비교해야 한다.

Full Multi와 Hybrid 비교도 profile별 fresh 1회에 한정된다. 동일 처분 6/6은 같은 여섯 후보에서 두 실행의 `report/drop/defer`가 같았다는 뜻이지, ground truth 대비 정답 6/6이라는 뜻이 아니다. 세부 상태는 4/6만 일치했고 저장 최종 판정과 Hybrid 처분도 4/6만 같았다. mutable model alias, 무작위화하지 않은 실행 순서, filesystem cache와 서비스 부하 때문에 token·시간 결과를 일반화할 수 없다.

## 10. 결론

이 MVP는 의미 배치, 결정적 후보 수집, 역할별 AI 검증을 하나의 실행 흐름으로 연결했다. null-dereference cold 비교에서는 두 root cause를 유지하면서 역할 호출을 20회에서 6회로, 세션 token을 417,739에서 118,367로 줄였다. 같은 입력의 warm 실행에서는 새 모델을 호출하지 않았다.

단일 Security Model 경로만 남기지 않고 Full Multi를 복구한 뒤 Security-Model-first Hybrid와 같은 입력으로 비교했다. 비교 Hybrid는 이번 fresh 실행에서 Full Multi와 최종 처분 6/6을 유지하면서 Agent 호출 28.57%, session token 27.02%, 실행 시간 25.98%를 줄였다. 다만 세부 상태 일치는 4/6이므로 정확도 향상으로 해석하지 않는다. 이후 이 제안 구조를 `./sast hybrid` 범용 실행으로 연결해, 현재 저장소의 결합 후보로 배치를 다시 선정하고 승격 ID만 기존 역할 파이프라인에 전달하도록 구현했다. Full Multi는 비교 기준과 강한 교차 검증 모드로 유지한다.

추가 AST 검증에서는 처음 제시된 `strcpy` 후보 세 건 중 한 건을 기각하고 한 건을 다른 문제로 분리했다. 남은 한 건은 확인할 조건을 명시한 `needs-review/report`로 유지했다. 필요한 코드와 질문을 정확히 고르는 오케스트레이션이 AI 역할을 늘리는 것보다 비용과 검토 품질에 직접 영향을 미쳤다.

AI 후보 발굴 canary에서는 기존 정적 후보 밖의 finding을 추가하지 못한 채 20,038 token을 사용했다. Variant 경로를 항상 실행해서는 비용만 늘 수 있다. 후속 정책은 정적 도구가 처리한 경로를 먼저 확인하고 중복 variant를 합친다. 표준 sink 의미는 코드로 고정하며, AI 예산은 프로젝트 고유 wrapper에 먼저 배정한다. 저장 응답 재생에서는 미처리 파일 검색 1회만 남았고 추가 후보는 없었다.

다른 `shell-command-injection` 배치의 fresh canary에서는 `run_cmd → system` 프로젝트 wrapper와 고유 call site 후보 3건을 찾았다. 이 제안을 새 Security Model IR에 재생하자 결정적 검증이 variadic 전달을 확인했다. 컴파일된 Semgrep 규칙은 기존에 놓친 다중 행 호출까지 찾아 후보 4건을 재현했다. 동일 표준 sink를 반복 검색하는 것보다 저장소 고유 wrapper를 모델링해 정적 엔진을 확장하는 편이 실제 후보 coverage를 넓혔다.

후보 수가 늘었다고 취약점 탐지 성능까지 좋아진 것은 아니다. Taint IR과 제한 Validation을 거친 추가 후보 4건은 실제 command injection으로 남지 않았다. 이번에 확인한 개선은 baseline이 직접 열거하지 않은 프로젝트 wrapper call site 네 곳을 더 수집하고, 같은 실행에서 각 후보를 근거와 함께 판정한 데 있다. 정답 라벨이 없으므로 false negative나 false positive가 줄었다고 볼 수 없고 전체 탐지율 향상도 주장하지 않는다. 신규 token 0은 저장 모델 재생에만 해당하며 fresh Security Model 호출 비용은 28,423 token이었다. 더 많은 source 유형, compile-aware cross-file propagation, 검증된 sanitizer 계약, 반복 실행과 ground truth 기반 precision·recall 평가는 후속 과제로 남는다.

## 참고 자료

- [RepoAudit: An Autonomous LLM-Agent for Repository-Level Code Auditing, ICML 2025](https://proceedings.mlr.press/v267/guo25n.html)
- [IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities, ICLR 2025](https://openreview.net/forum?id=9LdJDU7E91)
- [LocAgent: Graph-Guided LLM Agents for Code Localization, ACL 2025](https://aclanthology.org/2025.acl-long.426/)
- [Benchmarking LLMs and LLM-based Agents in Practical Vulnerability Detection for Code Repositories, ACL 2025](https://aclanthology.org/2025.acl-long.1490/)
- [VulAgent: Hypothesis-Validation based Multi-Agent Vulnerability Detection, Findings of ACL 2026](https://aclanthology.org/2026.findings-acl.928/)
- [VulnGym: Benchmarking Coding Agents for Repository-Level Vulnerability Detection, arXiv 2026](https://arxiv.org/abs/2608.02001)
