# 토큰 효율적 Multi-Agent SAST 설계 및 실험 보고서

| 항목 | 내용 |
|---|---|
| 작성자 | 김민기 |
| 과정 | BoB 15기 보안컨설팅 |
| 분석 대상 | `raspberrypi/userland` |
| 고정 커밋 | `a54a0dbb2b8dcf9bafdddfc9a9374fb51d97e976` |
| GitHub | [mg-princess/token-efficient-multi-agent-sast](https://github.com/mg-princess/token-efficient-multi-agent-sast) |

## 1. 과제 개요

목표는 오래된 대규모 C/C++ 저장소를 다루는 실행 가능한 Multi-Agent SAST MVP를 만드는 것이었다. 결과 보고서만 작성하는 방식은 피하고, 정적 도구 실행부터 후보 정규화, 의미 배치 선정, 역할별 모델 검증, 결과 JSON과 비용 통계까지 한 흐름으로 구현했다.

핵심 질문은 두 가지였다. 저장소 전체를 모델에 넣지 않고도 함수 간 보안 경로를 따라갈 수 있는가, 그리고 탐지 근거를 유지하면서 모델 호출과 입력 token을 줄일 수 있는가. 이를 위해 `rg`, Cppcheck, Semgrep CE를 후보 수집의 기본 경로로 삼고 Clang Analyzer는 선택적인 심층 검증기로 배치했다. CodeQL은 당시 macOS C/C++ 데이터베이스 생성 환경 문제로 필수 실행 경로에서 제외했다.

과제 요구사항과 산출물은 다음처럼 대응한다.

| 요구사항 | 구현 결과 |
|---|---|
| 대규모 저장소 코드 분할 | Entry Point와 Critical Operation 사이의 부분 호출 그래프로 의미 배치 생성 |
| 분할한 코드 중 3개 배치 결과 | unbounded-copy, null-dereference, uncontrolled-format-string 배치 분석 |
| Multi-Agent 역할 구성 | Specification, Explorer, Validator, Judge와 Orchestrator 분리 |
| 토큰 절약 방안 | 점진 공개, 함수 요약, 이중 캐시, 중복 제거, 조건부 호출, 종료 조건 |
| 실행 가능한 결과 | `./sast` 메뉴, JSON 결과, 115개 테스트, 실제 Codex cold/warm 실험 |

## 2. 차별점과 참고 연구

### 2.1 기존 도구와의 차이

Cppcheck와 Semgrep은 빠르고 재현 가능한 후보 근거를 제공한다. 이 MVP는 그 위에서 경고 형식을 통일하고, 같은 원인의 반복 위치를 하나로 합친 다음, 필요한 함수와 조건만 AI 역할에 공개한다. Clang Analyzer는 모든 후보에 실행하지 않고 위험하거나 불확실한 경로의 독립 근거가 필요할 때 사용한다.

단발 LLM 분석과도 실행 방식이 다르다. 한 세션이 후보 생성부터 최종 판정까지 맡으면 입력이 커지고 판단 근거가 섞이기 쉽다. 여기서는 프로젝트 규격 제안, 경로 탐색, 필수 조건 검증, 보고 결정을 별도 계약으로 나눴다. 모델이 `confirmed`를 반환해도 sink 도달, 경로 완전성, barrier와 필수 조건을 결정적 semantic gate가 다시 검사한다.

AI가 정적 도구가 만든 목록만 다듬는 구조는 아니다. Specification Agent가 source·sink·barrier 규격을 제안하면 `rg` 기반 수집기가 저장소를 다시 검색한다. 속성별 구조 조건과 정확한 위치 근거를 갖춘 관찰은 새 finding 후보가 될 수 있다. AI는 검색 규격과 경로 가설을 제공하고, 후보 생성과 최종 상태 전이는 결정적인 코드가 통제한다.

### 2.2 설계에 참고한 연구

| 연구 | 참고한 관점 | 이번 프로젝트에 적용한 내용 |
|---|---|---|
| [RepoAudit, ICML 2025](https://proceedings.mlr.press/v267/guo25n.html) | 저장소 전체를 한 번에 읽지 않는 온디맨드 탐색, 함수 요약과 경로 검증 | 후보와 연결된 함수만 차례로 공개하고 `function + tracked value + property + body hash` 요약을 캐시했다. 새 함수나 보안 사실이 없을 때 탐색을 끝낸다. |
| [IRIS, ICLR 2025](https://openreview.net/pdf?id=9LdJDU7E91) | AI가 CWE별 source·sink 규격을 만들고, 정적 분석이 후보를 수집한 뒤 AI가 문맥을 검토하는 역할 분리 | Specification Agent → 결정적 `rg` 수집 → Validator/Judge 순서를 구현했다. 정적 도구 결과에는 독립 후보 근거라는 지위를 부여했다. |
| [LocAgent, ACL 2025](https://aclanthology.org/2025.acl-long.426/) | 코드 요소와 관계를 그래프로 만들고 에이전트가 multi-hop으로 질의하는 방식 | 함수·호출·caller·타입 인덱스를 Repository Map으로 구성하고 Explorer에 범위가 제한된 그래프 질의를 제공했다. |
| [Practical Vulnerability Detection Benchmark, ACL 2025](https://aclanthology.org/2025.acl-long.1490/) | 함수 간 문맥과 반복적인 도구 사용을 포함한 에이전트 접근의 필요성 | Explorer가 한 번의 대형 prompt로 끝내지 않고 필요한 함수, caller, 값 정보를 제한된 횟수로 추가 요청하도록 구성했다. |
| [VulAgent, Findings of ACL 2026](https://aclanthology.org/2026.findings-acl.928/) | 취약점 가설 생성과 trigger condition·경로 검증을 분리하는 Multi-Agent 구조 | Explorer의 가설과 Validator의 필수 조건 검증을 분리하고 Judge가 보고 여부를 통합하도록 했다. 이 연구의 사전 공개본은 2025년에 나왔다. |
| [VulnGym, arXiv 2026](https://arxiv.org/abs/2608.02001) | 저장소 취약점 작업을 Entry Point, Critical Operation, Trace로 표현 | 초기의 의미 배치 개념을 `(Entry Point, property)`별 EP→CO 부분 호출 그래프로 구체화할 때 참고했다. 공개 시점은 2026년 8월이다. |

이번 설계는 RepoAudit의 탐색 비용 제어와 IRIS의 역할 순서를 중심축으로 삼았다. 여기에 LocAgent의 그래프 질의, VulAgent의 가설·검증 구분, VulnGym의 EP→CO→Trace 표현을 현재 MVP 범위에 맞게 조합했다.

## 3. 설계와 역할 구성

분석 흐름은 다음 순서로 진행된다.

```text
C/C++ 저장소
  ├─ Repository Map과 EP→CO 의미 배치
  ├─ rg / Cppcheck / Semgrep 후보
  └─ AI Specification을 이용한 결정적 추가 수집
           ↓
  공통 finding 정규화와 root-cause 중복 제거
           ↓
  위험도 작업 큐 → Explorer → 조건부 Validator
           ↓
  선택적 Clang Analyzer → Judge 또는 결정적 판정
           ↓
  finding JSON, 보고 결정, 실행·token 통계
```

| 역할 | 책임 |
|---|---|
| Orchestrator | 후보 소유권, 우선순위, 캐시, 호출 라우팅과 종료 조건 관리 |
| Repository Mapper | 파일·함수·타입·호출·caller·Entry Point·Critical Operation 색인 |
| Repository Specification | 프로젝트별 source·sink·barrier 규격 제안 |
| Candidate/Explorer | tracked value와 함수 간 경로를 따라 보안 가설 확장 |
| Path Validator | source 통제, sink 도달, barrier와 필수 조건 검증 |
| Judge/Reporter | 기술 상태와 `report/defer/drop` 결정 정리 |

각 역할은 strict JSON Schema를 사용한다. Codex CLI 실행에서는 역할마다 독립된 ephemeral 세션을 만들고, 임시 작업 공간과 read-only sandbox를 적용한다. 공용 스키마와 캐시를 통해 같은 코드를 여러 역할이 처음부터 다시 읽는 일을 줄였다.

## 4. 의미 배치와 탐색 범위

배치의 정의는 다음과 같다.

```text
1 semantic batch
= (Entry Point, security property)
+ [EP forward reachability ∩ property-specific CO reverse reachability]
```

Entry Point는 `main`, exported function, callback handler를 포함한다. Critical Operation은 `strcpy`, 포인터 역참조, 외부 제어 format처럼 보안 속성별로 정한 위험 연산이다. 이 정의는 디렉터리를 같은 크기로 자르는 방식보다 분석 경로를 잘 보존하며, 평가자가 배치 경계를 재현할 수 있도록 ID와 함수 목록을 JSON에 고정한다.

Userland 지도에서 654개 파일과 4,403개 함수를 찾았다. 도구 후보, 진입점 신뢰도, 보안 영향, 경로 해석률, 크기와 속성 다양성을 점수화해 세 배치를 선정했다.

| 배치 ID | Entry Point | 속성 | 함수 | 후보 |
|---|---|---|---:|---:|
| `batch-ddd3637cda8ec0c7` | `dtoverlay_main.c:main` | unbounded-copy | 11 | 3 |
| `batch-820562ea1ac71695` | `vchiq_test.c:main` | null-dereference | 5 | 9 sites → 2 families |
| `batch-27ab9421ac1029c8` | `hello_fft.c:main` | uncontrolled-format-string | 4 | 1 |

선정 정책은 `ep-co-tool-evidence-v2`이며, 세부 점수와 함수 목록은 [`batch-selection.json`](experiments/userland/results/batch-selection.json)에 남겼다.

## 5. 토큰 절약 Skill과 오케스트레이션

프로젝트 전용 Skill은 [`skills/token-efficient-sast/`](skills/token-efficient-sast/)에 있다. 주요 정책은 여섯 가지다.

1. 첫 요청에는 signature, 위치, 호출 edge와 도구 근거만 보낸다. 함수 본문은 판단에 필요할 때 연다.
2. 함수의 입력·출력, tracked value 변화, source·sink·barrier와 미해결 edge를 짧은 보안 요약으로 저장한다.
3. `repository + path + function + body hash + tracked value + property`가 같은 요약을 재사용한다.
4. 같은 원인의 반복 site는 family로 묶되 원래 ID와 위치를 보존한다.
5. sink 도달, 높은 위험, 도구 간 충돌이나 미확인 조건이 있을 때만 Validator와 Judge를 호출한다.
6. 새 함수나 보안 사실이 없는 fixpoint, 함수·후보·질의·호출 한도, unresolved boundary에서 탐색을 마친다.

Agent 응답 캐시는 backend, model, 역할, prompt·schema·payload hash와 출력 설정을 key에 포함한다. warm 실행은 저장된 판단을 재사용하며 신규 모델 호출과 재사용 token을 따로 기록한다. hard cap은 runaway 방지 장치다. 실제 비용 절감은 공개 코드 범위 축소, 중복 제거, 조건부 라우팅과 캐시에서 나온다.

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

합성 fixture에서는 기대 finding 6건과 안전 대조군 0건을 재현했다. 전체 오프라인 테스트는 115개가 통과했다. one-click release smoke에서는 합성 C 저장소의 의미 배치 3개를 끝까지 분석했고, 실제 Luna 역할 호출은 11회였다.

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

### 6.2 Cold와 warm 비교

null-dereference 배치에서 각자 fresh cache를 사용한 기준선과 최적화 방식을 실제 Codex 세션으로 비교했다.

| 측정값 | site 기준선 | 최적화 | 감소율 |
|---|---:|---:|---:|
| 처리 후보 | 9 | 2 | 77.78% |
| 실제 역할 호출 | 20 | 6 | 70.00% |
| exact Agent session token | 417,739 | 118,367 | 71.66% |
| input token | 415,183 | 116,432 | 71.96% |
| 실행 시간 | 315.28초 | 106.95초 | 66.08% |

기준선은 중복 site를 유지하고 모든 후보를 Validator와 Judge에 보냈다. 최적화 방식은 family 병합, 점진적 함수 요약, 요약 공유와 조건부 Judge를 사용했다. 두 root cause는 모두 유지됐지만 최적화 실행의 판정은 더 보수적이었다. 따라서 이 실험이 뒷받침하는 범위는 호출·token 절감과 root-cause 보존이다. 프로필당 한 번, 한 배치에서 여러 최적화를 함께 비교했으므로 전체 precision·recall과 정책별 독립 효과는 측정하지 않았다.

같은 입력의 warm 실행에서는 함수 요약과 Agent 응답 캐시가 적중해 신규 모델 호출이 0회였다.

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
- [`candidate_explorer.md`](mvp/token_sast/prompts/candidate_explorer.md)
- [`candidate_explorer_turn.md`](mvp/token_sast/prompts/candidate_explorer_turn.md)
- [`path_validator.md`](mvp/token_sast/prompts/path_validator.md)
- [`judge_reporter.md`](mvp/token_sast/prompts/judge_reporter.md)

## 8. 재현 방법

일반 사용자는 프로젝트 루트에서 다음 두 명령만 알면 된다.

```bash
./sast test
./sast scan --target /path/to/c-or-cpp-repository
```

인자 없이 `./sast`를 실행하면 같은 기능을 메뉴에서 고를 수 있다. 오프라인 전체 재현은 다음 명령으로 실행한다.

```bash
./scripts/reproduce_offline.sh
```

세 배치 재생성, cold 실험과 AST 재검증 명령은 [`docs/userland-sast-runbook.md`](docs/userland-sast-runbook.md)에 정리했다. 실험 원본은 `experiments/userland/results/` 아래에 보존했다.

## 9. 현재 수준과 한계

현재 결과물은 선택한 세 의미 배치에서 전체 흐름을 검증한 연구용 MVP다. 실행 가능한 역할 분리, 토큰 절약 정책, 실제 모델 연결, 배치 결과와 재현 자료는 갖췄다. 저장소 전체 취약점 탐지율과 ground truth는 아직 측정하지 않았다.

Clang AST 보강은 선택한 translation unit에 적용했다. 함수 포인터는 명시적으로 전달된 유일 symbol을 중심으로 해석하며, 복잡한 alias, vtable, 런타임 등록 테이블과 전처리기 분기는 unresolved가 될 수 있다. SQLite lease는 같은 호스트나 공유 파일시스템의 중복 작업을 줄이는 수준이며 범용 분산 큐는 구현 범위 밖이다.

실제 모델은 Codex CLI 0.146.0과 `gpt-5.6-luna` 별칭을 사용했다. 별칭은 시점에 따라 바뀔 수 있어 결과에 backend identity와 사용량을 기록했다. 엄밀한 후속 비교에는 모델 snapshot 고정, 여러 번의 반복 실행, 다배치 ablation과 수동 ground truth가 필요하다.

## 10. 결론

이 MVP는 의미 배치, 결정적 후보 수집, 역할별 AI 검증을 하나의 실행 흐름으로 연결했다. null-dereference cold 비교에서 두 root cause를 유지하면서 역할 호출은 20회에서 6회, 세션 token은 417,739에서 118,367로 줄었다. warm 실행의 신규 모델 호출은 0회였다.

추가 AST 검증에서는 처음 제시된 `strcpy` 후보 세 건 중 한 건을 기각하고 한 건을 다른 문제로 분리했다. 남은 한 건은 확인할 조건을 명시한 `needs-review/report`로 유지했다. 이 결과는 AI 역할을 많이 호출하는 것보다 필요한 코드와 질문을 정확히 고르는 오케스트레이션이 비용과 검토 품질에 직접 영향을 준다는 점을 보여준다.

## 참고 자료

- [RepoAudit: An Autonomous LLM-Agent for Repository-Level Code Auditing, ICML 2025](https://proceedings.mlr.press/v267/guo25n.html)
- [IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities, ICLR 2025](https://openreview.net/pdf?id=9LdJDU7E91)
- [LocAgent: Graph-Guided LLM Agents for Code Localization, ACL 2025](https://aclanthology.org/2025.acl-long.426/)
- [Benchmarking LLMs and LLM-based Agents in Practical Vulnerability Detection for Code Repositories, ACL 2025](https://aclanthology.org/2025.acl-long.1490/)
- [VulAgent: Hypothesis-Validation based Multi-Agent Vulnerability Detection, Findings of ACL 2026](https://aclanthology.org/2026.findings-acl.928/)
- [VulnGym: Benchmarking Coding Agents for Repository-Level Vulnerability Detection, arXiv 2026](https://arxiv.org/abs/2608.02001)
