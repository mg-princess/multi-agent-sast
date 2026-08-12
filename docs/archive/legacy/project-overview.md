# Raspberry Pi Userland용 토큰 효율적 Multi-Agent SAST

## 1. 프로젝트 한 줄 정의

`raspberrypi/userland`의 C/C++ 코드를 대상으로 기존 정적 분석 도구와 AI 에이전트를 결합해 취약점 후보를 찾고, 관련 코드만 단계적으로 탐색·검증하는 Multi-Agent SAST 시스템을 만든다.

## 2. 과제 동기

기존 SAST 도구는 빠르고 재현 가능하지만 프로젝트 고유 API, 긴 함수 간 데이터 흐름, 실제 입력 통제 가능성을 놓칠 수 있다. 반대로 LLM은 문맥 추론에 강하지만 저장소 전체를 읽히면 토큰 비용과 오탐이 커진다.

어느 한쪽도 완전한 탐지기로 보지 않는다. 정적 도구와 AI를 독립적인 후보 생성 수단으로 사용하고, 구조적 탐색·캐시·조건부 검증으로 필요한 코드에만 모델 비용을 쓴다.

## 3. 목표

- C/C++ 저장소에서 외부 입력부터 위험 연산까지의 근거 경로를 찾는다.
- Cppcheck, Semgrep CE, Clang Analyzer와 AI 분석의 강점을 선택적으로 결합한다.
- 여러 에이전트가 전체 코드를 중복해서 읽지 않도록 공용 색인과 캐시를 사용한다.
- 최종 결과에 파일·함수·코드 위치·source-to-sink 경로·방어 로직·신뢰도를 남긴다.
- 동일 입력에서 재현 가능한 JSON 결과와 사람이 읽을 수 있는 보고서를 생성한다.

## 4. 비목표

- 기존 SAST 도구를 모두 실행해 결과를 단순 합치는 시스템은 만들지 않는다.
- LLM에게 저장소 전체를 한 번에 전달하지 않는다.
- 위험 함수의 존재만으로 취약점을 확정하지 않는다.
- MVP에서 CodeQL이나 유료 Semgrep 기능을 필수 의존성으로 두지 않는다.
- MVP가 검증되기 전에 실제 저장소의 분석 배치 3개를 임의로 확정하지 않는다.

## 5. 채택한 연구 방향

### RepoAudit에서 채택

- 추적 중인 값이 함수 경계를 벗어날 때만 호출자·피호출자를 탐색한다.
- 함수 전체 대신 보안 판단에 필요한 핵심 문장과 데이터 흐름만 요약한다.
- 함수·추적 값·분석 속성을 키로 결과를 캐시해 중복 모델 호출을 줄인다.
- sink까지 연결된 후보만 경로 조건 검증기로 보내 불가능한 경로를 제거한다.

RepoAudit 구현 전체를 복제하지는 않는다. 현재 공개 구현의 주요 취약점 유형이 NPD, Memory Leak, UAF에 집중되어 있으므로 탐색·캐시·검증 구조를 일반화해 사용한다.

### IRIS에서 채택

- AI가 프로젝트 전용 source, sink, sanitizer/barrier 후보를 제안한다.
- 결정적 분석기가 후보 경로와 규칙 근거를 수집한다.
- 별도 AI 검증기가 입력 통제 가능성, 방어 로직과 실제 위험성을 판단한다.

IRIS는 Java와 CodeQL 중심이므로 전체 프레임워크는 사용하지 않는다. CodeQL 연동은 Linux 또는 CI 환경에서 동작 조건이 확인된 뒤 선택 백엔드로 추가한다.

## 6. 핵심 분석 모델

모든 취약점 규칙을 다음 공통 속성으로 표현한다.

```text
source -> propagation -> barrier/sanitizer -> sink -> required condition
```

- `source`: 명령행, 환경 변수, 파일·설정, IPC/GPU 메시지 등 외부 입력
- `propagation`: 대입, 반환, 인자 전달, 래퍼 함수, 길이 계산
- `barrier/sanitizer`: 범위 검사, 널 검사, 고정 포맷, 길이 제한, 오류 반환
- `sink`: 메모리 쓰기, 문자열 복사, 포맷 문자열, 명령 실행, 경로 사용
- `required condition`: 실제 취약점이 되기 위해 만족해야 하는 제약

이 모델을 통해 Null/UAF뿐 아니라 OOB, 포맷 문자열, 명령 주입, 정수 길이 오류 등을 같은 파이프라인으로 다룬다.

## 7. 전체 구조

```text
Repository Map + Tool Findings
              |
              v
      Risk-prioritized Work Queue
              |
              v
     On-demand Explorer Agents
              |
              v
   Shared Function/Flow Summary Cache
              |
              v
 Conditional Path Validator Agent
              |
              v
        Judge and Reporter
```

도구 결과는 정답이 아니라 후보와 근거다. AI가 독립적으로 찾은 후보도 같은 형식으로 합치며, 중복을 제거한 뒤 sink에 도달하거나 불확실성이 큰 후보만 추가 검증한다.

## 8. 에이전트 역할

### Orchestrator

작업 큐의 우선순위와 토큰 예산을 관리한다. 모든 에이전트를 동시에 실행하지 않고 독립적인 작업만 제한적으로 병렬화하며, 이미 캐시에 있는 분석은 다시 요청하지 않는다.

### Repository Mapper

파일, 함수, 주요 타입, 매크로, 호출 관계와 입력 경계를 색인한다. 전체 본문 대신 위치와 핵심 심볼로 구성된 작은 저장소 지도를 제공한다.

### Candidate/Explorer Agent

도구 후보와 자체 위험 가설에서 시작해 필요한 함수만 요청한다. source, propagation, barrier, sink와 아직 확인하지 못한 연결을 구조화된 결과로 남긴다.

### Path Validator Agent

sink에 도달한 고위험 후보만 받는다. 호출 가능성, 경로 조건, 입력 통제, 길이·널 검사와 정리 코드를 확인해 오탐 가능성을 평가한다.

### Judge/Reporter Agent

도구명이나 다수결이 아니라 코드 근거의 완전성을 기준으로 판정한다. 중복을 통합하고 심각도·신뢰도·증거·미확인 가정을 일관된 형식으로 출력한다.

## 9. 토큰 절약 Skill 요구사항

프로젝트 전용 토큰 절약 Skill을 만들어 모든 분석 에이전트가 동일한 규칙을 따르게 한다. Skill에는 다음 정책이 포함되어야 한다.

- 저장소 지도에서 시작하고 원문 코드는 요청된 함수 단위로만 연다.
- 파일 전체 대신 심볼, 관련 코드 구간과 구조화된 함수 요약을 전달한다.
- `function + tracked value + property` 단위로 분석 결과를 캐시한다.
- 동일 후보와 동일 경로는 지문을 만들어 중복 제거한다.
- 낮은 위험 후보는 정적 근거만 보존하고 AI 검증을 생략할 수 있다.
- sink 도달, 도구 간 충돌, 높은 불확실성일 때만 검증 에이전트를 호출한다.
- 에이전트별 입력 토큰, 출력 토큰, 캐시 적중과 후보 수를 기록한다.
- 더 이상 새로운 함수나 보안 사실이 나오지 않으면 탐색을 종료한다.

이 Skill은 단순히 프롬프트를 짧게 만드는 기능이 아니라 탐색 범위와 에이전트 호출 자체를 줄이는 실행 정책이다.

## 10. 도구별 역할

| 도구 | 역할 | 실행 정책 |
|---|---|---|
| `rg` | 파일·심볼·위험 API의 빠른 위치 탐색 | 색인과 근거 수집에 사용 |
| Cppcheck | 메모리·경로 결함 후보 생성 | 기본 저비용 분석기로 실행 |
| Semgrep CE | Userland 전용 API와 구문 패턴 탐색 | 검증된 커스텀 규칙만 실행 |
| Clang Analyzer | 경로 민감 결함 심층 분석 | 고위험·충돌 후보에 선택 실행 |
| CodeQL | source-to-sink 질의 백엔드 | MVP 이후, 지원 환경에서 선택 적용 |
| AI Agent | 의미 분석과 경로 검증 | 관련 코드만 조건부 전달 |

## 11. 구현 단계

### 1단계: 기존 SAST 조사 — 완료

Cppcheck, Clang Analyzer, Semgrep CE와 CodeQL의 분석 방식과 제약을 조사했다. 합성 취약 코드에서는 세 도구가 서로 다른 후보를 탐지했고 단일 도구가 전체를 다루지 못했다.

### 2단계: 토큰 절약 Skill과 MVP 골격 — 완료

공통 finding 스키마, 작업 큐, 저장소 지도, 함수 요약 캐시와 조건부 라우팅을 구현한다. 기존 합성 테스트를 사용해 전체 파이프라인이 최소 한 번 끝까지 동작하도록 만든다.

구현과 재현 명령, 현재 모의 경계는 `docs/mvp-stage2.md`에 기록했다. 합성 입력에서 기대 finding 6개와 안전 대조군 0개가 재현되며, 같은 캐시로 재실행하면 함수 요약 6개가 모두 적중한다.

추가로 `docs/multi-agent-runtime.md`의 실제 Responses API·Gemini backend, ChatGPT 로그인 기반 Codex CLI session backend와 역할별 프롬프트·strict JSON Schema를 구현했다. AI Specification의 exact sink는 `rg` 결정적 수집을 실제로 구동하고, tracked-value direct callee는 온디맨드로 확장한다. 네 역할 모두 cache-aware 호출·token 예산을 호출 전에 검사하며, 모순된 Validator 확정은 결정적 의미 gate가 차단한다. replay E2E에서는 네 AI 역할 14회가 실행되고 warm cache에서는 새 Agent 호출이 0회가 된다. API backend의 실제 호출은 key가 있는 환경에서, Codex CLI backend는 ChatGPT 로그인과 포함 사용량으로 확인한다.

### 3단계: MVP 검증

합성 취약점과 안전 대조군에서 후보 생성, 중복 제거, 검증, 보고가 재현되는지 확인한다. 도구 단독 결과뿐 아니라 AI 단독 후보도 받을 수 있는지 검증한다.

### 4단계: `raspberrypi/userland` 조사 및 커스텀

언어, 디렉터리, 빌드 구조, 외부 입력, 위험 API와 주요 래퍼를 수집한다. 이 근거로 source/sink/barrier 규칙과 함수 summary 모델을 프로젝트에 맞게 조정한다.

### 5단계: 의미 있는 분석 배치 3개 이상 선정

MVP가 동작한 뒤 실제 호출 관계와 입력 경계를 기준으로 함수군을 묶는다. 하나의 의미 배치는 `(Entry Point, security property)`별로 `EP forward reachability ∩ Critical Operation reverse reachability`에 포함되는 부분 호출 그래프다. 큰 의미 배치는 함수 수·LOC·예상 token 한도의 Execution Shard로 다시 나눈다. 현재 합성 fixture에서는 batch 카탈로그와 shard만 생성하며 Userland의 3개 batch 선정은 보류했다.

### 6단계: Multi-Agent 분석 및 평가

선정한 배치를 분석하고 단일 도구, 단일 AI, Multi-Agent 파이프라인을 비교한다. 탐지 근거의 정확성뿐 아니라 토큰 사용량, 캐시 효과와 중복 분석 감소를 평가한다.

### 7단계: 최종 보고서

구조, 커스텀 규칙, 탐지 결과, 오탐·미탐 사례, 비용 측정과 한계를 정리한다. 공개 저장소 분석 결과는 재현 가능한 명령과 구조화된 결과를 함께 제공한다.

## 12. MVP 완료 조건

- 합성 C 테스트를 입력으로 공통 JSON finding을 생성한다.
- 정적 도구 후보와 AI 후보를 독립적으로 받아 통합할 수 있다.
- 후보 지문 기반 중복 제거가 동작한다.
- 함수 단위 요약 캐시와 캐시 적중 기록이 존재한다.
- 위험도와 불확실성에 따라 검증 에이전트 호출 여부가 달라진다.
- 최종 결과에 source, sink, 경로, 방어 로직, 신뢰도와 근거 위치가 포함된다.
- 동일 조건에서 실행 결과와 토큰·호출 통계를 다시 확인할 수 있다.

## 13. 평가 지표

- 합성 테스트의 탐지 및 안전 대조군 결과
- 검증된 finding당 모델 입력·출력 토큰
- 분석 함수 수 대비 저장소 전체 함수 수
- 캐시 적중률과 중복 에이전트 호출 감소율
- 후보 대비 최종 보고 finding 비율
- source-to-sink 근거의 완전성과 재현 가능성
- 단일 도구, 단일 AI와 비교한 비용·품질 변화

합성 테스트의 6개 취약점 수치는 일반 탐지율로 주장하지 않는다. 실제 성능 평가는 Userland 배치와 수동 검토 기준을 별도로 정의한 뒤 측정한다.

## 14. 주요 위험과 대응

- **호출 그래프 부정확성:** 함수 포인터와 매크로는 미확인 연결로 표시하고 필요할 때 빌드 정보나 Clang 근거를 추가한다.
- **AI 오탐:** 코드 위치와 경로 조건이 없는 주장은 finding으로 확정하지 않는다.
- **도구 미탐:** 도구 결과만 탐색 시작점으로 제한하지 않고 AI와 프로젝트 모델이 독립 후보를 만들게 한다.
- **토큰 폭증:** 작업별 예산, 함수 단위 요청, 캐시, 중복 제거와 종료 조건을 강제한다.
- **CodeQL 환경 문제:** MVP에서 제외하고 Linux/CI에서 재현 가능할 때 선택 기능으로 추가한다.
- **병렬 중복:** 공유 작업 큐에서 소유권을 할당하고 같은 함수·속성 조합을 동시에 분석하지 않는다.

## 15. 현재 프로젝트 자산

- `docs/sast-tool-analysis.md`: 기존 SAST 조사와 스모크 테스트 결과
- `experiments/sast-tools/fixtures/`: 취약 코드와 안전 대조군
- `experiments/sast-tools/rules/`: Semgrep C 커스텀 규칙
- `experiments/sast-tools/results/`: 도구 원본 결과
- `experiments/sast-tools/run_comparison.py`: 로컬 비교 실행기
- `skills/token-efficient-sast/`: 점진적 공개, 캐시, 라우팅과 종료 정책 Skill
- `mvp/token_sast/`: 공통 스키마와 역할별 MVP 구현
- `mvp/run_mvp.py`, `mvp/evaluate_mvp.py`: 실행과 합성 기대값 평가 진입점
- `docs/mvp-stage2.md`: 2단계 재현 절차, 결과와 모의 구현 경계
- `docs/multi-agent-runtime.md`: 실제·replay Multi-Agent backend, 역할 계약과 실행 방법
- `docs/semantic-batching-runtime.md`: EP→CO batch, Clang AST, shard, lease, 반복 Explorer와 provider smoke

## 16. 참고 연구

- [RepoAudit: An Autonomous LLM-Agent for Repository-Level Code Auditing](https://arxiv.org/abs/2501.18160)
- [RepoAudit 공식 저장소](https://github.com/PurCL/RepoAudit)
- [IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities](https://arxiv.org/abs/2405.17238)
- [IRIS 공식 저장소](https://github.com/iris-sast/iris)
- [JitVul: Benchmarking LLMs and Agents for Repository-Level Vulnerability Detection](https://arxiv.org/abs/2503.03586)
- [VulnGym: Entry Point, Critical Operation, Vulnerability Trace benchmark](https://arxiv.org/abs/2608.02001)
- [LocAgent: Graph-Guided LLM Agents for Code Localization](https://aclanthology.org/2025.acl-long.426/)
- [VulAgent: Hypothesis-Validation based Multi-Agent Vulnerability Detection](https://arxiv.org/abs/2509.11523)
