# 최종 MVP 구조

## 실행 모드

| 모드 | AI 역할 | 입력 범위 | 목적 |
|---|---|---|---|
| 기본 `scan` | 없음 | 현재 저장소 | Baseline 정적 분석, Repository Map과 초기 의미 배치 생성 |
| `scan --enhance` | Security Model Agent 최대 1회 | 현재 저장소 | 프로젝트 고유 wrapper·taint 모델로 정적 후보 범위 확장 |
| `hybrid` | Security Model, Candidate Explorer, Path Validator, 조건부 Judge/Reporter | 현재 실행에서 동적으로 정한 배치·후보 | 결정적으로 닫히지 않는 후보만 Multi-Agent 검증 |
| `compare` Full Multi | Repository Specification, Candidate Explorer, Path Validator, Judge/Reporter | 고정 세 배치·후보 6개 | 모든 후보 역할별 검증의 비교 기준 |
| `compare` Hybrid | Security Model, Explorer, Validator, 조건부 Judge | Full Multi와 동일한 고정 입력 | 조건부 승격의 비용·판정 비교 실험 |

`--enhance`는 단일 Security Model Agent를 쓰는 증강 정적 분석이며 Multi-Agent 실행이 아니다. 범용 `hybrid`는 실행할 때마다 저장소와 정적 결과로 최종 배치와 후보를 다시 만든다. `compare`의 고정은 두 profile의 입력을 같게 만들기 위한 실험 통제다.

## 범용 Security-Model-first Hybrid

```text
현재 C/C++ 저장소
  ├─ Baseline Cppcheck·Semgrep ───────────────────────┐
  └─ Repository Map → Security Model Agent ×1         │
                         ↓                             │
              Model Validator → Rule Compiler         │
                         ↓                             │
                  Enhanced Semgrep                     │
                         ↓                             │
                 delta 후보 + Validation               │
                         └──────────────┬──────────────┘
                                        ↓
                         baseline + delta 정규화·중복 제거
                                        ↓
                         의미 배치 동적 선정(max N)
                                        ↓
                      선정 배치 내부 candidate family 구성
                                        ↓
                           Deterministic Router
                     ├─ 완전한 반증 → 결정적 drop
                     └─ 불확실·고위험 → Candidate Explorer
                                             ↓
                                        Path Validator
                                             ↓
                                      조건부 Judge/Reporter
                                             ↓
                                        Final Findings
```

Security Model Agent의 입력은 Repository Map에서 결정적으로 열거한 wrapper·source·propagator·sanitizer 기회다. Agent는 이 기회에서 IR을 제안하고, Model Validator가 실제 symbol, 인자 위치, 하위 sink와 로컬 전달 관계를 다시 계산한다. 검증을 통과한 IR만 Semgrep 규칙으로 컴파일된다.

Baseline과 증강 Semgrep 후보는 공통 finding 스키마로 정규화·병합한다. 그 결합 후보를 기준으로 `(Entry Point, 보안 속성)` 의미 배치를 점수화하고 `--max-batches` 상한만큼 다양성을 고려해 선택한다. 특정 batch ID나 candidate ID는 입력하지 않는다.

선정 배치 안에서는 반복 Cppcheck null 진단처럼 같은 원인의 위치를 candidate family로 병합한다. 이 단계의 deterministic preflight는 비교용 후보를 불러오는 작업이 아니라, 현재 실행의 배치 범위·정규화·family 병합이 재현되는지 확인하는 내부 단계다.

Router는 다음 반증만 결정적 `drop`에 사용한다. 정적 근거만으로 취약점을 확정해 `report`하지는 않는다.

- delta Validation에서 외부 source가 추적 인자에 도달하지 않아 `suppressed`된 instance
- literal만으로 초기화된 format 값
- sink 이전에 경로를 종료시키는 목적지 크기 guard

지원하지 않는 속성, source 통제·경로 가능성·필수 조건이 열린 후보는 안전으로 단정하지 않고 Multi-Agent로 승격한다.

## 범용 실행과 비교 실험의 경계

```text
./sast hybrid
현재 저장소 → 동적 batch IDs → 동적 candidate IDs → 조건부 Multi

./sast compare
기존 Userland 3 batch IDs + 기존 candidate IDs 6개
→ Full Multi와 비교 Hybrid에 동일 입력
```

`mvp/run_dynamic_hybrid.py`는 `DEFAULT_BATCH_IDS`와 `experiments/userland/results/final-findings.json`을 참조하지 않는다. 반대로 `mvp/run_userland_full_multi_hybrid.py`는 비교 재현을 위해 두 값을 고정한다. 두 경로의 결과와 수치는 합치지 않는다.

## 역할 경계

| 구성요소 | 유형 | 책임 |
|---|---|---|
| Orchestrator | 결정적 코드 | 단계 순서, 예산, cache, 동적 범위와 최종 병합 |
| Repository Mapper | 결정적 코드 | 함수·호출·위치·Entry Point·Critical Operation 색인 |
| Repository Specification Agent | AI | 고정 Full Multi 비교에서 source·sink·barrier·wrapper 규격 제안 |
| Security Model Agent | AI | 범용 Hybrid와 `--enhance`에서 프로젝트 wrapper·source·propagator·sanitizer IR 제안 |
| Model Validator/Compiler | 결정적 코드 | IR symbol·인자·로컬 전달 검증과 Semgrep 규칙 변환 |
| Delta Validator | 결정적 코드 | 증강 instance의 source 도달·literal·정적 초기화 근거 판정 |
| Deterministic Router | 결정적 코드 | 완전한 source 근거로 종료하거나 Multi-Agent 검증으로 승격 |
| Candidate Explorer | AI | tracked value와 함수 간 경로를 따라 보안 가설 확장 |
| Path Validator | AI | source 통제, sink 도달, barrier와 필수 조건 검증 |
| Judge/Reporter | AI + 결정적 gate | 상충 근거 통합, status·disposition 결정, 결과 구조화 |

역할별 Agent는 독립 세션과 strict JSON 계약을 사용한다. 동일 모델 alias를 역할별로 호출하므로 서로 다른 기반 모델의 다수결이라고 주장하지 않는다. 모델이 `confirmed`를 반환해도 sink 도달, 경로 완전성, barrier와 필수 조건을 확인하는 semantic gate를 통과해야 한다.

## 구현 연결

| 단계 | 구현 |
|---|---|
| 공개 명령과 모드 분리 | `mvp/sast_launcher.py` |
| 범용 Hybrid 오케스트레이션 | `mvp/run_dynamic_hybrid.py` |
| Baseline·초기 배치 | `mvp/prepare_userland_batches.py` |
| Security Model·증강 최종 배치 | `mvp/run_enhanced_static.py` |
| 의미 배치 점수·다양성 | `mvp/token_sast/batch_selection.py` |
| 결정적 종료·승격 | `mvp/token_sast/hybrid_routing.py` |
| Explorer·Validator·Judge 실행 | `mvp/token_sast/pipeline.py`, `agent_roles.py` |
| 고정 입력 비교 실험 | `mvp/run_userland_full_multi_hybrid.py` |

## 검증 상태

저장 Security Model과 실제 Userland checkout으로 `hybrid --plan-only --max-batches 3`을 실행했다. baseline 70개와 delta 4개를 합쳐 세 배치를 다시 선정했고, 선정 배치 내부에서 12개 candidate family를 만들었다. Router는 5개를 결정적으로 종료하고 7개를 Multi-Agent 승격 대상으로 분류했다. 선택된 세 batch ID는 기존 비교 실험의 고정 세 ID와 동일하지 않았다.

이 실행은 동적 선택과 승격 연결을 확인한 plan-only 검증이다. 7개 후보의 live Multi-Agent 판정과 토큰·시간은 새로 측정하지 않았다. Full Multi 대비 27.02% token 감소 수치는 여전히 고정 세 배치·후보 6개를 profile별 한 번 실행한 비교 실험에만 적용된다.

## 산출물 경계

- `experiments/userland/results/`: 기준선, 증강 근거, 고정 비교 증거와 축약 동적 계획 결과
- `docs/dynamic-hybrid-implementation.md`: 범용 실행 경로의 구현·검증·한계
- `docs/full-multi-hybrid-comparison.md`: 고정 입력 fresh 비교 해석과 한계
- `analysis-results/`: raw Agent 응답·cache와 새 실행 결과(버전 관리 제외)
- `presentation/`: 로컬 발표 자료(버전 관리 제외)
