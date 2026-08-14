# 최종 MVP 구조

## 실행 모드

| 모드 | AI 역할 | 목적 |
|---|---|---|
| 기본 `scan` | 없음 | Baseline 정적 분석, 정규화, Repository Map과 의미 배치 생성 |
| `scan --enhance` | Security Model Agent 최대 1회 | 프로젝트 고유 wrapper·taint 모델로 정적 분석 후보 범위 확장 |
| `compare`의 Full Multi | Repository Specification, Candidate Explorer, Path Validator, Judge/Reporter | 고정 후보 전체를 역할별로 교차 검증하는 비교 기준 |
| `compare`의 Hybrid | Security Model Agent와 불확실 후보의 Explorer·Validator·Judge | 결정적으로 닫히는 후보를 제외하고 필요한 역할만 호출하는 제안 구조 |

`--enhance`는 단일 Security Model Agent를 쓰는 증강 정적 분석이며 Multi-Agent 실행이 아니다. Full Multi와 Hybrid는 같은 세 배치·고정 후보를 비교할 때만 실행한다.

## 제안 구조: Security-Model-first Hybrid

```text
C/C++ 저장소
  ↓
Baseline 정적 분석 + Repository Map + 의미 배치
  ↓
Security Model Agent: wrapper·source·propagator·sanitizer IR 제안
  ↓
결정적 IR 검증 + Semgrep 규칙 컴파일 + 증강 재스캔
  ↓
후보별 결정적 검증·라우팅
  ├─ 충분한 반증/확증 → 결정적으로 종료
  └─ 고위험·불확실 → Candidate Explorer
                         ↓
                       Path Validator
                         ↓
                       조건부 Judge/Reporter
```

AI가 finding이나 자유 형식 정규식을 직접 삽입하지 않는다. Security Model Agent는 코드가 미리 열거한 기회에서 프로젝트 모델을 선택하고, 결정적 코드가 symbol·인자·하위 sink·로컬 전달을 다시 검증한다. 컴파일된 정적 규칙이 후보를 만들며, 결정적 근거로 닫을 수 없는 후보만 역할별 Agent로 승격한다.

Full Multi는 이 라우팅 없이 Repository Specification 이후 고정 후보 6개 모두를 Explorer와 Validator에 전달한다. 따라서 Full Multi는 역할 분리의 비교 기준이자 강한 검토 모드이고, Hybrid는 같은 역할 구조를 필요한 후보에만 조건부 적용한 비용 절감 모드다.

## 역할 경계

| 구성요소 | 유형 | 책임 |
|---|---|---|
| Orchestrator | 결정적 코드 | 단계 순서, 예산, cache, 후보 소유권, 라우팅과 종료 조건 |
| Repository Mapper | 결정적 코드 | 함수·호출·위치·Entry Point·Critical Operation·배치 범위 색인 |
| Repository Specification Agent | AI | Full Multi에서 배치의 source·sink·barrier·wrapper 규격 제안 |
| Security Model Agent | AI | Hybrid와 `--enhance`에서 프로젝트 wrapper·source·propagator·sanitizer IR 제안 |
| Model Validator/Compiler | 결정적 코드 | IR의 symbol·인자·로컬 전달을 검증하고 Semgrep call-shape·taint 규칙으로 변환 |
| Deterministic Router | 결정적 코드 | 후보를 근거로 종료하거나 Multi-Agent 검증으로 승격 |
| Candidate Explorer | AI | tracked value와 함수 간 경로를 따라 보안 가설 확장 |
| Path Validator | AI | source 통제, sink 도달, barrier와 필수 조건 검증 |
| Judge/Reporter | AI + 결정적 gate | 상충 근거 통합, status·disposition 결정, 결과 구조화 |

역할별 Agent는 독립 세션과 strict JSON 계약을 사용하지만 fresh 비교에서는 모두 같은 `gpt-5.6-luna` 모델 alias를 사용했다. 따라서 역할 분리와 문맥 격리는 구현했으나, 서로 다른 기반 모델의 합의로 환각을 줄였다고 주장하지 않는다. 최종 상태는 모델 다수결이 아니라 결정적 semantic gate를 통과해야 한다.

## 검증 범위와 측정 결과

현재 IR v2는 C 프로젝트 wrapper, `main`의 `argv/envp` source, 로컬 반환 propagator와 명시적 sanitizer 계약을 표현한다. Semgrep CE taint 분석은 per-file 범위이며 복잡한 alias·cross-file 흐름을 완전하게 증명하지 못한다. Delta Validator는 값이 literal·정적 초기화로 닫히면 suppress하고, source가 확인되면 reportable, 해석되지 않으면 deferred로 남긴다.

Userland 증강 재생은 wrapper call-site 후보 4건을 baseline 밖에서 추가했으나 제한 Validation 후 reportable 후보는 0건이었다. 별도의 fresh 비교에서 Hybrid는 후보 2개를 결정적으로 닫고 4개만 Multi-Agent로 승격했다. Full Multi와 `report/drop/defer` 처분은 6/6이 같았고 세부 상태는 4/6이 같았다. Agent 호출은 14회에서 10회, session token은 281,838에서 205,686으로 줄었다. 이는 세 배치·6개 후보·profile별 1회 결과이며 정확도나 일반적 우월성의 증명이 아니다.

## 산출물 경계

- `experiments/userland/results/`: 기준선, 최종 판정, 증강 근거와 축약 비교 증거
- `docs/full-multi-hybrid-comparison.md`: fresh 비교 해석과 한계
- `experiments/sast-tools/`: 비교 정적 도구 실행과 결과
- `analysis-results/`: raw Agent 응답·cache를 포함한 새 실행 결과(버전 관리 제외)
- `presentation/`: 로컬 발표 자료(버전 관리 제외)
