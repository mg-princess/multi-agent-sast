# 최종 MVP 구조

## 목표 구조

```text
C/C++ 저장소
  ↓
Baseline 정적 분석
  ↓
Repository Map + 의미 배치 최대 3개
  ↓
Security Model Agent: 프로젝트 Security Model IR
  ↓
결정적 IR 검증 + Semgrep 규칙 컴파일
  ↓
AI 증강 정적 분석 재실행
  ↓
Baseline에 없던 신규 후보만 제한적 정적 Validation
  ↓
후보·판정·token 비교 보고서
```

기본 `scan`은 의미 배치 생성까지 실행한다. 명시적인 `--enhance`를 사용하면 Security Model Agent를 최대 한 번 호출하고, 검증된 wrapper·source·propagator·sanitizer 모델을 Semgrep call-shape·taint 규칙으로 컴파일해 재스캔한다. 그 뒤 baseline 밖 신규 후보만 결정적 코드 추적으로 검증하고 증강 근거를 포함해 배치를 다시 선정한다.

## 역할 경계

| 구성요소 | 유형 | 책임 |
|---|---|---|
| Orchestrator | 결정적 코드 | 단계 순서, 예산, cache, 종료 조건 |
| Repository Mapper | 결정적 코드 | 함수·호출·위치·배치 범위 색인 |
| Security Model Agent | AI | v2 프로젝트 wrapper·source·propagator·sanitizer IR 제안 |
| Model Validator/Compiler | 결정적 코드 | symbol·인자·로컬 전달을 확인하고 Semgrep call-shape·taint 규칙으로 변환 |
| Delta Validator | 결정적 코드 | 신규 후보만 source/control/sink tuple로 닫고 개별 receipt 생성 |
| Reporter | 결정적 코드 | baseline·증강·검증 결과와 비용 비교 |

AI가 직접 finding을 삽입하지 않는다. AI가 제한된 모델을 제안하고 정적 엔진이 그 모델을 사용해 후보를 생성하는 구조를 기본 원칙으로 둔다.

현재 IR v2는 C 프로젝트 wrapper, `main`의 `argv/envp` source, 로컬 반환 propagator와 명시적 sanitizer 계약을 표현한다. 근거 없는 sanitizer 추정을 막기 위해 결정적 기회가 없으면 빈 목록을 유지한다. Semgrep CE taint 분석은 per-file이며 복잡한 alias·cross-file 흐름을 완전하게 증명하지 못한다. Delta Validator는 값이 literal·정적 초기화로 닫히면 suppress하고, source가 확인되면 reportable, 해석되지 않으면 deferred로 남긴다.

현재 Userland 재생은 wrapper call-site 후보 4건을 baseline 밖에서 추가했지만 제한 Validation 후 reportable 후보는 0건이다. 후보 생성 범위는 넓어졌지만 ground truth가 없어 precision·recall 또는 false negative·false positive 개선을 판단할 수 없다. 저장 모델 재생의 AI token은 0이며 live IR v2 prompt 비용은 측정하지 않았다.

## 산출물 경계

- `experiments/userland/results/`: 현재 기준선과 최종 요약
- `experiments/archive/`: 과거 실험 원본
- `analysis-results/`: 사용자가 새로 실행한 결과
- `docs/archive/legacy/`: 단계별 작업 기록과 과거 실행 가이드

정리의 파일 단위 기준은 [`cleanup-plan.md`](cleanup-plan.md)에 있다.
