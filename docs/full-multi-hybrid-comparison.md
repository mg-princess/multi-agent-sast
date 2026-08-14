# Full Multi-Agent vs Security-Model-first Hybrid fresh 비교 보고서

## 1. 실험 목적

기존 Full Multi-Agent를 Security Model Agent 1회 중심으로 단순화한 뒤 Multi-Agent 과제의 핵심 구조가 약해진 문제를 확인했다. 이에 기존 역할별 파이프라인을 복구하고, 모든 후보를 Multi-Agent로 처리하는 방식과 확정 가능한 후보를 먼저 닫은 뒤 불확실 후보만 Multi-Agent로 승격하는 Hybrid를 같은 입력으로 비교했다.

이 문서의 Hybrid는 동일 입력 비교를 위한 고정 profile이다. 현재 저장소에서 batch와 candidate를 새로 만드는 범용 `./sast hybrid` 실행과 구분한다. 범용 구현과 검증 범위는 [`dynamic-hybrid-implementation.md`](dynamic-hybrid-implementation.md)에 기록했다.

이 실험의 질문은 다음 두 가지다.

1. Hybrid가 현재 Full Multi의 후보별 최종 처분을 얼마나 보존하는가?
2. 그 과정에서 Agent 호출, session token, 실행 시간을 얼마나 줄이는가?

## 2. 비교 조건

| 항목 | 조건 |
|---|---|
| 분석 소스 | Raspberry Pi `userland` |
| 소스 커밋 | `a54a0dbb2b8dcf9bafdddfc9a9374fb51d97e976` |
| 배치 | 기존 선정 3개 |
| 고정 후보 | 기존 6개 candidate family |
| 모델 | `gpt-5.6-luna` alias |
| cache | Full Multi 0 hit, Hybrid Multi 0 hit |
| 실행 횟수 | profile별 fresh 1회 |

Full Multi는 Repository Specification Agent 1회, Candidate Explorer 6회, Path Validator 6회, 조건부 Judge/Reporter 1회를 실행했다. Hybrid는 Security Model Agent 1회, Candidate Explorer 4회, Path Validator 4회, 조건부 Judge/Reporter 1회를 실행했다. 나머지 2개 후보는 소스 근거에 따라 결정적으로 종료했다.

두 profile은 같은 source·모델 alias와 후보 역할 설정을 사용했지만 앞단 specification 생성 방식은 다르다. Full Multi는 Repository Specification Agent를, Hybrid는 검증된 Security Model adapter를 사용한다.

## 3. 핵심 결과

| 측정값 | Full Multi | Hybrid | 변화 |
|---|---:|---:|---:|
| Agent 호출 | 14 | 10 | 28.57% 절감 |
| input token | 268,025 | 196,546 | 26.67% 절감 |
| output token | 13,813 | 9,140 | 33.83% 절감 |
| session token | 281,838 | 205,686 | 27.02% 절감 |
| 실행 시간 | 206.06초 | 152.53초 | 25.98% 절감 |
| Multi-Agent 처리 후보 | 6 | 4 | 2개 결정적 종료 |

Hybrid의 205,686 session token에는 Security Model Agent 1회의 28,423 token이 포함된다. 절감 효과는 단일 Security Model Agent에서만 나온 것이 아니라, Security-Model-first 사양 재사용과 후보 2개의 결정적 종료가 함께 만든 결과다.

## 4. 후보별 판정

| 후보 | 속성 | Full Multi | Hybrid | 저장 최종 | Hybrid 경로 |
|---|---|---|---|---|---|
| `SAST-2B3FA4140454` | unbounded-copy | needs-review/defer | needs-review/defer | needs-review/report | Multi |
| `SAST-5979548BB63E` | uncontrolled-format-string | rejected/drop | rejected/drop | rejected/drop | 결정적 종료 |
| `SAST-7F76C9FAEB48` | unbounded-copy | rejected/drop | rejected/drop | rejected/drop | 결정적 종료 |
| `SAST-90C3BE5C4A36` | null-dereference | needs-review/report | confirmed/report | confirmed/report | Multi |
| `SAST-A15F70E1362E` | unbounded-copy | needs-review/defer | needs-review/defer | needs-review/drop | Multi |
| `SAST-C34E48DF9CA6` | null-dereference | needs-review/report | confirmed/report | confirmed/report | Multi |

비교 결과는 다음처럼 구분해야 한다.

- `report/drop/defer` 처분 일치: 6/6, 100%
- `confirmed/needs-review/rejected` 세부 상태 일치: 4/6, 66.67%
- 상태와 처분이 모두 일치: 4/6, 66.67%
- Hybrid와 저장된 최종 통합 판정의 처분 일치: 4/6, 66.67%

이번 실행에서 Hybrid가 Full Multi의 최종 처분을 보존했다고는 말할 수 있다. 다만 세부 판정까지 완전히 동일했다거나 정확도가 더 높다고 주장할 근거는 없다.

## 5. Security Model 증강 결과

Security Model Agent는 검증된 wrapper 1개와 정적 규칙 2개를 만들었다. Baseline 밖 delta 후보 4개가 추가됐지만 제한 Validation 결과는 reportable 0, suppressed 4, deferred 0이었다. 이 4개는 커버리지 확장 실험 범위이므로 기존 고정 후보 6개와 합쳐 취약점 수로 계산하지 않았다.

## 6. 결론

이번 한 쌍의 fresh 실행에서는 Hybrid가 Full Multi와 동일한 `report/drop/defer` 처분을 유지하면서 Agent 호출 28.57%, session token 27.02%, 실행 시간 25.98%를 줄였다. 이 결과를 기준으로 다음 구조를 제안한다.

> 기본 경로는 Security-Model-first Hybrid로 두고, 결정적 근거로 닫을 수 없는 고위험·불확실 후보만 Multi-Agent로 승격한다. Full Multi는 비교 기준과 강한 교차 검증 모드로 유지한다.

이 제안은 이후 범용 `./sast hybrid` 명령으로 연결됐다. 다만 이 문서의 감소율과 6/6 처분 일치는 계속해서 고정 세 배치·후보 6개 비교에만 적용한다.

다만 표본은 세 배치·6개 후보와 profile별 fresh 1회뿐이다. 실행 순서를 무작위화하거나 반복하지 않아 파일시스템 cache와 서비스 부하가 시간에 영향을 줄 수 있다. 모델 alias의 변동성과 저장 최종 판정과의 2건 차이도 확인됐으므로 반복 실행 분산, ground truth 기반 precision·recall, 저장소 전체 성능은 입증하지 않았다.

## 7. 원본과 재현

제출 저장소에는 개인정보·절대 경로·원본 응답·cache를 제외한 [`축약 비교 결과`](../experiments/userland/results/full-multi-hybrid-comparison.json)와 [`재현 manifest`](../experiments/userland/results/full-multi-hybrid-manifest.json)를 포함했다. 전체 원본은 로컬 `analysis-results/full-multi-hybrid-20260814-fresh-v1/`에만 저장하며 버전 관리하지 않는다.

- `comparison.json`: 비교 수치와 후보별 구조화 결과
- `comparison.md`: 자동 생성 전체 보고서
- `simple-summary.md`: 자동 생성 간단 요약
- `manifest.json`: 모델, 입력 파일 해시, source와 실행 조건
- `full-multi/result.json`: Full Multi 원본 결과
- `full-multi/agent-cache.json`: Full Multi 역할별 원본 응답과 usage
- `hybrid/multi-result.json`: Hybrid Multi 승격 원본 결과
- `hybrid/agent-cache.json`: Hybrid 역할별 원본 응답과 usage
- `hybrid/routing.json`: 후보별 결정적 종료·Multi 승격 근거
- `security-model/`: Security Model 원본, 검증 모델, 생성 규칙과 delta 결과

두 profile을 새로 실행하려면 다음 명령을 사용한다.

```bash
./sast compare --target userland-master \
  --output-dir analysis-results/full-multi-hybrid-fresh
```

중단된 실행만 이어갈 때는 같은 결과 폴더에 `--resume`을 추가한다. 완료된 결과의 보고서만 다시 만들 때는 `mvp/run_userland_full_multi_hybrid.py`의 `--summarize-existing`을 사용한다.
