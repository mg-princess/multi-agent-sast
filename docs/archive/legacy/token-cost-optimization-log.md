# Token 비용 개선 검증 기록

## 확인한 원인

Userland null-dereference 배치의 v3 최적화 cold 결과는 AI 역할 6회와 exact session token 118,367을 기록했다. 역할별 input은 Specification 15,498, Explorer 42,697, Validator 39,407, Judge 18,830이었다. 전체 input은 116,432로 총량 대부분을 차지했다. 작은 payload보다 역할마다 새로 여는 Codex CLI 세션의 고정 문맥이 비용에 더 큰 영향을 줬다.

## 개선안 검토

Explorer와 Validator를 한 호출로 합치면 호출 수는 크게 줄지만 독립 검증과 역할별 cache 경계도 함께 사라진다. 후보 여러 개를 한 호출로 묶는 방식은 고정비를 나눌 수 있으나 후보 간 문맥 혼입과 cache 무효화 범위가 커진다. reasoning effort 하향은 reasoning token을 줄이지만 현재 총량의 대부분인 input 고정비에는 영향이 작다.

저위험 개선안으로 Judge 라우팅을 먼저 조정했다. 기존 `conditional` 모드는 모든 `needs-review`를 AI Judge에 보냈다. 새 `risk-only` 모드는 semantic conflict, 모델 verdict 불일치, critical과 불확실한 high 후보만 AI Judge에 보낸다. 일반 `needs-review`는 결정적 Judge가 `defer`로 보존한다.

## 검증 결과

- 비용 정책 변경 당시 전체 단위·통합 테스트: 111/111 통과
- 일반 분석 자동화 메뉴로 단순화한 뒤 현재 전체 테스트: 115/115 통과
- 일반 medium `needs-review`: AI Judge 생략 후 `defer`
- semantic gate conflict: AI Judge 유지
- critical 또는 불확실한 high: AI Judge 유지
- 기준선 `always`와 기존 `conditional`: 동작 유지

저장된 v3 최적화 결과의 두 후보는 모두 medium `needs-review`이며 semantic conflict가 없었다. `risk-only`를 적용하면 Judge 호출 한 번과 해당 세션의 20,010 token을 피한다. 예상 총량은 118,367에서 98,357로 16.90% 감소한다. 이 수치는 저장 결과에 새 정책을 적용한 예상값이다.

## 실제 모델 재측정 상태

2026-08-11에 완전히 분리한 fresh cache 경로로 Luna cold 실행을 두 번 시도했다. 첫 실행은 Validator 단계, 두 번째 실행은 Explorer 단계에서 `Selected model is at capacity` 오류로 끝났다. 최종 output은 생성되지 않았고 부분 cache는 cold 결과로 사용하지 않는다. 다음 재시도는 새 경로에서 실행해야 한다.

## 다음 순서

1. Luna capacity가 안정된 시점에 `risk-only` fresh cold를 다시 실행한다.
2. 예상 5회 호출과 실제 token을 확인한다.
3. 결과가 보존되면 Judge payload 축약을 검토한다.
4. 후보 batching은 후보 간 격리와 cache 설계를 먼저 만든 뒤 별도 ablation으로 평가한다.
5. Explorer와 Validator의 물리적 병합은 독립 검증을 약화하므로 현재 우선순위에서 제외한다.

## 일반 실행 흐름 단순화

개발 단계의 환경 확인, 도구 재실행, 배치 재선정, smoke, canary와 ablation을 일반 메뉴에 모두 노출하면 사용자가 내부 실험 순서를 직접 관리해야 했다. 메뉴를 `실행 전 점검`, `C/C++ 폴더 분석`, `종료`로 줄였다. 폴더 분석은 대상 경로를 받아 정적 후보 수집, 의미 배치 최대 3개 생성과 배치별 Multi-Agent 분석을 연속 실행한다. 결과와 공용 cache는 입력 저장소 밖의 `analysis-results/`에 둔다. 배치별 후보 10개와 함수 25개 상한을 적용하고 미처리 후보는 결과에 보존한다.
