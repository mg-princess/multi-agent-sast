# 선정 배치 Multi-Agent Canary 기록

## 목표

`batch-selection.json`의 확정 배치를 실제 MVP 입력에 연결하고, 역할별 코드 공개 경계를 검증한 뒤 Userland 배치 하나에서 Codex CLI cold/warm canary를 실행한다. Canary는 배치 전체 판정이 아니라 위험도 1순위 후보 하나의 end-to-end 연결 검증이다.

## 구현

- `--batch-selection`과 반복 가능한 `--selected-batch-id` CLI 입력 추가
- 선택 JSON의 `repository_id`, 확정 상태, batch ID, 함수 메타데이터 검증
- Specification에는 전체 4,403개가 아닌 선택 함수 5개의 메타데이터만 전달
- Specification 기반 `rg` 검색을 선택 파일 경로로 제한
- 후보를 선택 batch의 property와 함수 집합으로 제한하고 batch ID를 모든 역할 payload에 유지
- callee가 선택 함수 집합 밖이면 `selected-batch-boundary`로 가지치기
- 결과에 선택 정책, 허용 함수·경로, 범위 전후 후보 수 기록

역할 경계 테스트는 Specification, Explorer, Validator, Judge 순서와 payload 범위를 검사한다. 같은 입력의 두 번째 실행에서는 네 역할 응답과 함수 요약이 모두 cache hit인지도 검사한다.

## 실제 Canary 범위

- Batch: `batch-820562ea1ac71695`
- Entry Point: `interface/vchiq_arm/vchiq_test.c:1755`의 `main`
- Property: `null-dereference`
- 허용 범위: 같은 파일의 선정 함수 5개
- Canary 처리량: 위험도 1순위 후보 1개
- Backend: Codex CLI 0.146.0, ChatGPT 로그인, `gpt-5.6-luna`, efficient role policy

정적 도구 기준 선택 후보는 9개였다. 실제 Specification이 같은 경로에서 19개 sink 후보를 생성·병합한 뒤 선택 범위에는 총 21개가 남았고, Canary는 그중 1개만 처리하고 20개를 unprocessed로 보존했다.

## 첫 시도에서 발견한 경계 문제

`v1` cold 시도는 Specification 1회 후 중단됐다. 선택 함수에서 시작한 tracked-value callee 탐색이 배치 밖 함수까지 공개하려 했고 함수 예산이 소진됐다. 이를 단순히 예산을 늘려 우회하지 않고, 선택 함수 밖 edge를 명시적으로 가지치기하도록 수정했다. 실패 실행과 1회 응답 cache는 `experiments/userland/results/canary-batch-820562ea1ac71695-codex-luna-v1/`에 보존한다.

## Cold 결과

- 실제 Agent 세션: 4회
- 역할: Specification 1, Explorer 1, Validator 1, Judge 1
- 실제 Codex session token: input 68,501, output 1,748, 합계 70,249
- 전체 파이프라인 token 통계: 72,372 — 결정적 함수 요약의 chars/4 추정치를 포함
- 함수 cache: miss 1, write 1
- Agent cache: miss 4, write 4
- 처리 후보: `SAST-22AAFC79C11C`, `do_vchi_ping_test`의 `vchi_msg_queue` 호출
- Validator: caller validity, 실제 null/invalid 상태, callee dereference와 attacker control이 입증되지 않아 `needs-review`
- Judge: 동일 미해결 조건을 유지하고 `defer`
- 확정 finding: 0개, deferred finding: 1개

Cold 결과는 `experiments/userland/results/canary-batch-820562ea1ac71695-codex-luna-v2/cold.json`에 저장했다.

- Cold JSON SHA-256: `5197e8aee7a7b456e43f27198786e9c5923d8d78a914469f771b9ff341f6e00f`

## Warm 결과

- 새 Agent 세션: 0회
- Agent 응답 cache: 4/4 hit
- 함수 요약 cache: 1/1 hit
- 재사용한 실제 session token: 70,249
- Validator/Judge 결과: cold와 동일한 `needs-review → defer`

Warm 결과는 같은 폴더의 `warm.json`에 저장했다.

- Warm JSON SHA-256: `e29dbae0db346c1207fc2e33f648428bef769e0aca0e64eb8ed57eff9c418b08`

## 검증과 해석

- 전체 단위·통합 테스트 87개 통과
- Python compile 검사 통과
- 실제 역할 응답은 strict JSON Schema와 결정적 Validator semantic gate를 통과
- 배치 밖 코드는 함수 요약으로 공개하지 않음
- `gpt-5.6-luna`는 mutable alias이므로 모델 갱신 후에는 새 cache 경로를 사용해야 함
- 이 Canary는 취약점 확정 결과도, 배치 9개 정적 후보 전체 분석도 아님

후속 단계에서 Specification 생성 후보의 null-dereference 의미를 좁히고 Cppcheck 9개를 root-cause family 2개로 축약해 전체 분석했다. 최종 결과는 `docs/stage5-first-batch-analysis-log.md`에 기록했다.
