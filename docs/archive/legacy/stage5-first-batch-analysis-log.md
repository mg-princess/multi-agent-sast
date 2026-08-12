# 첫 번째 실제 배치 분석 기록

## 대상

- Batch: `batch-820562ea1ac71695`
- Entry Point: `interface/vchiq_arm/vchiq_test.c:1755`의 `main`
- Property: `null-dereference`
- 정적 후보: Cppcheck 9개
- Backend: Codex CLI 0.146.0, `gpt-5.6-luna`, efficient role policy

## 후보 축약

Cppcheck 9개는 서로 다른 9개 원인이 아니라 같은 allocation-failure 상태에서 발생하는 반복 dereference 위치였다.

- `do_ping_test`: 5개 위치 → root-cause family 1개
- `do_vchi_ping_test`: 4개 위치 → root-cause family 1개

`함수 + 속성 + sink + Cppcheck 원인 메시지 + required conditions`가 같은 항목만 합쳤다. 대표 finding 두 개만 AI 검증 큐에 넣고 나머지 7개 ID와 위치는 `coalesced_candidates`와 family metadata에 보존했다.

AI Specification이 제안한 `strcmp`, `strlen`, `printf` 같은 API match는 null-dereference 관찰 근거로만 기록하고 새 후보로 만들지 않았다. 단순 API 호출만으로 nullable pointer나 실제 dereference를 입증할 수 없기 때문이다. 이 변경으로 Specification 기반 과잉 후보는 19개에서 0개로 줄었다.

## 전체 Cold 실행

두 family를 처음 실행한 결과:

- 실제 Agent 세션 6회: Specification 1, Explorer 2, Validator 2, Judge 1
- Agent session token 105,531 — 동일 설정 warm의 saved token 기준
- 함수 요약 cache miss 2
- `do_vchi_ping_test` family: confirmed
- `do_ping_test` family: 요약에서 946~953 사이가 연속 공개되지 않아 needs-review/defer

원본 코드를 대조한 결과 두 함수 모두 `malloc` 결과를 검사하지 않고 바로 `*params`를 실행했다. Deferred는 안전 장치 때문이 아니라 점진적 공개가 지나치게 희소해서 발생했다.

## Bounded path window 보강

전체 함수를 다시 보내지 않고 같은 tracked value가 나타나는 인접 증거 사이가 8줄 이하일 때만 연속 context를 공개한다. 앞뒤 한 줄을 포함하고 함수당 최대 24줄로 제한한다. 함수 요약 cache policy를 v3으로 올려 이전 희소 요약을 자동 재사용하지 않도록 했다.

보강 후 증분 재검증이다. Specification은 기존 cache를 사용했으므로 완전한 fresh cold 측정은 아니다.

- 기존 Specification cache hit 1, 18,161 token 재사용
- 새 Agent 호출 4회: Explorer 2, Validator 2
- 두 Validator 결과가 충분해 AI Judge 호출 0회
- refined warm: Agent cache 5/5, 함수 cache 2/2, 새 호출 0회
- refined warm saved session token: 94,992

줄 경고 9개를 그대로 처리하면 최대 `Specification 1 + Explorer 9 + Validator 9 + Judge 1 = 20`회다. 최종 refined 실행 경로는 Specification 포함 5개 역할 요청이며 Judge를 생략하므로 요청 수 기준 75%를 줄였다.

## 최종 Finding

### `SAST-90C3BE5C4A36`

- 함수/위치: `do_ping_test`, line 953
- family 위치: 5개
- 상태: confirmed
- severity/confidence: medium / 0.93
- 근거: line 945의 `malloc`이 실패하면 line 946의 `params`가 null이고, null check 없이 lines 953~955에서 dereference된다.

### `SAST-C34E48DF9CA6`

- 함수/위치: `do_vchi_ping_test`, line 1068
- family 위치: 4개
- 상태: confirmed
- severity/confidence: medium / 0.98
- 근거: line 1061의 `malloc` 실패 결과가 line 1063의 `params`로 전달되고, null check 없이 lines 1068~1073에서 dereference된다.

두 finding 모두 attacker-controlled source가 아니라 allocation-failure null state다. 현재 평가는 원격 코드 실행이 아닌, 메모리 부족 상황에서 발생할 수 있는 프로세스 crash이며 severity는 medium이다. 독립 근거는 Cppcheck다. Clang Analyzer는 현재 policy상 high/critical 후보만 심층 라우팅하므로 호출하지 않았다.

## 결과와 검증

- 최종 refined 증분 결과: `experiments/userland/results/batch-820562ea1ac71695-codex-luna-v3/refined-cold.json`
- 최종 warm: `experiments/userland/results/batch-820562ea1ac71695-codex-luna-v3/refined-warm.json`
- Refined 결과 SHA-256: `72b59448e6c89b279d2a3864b6ee1b6799a556caf401a07cc30111afb4aab536`
- Warm SHA-256: `ca471a762b9965c3fb590273a98be4a0a24903f2e0ce3f98df66fef49ffb79c1`
- 전체 테스트 90개 통과
- Python compile 검사 통과

`gpt-5.6-luna`는 mutable alias이므로 모델 갱신 뒤에는 새 Agent cache 경로로 다시 측정해야 한다.
