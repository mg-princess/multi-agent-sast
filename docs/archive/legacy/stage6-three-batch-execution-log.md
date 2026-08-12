# Stage 6 — Userland 3개 의미 배치 실행 기록

작성일: 2026-08-10

## 목적

EP→CO 의미 배치 3개를 실제 Codex CLI 역할 세션으로 끝까지 실행하고, 후보 판정과 cold/warm cache 효과를 재현 가능한 파일로 남긴다.

## 실행 전 정정

최초 format-string 배치의 6후보가 모두 고정 문자열 `printf("...")`인 것을 오프라인 코드 확인에서 발견했다. 다음을 수정했다.

- Semgrep 규칙을 비문자열 format 인자만 선택하도록 수정
- 과거·외부 Semgrep JSON에도 적용되는 정규화 방어 필터 추가
- 독립 정적 후보가 있는 배치가 3개 이상이면 후보 0건 배치를 최종 선정에서 제외
- tracked source 인자와 고정 배열·동적 할당·길이 조건을 우선 공개
- 함수 밖 tracked 전역 초기화는 최대 8줄만 추가 공개

최종 선정은 `ep-co-tool-evidence-v2` 정책의 다음 3개다.

1. `batch-ddd3637cda8ec0c7` — unbounded-copy
2. `batch-820562ea1ac71695` — null-dereference
3. `batch-27ab9421ac1029c8` — uncontrolled-format-string

## 실행 방식

- 모델: `gpt-5.6-luna` (alias이므로 Codex CLI 0.146.0과 cache identity 기록)
- 인증: ChatGPT 로그인 Codex CLI, 직접 API 키 미사용
- 역할: Repository Specification → Candidate Explorer → Path Validator → 조건부 Judge/Reporter
- 코드 공개: 선택 배치 경로와 함수 요약만 공개
- 정적 후보: Cppcheck·Semgrep CE·AI specification이 선택한 `rg` 관찰을 독립 근거로 보존
- warm: cold와 동일한 함수·에이전트 cache를 재사용

## 결과

| 배치 | 처리 후보 | 결론 | warm 실제 AI 호출 | warm 절약 토큰 |
|---|---:|---|---:|---:|
| unbounded-copy | 3 | needs-review 3 | 0 | 152,106 |
| null-dereference | 2 families | confirmed 2 | 0 | 97,743 |
| uncontrolled-format-string | 1 | rejected 1 | 0 | 53,697 |

합계는 confirmed 2, needs-review 3, rejected 1이다. 최종 warm은 에이전트 cache 16회와 함수 cache 6회가 모두 적중했고 실제 AI 호출은 0회였다. 재사용한 정확한 Codex CLI 세션 토큰은 303,546이다.

## 해석

- null 두 건은 `malloc` 실패 뒤 null check 없이 역참조되는 경로가 확인됐다. 외부 입력 공격 경로가 아니라 자원 고갈 시 process crash 성격이다.
- `printf(Usage)`는 `Usage`가 고정 문자열 초기화이며 외부 입력 흐름이 없어 rejected 됐다. 이 사례는 조건부 Judge 덕분에 1회 AI 호출을 절약했다.
- unbounded-copy 세 건은 sink는 도달하지만 source 길이·타입 의미·caller의 입력 제한을 현재 함수/forward-callee 범위만으로 완결하지 못해 보류했다. caller 방향 역추적 구현의 구체적 진입점이다.

## 산출물

- 상세 JSON: `experiments/userland/results/three-batch-summary.json`
- 읽기용 요약: `experiments/userland/results/three-batch-summary.md`
- 집계기: `mvp/summarize_userland_batches.py`
- 배치별 cold/warm 원본은 `experiments/userland/results/batch-*-codex-luna-v*/`에 보존

## 다음 단계

`needs-review` 3건을 다시 검증하려면 caller 방향 역추적과 C 타입·배열 용량 증거를 Mapper 질의로 추가한다. 기존 cache key에는 요약 내용이 포함되므로 새 증거를 받은 역할만 재호출하고 Specification 등 동일 응답은 재사용한다.
