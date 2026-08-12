# Userland SAST 탐지 리포트

이 문서는 최초 세 배치 분석과 후속 AST·caller 재검증을 finding ID 기준으로 합친 최종 판정표다. 원본 결과는 변경하지 않으며 각 단계의 판단을 `history`에 보존한다. 이후 수행한 AI 증강 정적 분석은 대상 배치와 후보 생성 경로가 다르므로 기존 후보에 합산하지 않고 별도 후속 결과로 기록한다.

## 최종 집계

- 후보: 6건
- 상태: confirmed 2, needs-review 2, rejected 2
- 보고 결정: drop 3, report 3
- 후속 검증으로 상태 또는 보고 결정이 바뀐 후보: 3건

| Finding | 속성 | 위치 | 최초 판정 | 최종 판정 | 최종 결정 | 변경 |
|---|---|---|---|---|---|---|
| `SAST-5979548BB63E` | uncontrolled-format-string | `host_applications/linux/apps/hello_pi/hello_fft/hello_fft.c:63` | rejected/drop | rejected | drop | 아니오 |
| `SAST-90C3BE5C4A36` | null-dereference | `interface/vchiq_arm/vchiq_test.c:953` | confirmed/report | confirmed | report | 아니오 |
| `SAST-C34E48DF9CA6` | null-dereference | `interface/vchiq_arm/vchiq_test.c:1068` | confirmed/report | confirmed | report | 아니오 |
| `SAST-7F76C9FAEB48` | unbounded-copy | `helpers/dtoverlay/dtoverlay.c:1113` | needs-review/defer | rejected | drop | 예 |
| `SAST-A15F70E1362E` | unbounded-copy | `helpers/dtoverlay/dtoverlay.c:1402` | needs-review/defer | needs-review | drop | 예 |
| `SAST-2B3FA4140454` | unbounded-copy | `helpers/dtoverlay/dtoverlay.c:1859` | needs-review/defer | needs-review | report | 예 |

## 후보별 최종 근거

### `SAST-5979548BB63E` — rejected/drop

`printf`에 전달되는 `Usage`는 고정 문자열 literal만으로 초기화된다. 외부 입력이 format 값에 영향을 준다는 근거가 없어 uncontrolled-format-string 조건은 성립하지 않는다.

- Origin: 기록 없음

### `SAST-90C3BE5C4A36` — confirmed/report

945행의 할당은 NULL을 반환할 수 있고 그 결과가 `params`에 저장된 뒤 953행에서 역참조된다. 그 사이에 NULL 검사나 실행 종료 barrier가 없어 null-dereference 경로가 성립한다.

- Origin: 기록 없음

### `SAST-C34E48DF9CA6` — confirmed/report

1061행의 `malloc` 실패 결과가 1063행에서 `params`에 저장되고 1068행에서 직접 역참조된다. 유효한 NULL 검사나 종료 barrier가 없어 null-dereference 경로가 성립한다.

- Origin: 기록 없음

### `SAST-7F76C9FAEB48` — rejected/drop

보고된 경로에서는 `strcpy` 전에 `new_path_len`을 256바이트 `target_path` 용량과 비교한다. 이 검사가 복사를 지배하므로 해당 경로의 overflow 조건은 반증된다.

- Origin: semgrep-ce, rg-specification
- 가정: 공급된 경계 경로의 증거 안에서만 Validation했다.
- 판정 이력: needs-review/defer → rejected/drop

### `SAST-A15F70E1362E` — needs-review/drop

목적지 할당은 구조체의 `char[1]` 뒤에 `strlen(name)`만큼을 추가해 정상적인 NUL 종료 문자열이라면 복사 크기와 맞는다. 다만 `fdt_getprop_by_offset`이 반환한 값의 길이·NUL 종료 계약을 현재 증거만으로 확정할 수 없어 상태는 needs-review로 유지한다.

- Origin: semgrep-ce, rg-specification
- 남은 조건: 입력 문자열이 실제 목적지 용량을 초과하는지 확인
- 가정: `strlen(name)`과 `strcpy(name)`이 같은 정상 NUL 종료 문자열을 참조한다고 가정했다.
- 판정 이력: needs-review/defer → needs-review/drop

### `SAST-2B3FA4140454` — needs-review/report

`override_value`가 256바이트 `target_value`의 `strcpy`에 직접 도달하며 목적지 크기 검사는 보이지 않는다. 그러나 caller 인자 결합과 256바이트 초과 가능성, 신뢰 경계 밖 입력 여부가 해결되지 않아 needs-review/report로 유지한다.

- Origin: semgrep-ce, rg-specification
- 남은 조건: `override_value`가 256바이트를 초과해 도달할 수 있는지 확인
- 가정: 명령행 인자의 공격자 통제 여부는 호출 환경에 따라 달라지며 현재 증거로 확정하지 않는다.; `argv` 유래 값에 암묵적인 최대 길이가 있다고 가정하지 않는다.
- 판정 이력: needs-review/defer → needs-review/report

## 해석 범위

- 세 배치는 대규모 저장소에서 MVP 실행 범위를 제한하기 위한 실험 단위이며 저장소 전체 탐지율을 뜻하지 않는다.
- `confirmed`는 현재 공개된 정적 경로와 필수 조건을 통과했다는 뜻이며 실제 공격 재현이나 저장소 전체 ground truth를 대신하지 않는다.
- 이 통합 과정은 저장된 JSON만 사용하며 새 모델 호출이나 token 비용을 발생시키지 않는다.

## AI 증강 정적 분석 후속 결과

Security Model IR v2 재생에서는 프로젝트 wrapper·source·propagator 모델을 결정적으로 검증하고 Semgrep call-shape·taint 규칙으로 컴파일했다.

| 항목 | 결과 |
|---|---:|
| 검증된 wrapper / source / propagator / sanitizer | 1 / 1 / 1 / 0 |
| 생성된 정적 규칙 | 2개 |
| baseline 밖 신규 후보 | 4건 |
| reportable | 0건 |
| suppressed | 4건 |
| deferred | 0건 |

기존 세 배치의 report 3건은 유지되며, 증강 분석이 추가한 Validation 통과 취약점은 0건이다. 두 결과는 범위가 달라 후보 수를 합치지 않는다. Ground truth 비교가 없으므로 false negative·false positive 또는 precision·recall 개선으로 해석하지 않는다.

상세 근거는 [증강 결과 요약](experiments/userland/results/enhanced-static-replay-v1/summary.json)과 [후보별 Validation receipt](experiments/userland/results/enhanced-static-replay-v1/validation-results.json)에 있다. 저장 모델 재생의 신규 AI token은 0이지만, live IR v2 prompt 비용은 별도로 측정하지 않았다.
