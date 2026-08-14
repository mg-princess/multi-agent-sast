# 범용 Security-Model-first Hybrid 구현·검증 보고서

## 1. 수정 목적

기존 `./sast compare`의 Hybrid는 Full Multi와 공정하게 비교하기 위해 Userland 세 batch ID와 기존 candidate ID 6개를 고정한 실험 하네스였다. 이 구조를 범용 최종 모델로 설명하면 새 저장소에서 후보와 배치를 다시 만든다는 설계와 충돌한다.

이번 수정에서는 비교 코드를 바꾸지 않고 다음 공개 실행을 별도로 추가했다.

```bash
./sast hybrid --target /path/to/c-or-cpp-repository --max-batches 3
```

범용 경로는 `DEFAULT_BATCH_IDS`와 기존 `final-findings.json`을 읽지 않는다.

## 2. 실제 실행 흐름

| 순서 | 단계 | 입력 | 출력 |
|---:|---|---|---|
| 1 | Baseline SAST | 현재 저장소 | Cppcheck·Semgrep 결과 |
| 2 | Repository Map | 현재 저장소 | 함수·호출·Entry Point·wrapper 기회 |
| 3 | Security Model Agent | Repository Map 기회 | wrapper·source·propagator·sanitizer IR |
| 4 | Model Validator·Compiler | IR + 실제 코드 | 검증 모델·Semgrep 규칙 |
| 5 | Enhanced Semgrep·Delta Validation | 생성 규칙 | baseline 밖 후보와 후보별 receipt |
| 6 | 후보 결합 | baseline + delta | 정규화·병합·중복 제거된 후보 풀 |
| 7 | 의미 배치 선정 | 결합 후보 + Repository Graph | 실행별 동적 batch IDs |
| 8 | Candidate family 구성 | 선정 배치 내부 후보 | 실행별 동적 candidate IDs |
| 9 | Deterministic Router | 후보 + 코드 근거 + delta receipt | 반증 충분 시 drop, 그 외 Multi 승격 |
| 10 | 역할별 검증 | 승격 후보만 | Explorer → Path Validator → 조건부 Judge |
| 11 | Final Merge | 결정적 결과 + Multi 결과 | `final-findings.json` |

초기 baseline 단계도 배치 파일을 만들지만, 범용 Hybrid의 최종 실행 범위는 Security Model delta를 합친 뒤 생성되는 `enhanced-batch-selection.json`이다. 따라서 delta 후보가 점수를 바꾸면 baseline 때와 다른 배치가 선택될 수 있다.

## 3. 코드 변경

### `mvp/run_dynamic_hybrid.py`

- 범용 Hybrid의 새 오케스트레이터다.
- baseline, Security Model, 최종 동적 배치, preflight, Router, Multi-Agent와 최종 병합을 연결한다.
- `--max-batches`는 상한일 뿐 특정 batch ID를 뜻하지 않는다.
- `--plan-only`는 Multi-Agent 호출 직전까지 실제 동적 범위와 라우팅을 확인한다.
- `--resume`은 같은 결과 폴더의 완료 단계를 재사용한다.
- `run-config.json`으로 대상·배치 상한·예산·모델 입력이 같은지 검사해 서로 다른 실행 조건의 결과가 섞이지 않게 한다.

### `mvp/sast_launcher.py`

- `hybrid`를 `scan`, `compare`와 별도 공개 명령으로 추가했다.
- 메뉴와 `--list`에서도 범용 Hybrid와 고정 비교를 구분한다.

### `mvp/run_enhanced_static.py`, `prepare_userland_batches.py`

- 배치 상한을 고정 3이 아니라 인자로 받도록 변경했다.
- 기본값은 과제 범위와 이전 재현 결과를 보존하기 위해 3이다.

### `mvp/token_sast/hybrid_routing.py`

- Delta Validator가 완전한 receipt로 `suppressed`한 신규 instance를 다시 Multi-Agent에 보내지 않는다.
- 기존 literal format, pre-sink size guard 종료 규칙도 유지한다.
- 그 밖의 지원하지 않는 속성과 불확실 경로는 보수적으로 Multi-Agent에 보낸다.

## 4. 실제 Userland 동적 계획 검증

다음 명령을 저장 Security Model로 실행했다. 새로운 Agent 세션은 호출하지 않았다.

```bash
./sast hybrid --target ../userland-master \
  --security-model experiments/userland/security-model-replay.json \
  --plan-only --max-batches 3
```

| 항목 | 결과 |
|---|---:|
| baseline 고유 후보 | 70 |
| delta 후보 | 4 |
| 결합 고유 후보 | 74 |
| 동적 선정 배치 | 3 |
| 선정 배치 내부 candidate family | 12 |
| 결정적 종료 | 5 |
| 그중 delta suppressed 재사용 | 4 |
| Multi-Agent 승격 예정 | 7 |
| 신규 Agent 호출 | 0 |

선정된 배치는 다음과 같다.

| Batch ID | Entry Point | 속성 | 함수 | 정적 위치 |
|---|---|---|---:|---:|
| `batch-00c5f31c6852b519` | `dtoverlay_main.c:main` | shell-command-injection | 4 | 5 |
| `batch-820562ea1ac71695` | `vchiq_test.c:main` | null-dereference | 5 | 9 |
| `batch-bf97d0f54c5d7f89` | `dtmerge.c:main` | unbounded-copy | 7 | 5 |

비교 실험의 고정 세 배치는 `dtoverlay/unbounded-copy`, `vchiq_test/null-dereference`, `hello_fft/uncontrolled-format-string`이었다. 범용 경로에서는 Security Model delta가 있는 shell-command-injection 배치와 다른 unbounded-copy 배치가 선택됐다. 따라서 비교용 상수를 사용하지 않고 결합 후보로 배치를 다시 계산한다는 점이 실제 결과로 확인됐다.

## 5. 테스트와 재현성

- 오프라인 회귀 테스트: 144개 통과
- 기존 최종 판정 재생성: 원본과 byte 단위 일치
- 저장 Security Model 증강 재생: summary·검증 모델·후보·receipt 원본과 일치
- 범용 Hybrid 단위 검증:
  - skipped·unprocessed 후보도 Router inventory에서 유실되지 않음
  - delta suppressed 후보는 결정적으로 drop
  - Multi 실행에는 승격 candidate ID만 전달
  - 결정적 결과와 Multi 결과가 최종 파일에서 병합됨
  - 동일 설정 재개는 허용하고 배치 상한 등 실행 조건이 달라진 재개는 차단
- Userland plan-only 통합 검증: 동적 3개 배치·12개 family·5/7 라우팅 재현

## 6. 주장할 수 있는 것과 없는 것

### 확인된 내용

- 범용 `hybrid` 명령이 현재 저장소에서 baseline과 delta 후보를 생성한다.
- 최종 batch ID와 candidate ID는 실행 결과에서 동적으로 정해진다.
- 결정적으로 닫힌 후보를 제외한 ID만 기존 Multi-Agent 파이프라인으로 전달된다.
- 고정 비교 실험은 별도 `compare` 명령으로 그대로 보존된다.

### 아직 측정하지 않은 내용

- 범용 동적 Userland 7개 승격 후보의 fresh live 최종 판정
- 범용 경로 전체의 token·시간
- 범용 경로와 Full Multi의 정확도·precision·recall

따라서 기존 `27.02% token 감소`, `25.98% 시간 감소`, `6/6 처분 일치`는 고정 세 배치·후보 6개 비교에만 사용한다. 범용 계획 결과 12개 후보에 이 수치를 적용하지 않는다.

## 7. Git 포함 범위

포함한다.

- 범용 실행기와 launcher 연결
- 동적 배치 상한과 Router receipt 연계
- 단위·회귀 테스트
- README·아키텍처·실행 가이드·제출 보고서의 실행 경로 구분
- 개인정보와 원본 Agent 응답을 제외한 축약 plan summary JSON

포함하지 않는다.

- `analysis-results/`의 raw 정적 도구 결과
- Agent cache와 원본 모델 응답
- 로컬 PPTX
- 범용 live Multi 실행을 하지 않았는데 실행한 것처럼 보이는 성능 수치
