# MVP 정리 기준

## 목표

최종 MVP의 중심을 `기본 정적 분석 → AI 보안 모델 생성 → 규칙 컴파일 → 증강 정적 분석 → 신규 후보 검증`으로 고정한다. 과거 실험은 근거로 보존하되 기본 실행과 주요 문서에서는 분리한다.

## 유지

| 영역 | 구성요소 | 이유 |
|---|---|---|
| 정적 분석 | `local_tools.py`, 기본 Semgrep 규칙, Cppcheck 정규화 | baseline과 증강 결과의 비교 기준 |
| 저장소 구조 | Repository Map, 호출 그래프 | 프로젝트 모델 검증과 의미 배치 생성에 필요 |
| 배치 | batch builder·selection·scope | 과제 범위를 3개 분석 단위로 제한 |
| 공통 결과 | finding schema·normalizer·merge | baseline과 증강 후보의 동일 기준 비교 |
| AI 기반 | backend·cache·budget·JSON 계약 | 프로젝트당 모델 생성과 신규 후보 검증에 재사용 |
| 사용자 경로 | `sast`, `sast_launcher.py` | 기본 실행 진입점 |
| 최종 근거 | batch selection, three-batch summary, final findings | 기존 결과와 설계 변경 이력 보존 |

## 통합 상태

| 기존 구성 | 통합 방향 |
|---|---|
| AI sink·wrapper `rg` 후보 생성 | **완료:** Security Model IR과 정적 규칙 compiler로 대체 |
| seed 기반 variant mining | **완료:** 증강 정적 분석 결과의 baseline delta 계산으로 대체 |
| Explorer·Validator·Judge 연쇄 호출 | **완료:** 신규 delta 후보만 결정적 정적 Validation하고 개별 receipt 생성 |
| 여러 Judge routing profile | 신규 후보 검증 여부를 결정하는 하나의 예산 정책으로 축소 |
| 여러 provider backend | 최종 제출 backend 하나를 기본 경로로 고정 |

과거 수집·검증 코드는 archive 실험 재현을 위해 남기되 기본 CLI에서는 호출하지 않는다. 신규 delta 후보는 `--enhance` 안에서만 제한적으로 Validation한다.

## 보관

다음 자료는 기본 실행 결과가 아니라 과거 설계 판단의 근거다.

- cold/warm 및 ablation 원본
- AI 후보 발굴 canary
- preflight와 실패 재시도
- AST·caller 후속 검증 원본
- 단계별 구현·실험 일지

문서는 `docs/archive/legacy/`, 실험 원본은 `experiments/archive/`에 보관한다. 삭제하지 않으며 최종 보고서에서 필요한 근거만 링크한다.

## 현재 실행 경계

정리 직후 `./sast scan`은 다음 두 단계만 수행한다.

1. Cppcheck·Semgrep baseline 수집
2. 의미 배치 최대 3개 생성

Codex 로그인이나 모델 token을 요구하지 않는다. 과거 Multi-Agent 실행은 기본 CLI에서 숨기지만 내부 코드와 archive 재현 자료는 유지한다.

명시적인 `./sast scan --enhance`는 다음 단계를 추가한다.

3. Security Model Agent를 최대 1회 호출
4. wrapper와 하위 sink, parameter 전달을 결정적으로 검증
5. Semgrep 규칙으로 컴파일하고 정적 도구 재실행
6. baseline 밖 신규 후보와 증강 배치 선정 결과 저장
7. 신규 후보만 source/control/sink tuple로 검증하고 receipt 저장

기본 `scan`은 여전히 AI와 Validation을 실행하지 않는다. `--enhance` Validation은 추가 AI 호출 없이 결정적 taint 결과와 bounded code trace를 사용한다.
