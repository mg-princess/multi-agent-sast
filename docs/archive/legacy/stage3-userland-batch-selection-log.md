# Userland 배치 선정 구현 기록

## 목표

`raspberrypi/userland` 전체를 AI가 읽거나 임의로 고르게 하지 않고, 로컬 정적 도구와 결정적 EP→CO 그래프 점수로 분석 대상 3개를 선정한다. 이 단계에서는 취약점을 확정하지 않는다.

## 도구 실행

- Cppcheck 2.21.0: 전체 저장소 실행 성공, XML 진단 503개 중 현재 공통 보안 속성에 해당하는 null 계열 52개 정규화
- Semgrep CE 1.172.0: 로컬 4개 규칙으로 632개 경로 스캔, 후보 168개 생성
- Semgrep은 CA·로그·설정·버전 캐시를 프로젝트 결과 경로로 격리하고 metrics와 원격 version check를 껐다.
- 매크로 중심 코드에서 Semgrep parse diagnostic 104개가 있어 상태를 `completed-partial`로 기록했다.
- 정규화 입력 220개, 중복 제거 8개, 고유 후보 212개
- 이 단계의 AI 호출은 0회다.

첫 Cppcheck 실행 도중 Semgrep의 원격 version check 대기를 발견해 실행을 중단했다. 수정 후 Cppcheck build cache를 재사용했으므로 기록된 0.408초는 warm 도구 시간이며 cold 성능 수치로 사용하지 않는다.

## 배치 생성

- Repository Map: 함수 4,403개
- regex 호출 edge: 17,000개
- resolved edge: 7,719개
- unresolved edge: 9,281개
- EP→CO 배치 후보: 944개

기존 배치 생성기가 entry point마다 같은 sink 역방향 탐색을 반복하던 부분을 속성별 1회 계산으로 바꿨다. 동일한 의미를 유지하면서 Userland catalog 생성 시간을 약 9초 수준으로 제한했다.

## 선택 정책

다음 항목을 합산하고 안정적인 batch ID로 동률을 해소한다.

- 위험 속성 영향도
- `main`, callback, externally visible 함수 순의 진입점 신뢰도
- Critical Operation 수
- Cppcheck·Semgrep 후보와 독립 producer 수
- resolved/unresolved edge 비율
- 함수·LOC·예상 토큰 크기의 분석 적합성
- 이미 선택한 배치와 다른 속성·디렉터리인지
- 함수 집합 중복률

선택 가능한 속성이 3개 이상이면 서로 다른 보안 속성 3개를 우선하는 제약을 적용한다.

## 선정 결과

| 순위 | Entry Point | 속성 | 함수 | LOC | 도구 후보 |
|---:|---|---|---:|---:|---:|
| 1 | `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:110`의 `main` | uncontrolled-format-string | 22 | 1,114 | 6 Semgrep |
| 2 | `host_applications/linux/apps/dtmerge/dtmerge.c:47`의 `main` | unbounded-copy | 7 | 622 | 5 Semgrep |
| 3 | `interface/vchiq_arm/vchiq_test.c:1755`의 `main` | null-dereference | 5 | 549 | 9 Cppcheck |

선정 ID는 각각 `batch-4edfce06de7dcc71`, `batch-bf97d0f54c5d7f89`, `batch-820562ea1ac71695`다.

> 정정(2026-08-10): 이 최초 선정은 Semgrep format-string 규칙이 고정 문자열 `printf("...")`까지 포함한 결함의 영향을 받았다. 규칙·정규화 방어·독립 정적 근거 우선 정책을 적용한 최종 선정은 `experiments/userland/results/batch-selection.json`과 `docs/stage6-three-batch-execution-log.md`를 기준으로 한다.

## 검증

- 전체 MVP 단위·통합 테스트 84개 통과
- `mvp` 전체 Python bytecode compile 검사 통과
- 도구 결과를 재사용해 두 번 생성한 배치 선정 JSON의 SHA-256이 일치함
- 최종 선정 JSON SHA-256: `120412d9a9552c394857f978f7b46d39b98ec21d364ee09ae588e9db44501827`

## 한계와 다음 단계

- regex Mapper 결과이므로 함수 포인터, 매크로, overload와 외부 라이브러리 호출은 불완전하다.
- Semgrep partial parsing과 Cppcheck 진단은 후보 근거일 뿐 취약점 판정이 아니다.
- 다음 단계에서 선정된 함수만 점진적으로 공개하고, 함수 요약 cache → Candidate/Explorer → 조건부 Path Validator → 조건부 Judge 순으로 각 배치를 분석한다.

전체 결과와 함수 목록은 `experiments/userland/results/batch-selection.json`, 요약은 같은 폴더의 `batch-selection.md`에 저장한다.
