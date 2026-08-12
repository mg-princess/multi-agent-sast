# Stage 8: 실제 Cold Ablation·제출 패키징 작업 기록

작성일: 2026-08-11

## 목표

- `needs-review`와 `confirmed`, `report`의 의미 분리
- 실제 모델 fresh-cache 비교로 오케스트레이션 절감량 측정
- README와 일괄 재현 명령 제공
- 결과를 과장하지 않는 비판적 평가 추가

## 구현

1. 파이프라인 기본값은 유지하면서 실험 전용 옵션을 추가했다.
   - root-cause family 병합 on/off
   - progressive summary/full-function 공개
   - primary 함수 요약 재사용 on/off
2. 같은 null-dereference 배치에서 단순 기준선과 최적화 프로필을 별도 cold cache로 실행하는 runner를 추가했다.
3. 결과 비교에 호출 수, 실제 세션 token, 후보 수, 실행 시간, root-cause 보존과 status 변화를 기록했다.
4. `README.md`, 오프라인 재현 스크립트와 실제 live ablation 스크립트를 추가했다.
5. Userland 원본, cache, SQLite와 도구 작업 디렉터리를 Git 제외 대상으로 정리했다.

## 실행 과정

- v1: 격리 환경에서 Codex 상태 DB 쓰기가 차단돼 모델 호출 전에 중단됐다. 측정값으로 사용하지 않았다.
- v2: 실제 비교는 완료됐지만 최적화 함수 요약에서 null-dereference 판단에 필요한 `malloc` 행 누락을 발견했다.
- 보완: `malloc/calloc/realloc`을 null-dereference 요약 근거로 포함하고 summary policy version을 5에서 6으로 올렸다. 회귀 테스트를 추가했다.
- v3: 양쪽 프로필을 모두 다시 fresh cache로 실행했다. 이 결과만 제출용 수치로 사용한다.

## v3 결과

| 항목 | 단순 기준선 | 최적화 |
|---|---:|---:|
| 처리 후보 | 9 | 2 |
| 실제 Agent 호출 | 20 | 6 |
| exact Agent session token | 417,739 | 118,367 |
| 실행 시간 | 315.28초 | 106.95초 |

- 호출 감소: 70.00%
- 세션 token 감소: 71.66%
- root-cause 보존: 2/2
- status 동등성: 미보존. 최적화 결과가 더 보수적인 `needs-review/defer`로 이동했다.

토큰·호출 절감과 두 근본 원인의 보존은 관측했다. 동일 판정 품질이나 저장소 전체 성능은 이 결과로 주장하지 않는다.

## 검증

- 전체 Python 테스트: 108/108 통과
- 합성 replay ablation: reported finding ID 보존
- 저장된 v3 결과 재요약: root-cause key 2/2 보존 확인
- 두 shell 재현 스크립트 문법 검사 통과

## 제출 정리 상태

- 작성자 김민기, 과정명 BoB 15기 보안컨설팅을 README에 반영했다.
- README를 독립 제출 보고서로 확장하고 중복 보고서 초안을 제거했다.
- 대표 원본 JSON, cache 제외 규칙과 재현 명령을 정리했다.
- 다배치 반복 실험은 향후 연구 범위로 명시했다.
- GitHub 저장소 URL은 원격 저장소 생성과 push가 끝난 뒤 README에 반영한다.
