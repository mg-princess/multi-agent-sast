# 실제 모델 Cold Ablation 기록

## 목적

warm cache가 두 번째 실행의 호출을 제거하는 것과 별개로, 첫 실행부터 오케스트레이션 정책이 실제 모델 호출과 입력 토큰을 줄이는지 확인했다. 같은 Userland null-dereference 의미 배치와 같은 Codex CLI 모델을 사용해 단순 기준선과 최적화 프로필을 각각 완전히 새로운 캐시로 실행했다.

## 고정 조건

- 대상 commit: `a54a0dbb2b8dcf9bafdddfc9a9374fb51d97e976`
- 배치: `batch-820562ea1ac71695`
- 속성: null-dereference
- 모델: `gpt-5.6-luna`
- 백엔드: Codex CLI 0.146.0, 저장된 ChatGPT 로그인
- API key: 사용하지 않음
- 측정 단위: Codex JSONL의 실제 세션 usage
- 실행: 프로필별 1회 cold run

## 비교 프로필

| 정책 | 단순 기준선 | 최적화 |
|---|---|---|
| 후보 단위 | 정적 도구 site 9개 유지 | 동일 원인 family 2개로 병합 |
| 코드 공개 | primary 함수 본문 전체 | 보안 관련 함수 요약 |
| 함수 요약 재사용 | 비활성 | 활성 |
| Validator | 9개 후보 모두 | 라우팅된 2개 후보 |
| Judge | 항상 AI Judge | 조건부 AI Judge |
| 캐시 시작 상태 | 빈 cache | 별도의 빈 cache |

여러 정책을 동시에 켜고 끈 결합 ablation이므로 절감량을 특정 기능 하나의 효과로 분해할 수는 없다.

## v3 최종 측정

| 항목 | 단순 기준선 | 최적화 | 감소 |
|---|---:|---:|---:|
| 처리 후보 | 9 | 2 | 77.78% |
| 실제 Agent 호출 | 20 | 6 | 70.00% |
| exact Agent session token | 417,739 | 118,367 | 71.66% |
| input token | 415,183 | 116,432 | 71.96% |
| Validator 호출 | 9 | 2 | 7회 |
| Judge 입력 후보 | 9 | 2 | 7개 |
| 실행 시간 | 315.28초 | 106.95초 | 208.33초 |

구조화된 비교 결과는 [comparison.json](../../../experiments/archive/userland/live-cold-ablation-null-v3/comparison.json)에 있다.

## 결과 보존과 품질 절충

두 프로필 모두 다음 두 root-cause key를 유지했다.

- `do_ping_test`의 null-dereference family
- `do_vchi_ping_test`의 null-dereference family

이 한 실행의 root-cause 보존율은 2/2, 100%였다. 다만 최종 status는 같지 않았다.

- 기준선: `do_ping_test`의 중복 site 사이에서 `confirmed`와 `needs-review`가 혼재했고, `do_vchi_ping_test`는 `confirmed`였다.
- 최적화: 두 family 모두 `needs-review/defer`였다.

즉 “동일 finding 품질을 유지하면서 71.66% 절감했다”고 주장할 수 없다. 정확한 결론은 다음과 같다.

> 한 null-dereference 배치의 실제 cold 실행에서 최적화 오케스트레이션은 두 근본 원인을 모두 유지하면서 역할 호출을 70.0%, 모델 세션 토큰을 71.66% 줄였다. 다만 판정은 더 보수적으로 바뀌었으므로 비용 절감과 판정 동등성은 분리해 평가해야 한다.

기준선 자체가 동일 root cause의 중복 site에 서로 다른 status를 반환했다는 점도 모델 비결정성과 site 단위 반복 분석의 문제를 보여준다.

## 실험 중 발견한 요약 결함

첫 유효 비교(v2)에서 최적화 요약이 `do_vchi_ping_test`의 `malloc` 할당 행을 공개하지 않아 상태 차이를 키울 수 있음을 확인했다. 이를 원하는 판정에 맞추는 프롬프트 조정으로 처리하지 않고, null-dereference 보안 요약이 할당 근거를 반드시 포함하도록 결정적 요약 규칙을 보완했다.

- null-dereference 관련 line selector에 `malloc`, `calloc`, `realloc` 추가
- summary policy version 5→6으로 올려 기존 cache 자동 무효화
- 할당 행 보존 회귀 테스트 추가

그 뒤 양쪽 프로필을 모두 새 캐시로 다시 실행한 결과가 v3다. v2는 개발 진단 기록이고, 제출용 수치는 v3만 사용한다.

## 재현

새 실제 실행은 출력 폴더가 비어 있어야 한다.

```bash
./scripts/run_live_ablation.sh
```

기존 v3 원본에서 비교표만 다시 만들 때는 모델을 호출하지 않는다.

```bash
python3 mvp/run_userland_live_ablation.py \
  --output-dir experiments/userland/results/live-cold-ablation-null-v3 \
  --summarize-existing
```

원본 SHA-256:

- site baseline: `ff782866da61f27526376b2ebcba00f55024abbd72c23eb3c64f44d6be29e0a6`
- optimized: `41510673ef5c531b9453f9aab45a684734175a3f5ff875237300765262599ece`

## 해석 한계

- 한 배치, 프로필당 한 번의 실행이므로 통계적 분산을 측정하지 않았다.
- 여러 최적화를 함께 비교했으므로 각 정책의 독립 기여도를 추정할 수 없다.
- mutable 모델 alias와 모델 비결정성 때문에 동일한 status나 token 수를 재실행마다 보장하지 않는다.
- root-cause 보존은 이 배치 안의 상대 비교이며 저장소 전체 precision/recall이 아니다.
- 단순 기준선은 비교를 위해 의도적으로 중복 제거·요약 재사용을 끈 비효율적 프로필이다. 다른 SAST 제품의 성능을 대표하지 않는다.
