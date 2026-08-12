# AI 증강 정적 분석 결과

- 상태: `completed`
- AI 실호출: 0회
- AI session token: 0
- 검증된 wrapper: 1개
- 컴파일된 정적 규칙: 2개
- 검증된 source / propagator / sanitizer: 1 / 1 / 0개
- baseline 고유 후보: 70건
- 증강 신규 고유 후보: 4건
- delta Validation reportable / suppressed / deferred: 0 / 4 / 0

## 결과 해석

- 정적 baseline 밖 wrapper call-site 후보는 4건 늘었다.
- 제한 Validation을 통과한 추가 취약점은 0건이다.
- 이 실행에서 확인한 범위는 프로젝트 wrapper를 규칙으로 바꿔 후보 범위를 넓힌 데까지다. 탐지 성능 향상은 ground truth 비교가 있어야 판단할 수 있다.
- 이 수치의 AI 비용 0은 저장 모델 재생 비용이다. IR v2 prompt의 live 호출 비용은 측정하지 않았다.

## 신규 후보

| Finding | 위치 |
|---|---|
| `SAST-4A8DF7E976D1` | `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:273` |
| `SAST-5B260DE0CFF4` | `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:303` |
| `SAST-B7E765FE37DF` | `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:482` |
| `SAST-FFA36BB76986` | `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:338` |

증강 신규 후보는 생성된 정적 규칙의 출력이다. 제한 Validation은 그 신규 instance만 판정하며, 이번 재생에서 살아남은 추가 취약점은 없다. 후보 수 증가는 precision, recall 또는 실제 false negative 개선을 뜻하지 않는다.
