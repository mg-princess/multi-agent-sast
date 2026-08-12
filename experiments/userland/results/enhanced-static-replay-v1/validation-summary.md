# 증강 신규 후보 제한 Validation

- 입력 후보: 4건
- 전체 receipt 생성: 예
- reportable / suppressed / deferred: 0 / 4 / 0

판정 기준은 `source → propagator/control → sink`다. source가 해당 instance의 추적 인자에 도달하면 `reportable`, literal·정적 초기화로 닫히면 `suppressed`, 해석이 끝나지 않으면 `deferred`로 남긴다.

| Candidate | 위치 | 판정 | 핵심 근거 | confidence |
|---|---|---|---|---:|
| `SAST-4A8DF7E976D1` | `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:273` | suppressed | 외부 source 미도달; arg0="mount -t configfs none '%s'" (static-safe), arg1=cfg_dir (static-safe) | 0.84 |
| `SAST-5B260DE0CFF4` | `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:303` | suppressed | 외부 source 미도달; arg0="which dtoverlay-pre >/dev/null 2>&1 && dtoverlay-pre" (static-safe) | 0.90 |
| `SAST-B7E765FE37DF` | `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:482` | suppressed | 외부 source 미도달; arg0="dtc -I fs -O dtb -o '%s' /proc/device-tree 1>/dev/null 2>&1" (static-safe), arg1=overlay_file (static-safe) | 0.84 |
| `SAST-FFA36BB76986` | `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:338` | suppressed | 외부 source 미도달; arg0="which dtoverlay-post >/dev/null 2>&1 && dtoverlay-post" (static-safe) | 0.90 |

각 후보의 source·control·sink, rubric, counterevidence와 proof gap은 `validation-results.json`에 개별 receipt로 기록했다.

이 결과는 네 command-injection 후보에만 적용된다. PATH 기반 실행 파일 선택 문제와 다른 취약점 유형의 안전성을 대신 판정하지 않는다.
