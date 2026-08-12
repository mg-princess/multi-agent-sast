# Userland 실제 저장소 인수 점검 기록

## 대상

- 경로: `userland-master/`
- 원본 ZIP: `userland-master.zip`
- ZIP SHA-256: `bfaa6ce43bf443219fae10046f3db501919e323f97ba364014e9216d4aa3da5c`
- ZIP 메타데이터 commit: `a54a0dbb2b8dcf9bafdddfc9a9374fb51d97e976`
- MVP source manifest ID: `e28b74bda4a6531f`

폴더에는 `.git`이 없으므로 Git 명령으로 commit을 재구성하지 않는다. 실험 재현성은 ZIP hash, ZIP에 기록된 commit, source manifest ID를 함께 사용한다.

## 규모

| 항목 | 수치 |
|---|---:|
| C 파일 | 284 |
| C++ 파일 | 3 |
| 헤더 | 367 |
| 전체 C/C++/헤더 | 654 |
| 전체 LOC | 235,816 |
| Repository Mapper 함수 | 4,403 |

상위 코드 영역은 `interface` 124,920 LOC, `host_applications` 49,964 LOC, `containers` 44,747 LOC 순이다. 이 크기 순위는 배치 선정 기준으로 사용하지 않고 Mapper 준비 상태 확인에만 사용한다.

## 도구 준비 상태

- `rg` 15.1.0: 사용 가능
- Cppcheck 2.21.0: 사용 가능
- Apple Clang 21.0.0: 사용 가능
- CMake: 설치되지 않음
- ARM/AArch64 cross compiler: 검색되지 않음
- Semgrep CE 1.172.0: 실행 파일과 CA bundle은 설치되어 있으나 네이티브 telemetry 구성요소가 macOS CA 경로를 자동 탐지하지 못해 `empty trust anchors`로 실패한다. `SSL_CERT_FILE`을 명시하면 이 오류는 통과하지만 Codex sandbox에서는 기본 `~/.semgrep` 로그·설정 경로 쓰기도 차단된다. 실험 러너에서 CA, 로그, 설정, version cache 경로를 프로젝트/임시 경로로 명시해야 한다.
- `compile_commands.json`: 없음

## 판단

당시에는 regex Repository Map만 가능해 배치 선정을 보류했다. 이후 Cppcheck·Semgrep 후보 근거와 regex EP→CO 그래프의 한계를 명시하는 MVP 정책으로 3개를 선정했으며, 현재 결과는 `docs/stage3-userland-batch-selection-log.md`가 대체한다. Clang AST coverage는 최종 정확도 강화 조건으로 남는다.

## 다음 실행 순서

1. CMake 및 적절한 ARM cross compiler 준비
2. 임시 out-of-tree build에서 `compile_commands.json` 생성
3. compile DB hash와 Clang AST 성공/실패 translation unit coverage 기록
4. Cppcheck·Semgrep CE 원시 결과 생성
5. EP→CO semantic batch catalog 생성
6. 노출도·위험도·그래프 완전성·대표성 점수로 3개 선정
