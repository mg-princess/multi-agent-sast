# 새 대화 시작 프롬프트

아래 내용을 새 Codex 대화에 그대로 붙여 넣는다.

---

`<PROJECT_ROOT>` 프로젝트를 이어서 진행해줘. 이 과제는 `raspberrypi/userland` C/C++ 저장소를 분석하는 토큰 효율적 Multi-Agent SAST를 만드는 것이고, 단순 보고서 작성이 아니라 실행 가능한 MVP와 재현 가능한 실험이 필요해.

먼저 프로젝트의 `AGENTS.md`가 있으면 읽고, 다음 파일을 전체 확인해 현재 결정을 유지해줘.

- `<PROJECT_ROOT>/docs/project-overview.md`
- `<PROJECT_ROOT>/docs/sast-tool-analysis.md`
- `<PROJECT_ROOT>/experiments/sast-tools/expected.json`
- `<PROJECT_ROOT>/experiments/sast-tools/run_comparison.py`

이번 대화의 목표는 **2단계: 토큰 절약 Skill과 MVP 골격 구현**이야. `skill-creator` Skill을 사용해 이 프로젝트에 맞는 토큰 절약 Skill을 먼저 만들고, 그 Skill의 정책을 실제 MVP 오케스트레이션에 적용해줘. Skill에는 점진적 코드 공개, 함수 단위 요약, `function + tracked value + property` 캐시, 후보 중복 제거, 조건부 검증 호출, 토큰·호출 통계, 탐색 종료 조건이 포함되어야 해.

과제 요구에 맞게 Multi-Agent를 사용하되 무작정 병렬 실행하지 마. 독립적이고 범위가 명확한 작업만 서브에이전트에 맡기고, 공용 스키마와 캐시를 통해 같은 코드를 반복 분석하지 않게 해줘. 역할은 최소한 Orchestrator, Repository Mapper, Candidate/Explorer, Path Validator, Judge/Reporter를 논리적으로 분리하되, MVP에서 모든 역할을 항상 별도 프로세스로 실행할 필요는 없어.

설계 기준은 RepoAudit의 온디맨드 탐색·함수 요약·캐시·경로 검증과 IRIS의 `AI 규격 생성 -> 결정적 후보 수집 -> AI 오탐 검증` 역할 분리를 결합하는 것이야. 정적 도구 결과는 정답이 아니라 AI와 독립적인 후보 근거로 취급해. MVP 필수 도구는 `rg`, Cppcheck, Semgrep CE이며 Clang Analyzer는 선택적 심층 검증기로 사용하고 CodeQL은 현재 macOS DB 생성 문제 때문에 필수 경로에서 제외해.

이번 단계에서는 `raspberrypi/userland`의 의미 배치 3개를 아직 선정하지 마. 기존 합성 테스트를 대상으로 공통 finding JSON 스키마, 도구 결과 정규화, 중복 제거, 위험도 기반 작업 큐, 함수 요약 캐시, 조건부 Validator 라우팅과 실행 통계를 먼저 구현하고 테스트해. 그 MVP가 끝까지 동작한 뒤 실제 저장소 조사와 배치 선정을 다음 단계로 남겨줘.

작업 전에 짧은 계획을 제시하고 바로 구현해. 기존 사용자 변경을 보존하고, 새 의존성은 최소화하며, 각 변경 후 관련 테스트를 실행해줘. 완료할 때는 생성·수정한 파일, 테스트 결과, 아직 모의 구현인 부분, 다음 단계 진입 조건을 간결하게 보고해줘.

---
