# 7단계: AST·caller 역추적·심층 검증 실행 기록

## 목표

선정된 unbounded-copy 배치의 기존 `strcpy` 후보 3건을 대상으로 다음 기능을 연결하고 실제 Codex CLI Multi-Agent로 재검증했다.

1. Clang AST callsite·인자·매개변수·타입·배열 용량 추출
2. callee 매개변수에서 caller 인자로 tracked value 역매핑
3. Explorer의 bounded `get_value_facts`·`trace_callers` 질의
4. 함수 포인터 인자 전파, callback 등록, macro callsite 증거 보강
5. 기존 finding ID 3건만 고정하는 재검증 범위
6. 고위험 보류 후보만 Clang Static Analyzer로 심층 검증

## 구현 요약

- `FunctionNode`에 매개변수 타입·배열 용량을, `CallEdge`에 callsite·인자·parameter binding·macro·간접 호출 후보를 저장한다.
- AST를 사용할 수 없는 파일은 source 기반 증거로 유지하되 provenance를 구분한다.
- caller 역추적은 선택 배치 함수만, 기본 4단계/실험 8단계까지만 순회한다.
- `param_val = strchr(arg, '=')` 같은 로컬 유래를 매개변수 `arg`로 remap하고 `argv[i]`, `argv + argn`을 `argv` 흐름으로 보존한다.
- 함수 포인터 매개변수는 caller가 전달한 함수 인자가 하나로 결정될 때만 `resolved-indirect`로 올린다.
- `--candidate-id`를 반복 지정하면 AI 규격이 새 후보를 생성해도 기존 재검증 대상을 밀어내지 못한다.
- `--clang-arg`는 Mapper와 Analyzer에 동일한 신뢰된 컴파일 인자를 전달한다. plugin loading 인자는 기존 보안 검사를 통해 거부한다.

## 실제 Userland AST 문맥

- 분석 파일: `helpers/dtoverlay/dtoverlay.c`, `host_applications/linux/apps/dtoverlay/dtoverlay_main.c`
- Clang: Apple clang 21.0.0
- 추가 include: `-Iopensrc/helpers/libfdt`, `-Ihelpers/dtoverlay`
- AST 결과: 성공 2 translation units, 실패 0
- Mapper: `clang-ast-json`
- analysis context: `context-32d77c52c25511ba`. 모델 alias와 컴파일 문맥 변경 시 cache를 새로 만든다.

## 3건 재검증 결과

| Finding | 위치 | 최종 상태 | 근거 |
|---|---|---|---|
| `SAST-7F76C9FAEB48` | `dtoverlay.c:1113` | rejected / drop, 0.93 | AST가 `target_path`를 `char[256]`으로 확인했고, 직전 `new_path_len >= sizeof(target_path)` 검사가 복사 범위를 차단한다. |
| `SAST-A15F70E1362E` | `dtoverlay.c:1402` | needs-review / drop, 0.97 | `sizeof(*new_str) + strlen(name)`과 구조체의 `char str[1]`이 목적지에 `strlen(name)+1` 용량을 만든다. 별도 source-read 안전성 의문은 남지만 이 destination-overflow 후보는 보고하지 않는다. |
| `SAST-2B3FA4140454` | `dtoverlay.c:1859` | needs-review / report, 0.88 | `target_value`는 256바이트이고 `strcpy` 전 길이 검사가 없다. caller trace는 `override_value → param_val → arg → argv[i] → main(argv)`에 도달한다. 실제 값이 255바이트를 넘고 공격자가 제어하는지는 미확정 조건으로 명시한다. |

여기서 `report`는 confirmed와 같은 뜻이 아니다. 코드 수준 위험이 충분해 결과에 노출하되, top-level 상태는 `needs-review`로 유지하고 공격자 제어·초과 길이를 필수 가정으로 남긴다.

Clang Analyzer는 Validator 단계에서 `needs-review`였던 1402행과 1859행 두 후보에만 실행됐다. 두 실행 모두 include 문맥에서 정상 종료했고, 후보 위치와 겹치는 정규화 진단은 0건이었다. 1402행은 이후 Judge가 destination-overflow 후보를 `drop`했다. 진단 0건은 안전 확정이 아니라 독립 경고가 추가되지 않았다는 뜻이다.

## Cold/Warm 통계

| 항목 | Cold | Warm |
|---|---:|---:|
| 실제 Codex 역할 호출 | 12 | 0 |
| Explorer graph query | 4 | cache 재사용 |
| 함수 summary cache hit rate | 0% | 100% |
| Agent cache hit rate | 0% | 100% |
| Cold 측정 토큰 | 235,024 | 0 신규 Agent 사용 |
| Warm 절약 토큰 | 0 | 229,690 |

최종 value-fact 필터는 이전 AST cold 실행보다 입력 토큰을 224,861에서 222,701로 2,160 줄였다. 총 토큰은 모델 출력 길이 변동 때문에 단순 비례하지 않으므로 입력과 출력을 분리해 기록한다.

- Cold SHA-256: `4a01c44fc24b128fcbaffe4be72c265e38bd7456d9ba968d255f72f0f592a787`
- Warm SHA-256: `8eba9687ee99f87bd15b88835aff7b6661de674ddd2214a0a1dcface14fb913f`
- Cold 결과: `experiments/userland/results/batch-ddd3637cda8ec0c7-ast-caller-v1/codex-targeted-ast-v2/cold.json`
- Warm 결과: `experiments/userland/results/batch-ddd3637cda8ec0c7-ast-caller-v1/codex-targeted-ast-v2/warm.json`

## 검증

- 전체 단위·통합 테스트: 104/104 통과
- 실제 Codex CLI: ChatGPT 로그인 사용, API key 미사용
- Warm: 12/12 agent response cache hit, 3/3 function summary cache hit

## 남은 한계

- 전체 Userland를 완전한 compile database로 AST 분석한 것은 아니다. 선택 배치의 두 translation unit만 성공적으로 AST 보강했다.
- 함수 포인터 해석은 caller 인자로 전달된 명시적 함수 심볼 중심이다. vtable, 복잡한 alias, 런타임 등록 테이블은 보수적으로 unresolved로 남는다.
- macro는 Clang이 생성한 call expression과 spelling/expansion 위치를 보존하지만 preprocessor 조건 전체를 별도 데이터 흐름으로 해석하지 않는다.
- 1859행 후보를 confirmed로 올리려면 실제 CLI 길이 제한 또는 도달 가능한 256바이트 이상 입력과 공격자 제어에 대한 추가 증거가 필요하다.
