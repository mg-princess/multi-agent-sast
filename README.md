# Raspberry Pi Userland용 Multi-Agent SAST

| 항목 | 내용 |
|---|---|
| 작성자 | 김민기 |
| 과정 | BoB 15기 보안컨설팅 |
| 분석 대상 | [raspberrypi/userland](https://github.com/raspberrypi/userland) |
| 대상 커밋 | `a54a0dbb2b8dcf9bafdddfc9a9374fb51d97e976` |
| 프로젝트 저장소 | [mg-princess/token-efficient-multi-agent-sast](https://github.com/mg-princess/token-efficient-multi-agent-sast) |

이 프로젝트는 대규모 C/C++ 저장소를 의미 단위로 나눈 뒤, 정적 분석과 역할별 AI 검증을 연결하는 실행형 SAST MVP다. Cppcheck·Semgrep CE·`rg`가 후보를 수집하고, Orchestrator가 필요한 함수와 경로만 Explorer, Validator, Judge에 전달한다. 실제 구현과 실험에 관한 설명은 [REPORT.md](REPORT.md)에 정리했다.

## 핵심 차별점

| 기존 방식 | 이 프로젝트의 처리 방식 |
|---|---|
| 파일 수나 디렉터리 크기로 코드를 분할 | `(Entry Point, 보안 속성)`별 EP→Critical Operation 부분 호출 그래프로 분할 |
| 정적 도구 경고를 그대로 나열 | 공통 finding 스키마로 정규화하고 같은 원인의 반복 위치를 한 family로 묶음 |
| 저장소나 파일 전체를 LLM에 전달 | 후보와 관련된 함수만 차례로 공개하고 함수 요약을 재사용 |
| 한 모델이 탐색과 판정을 함께 수행 | Specification, Explorer, Validator, Judge를 독립 역할과 JSON 계약으로 분리 |
| 모든 후보에 같은 검증 비용 사용 | 위험도와 미확인 조건에 따라 Validator, Judge, Clang Analyzer 호출을 결정 |

AI의 역할은 도구 경고의 문장 정리에 머물지 않는다. Repository Specification Agent가 프로젝트별 source·sink·barrier 규격을 제안하면 결정적 수집기가 해당 symbol을 다시 찾아 새 후보를 만들 수 있다. 다만 파일·함수·행 번호와 속성별 생성 조건을 만족한 관찰만 finding이 된다. 이 경계로 정적 도구의 탐지 공백을 일부 보완하면서 근거 없는 AI 후보의 유입을 막았다.

## 동작 구조

```mermaid
flowchart LR
    R["C/C++ 저장소"] --> M["Repository Mapper"]
    R --> T["rg · Cppcheck · Semgrep"]
    M --> B["EP→CO 의미 배치"]
    T --> N["정규화 · 중복 제거"]
    S["Specification Agent"] --> D["결정적 추가 수집"]
    D --> N
    B --> Q["위험도 작업 큐"]
    N --> Q
    Q --> E["Explorer"]
    E --> V["Path Validator"]
    V --> J["Judge / Reporter"]
    V -. 선택 검증 .-> C["Clang Analyzer"]
    E <--> K["함수 요약 · 응답 캐시"]
```

논리적 역할은 Orchestrator, Repository Mapper, Repository Specification, Candidate/Explorer, Path Validator, Judge/Reporter로 나뉜다. 실제 모델 실행에서는 Codex CLI의 독립된 임시 세션을 역할별로 호출한다. 상주 프로세스를 여럿 띄우지 않아도 역할의 입력, 출력, 캐시와 판정 권한은 분리된다.

## 빠른 실행

### 1. 저장소와 분석 대상 준비

```bash
git clone https://github.com/mg-princess/token-efficient-multi-agent-sast.git
cd token-efficient-multi-agent-sast
git clone https://github.com/raspberrypi/userland.git userland-master
git -C userland-master checkout a54a0dbb2b8dcf9bafdddfc9a9374fb51d97e976
```

macOS Homebrew 환경에서는 다음 도구를 설치한다.

```bash
brew install ripgrep cppcheck semgrep llvm
```

실제 Multi-Agent 분석에는 Codex CLI의 ChatGPT 로그인을 사용한다. API 키는 선택 사항이며 기본 실행에는 필요하지 않다.

```bash
codex
# 첫 실행 화면에서 Sign in with ChatGPT 선택
```

### 2. 메뉴 실행

```bash
./sast
```

메뉴는 세 항목으로 구성된다.

1. 실행 전 점검
2. C/C++ 폴더 분석
3. 종료

`C/C++ 폴더 분석`에서 대상 경로를 입력하면 정적 도구 실행, 의미 배치 최대 3개 선정, 배치별 Multi-Agent 분석, 결과 요약까지 이어서 진행한다. 결과는 입력 저장소 밖의 `analysis-results/<폴더명>-<실행시간>/`에 저장된다.

메뉴 없이 실행할 수도 있다.

```bash
./sast test
./sast scan --target /path/to/c-or-cpp-repository
```

상세 재현 명령과 결과 파일 설명은 [Userland 실행 가이드](docs/userland-sast-runbook.md)에서 확인할 수 있다.

## Userland 분석 결과

저장소 지도는 654개 파일과 4,403개 함수를 포함한다. 도구 후보, 진입점 신뢰도, 보안 영향, 경로 해석률과 배치 크기를 기준으로 다음 세 배치를 골랐다.

| 배치 | Entry Point | 보안 속성 | 함수 수 | 분석한 원인 후보 |
|---|---|---|---:|---:|
| `batch-ddd3637cda8ec0c7` | `dtoverlay_main.c:main` | unbounded-copy | 11 | 3 |
| `batch-820562ea1ac71695` | `vchiq_test.c:main` | null-dereference | 5 | 2 families |
| `batch-27ab9421ac1029c8` | `hello_fft.c:main` | uncontrolled-format-string | 4 | 1 |

첫 분석에서는 confirmed 2건, needs-review 3건, rejected 1건이 나왔다. 이후 unbounded-copy 3건을 Clang AST 타입 정보와 caller 역추적으로 다시 확인했다. 한 건은 길이 검사로 기각했고, 한 건은 목적지 크기가 충분해 보고 대상에서 제외했다. 남은 `dtoverlay.c:1859` 후보는 `char target_value[256]`과 길이 제한 없는 `strcpy` 경로가 있어 `needs-review/report`로 유지했다. 256바이트를 넘는 값이 해당 경로를 실제로 통과할 수 있는지, 신뢰 경계 밖 입력인지가 추가 검증 항목이다.

## 토큰 절감 실험

null-dereference 배치에서 fresh cache를 각각 사용해 site 단위 기준선과 최적화 방식을 실제 Codex 세션으로 비교했다.

| 측정값 | 기준선 | 최적화 | 감소율 |
|---|---:|---:|---:|
| 처리 후보 | 9 | 2 | 77.78% |
| 역할 호출 | 20 | 6 | 70.00% |
| 모델 세션 token | 417,739 | 118,367 | 71.66% |
| 실행 시간 | 315.28초 | 106.95초 | 66.08% |

두 root cause는 양쪽 실행에 모두 남았다. 최적화 실행은 판정을 더 보수적으로 내렸으므로 이 수치는 비용과 root-cause 보존에 대한 비교다. 전체 저장소의 precision·recall이나 두 방식의 판정 품질 동등성을 뜻하지 않는다. 같은 입력을 다시 실행한 warm 결과에서는 신규 모델 호출이 0회였다.

## 주요 산출물

| 항목 | 위치 |
|---|---|
| 제출 보고서 | [REPORT.md](REPORT.md) |
| 토큰 절약 Skill | [`skills/token-efficient-sast/`](skills/token-efficient-sast/) |
| 오케스트레이터와 역할 구현 | [`mvp/token_sast/`](mvp/token_sast/) |
| 공통 finding 스키마 | [`mvp/schemas/finding.schema.json`](mvp/schemas/finding.schema.json) |
| 배치 선정 결과 | [`experiments/userland/results/batch-selection.json`](experiments/userland/results/batch-selection.json) |
| 세 배치 결과 요약 | [`experiments/userland/results/three-batch-summary.json`](experiments/userland/results/three-batch-summary.json) |
| 실제 cold 비교 | [`experiments/userland/results/live-cold-ablation-null-v3/comparison.json`](experiments/userland/results/live-cold-ablation-null-v3/comparison.json) |
| 실행 가이드 | [`docs/userland-sast-runbook.md`](docs/userland-sast-runbook.md) |

## 검증 범위

오프라인 테스트 115개가 통과했으며, 합성 C 저장소를 사용한 one-click release smoke에서 의미 배치 3개와 실제 Luna 역할 호출 11회를 끝까지 실행했다. Userland 분석은 선택한 세 의미 배치와 일부 translation unit에 대한 결과다. 복잡한 함수 포인터·vtable·전처리기 분기, 전체 build profile별 AST coverage, 저장소 전체 ground truth와 다중 머신 분산 실행은 후속 범위로 남아 있다.
