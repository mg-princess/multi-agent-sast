# 1단계: C/C++ SAST 도구 비교 분석

## 1. 목적과 범위

이 문서는 Raspberry Pi `userland`에 적용할 AI SAST 에이전트의 선행 조사다. 각 도구에서 검증된 분석 개념을 추려 커스텀 분석 파이프라인의 근거로 삼았다. 기존 도구를 모두 묶는 방식은 범위에서 제외했다.

비교 대상은 재현 가능한 C/C++ 분석에 초점을 맞춰 Cppcheck, Clang Static Analyzer, Semgrep CE, CodeQL로 한정했다. 상용 SAST 제품의 기능 비교는 MVP 구현에 직접 사용되지 않으므로 이번 실험 범위에서 제외했다.

## 2. 조사 방법

1. 각 프로젝트의 공식 문서로 탐지 원리, 빌드 의존성, 확장 방식과 한계를 조사한다.
2. 취약 코드 6개와 안전한 대조 코드로 구성한 작은 C 테스트 세트를 실행한다.
3. 보안 결함 후보의 탐지 범위, 근거 품질, 실행 비용과 적용 난이도를 비교한다.
4. 우리 MVP에 채택할 개념과 제외할 기능을 이유와 함께 결정한다.

이 실험은 일반적인 탐지율 벤치마크가 아니다. 의도적으로 작게 만든 테스트에서 도구별 성격과 상호 보완 가능성을 확인하는 스모크 테스트다.

## 3. 공식 문서 기반 분석

### 3.1 Cppcheck

Cppcheck는 C/C++ 파일이나 디렉터리를 빌드 없이 직접 검사한다. 필요하면 CMake 등이 생성한 `compile_commands.json`을 가져온다. 빌드 디렉터리를 지정하면 변경되지 않은 파일을 재사용하는 증분 분석과 전체 프로그램 분석도 지원한다.

- 장점: 설치와 자동화가 쉽고 빠르며 XML 결과에 CWE, 위치와 경로 근거가 포함된다.
- 한계: 실제 빌드 설정이 없으면 전처리기 분기와 외부 라이브러리 모델의 정확도가 낮아질 수 있다.
- 도입 판단: 전체 배치의 저비용 1차 결함 후보 생성기로 채택한다.
- 근거: [Cppcheck 공식 매뉴얼](https://cppcheck.sourceforge.io/manual.html)

### 3.2 Clang Static Analyzer

Clang Static Analyzer는 C/C++/Objective-C를 대상으로 경로 민감, 함수 간 심볼릭 실행을 수행한다. 조건 분기와 메모리 상태를 따라가며 결함 경로를 설명한다. `scan-build`나 CodeChecker를 이용하면 실제 빌드와 연동된다.

- 장점: 널 역참조나 해제 후 사용처럼 실행 경로가 중요한 결함에 강하고 경로 설명이 상세하다.
- 한계: 컴파일 옵션과 헤더 환경에 의존하며 깊은 분석은 일반 컴파일보다 느릴 수 있다.
- 도입 판단: 분석 대상을 고위험 후보로 제한하는 선택적 심층 검증기로 채택한다.
- 근거: [Clang Static Analyzer 공식 문서](https://clang.llvm.org/docs/ClangStaticAnalyzer.html)

### 3.3 Semgrep CE

Semgrep은 소스 코드와 유사한 패턴으로 커스텀 규칙을 빠르게 작성하며 기본적으로 로컬에서 실행된다. 공식 설명상 Semgrep CE의 C/C++ 지원은 실험적이다. 정식 C/C++ 지원과 고급 함수·파일 간 분석은 Pro Engine 영역이다.

- 장점: 프로젝트 고유 위험 API를 규칙으로 표현하기 쉽고 후보 생성 속도를 높이기 좋다.
- 한계: CE만으로는 C/C++의 매크로, 다중 파일 데이터 흐름과 의미 분석을 신뢰하기 어렵다.
- 도입 판단: Userland 커스텀 API와 위험 sink를 찾는 보조 규칙 엔진으로 제한 채택한다.
- 근거: [Semgrep CE 철학](https://semgrep.dev/docs/contributing/semgrep-philosophy), [C/C++ 지원 범위](https://semgrep.dev/products/product-updates/c-support/)

### 3.4 CodeQL

CodeQL은 코드에서 AST, 제어 흐름과 데이터 흐름 정보를 추출해 질의 가능한 데이터베이스로 만든다. C/C++에서는 source, sink, flow summary와 barrier 모델을 확장해 비표준 라이브러리를 모델링한다.

- 장점: 호출·데이터 흐름을 명시적으로 질의하고 같은 취약점의 변형을 찾는 데 강하다.
- 한계: 데이터베이스와 쿼리 팩 준비 비용이 크다. 로컬 CLI 사용 조건과 플랫폼 호환성도 확인해야 한다.
- 도입 판단: source-to-sink 모델의 설계 참고 자료로 채택하되 MVP 필수 실행 엔진에서는 제외한다.
- 근거: [CodeQL 개요](https://codeql.github.com/docs/codeql-overview/about-codeql/), [C/C++ 커스텀 모델](https://codeql.github.com/docs/codeql-language-guides/customizing-library-models-for-cpp/), [CLI 이용 조건](https://github.com/github/codeql-cli-binaries)

## 4. 실험 환경과 테스트 세트

실험일은 2026-08-07이며 Apple Silicon macOS에서 수행했다.

| 도구 | 버전 | 실행 상태 |
|---|---:|---|
| Cppcheck | 2.21.0 | 정상 |
| Apple Clang | 21.0.0 | `clang --analyze` 정상 |
| Semgrep CE | 1.172.0 | 로컬 커스텀 규칙 정상 |
| CodeQL CLI | 2.26.2 | CLI 정상, C/C++ DB 생성 실패 |

테스트 세트에는 다음 6개 보안 결함 후보를 넣었다.

1. 확정적 배열 범위 초과 쓰기
2. 조건부 널 포인터 역참조
3. 이중 메모리 해제
4. 길이 제한 없는 `strcpy`
5. 사용자 제어 포맷 문자열
6. 사용자 입력이 포함된 `system()` 호출 후보

`safe_lookalikes.c`에는 길이 제한 출력, 고정 포맷 문자열과 널 가드를 넣어 보안 오탐 대조군으로 사용했다. 기대 결과는 `experiments/sast-tools/expected.json`에 고정했다.

## 5. 관찰 결과

| 도구 | 탐지한 보안 후보 | 6개 중 범위 | 안전 대조군 보안 경고 | 관찰된 실행 특성 |
|---|---|---:|---:|---|
| Cppcheck | 범위 초과, 널 역참조, 이중 해제 | 3/6 | 0 | 최초 약 0.85초, 재실행 약 0.02초 |
| Clang Analyzer | 널 역참조, 이중 해제 | 2/6 | 0 | 약 0.21초, 상세 경로 제공 |
| Semgrep 커스텀 규칙 | `strcpy`, 포맷 문자열, `system`, 이중 해제 | 4/6 | 0 | 약 22초, 규칙과 일치한 구문 후보 제공 |
| CodeQL | 측정하지 못함 | N/A | N/A | C/C++ DB 생성 단계에서 플랫폼 도구 누락으로 실패 |

Cppcheck가 안전 대조군에 낸 `const` 권고 한 건은 보안 오탐 집계에서 제외했다. Semgrep의 `system()` 결과는 위험 sink 후보로 기록했으며 실제 데이터 흐름은 후속 단계에서 검증한다.

CodeQL은 빌드 없는 추출과 수동 Clang 추적을 모두 시도했다. 현재 Homebrew macOS 번들에는 필요한 `tools/osx64/scc`가 없어 DB 초기화가 실패했다. 샌드박스 밖에서도 같은 플랫폼 파일 누락을 확인했다. 실패 원인은 현재 실행 환경의 도입 조건으로 분류했으며 분석 성능은 측정하지 못했다.

## 6. 실험에서 확인한 핵심 결론

단일 도구는 여섯 가지 테스트를 모두 다루지 못했다. Cppcheck와 Clang은 메모리 상태와 실행 경로 결함을 잘 설명했다. 위험 API와 주입 후보는 Semgrep 커스텀 규칙으로 보완했다.

후보 탐지와 취약점 확정은 분리해야 한다. `strcpy`나 `system()`의 존재만으로 취약점이라고 확정하면 오탐이 된다. 외부 입력의 통제 가능성과 방어 로직은 별도 에이전트가 확인한다.

깊은 분석기는 모든 파일에 일괄 적용하지 않는 편이 효율적이다. 빠른 검색과 Cppcheck로 후보를 줄인 뒤 Clang 또는 AI 경로 검증을 선택적으로 실행하면 토큰과 실행 시간을 함께 아낄 수 있다.

## 7. MVP 설계 결정

### 채택

- `rg`: 파일, 함수, 매크로와 위험 API를 빠르게 색인하는 전처리 검색 도구로 사용한다.
- Cppcheck: 모든 배치의 기본 후보 생성기로 사용하고 XML을 공통 JSON 형식으로 정규화한다.
- Semgrep CE: Userland에서 확인된 프로젝트 고유 source/sink와 위험 API 규칙에만 사용한다.
- Clang Analyzer: 고위험 후보 또는 Cppcheck와 Semgrep 결과가 충돌한 파일에 선택적으로 사용한다.
- AI 에이전트: 코드 일부와 호출 근거만 받아 도달 가능성, 입력 통제, 방어 로직과 심각도를 검증한다.

### MVP에서 제외 또는 보류

- CodeQL 의무 실행: 초기 설치·DB 비용과 현재 macOS 호환 문제 때문에 MVP 핵심 경로에서는 제외한다.
- Semgrep Pro 의존: 과제 재현성과 비용을 위해 유료 기능을 필수 조건으로 두지 않는다.
- 네 도구 전체 일괄 실행: 중복 결과와 실행 비용만 증가하므로 위험도 기반 선택 실행으로 대체한다.
- LLM 전체 저장소 입력: 토큰 한계와 코드 유출 위험 때문에 금지한다.

## 8. Userland 커스텀 설계 초안

다음 단계에서 저장소를 조사해 아래 가설을 실제 함수와 파일 근거로 검증한다.

- 외부 입력 후보: 명령행 인자, 환경 변수, 파일·설정 입력, IPC/GPU 메시지 버퍼
- 위험 sink 후보: 길이 없는 문자열 복사, 포맷 문자열, 메모리 길이 계산, 명령 실행, 파일 경로 사용
- 프로젝트 모델: Userland 래퍼 함수의 입력·출력·길이 보장과 오류 반환을 source, sink, summary, barrier로 분류
- 배치 기준: 같은 호출 관계와 입력 경계를 공유하는 함수군을 하나의 의미 배치로 구성

이 항목들은 아직 확정 사실이 아니다. 2단계 저장소 조사에서 실제 호출 관계를 확인한 뒤 커스텀 규칙으로 승격한다.

## 9. 멀티 에이전트 구조에 반영할 역할

1. Repository Mapper는 파일, 함수, 호출 관계와 입력 경계를 색인한다.
2. Candidate Agent는 Cppcheck와 커스텀 규칙 결과를 통합하고 중복을 제거한다.
3. Path Validator는 source에서 sink까지의 실제 경로와 방어 로직을 확인한다.
4. Judge/Reporter는 증거가 부족한 후보를 제외하고 신뢰도와 보고서 형식을 통일한다.

에이전트 간 JSON에는 파일 위치, 함수 요약, source/sink, 짧은 코드 구간과 도구 근거만 담는다. 전체 코드는 전달하지 않는다. 이것이 1단계에서 도출한 핵심 토큰 절약 원칙이다.

## 10. 재현 방법

```bash
brew install cppcheck semgrep
brew install --cask codeql
experiments/sast-tools/run_semgrep.sh
python3 experiments/sast-tools/run_comparison.py
```

Semgrep은 샌드박스에서 사용자 홈 설정 파일을 만들지 않도록 설정·로그 경로를 실험 디렉터리 안으로 고정했다. 작은 결과는 `results/raw-results.json`과 `results/semgrep-results.json`에 남긴다. CodeQL DB와 로컬 설정은 Git 추적에서 제외한다.

## 11. 1단계 완료 기준

- 대표 C/C++ SAST 네 종류의 원리와 한계를 공식 자료로 정리했다.
- 로컬에서 세 분석기의 작은 C 테스트 결과를 확보했다.
- CodeQL의 성능은 측정하지 못했으며 실행 실패 원인은 플랫폼·도입 비용으로 분류했다.
- MVP에 채택할 엔진과 보류할 기능을 이유와 함께 결정했다.
- 2단계 저장소 조사에서 검증할 Userland 특화 가설을 정의했다.
