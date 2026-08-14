# Raspberry Pi Userland용 Multi-Agent SAST

| 항목 | 내용 |
|---|---|
| 작성자 | 김민기 |
| 과정 | BoB 15기 보안컨설팅 |
| 분석 대상 | [raspberrypi/userland](https://github.com/raspberrypi/userland) |
| 대상 커밋 | `a54a0dbb2b8dcf9bafdddfc9a9374fb51d97e976` |
| 프로젝트 저장소 | [mg-princess/multi-agent-sast](https://github.com/mg-princess/multi-agent-sast) |

이 프로젝트는 대규모 C/C++ 저장소를 의미 배치로 나누고, 정적 분석과 역할별 Agent를 결합해 보안 후보를 찾고 검증하는 SAST MVP다. 개발 과정에서 비용을 줄이려고 Full Multi-Agent를 Security Model Agent 1회 중심 구조로 지나치게 단순화했고, 그 결과 공개 설명에 두 구조가 뒤섞였다. 현재는 기본 정적 분석, 단일 Security Model 증강, 범용 Security-Model-first Hybrid, 고정 입력 비교 실험을 별도 실행 경로로 구분한다.

## 구조 이력과 현재 실행 경로

| 구분 | 실제 AI 역할 | 용도 | 실행 명령 |
|---|---|---|---|
| 기본 정적 분석 | 없음 | baseline과 의미 배치 최대 3개 생성 | `./sast scan --target userland-master` |
| Security Model 증강 | Security Model Agent 최대 1회 | 모델 IR을 규칙으로 컴파일해 baseline 밖 후보 확장 | `./sast scan --target userland-master --enhance` |
| 범용 Hybrid | Security Model Agent + 불확실 후보의 Explorer·Validator·Judge | 현재 저장소의 baseline+delta 후보로 배치를 다시 선정하고 조건부 Multi 실행 | `./sast hybrid --target <repository>` |
| 비교 Full Multi | Repository Specification, Candidate Explorer, Path Validator, 조건부 Judge/Reporter | 기존 6개 후보 전체의 역할별 교차 검증 | `./sast compare` 내부 Full profile |
| 비교 Hybrid | Security Model Agent + 불확실 후보의 Explorer·Validator·Judge | 동일 입력 통제를 위해 고정 후보 중 필요한 후보만 Multi로 승격 | `./sast compare` 내부 Hybrid profile |

`--enhance`만 실행한 결과는 Multi-Agent 결과로 분류하지 않는다. 범용 `hybrid`는 특정 Userland batch ID나 기존 `final-findings.json`을 읽지 않고 실행 때마다 후보와 의미 배치를 새로 구성한다. `compare`는 비용·판정 비교를 위해 기존 세 배치와 후보 6개를 고정하는 별도 실험 하네스다.

| 최종 해석 | 결과 |
|---|---|
| 기존 세 의미 배치 | report 3건, drop 3건 |
| 증강 정적 분석 | baseline 밖 wrapper call-site 후보 4건 추가 |
| 제한 Validation | reportable 0건, suppressed 4건, deferred 0건 |
| 결론 | 후보 커버리지는 넓어졌지만 추가로 검증된 취약점은 없음 |

두 결과는 평가 범위가 다르므로 후보 수를 합쳐 취약점 수로 해석하지 않는다. 또한 ground truth가 없으므로 이번 결과만으로 false negative·false positive나 precision·recall이 개선됐다고 주장하지 않는다.

## 핵심 차별점

| 기존 방식 | 이 프로젝트의 처리 방식 |
|---|---|
| 파일 수나 디렉터리 크기로 코드를 분할 | `(Entry Point, 보안 속성)`별 EP→Critical Operation 부분 호출 그래프로 분할 |
| 정적 도구 경고를 그대로 나열 | 공통 finding 스키마로 정규화하고 같은 원인의 반복 위치를 한 family로 묶음 |
| AI가 경고 문장만 후처리 | AI가 프로젝트 보안 모델을 제안하고 정적 엔진이 후보를 생성하도록 설계 |
| AI가 임의의 finding을 직접 추가 | symbol·인자·전달 관계를 검증한 모델만 규칙으로 컴파일 |
| 모든 정적 후보에 AI 비용 사용 | 결정적 근거로 닫힌 후보는 종료하고, 불확실한 기존·증강 후보만 역할별 Agent로 승격 |

최종 목표와 구성요소별 책임은 [최종 구조](docs/architecture.md)에 정리했다.

## 현재 범용 Hybrid 실행 구조

```mermaid
flowchart LR
    R["C/C++ 저장소"] --> T["Baseline 정적 분석"]
    R --> M["Repository Map"]
    M --> S["Security Model Agent ×1"]
    S --> C["결정적 규칙 Compiler"]
    C --> E["증강 정적 분석"]
    T --> B["baseline + delta 후보 정규화·중복 제거"]
    E --> B
    B --> P["의미 배치 동적 선정"]
    P --> V["결정적 검증·라우팅"]
    V -->|"반증 충분"| D["drop"]
    V -->|"고위험·불확실"| X["Explorer Agent"]
    X --> Y["Path Validator Agent"]
    Y --> J["조건부 Judge/Reporter"]
```

기본 `scan`은 baseline 배치 생성에서 끝난다. `--enhance`는 Security Model IR부터 증강 재스캔과 delta-only Validation까지만 실행하는 단일 AI Agent 경로다. `hybrid`는 baseline과 delta를 합쳐 최종 의미 배치를 다시 선정하고, 결정적으로 닫히지 않는 후보만 역할별 Agent에 전달한다. AI가 직접 후보를 삽입하지 않고 검증된 정적 규칙이 후보를 만들며, 해석되지 않는 경로는 안전으로 단정하지 않고 `deferred`로 남긴다.

## 빠른 실행

### 1. 저장소와 분석 대상 준비

```bash
git clone https://github.com/mg-princess/multi-agent-sast.git
cd multi-agent-sast
git clone https://github.com/raspberrypi/userland.git userland-master
git -C userland-master checkout a54a0dbb2b8dcf9bafdddfc9a9374fb51d97e976
```

macOS Homebrew 환경에서는 다음 도구를 설치한다.

```bash
brew install ripgrep cppcheck semgrep llvm
```

현재 기본 실행에는 Codex 로그인과 AI token이 필요하지 않다.

### 2. 메뉴 실행

```bash
./sast
```

메뉴는 다섯 항목으로 구성된다.

1. 실행 전 점검
2. 기본 정적 분석과 의미 배치 생성
3. 동적 Security-Model-first Hybrid 실행
4. 고정 세 배치 Full Multi와 Hybrid 비교
5. 종료

두 번째 메뉴는 정적 도구 실행과 의미 배치 최대 3개 선정을 수행한다. AI 검증은 실행하지 않으며 결과는 `analysis-results/<폴더명>-<실행시간>/`에 저장된다.

메뉴 없이 실행할 수도 있다.

```bash
./sast test
./sast scan --target /path/to/c-or-cpp-repository
./sast scan --target /path/to/c-or-cpp-repository --enhance
./sast hybrid --target /path/to/c-or-cpp-repository --max-batches 3
./sast compare --target userland-master
```

live Security Model 호출 없이 저장된 모델을 재생하려면 `--enhance --security-model <model.json>` 또는 `hybrid --security-model <model.json>`을 사용한다. `hybrid --plan-only`는 동적 배치 선정과 Router 결과까지만 만들고 Multi-Agent 호출은 생략한다.

`compare`는 여러 Codex 세션과 많은 token을 사용하는 의도적인 실험 명령이다. 새 결과 폴더를 지정하려면 `--output-dir <directory>`, 중단된 동일 폴더를 이어가려면 `--resume`을 함께 사용한다.

상세 재현 명령과 결과 파일 설명은 [Userland 실행 가이드](docs/userland-sast-runbook.md)에서 확인할 수 있다.

## 범용 Hybrid 연결 검증

저장된 Security Model을 사용한 `hybrid --plan-only`로 실제 Userland에서 동적 후보·배치·라우팅 연결을 확인했다. 이 검증은 AI 응답 재사용이 아니라 Security Model IR 재생이며 신규 Agent 호출은 0회다.

| 항목 | 동적 계획 결과 |
|---|---:|
| baseline 고유 후보 | 70 |
| Security Model delta 후보 | 4 |
| 최종 선정 배치 | 3 |
| 선정 배치 내부 candidate family | 12 |
| 결정적 종료 | 5 |
| Multi-Agent 승격 예정 | 7 |

선정 배치는 `shell-command-injection`, `null-dereference`, `unbounded-copy`였고, 기존 비교 실험의 세 batch ID와 동일하지 않았다. 따라서 범용 경로가 `DEFAULT_BATCH_IDS`나 기존 후보 6개를 사용하지 않고 현재 실행 결과로 범위를 다시 만든다는 점을 확인했다. 이 실행은 `plan-only`이므로 7개 승격 후보의 최종 판정이나 새로운 비용 측정 결과는 아니다. 상세 근거는 [범용 Hybrid 구현·검증 보고서](docs/dynamic-hybrid-implementation.md)에 정리했다.

## Userland 분석 결과

저장소 지도는 654개 파일과 4,403개 함수를 포함한다. 도구 후보, 진입점 신뢰도, 보안 영향, 경로 해석률과 배치 크기를 기준으로 다음 세 배치를 골랐다.

| 배치 | Entry Point | 보안 속성 | 함수 수 | 분석한 원인 후보 |
|---|---|---|---:|---:|
| `batch-ddd3637cda8ec0c7` | `dtoverlay_main.c:main` | unbounded-copy | 11 | 3 |
| `batch-820562ea1ac71695` | `vchiq_test.c:main` | null-dereference | 5 | 2 families |
| `batch-27ab9421ac1029c8` | `hello_fft.c:main` | uncontrolled-format-string | 4 | 1 |

첫 분석에서는 confirmed 2건, needs-review 3건, rejected 1건이 나왔다. 이후 unbounded-copy 3건을 Clang AST 타입 정보와 caller 역추적으로 다시 확인했다. 최종 통합 결과는 confirmed 2건, needs-review 2건, rejected 2건이며 report 3건, drop 3건이다. 한 건은 길이 검사로 기각했고, 한 건은 목적지 크기가 충분해 보고 대상에서 제외했다. 남은 `dtoverlay.c:1859` 후보는 `char target_value[256]`과 길이 제한 없는 `strcpy` 경로가 있어 `needs-review/report`로 유지했다. 256바이트를 넘는 값이 해당 경로를 실제로 통과할 수 있는지, 신뢰 경계 밖 입력인지가 추가 검증 항목이다. 단계별 변경 이력은 [탐지 리포트](DETECTION_REPORT.md)에 모았다.

## 토큰 절감 실험

### 세 배치 Full Multi vs Hybrid fresh 비교

같은 Userland 소스, 세 배치, 후보 6개, 모델 alias를 사용했다. 각 profile에서 cache를 비우고 한 차례씩 fresh 실행한 결과를 비교했다.

| 측정값 | Full Multi | Hybrid | 감소율 |
|---|---:|---:|---:|
| Agent 호출 | 14 | 10 | 28.57% |
| session token | 281,838 | 205,686 | 27.02% |
| 실행 시간 | 206.06초 | 152.53초 | 25.98% |
| Multi 처리 후보 | 6 | 4 | 33.33% |

`report/drop/defer` 최종 처분은 6/6이 같았다. 그러나 `confirmed/needs-review/rejected` 세부 상태까지 일치한 후보는 4/6이므로 “판정 전체가 완전히 동일하다”고 표현하지 않는다. Hybrid는 후보 2개를 결정적으로 종료하고 4개를 Multi로 승격했다. 저장된 최종 통합 판정과의 처분 일치는 4/6이었다. 이 차이는 live 모델의 변동성을 보여준다. 한 차례의 case study만으로 정확도나 일반적 우월성을 입증할 수는 없다. 상세 수치와 후보별 표는 [fresh 비교 보고서](docs/full-multi-hybrid-comparison.md)에 기록했다.

### 이전 비용 절감 실험

null-dereference 배치에서 fresh cache를 각각 사용해 site 단위 기준선과 최적화 방식을 실제 Codex 세션으로 비교했다.

| 측정값 | 기준선 | 최적화 | 감소율 |
|---|---:|---:|---:|
| 처리 후보 | 9 | 2 | 77.78% |
| 역할 호출 | 20 | 6 | 70.00% |
| 모델 세션 token | 417,739 | 118,367 | 71.66% |
| 실행 시간 | 315.28초 | 106.95초 | 66.08% |

두 root cause는 양쪽 실행에 모두 남았다. 최적화 실행은 판정을 더 보수적으로 내렸으므로 이 수치는 비용과 root-cause 보존에 대한 비교다. 전체 저장소의 precision·recall이나 두 방식의 판정 품질 동등성을 뜻하지 않는다. 같은 입력을 다시 실행한 warm 결과에서는 신규 모델 호출이 0회였다.

개선한 AI 후보 발굴은 `unbounded-copy` 배치에서 별도의 1-call cold canary로 확인했다. Specification 1회에 exact session token 20,038을 사용했지만 신규 finding ID는 0건이었다. 동일 sink 반복 검색은 비용 대비 가치가 낮다는 근거가 됐다.

다른 `shell-command-injection` 배치에서는 18,727 token으로 `run_cmd → system` wrapper call site 후보 3건을 추가했지만, 이 후보가 취약점인지는 검증하지 않았다. 이 한계를 반영해 AI가 후보를 직접 삽입하는 대신 보안 모델을 규칙으로 컴파일하고 정적 엔진을 재실행하도록 구조를 정리했다.

이 모델을 새 증강 파이프라인으로 재생하자 `run_cmd → system` wrapper, `argv` source와 `sprintf_dup` propagator가 검증됐고 call-shape·taint 규칙 두 개가 생성됐다. Property-specific shell sanitizer는 근거가 없어 0개로 유지했다. Call-shape 규칙은 기존 canary가 놓친 다중 행 호출 `dtoverlay_main.c:482`까지 찾아 후보 4건을 만들었지만 taint 규칙 match는 0건이었다.

각 후보를 추적한 결과 format과 variadic 값은 literal 또는 정적 초기화 값으로 확인됐다. 최종 판정은 reportable 0, suppressed 4, deferred 0이다. 후보 coverage는 넓어졌지만 검증된 취약점은 늘지 않았다. 저장 응답 재생 단계의 신규 AI 호출과 token은 0이었다. 이후 fresh 비교에서 Security Model Agent 1회는 28,423 session token을 사용했다.

## 주요 산출물

| 항목 | 위치 |
|---|---|
| 제출 보고서 | [REPORT.md](REPORT.md) |
| 탐지 리포트 | [DETECTION_REPORT.md](DETECTION_REPORT.md) |
| 토큰 절약 Skill | [`skills/token-efficient-sast/`](skills/token-efficient-sast/) |
| 오케스트레이터와 역할 구현 | [`mvp/token_sast/`](mvp/token_sast/) |
| 공통 finding 스키마 | [`mvp/schemas/finding.schema.json`](mvp/schemas/finding.schema.json) |
| 세 배치 결과 요약 | [`experiments/userland/results/three-batch-summary.json`](experiments/userland/results/three-batch-summary.json) |
| 후속 검증까지 합친 최종 finding | [`experiments/userland/results/final-findings.json`](experiments/userland/results/final-findings.json) |
| 검증된 Security Model | [`experiments/userland/results/enhanced-static-replay-v1/validated-security-model.json`](experiments/userland/results/enhanced-static-replay-v1/validated-security-model.json) |
| 생성된 Semgrep 규칙 | [`experiments/userland/results/enhanced-static-replay-v1/generated-rules.yml`](experiments/userland/results/enhanced-static-replay-v1/generated-rules.yml) |
| 후보별 Validation receipt | [`experiments/userland/results/enhanced-static-replay-v1/validation-results.json`](experiments/userland/results/enhanced-static-replay-v1/validation-results.json) |
| IR v2 Security Model prompt | [`mvp/token_sast/prompts/security_model_generation.md`](mvp/token_sast/prompts/security_model_generation.md) |
| IR v2 출력 스키마 | [`mvp/token_sast/agent_schemas/security_model_generation.json`](mvp/token_sast/agent_schemas/security_model_generation.json) |
| 최종 MVP 구조 | [`docs/architecture.md`](docs/architecture.md) |
| 실행 가이드 | [`docs/userland-sast-runbook.md`](docs/userland-sast-runbook.md) |
| Full Multi vs Hybrid fresh 비교 | [`docs/full-multi-hybrid-comparison.md`](docs/full-multi-hybrid-comparison.md) |
| 범용 Hybrid 구현·검증 | [`docs/dynamic-hybrid-implementation.md`](docs/dynamic-hybrid-implementation.md) |
| 범용 Hybrid 동적 계획 요약 | [`experiments/userland/results/dynamic-hybrid-plan-summary.json`](experiments/userland/results/dynamic-hybrid-plan-summary.json) |
| Full Multi vs Hybrid 축약 결과 JSON | [`experiments/userland/results/full-multi-hybrid-comparison.json`](experiments/userland/results/full-multi-hybrid-comparison.json) |
| Fresh 비교 재현 manifest | [`experiments/userland/results/full-multi-hybrid-manifest.json`](experiments/userland/results/full-multi-hybrid-manifest.json) |

## 검증 범위

오프라인 회귀 테스트 144개는 Security Model IR v2 검증, 로컬 parameter·variadic·return 전달 추론, taint 규칙 컴파일, 동적 Hybrid 오케스트레이션, delta 억제 결과의 Router 재사용, 재개 설정 일치, 비교 지표 분리, origin 분리와 CLI opt-in 동작을 포함한다. 기존 wrapper·variant 경계도 함께 검사한다. Userland 분석은 과제 조건에 맞춰 세 의미 배치와 일부 translation unit으로 범위를 제한한 MVP 결과다.

저장 모델 기반 증강 재스캔과 Validation은 새 모델 호출 없이 후보 4건을 모두 suppressed로 판정했다. 저장 모델 재생 비용이 0이라는 뜻이며 live IR v2 prompt 비용까지 0이라는 의미는 아니다. 저장소 전체 precision·recall, false negative·false positive 변화와 반복 실행 분산은 입증하지 않았다. Semgrep CE의 per-file taint 한계와 parse error 1건도 결과에 기록했다.
