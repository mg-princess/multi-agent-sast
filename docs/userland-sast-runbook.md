# Userland SAST 실행 가이드

## 현재 기본 실행

```bash
./sast scan --target userland-master
```

현재 기본 실행은 다음 단계만 수행한다.

1. Cppcheck와 Semgrep baseline 실행
2. 후보 정규화와 중복 제거
3. Repository Map과 EP→CO 의미 배치 생성
4. 최대 3개 배치 선정
5. `summary.json`과 `summary.md` 저장

AI 세션은 호출하지 않으며 Codex 로그인이 필요하지 않다. 출력은 `analysis-results/<대상>-<시각>/`에 생성된다.

## AI 증강 정적 분석

```bash
./sast scan --target userland-master --enhance
```

Baseline 이후 Security Model Agent를 최대 한 번 호출한다. AI는 프로젝트 wrapper·source·propagator·sanitizer IR을 제안하며 finding을 직접 만들지 않는다. 도구가 symbol, 하위 표준 sink와 parameter 전달을 재검증하고 통과한 모델만 Semgrep call-shape·taint 규칙으로 컴파일한다. 증강 Semgrep 결과에서 신규 고유 후보를 계산하고, 그 후보만 추가 AI 호출 없이 제한적으로 Validation한 뒤 배치 선정도 다시 수행한다.

저장된 모델로 AI 호출 없이 같은 정적 재스캔을 재현할 수 있다.

```bash
./sast scan --target userland-master --enhance \
  --security-model experiments/userland/security-model-replay.json
```

현재 IR v2는 `main`의 `argv/envp` source와 로컬 반환 propagator를 지원한다. Property-specific sanitizer는 결정적 계약이 있을 때만 허용하며 Userland 재생에서는 검증된 sanitizer가 0개다. 신규 4건의 Validation 결과는 reportable 0, suppressed 4, deferred 0이다. 해당 네 command-injection instance의 tracked argument에 외부 source가 닿지 않았다는 정적 판정이며, 다른 취약점 유형이나 PATH hardening 문제까지 안전하다고 판정한 것은 아니다.

실제 AI 요청문은 [`security_model_generation.md`](../mvp/token_sast/prompts/security_model_generation.md), strict 출력 계약은 [`security_model_generation.json`](../mvp/token_sast/agent_schemas/security_model_generation.json)에 고정돼 있다. Validation은 별도 AI prompt를 호출하지 않고 결정적 코드로 수행한다. `path_validator.md`는 현재 Full Multi와 Hybrid의 승격 후보에서 사용하지만 단일 `--enhance` 경로의 비용에는 포함되지 않는다.

## 범용 Security-Model-first Hybrid

```bash
./sast hybrid --target userland-master --max-batches 3
```

이 명령은 현재 저장소에서 다음 단계를 끝까지 연결한다.

1. Baseline Cppcheck·Semgrep과 Repository Map 생성
2. Security Model Agent와 결정적 모델 검증·규칙 컴파일
3. Enhanced Semgrep과 delta Validation
4. baseline+delta 후보 정규화·중복 제거
5. 결합 후보를 기준으로 의미 배치 최대 N개 재선정
6. 선정 배치 내부 candidate family 구성
7. 완전한 근거가 있는 후보 결정적 종료
8. 나머지 후보만 Explorer → Path Validator → 조건부 Judge/Reporter
9. 결정적 결과와 Multi 결과를 `final-findings.json`으로 병합

`--max-batches 3`은 과제용 기본 상한이다. 특정 batch ID를 고정하지 않으며 다른 양의 정수로 변경할 수 있다. 출력 폴더를 지정하거나 중단 실행을 이어갈 수 있다.

```bash
./sast hybrid --target /path/to/repository \
  --max-batches 5 \
  --output-dir analysis-results/my-hybrid-run

./sast hybrid --target /path/to/repository \
  --output-dir analysis-results/my-hybrid-run --resume
```

재개할 때는 대상 저장소, 배치 상한, Agent 예산, 모델과 Security Model 입력이 최초 실행과 같아야 한다. 실행기는 이를 `run-config.json`에 기록하고 설정이 달라지면 이전 단계와 새 조건이 섞이지 않도록 재개를 거부한다. 계획 실행은 같은 설정을 유지한 채 `--resume`에서 `--plan-only`를 빼면 실제 Multi-Agent 단계로 이어갈 수 있다.

저장 모델로 동적 배치와 Router까지만 검증하려면 다음처럼 실행한다. 이 모드는 Multi-Agent 세션을 보내지 않으며 `final-findings.json` 대신 계획·라우팅 근거를 남긴다.

```bash
./sast hybrid --target userland-master \
  --security-model experiments/userland/security-model-replay.json \
  --plan-only --max-batches 3
```

주요 결과는 `run-config.json`, `summary.json`, `summary.md`, `manifest.json`, `routing.json`, `repository-specification.json`이다. 완료 실행은 `multi/result.json`과 `final-findings.json`도 생성한다. raw 결과와 Agent cache는 `analysis-results/`에만 보관하며 Git에는 포함하지 않는다.

## Full Multi와 조건부 Hybrid 비교

```bash
./sast compare --target userland-master \
  --output-dir analysis-results/full-multi-hybrid-fresh
```

이 명령은 기존 선정 3개 배치와 고정 후보 6개 전용 비교 실험이다. 임의 저장소 전체를 평가하는 일반 scan 명령이 아니다.

- Full Multi: Repository Specification → 후보별 Explorer → 후보별 Path Validator → 조건부 Judge/Reporter
- Hybrid: Security Model → 결정적 검증·라우팅 → 불확실 후보만 Explorer·Path Validator·Judge/Reporter

두 profile은 새 Agent cache를 각각 사용한다. 실행 중 중단됐다면 같은 `--output-dir`에 `--resume`을 추가해 완료된 단계를 재사용한다. 이미 완료된 원본에서 보고서만 다시 만들 때는 다음 명령을 사용한다.

```bash
python3 mvp/run_userland_full_multi_hybrid.py \
  --analysis-root userland-master \
  --output-dir analysis-results/full-multi-hybrid-fresh \
  --summarize-existing --resume
```

결과 폴더에는 `comparison.json`, `comparison.md`, `simple-summary.md`, `manifest.json`과 profile별 원본 result·agent cache·라우팅 근거가 저장된다. fresh 1회 측정 결과와 해석 범위는 [비교 보고서](full-multi-hybrid-comparison.md)에 정리했다. 제출용 축약 근거는 [비교 JSON](../experiments/userland/results/full-multi-hybrid-comparison.json)과 [manifest](../experiments/userland/results/full-multi-hybrid-manifest.json)로 제공한다.

## 실행 전 점검

```bash
./sast test
```

필수 도구와 오프라인 회귀 테스트를 확인한다. 기본 분석에 필요한 도구는 Python 3.10 이상, ripgrep, Cppcheck, Semgrep CE다. Codex CLI와 로그인은 live `--enhance`, 범용 `hybrid`의 역할 호출, `compare`에 필요하다. 저장 모델을 사용하는 `--enhance`와 `hybrid --plan-only`는 AI를 호출하지 않는다. Clang은 보관된 심층 검증 경로의 선택 항목이다.

## 고정 Userland 기준선 재생성

```bash
python3 mvp/prepare_userland_batches.py --reuse-tool-results
```

기존 `raw-results.json`과 `semgrep-results.json`을 사용해 배치 선정만 다시 계산한다. 정적 도구까지 다시 실행하려면 `--reuse-tool-results`를 제거한다.

증강 정적 경로만 직접 재생하려면 다음 명령을 사용한다.

```bash
python3 mvp/run_enhanced_static.py \
  --analysis-root userland-master \
  --baseline-raw experiments/userland/results/raw-results.json \
  --baseline-semgrep experiments/userland/results/semgrep-results.json \
  --output-dir experiments/userland/results/enhanced-static-replay-v1 \
  --security-model experiments/userland/security-model-replay.json
```

## 실행 범위

기본 `scan`은 고비용 Agent 경로를 실행하지 않는다. `--enhance`는 Security Model과 증강 정적 분석까지만 수행한다. 범용 `hybrid`는 동적 배치와 조건부 Multi-Agent를 실제 사용자 경로로 연결한다. `compare`의 Full Multi와 Hybrid는 고정 세 배치·후보 6개를 사용하는 비교 전용 profile이며 범용 실행 결과와 비용을 섞지 않는다.
