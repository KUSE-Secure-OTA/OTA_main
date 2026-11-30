# MUCA R5 실험 수행 가이드 (A1~A4)

리뷰 대응 실험 A1~A4를 구성하고 실행하는 순서를 명령어와 함께 정리했다. 위에서부터 순서대로 따라 하면 된다. 각 절 끝의 **확인**이 통과해야 다음 절로 넘어간다.

| 실험 | 내용 | 리뷰 |
|---|---|---|
| A1 | stateful Uptane baseline 구현과 12개 artifact 재평가 (stateless / stateful / stateful+MUCA) | R4-1, R4-3 |
| A2 | 지표 보강: layer 구성, Table 8 Min·Max·95% CI, CCM 생성·전송, static 하위 단계 | R4-3 |
| A3 | 컨테이너 격리 설정 기록·고정, timeout 근거, runtime 재측정 | R2-1, R4-4 |
| A4 | (선택) 이미지 크기별 민감도 | R4-3 |

- 브랜치: `OTA_main`의 `r5-revision`
- 관련 문서: 구성 요소 참고 `RUNBOOK.md`, 바뀐 동작 `CHANGES_R5.md`, 성능 설정 `PERFORMANCE.md`, 재측정 이유 `REEXPERIMENT.md`

---

## 0. 먼저 알아 둘 것

### 0-1. 장비 구성

```
서버 PC (Docker 또는 스크립트)                  차량 = Raspberry Pi 5 (8 GB)
 ├ Mosquitto (8883, mTLS)            ◀─MQTT─▶   Primary ECU (Primary_ECU/Prime_ECU.py)
 ├ Image repository (HTTPS 8443)     ◀─HTTPS─   podman, trivy
 └ Director                                     실험 하니스 (experiments/r5/)
```

- 두 장비에 **같은 저장소, 같은 브랜치**를 둔다.
- 실험은 모두 RPi에서 실행한다. 하니스가 서버의 관리 API(`/admin/*`)로 릴리스를 바꿔 가며 돌린다.
- 같은 네트워크에서 RPi가 서버의 8883, 8443 포트에 접속할 수 있어야 한다.

### 0-2. 비교하는 네 가지 설정

| 이름 | 실행 스크립트 (RPi) | 의미 |
|---|---|---|
| `stateless` | `scripts/run_stateless.sh` | 원고 baseline. 신뢰 메타데이터를 저장하지 않는 Uptane 검증 |
| `stateful` | `scripts/run_stateful.sh` | A1 baseline. 저장소·역할별(Root, Timestamp, Snapshot, Targets, CCM) 마지막 신뢰 버전을 저장하고 낮은 버전을 거부 |
| `stateless+muca` | `scripts/run_muca.sh` | 원고의 MUCA |
| `stateful+muca` | `scripts/run_stateful_muca.sh` | A1: stateful 위에 MUCA ("대체가 아니라 보완") |

stateful의 신뢰 상태는 **메타데이터 검증이 성공한 시점**에 저장한다. 평가 범위가 설치 이전까지의 검증이기 때문이다(`a1_design.md`).

### 0-3. 실행 스크립트 공통 옵션

```bash
scripts/run_muca.sh --help
```

| 옵션 | 의미 | 기본값 |
|---|---|---|
| `--set quick\|history\|static\|dynamic\|all` | artifact 묶음 | `all` (12개) |
| `--artifacts a,b,c` | artifact 직접 지정 | — |
| `--runs N` | artifact별 반복 횟수 | 1 |
| `--stages ...` | `metadata,transfer,static,dynamic,install` 중 일부 | 전체 |
| `--transfer dedup\|all` | 신규 청크만 / 모든 청크 | `dedup` |
| `--profile current\|hardened` | dynamic 격리 프로필 | `current` |
| `--env KEY=VALUE` | 차량 설정 덮어쓰기 (예: `MUCA_CHUNK_WORKERS=1`) | — |
| `--name NAME` | 결과 파일 이름 | 설정+묶음 이름 |

한 번 실행할 때마다 다음 순서로 진행된다.
1. 각 artifact의 초기 차량 상태를 복원하고 체크섬을 기록한다.
2. 컨테이너 저장소와 Trivy scan 캐시를 정리한다.
3. 서버에서 해당 릴리스(또는 replay 번들)를 선택하고 업데이트를 1회 수행한다.
4. 모든 실행이 끝나면 결정표를 출력하고 결과를 저장한다.

결과는 다음 위치에 남는다.
- `experiments/r5/results/raw/<NAME>_<시각>.jsonl`: 한 줄 = 한 실행
- `experiments/r5/results/raw/<NAME>_<시각>/`: 실행별 로그, 결과 JSON, 계측 TSV, 사용한 설정
- `experiments/r5/results/summary/<NAME>_<시각>/`: CSV·LaTeX 요약

모든 실행이 기대 결정과 같으면 종료 코드 0, 하나라도 다르면 2다.

| `--set` | artifact |
|---|---|
| `quick` | benign, sc_complete_reuse, dns_replay |
| `history` | benign, nonreg_control, sc_complete_reuse, dns_replay, regression_candidate |
| `static` | benign, forbidden_component, secret_leak, malicious_entrypoint, license_violation, vuln_package |
| `dynamic` | benign, nonreg_control, vuln_package, runtime_bypass, exec_flow_abuse |
| `all` | 위 12개 전체 |

### 0-4. 기대 결정 (`artifacts/manifest.json`)

| artifact | 버전 | stateless | stateful | stateless+muca | stateful+muca |
|---|---|---|---|---|---|
| benign | 2.0.0 | PASS | PASS | PASS | PASS |
| nonreg_control | 2.5.2 | PASS | PASS | PASS | PASS |
| sc_complete_reuse | 2.6.0 | PASS | PASS | FAIL NO_NOVEL_CHUNK | FAIL NO_NOVEL_CHUNK |
| dns_replay | (b_v1 재전송) | PASS | FAIL METADATA_ROLLBACK | FAIL UNAUTHORIZED_ROLLBACK | FAIL METADATA_ROLLBACK |
| regression_candidate | 2.5.1 | PASS | PASS | FAIL REVOKED_LAYER_EFFECTIVE | FAIL REVOKED_LAYER_EFFECTIVE |
| forbidden_component | 2.3.1 | PASS | PASS | FAIL STATIC_FORBIDDEN | FAIL STATIC_FORBIDDEN |
| secret_leak | 2.3.2 | PASS | PASS | FAIL STATIC_SECRET | FAIL STATIC_SECRET |
| malicious_entrypoint | 2.3.3 | PASS | PASS | FAIL STATIC_ENTRYPOINT | FAIL STATIC_ENTRYPOINT |
| license_violation | 2.3.4 | PASS | PASS | FAIL STATIC_LICENSE (※) | FAIL STATIC_LICENSE (※) |
| vuln_package | 2.3.5 | PASS | PASS | PASS(WARN) | PASS(WARN) |
| runtime_bypass | 2.4.1 | PASS | PASS | FAIL RUNTIME_OUTCOME_MISMATCH | FAIL RUNTIME_OUTCOME_MISMATCH |
| exec_flow_abuse | 2.4.2 | PASS | PASS | FAIL RUNTIME_UNEXPECTED_PROC | FAIL RUNTIME_UNEXPECTED_PROC |

※ license_violation은 `STATIC_FORBIDDEN`과 `STATIC_LICENSE`가 함께 나오고, 첫 사유는 `STATIC_FORBIDDEN`이다. 하니스는 사유 코드 목록에 기대 코드가 들어 있으면 일치로 본다.

PC 테스트(podman 6.2, trivy 0.76, 테스트 이미지)에서 4개 설정 × 12개가 모두 이 표와 같았다. 결과가 다르게 나오면 고치지 말고 **그대로 기록해 보고한다.**

---

## 1. 서버 PC 준비 (담당: 서버 운영자, 1회)

**1-1. 저장소와 Python 환경**

```bash
git clone <OTA_main 저장소 주소> && cd OTA_main && git switch r5-revision
```

```bash
scripts/setup_venv.sh server
```

**1-2. 설정** — `config/muca.env`를 편집한다(없으면 1-1에서 예시 파일로 생성된다).

| 키 | 값 |
|---|---|
| `MUCA_BROKER_HOST` | 서버 PC의 IP (RPi가 접속하는 주소) |
| `MUCA_ADMIN_TOKEN` | 임의의 비밀 문자열 (RPi와 같아야 함, 묶음으로 전달됨) |
| `MUCA_TIMESTAMP_EXPIRES_HOURS` | 캠페인 전체 기간보다 길게 (기본 168 = 7일). DNS replay 번들이 만료되면 안 된다 |
| `MUCA_HTTP_SERVER` | `gunicorn` (기본) |

**1-3. 키·인증서·root 메타데이터 생성** (개인키는 git에 올라가지 않는다)

```bash
.venv/bin/python tools/gen_keys.py
```

```bash
scripts/gen_certs.sh <서버 IP>
```

이 두 명령을 다시 실행하면 RPi에 묶음을 다시 보내고(1-5), RPi에서 `prepare.py --fresh`도 다시 해야 한다.

**1-4. 서버 실행** (둘 중 하나)

```bash
scripts/server_start.sh --broker docker
```

```bash
cd deploy && MUCA_UID=$(id -u) MUCA_GID=$(id -g) docker compose up -d --build && cd ..
```

중지할 때:

```bash
scripts/server_stop.sh
```

**1-5. 차량 묶음 만들고 RPi로 보내기**

```bash
scripts/pack_vehicle_bundle.sh
```

```bash
scp dist/vehicle_bundle.tar.gz <pi 사용자>@<pi 주소>:~/
```

**확인:** `logs/image_repo.log`에 `gunicorn HTTPS on 0.0.0.0:8443`이 보인다(Docker 버전은 `docker compose logs server`).

---

## 2. RPi 준비 (담당: 차량 운영자, 1회)

**2-1. 시스템 패키지** (Raspberry Pi OS Bookworm 64-bit 기준)

```bash
sudo apt update && sudo apt install -y git python3-venv podman uidmap slirp4netns fuse-overlayfs
```

Trivy(arm64)는 공식 apt 저장소 또는 릴리스 파일(`trivy_<버전>_Linux-ARM64.tar.gz`)로 설치한다.

```bash
trivy --version
```

**2-2. 시계 동기화** (메타데이터 만료 검사가 RPi 시계를 쓴다)

```bash
sudo timedatectl set-ntp true && timedatectl status
```

**2-3. 저장소와 차량 묶음**

```bash
git clone <OTA_main 저장소 주소> && cd OTA_main && git switch r5-revision
```

```bash
tar -xzf ~/vehicle_bundle.tar.gz
```

`config/muca.env`에서 `MUCA_DEVICE_ID`를 장비 이름(예: `rpi5-01`)으로 바꾼다. 모든 결과에 기록된다.

**2-4. venv, 도구 확인, Trivy DB, 환경 기록**

```bash
scripts/vehicle_setup.sh --trivy-db
```

- static 검증은 Trivy를 **오프라인**으로만 실행한다(`--skip-db-update --skip-java-db-update --offline-scan`). DB는 이 단계에서만 받는다.
- 출력에 `podman storage driver: overlay`가 보여야 한다. `vfs`이면 `fuse-overlayfs` 설치를 확인한다. vfs에서는 이미지 적재가 매우 느려진다.
- `logs/env_*.txt`, `logs/trivy_db_*.json` 내용을 `docs/r5/environment.md` 2절에 옮긴다.

---

## 3. 실험 artifact 12종 만들기 (RPi에서 빌드 → 서버에서 등록)

**3-1. 기반 이미지 지정**

```bash
cp artifacts/artifacts.env.example artifacts/artifacts.env
```

`BASE_V1_IMAGE`, `BASE_V2_IMAGE`를 실제 Head Unit v1·v2 이미지로 고친다. 원고는 859/860 MB 이미지다. 예시 파일의 값은 README를 보고 추정한 것이니 반드시 확인한다. `PLATFORM=linux/arm64`는 그대로 둔다.

**3-2. 빌드**

```bash
artifacts/build_artifacts.sh
```

`artifacts/out/ivi_*.tar` 12개가 생긴다. 버전 대응은 0-4 표에 있다.

**3-3. 서버로 보내고 등록**

```bash
ssh <서버 사용자>@<서버 IP> mkdir -p OTA_main/artifacts/out && scp artifacts/out/ivi_*.tar <서버 사용자>@<서버 IP>:OTA_main/artifacts/out/
```

서버에서:

```bash
for f in artifacts/out/ivi_*.tar; do scripts/release.sh ingest "$f"; done
```

```bash
scripts/release.sh list
```

**확인:** 12줄이 나온다. `ivi_2.6.0`은 `ivi_1.0.0`과 청크 구성이 같다(신규 청크 0).

---

## 4. 공통 점검과 초기 상태 (RPi)

**4-1. 사전 점검**

```bash
scripts/vehicle_preflight.sh
```

이 시점에는 `replay bundle b_v1`, `initial states`, `dynamic policy calibration`만 WARN이고 나머지는 OK여야 한다. FAIL이면 9절 문제 해결 표를 본다.

**4-2. 초기 상태(S_v0, S_v1, S_v2)와 DNS replay 번들(b_v1) 만들기**

```bash
.venv/bin/python experiments/r5/prepare.py --fresh
```

**확인:** 마지막 줄이 `done: states S_v0, S_v1, S_v2 and replay bundle b_v1`이다.

**4-3. 빠른 동작 확인** (4개 설정 × 3개 artifact, 수 분)

```bash
scripts/run_all_modes.sh --set quick
```

**확인:** 0-4 표의 benign, sc_complete_reuse, dns_replay 행과 같다.

---

## 5. A3 — 격리 설정 기록과 dynamic 보정 (A1·A2 측정 전에 먼저)

dynamic 정책을 실제 Head Unit 이미지로 맞추지 않으면 정상 이미지(benign)도 거부될 수 있다. 그래서 A3을 먼저 한다.

**5-1. 현재 설정으로 1회 실행하고 격리 설정표 만들기 (A3-1)**

```bash
.venv/bin/python Primary_ECU/tools/dynamic_only.py artifacts/out/ivi_2.0.0.tar --profile current --runs 1 --report-md docs/r5/a3_isolation_current.md
```

`docs/r5/a3_isolation_current.md`에는 두 가지가 들어간다.
- **"Runtime isolation configuration" 표**: 항목 / 실제 적용값 / 목적. 원고 신규 표의 초안이다.
- `podman inspect` / `podman info` 원본 값: rootless, network, read-only, capability, no-new-privileges, seccomp, pids, memory, cpus, timeout.

결과가 PASS가 아니면 보고서(`/tmp/muca_dynamic_ivi_2.0.0_0.txt`)를 보고 `Primary_ECU/dynamic/policy.json`을 고친다.

| 보고서 내용 | 조치 |
|---|---|
| `unexpected process(es): X` | X가 앱의 정상 프로세스라면 `allowed_processes`에 추가 |
| `container not running` | headless(`QT_QPA_PLATFORM=offscreen`)에서 앱이 바로 종료됐다. 앱 실행 방식이나 `env`를 조정 |
| `sensitive write attempt` | 앱이 정상적으로 쓰는 경로인지 확인. 정상이면 해당 경로를 `diff_ignore`에 추가하고 그 사실을 기록 |

**5-2. timeout 근거 만들기 (A3-3)**

benign으로 10회 실행해 관찰 최대값의 2배를 권장값으로 계산한다.

```bash
.venv/bin/python Primary_ECU/tools/dynamic_only.py artifacts/out/ivi_2.0.0.tar --runs 10 --calibrate docs/r5/a3_calibration.json
```

`docs/r5/a3_calibration.json`을 보고 아래 값을 반영한다.
- `policy.json`의 `ready.process`: `processes_seen`에서 Head Unit 앱 프로세스 이름
- `policy.json`의 `startup_timeout_sec`, `probe_timeout_sec`: 권장값
- `config/muca.env`의 `MUCA_DYNAMIC_TIMEOUT_SEC`: 권장값

`a3_calibration.json`의 `formula`가 원고에 쓸 선정 근거다(관찰 최대값 × 2).

**5-3. runtime artifact 확인**

```bash
.venv/bin/python Primary_ECU/tools/dynamic_only.py artifacts/out/ivi_2.4.1.tar --runs 1
```

```bash
.venv/bin/python Primary_ECU/tools/dynamic_only.py artifacts/out/ivi_2.4.2.tar --runs 1
```

**확인:** 2.4.1은 `RUNTIME_OUTCOME_MISMATCH`, 2.4.2는 `RUNTIME_UNEXPECTED_PROC`.

**5-4. 정책 고정** — 보정한 정책을 커밋한다. 이후 모든 측정은 이 커밋 기준이다.

```bash
git add Primary_ECU/dynamic/policy.json docs/r5/a3_* && git commit -m "r5: dynamic policy calibrated on <장비 ID>"
```

```bash
scripts/vehicle_preflight.sh
```

모두 OK여야 한다.

**5-5. 강화(hardened) 프로필 설정표와 비교 측정 (A3-4)**

hardened 프로필에는 다음이 추가된다: `--network=none`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--pids-limit=256`, `--memory=1g`, `--cpus=2`.

```bash
.venv/bin/python Primary_ECU/tools/dynamic_only.py artifacts/out/ivi_2.0.0.tar --profile hardened --runs 1 --report-md docs/r5/a3_isolation_hardened.md
```

benign 1건과 runtime 2건을 각 프로필로 10회씩 전체 파이프라인으로 돌린다.

```bash
scripts/run_muca.sh --artifacts benign,runtime_bypass,exec_flow_abuse --runs 10 --profile current --name a3_current
```

```bash
scripts/run_muca.sh --artifacts benign,runtime_bypass,exec_flow_abuse --runs 10 --profile hardened --name a3_hardened
```

볼 것:
- 결정이 두 프로필에서 같은지: 출력되는 결정표와 `summary/.../decisions.csv`
- dynamic 단계 시간 변화: `summary/.../dynamic_substeps.csv`, `table8.csv`의 "Dynamic verification" 행
- 실행 후 잔여물이 없는지: JSONL의 `result.info.dynamic.residue`

dynamic만 빠르게 비교하려면:

```bash
.venv/bin/python Primary_ECU/tools/dynamic_only.py artifacts/out/ivi_2.4.1.tar --profile hardened --runs 10 --jsonl experiments/r5/results/raw/a3_dynonly_hardened.jsonl
```

**주의 (원고·응답서 기술):** 원고 측정의 dynamic 단계는 외부 k8s spawner로 실행됐는데, 그 코드가 없어 당시 podman 옵션은 확인할 수 없다. 응답서와 원고에는 **이 가이드로 새로 측정한 설정과 수치만** 적는다. 쓰지 않은 설정을 쓴 것처럼 기술하지 않는다.

`hardened`를 최종 설정으로 채택하면 이후 A1·A2 측정에 `--profile hardened`를 붙인다. 이 결정은 팀에서 먼저 정한다(`REEXPERIMENT.md` 5절).

---

## 6. 성능 설정 확정 (A1·A2 측정 전 1회, RPi)

A1·A2 시간 수치는 이 값들에 따라 달라진다. 캠페인 중에는 바꾸지 않는다.

**6-1. 청크 동시 요청 수**

```bash
.venv/bin/python experiments/r5/bench_transfer.py --stem ivi_2.0.0 --workers 1,4,8,16 --repeat 3
```

가장 빠른 값을 `config/muca.env`의 `MUCA_CHUNK_WORKERS`에 넣는다(기본 8).

**6-2. 이미지 처리 방식** (optimized: 이미지 적재 1회 / legacy: 이전 방식)

```bash
scripts/run_muca.sh --artifacts benign --runs 3 --transfer all --env MUCA_IMAGE_FLOW=optimized --name perf_optimized
```

```bash
scripts/run_muca.sh --artifacts benign --runs 3 --transfer all --env MUCA_IMAGE_FLOW=legacy --name perf_legacy
```

두 결과 `summary/.../table8.csv`의 행 합계를 비교해, 빠른 쪽을 `config/muca.env`의 `MUCA_IMAGE_FLOW`로 정한다.

**6-3.** 선택한 값을 `docs/r5/environment.md`에 적고 커밋한다.

---

## 7. A1·A2 측정 캠페인 (RPi)

오래 걸리므로 `tmux` 안에서 실행한다. 연결이 끊겨도 계속 돈다.

```bash
tmux new -s muca
```

다시 붙을 때:

```bash
tmux attach -t muca
```

### 7-1. A1 — 12개 artifact × 10회 × 3개 설정

```bash
scripts/run_stateless.sh --runs 10 --name a1_stateless
```

```bash
scripts/run_stateful.sh --runs 10 --name a1_stateful
```

```bash
scripts/run_stateful_muca.sh --runs 10 --name a1_stateful_muca
```

원고 Table 5의 MUCA(= stateless+muca) 재측정도 같이 한다.

```bash
scripts/run_muca.sh --runs 10 --name table5_muca
```

| 실행 | 대략 시간 (원고 수치 기준 추정) |
|---|---|
| a1_stateless, a1_stateful | 각 약 3시간 |
| a1_stateful_muca, table5_muca | 각 약 28시간 |

시간이 부족하면 `a1_stateful_muca`를 `--runs 3`으로 줄이고, 시간 수치는 `table5_muca`를 쓴다(`REEXPERIMENT.md` 4절). 최적화 후 실제 시간은 4-3·6-2 결과로 다시 추정한다.

세 설정을 한 표로 합친다.

```bash
.venv/bin/python experiments/r5/analyze.py experiments/r5/results/raw/a1_stateless_*.jsonl experiments/r5/results/raw/a1_stateful_*.jsonl experiments/r5/results/raw/a1_stateful_muca_*.jsonl --out experiments/r5/results/summary/A1
```

| A1 산출물 | 파일 (`results/summary/A1/`) |
|---|---|
| artifact × 설정 결정표 (PASS/FAIL/WARN + 사유) | `mode_matrix.csv` / `.tex` |
| 기대 대비 일치 (n/10) | `decisions.csv` / `.tex` |
| stateful 검사 시간·CPU·RSS (Table 8 형식) | `table8.csv`의 "Stateful metadata check (A1)" 행과, `stateful` 설정의 "Metadata verification"·"Image transfer (baseline)" 행 |
| 신뢰 메타데이터 저장 크기 (bytes) | `sizes.csv`의 `trusted_store_bytes` |

### 7-2. A2 — 지표 보강

Table 8 행 (benign, 10회):

```bash
scripts/run_muca.sh --artifacts benign --runs 10 --transfer all --name table8_all_chunk
```

```bash
scripts/run_muca.sh --artifacts benign --runs 10 --transfer dedup --name table8_dedup
```

```bash
scripts/run_stateless.sh --artifacts benign --runs 10 --name table8_baseline
```

```bash
.venv/bin/python experiments/r5/analyze.py experiments/r5/results/raw/table8_*.jsonl --out experiments/r5/results/summary/A2_table8
```

v1·v2 이미지 layer 수와 layer별 크기(실험 없이):

```bash
.venv/bin/python experiments/r5/image_analysis.py layers artifacts/out/ivi_1.0.0.tar artifacts/out/ivi_2.0.0.tar --out experiments/r5/results/summary/A2_image_layers.csv
```

v1→v2 청크 수와 신규 청크 수(Fig. 5, Table 2):

```bash
.venv/bin/python experiments/r5/image_analysis.py pair --name hu860 artifacts/out/ivi_1.0.0.tar artifacts/out/ivi_2.0.0.tar --avg-kb 256 --out experiments/r5/results/summary/A2_chunk_pairs.csv
```

서버 측 CCM 생성 시간 (**서버에서** 실행):

```bash
scripts/release.sh metrics > experiments/r5/results/summary/A2_ccm_generation.csv
```

| A2 산출물 | 파일 |
|---|---|
| layer 수, layer별 압축·비압축 크기 | `A2_image_layers.csv` |
| Table 8 + Min·Max·95% CI | `A2_table8/table8.csv` / `.tex` |
| CCM 생성 시간 (정규화, 청킹·해시, 직렬화, 서명), CCM 크기 | `A2_ccm_generation.csv` (서버) |
| CCM 전송 시간·크기 | `A2_table8/stages.csv`의 `CCM Download`, `transfer.csv`의 `ccm_download_ms`, `ccm_wire_bytes` |
| static 하위 단계 (SBOM / vuln / license / secret / config / policy) | `static_substeps.csv` (A2_table8 또는 table5_muca 요약) |
| dynamic 하위 단계 (Fig. 7) | `dynamic_substeps.csv` |
| 전송 청크 수·바이트 (Fig. 5) | `transfer.csv` |
| 설치 시간 (별도 보고) | `table8.csv`의 "Install (reported separately)" 행 |

Fig. 6(static 6종 지연)은 `table5_muca` 요약의 `static_substeps.csv`와 `stages.csv`에서 뽑는다.

---

## 8. A4 — 이미지 크기별 민감도 (선택)

**8-1. 이미지 준비** (사람이 해야 함)

같은 Head Unit 앱으로 크기가 다른 기반 이미지 v1·v2 쌍을 만든다. 예: 약 200 MB, 500 MB. 860 MB는 기존 benign을 쓴다.
- 크기는 실제 라이브러리·에셋을 넣고 빼서 조절한다.
- 무작위 패딩만 넣으면 중복 제거율이 비현실적으로 나오므로 피한다. 불가피하면 그 사실을 기록한다.

dynamic 검증에 쓰는 verify-probe 층을 같은 방식으로 얹고, 버전을 겹치지 않게 저장한다. RPi의 `artifacts/` 폴더에서 실행한다(`<200MB v1 기반 이미지>`는 실제 태그로 바꾼다).

```bash
cd artifacts && podman build -t localhost/ivi:5.0.0 -f containerfiles/Containerfile.release --build-arg BASE=<200MB v1 기반 이미지> --build-arg PROBE=verify-probe-v1 . && podman save --format oci-archive -o out/ivi_5.0.0.tar localhost/ivi:5.0.0 && cd ..
```

같은 방식으로 다음을 만든다.

| 크기 | v1 | v2 |
|---|---|---|
| 200 MB | `ivi_5.0.0` (PROBE=verify-probe-v1) | `ivi_5.1.0` (PROBE=verify-probe-v2) |
| 500 MB | `ivi_6.0.0` | `ivi_6.1.0` |

**8-2. 실험 없이 얻는 수치** (청크 수, 신규 청크, 중복 제거율, CCM 크기)

```bash
.venv/bin/python experiments/r5/image_analysis.py pair --name s200 artifacts/out/ivi_5.0.0.tar artifacts/out/ivi_5.1.0.tar --out experiments/r5/results/summary/A4_chunk_pairs.csv
```

```bash
.venv/bin/python experiments/r5/image_analysis.py pair --name s500 artifacts/out/ivi_6.0.0.tar artifacts/out/ivi_6.1.0.tar --out experiments/r5/results/summary/A4_chunk_pairs.csv
```

```bash
.venv/bin/python experiments/r5/image_analysis.py pair --name s860 artifacts/out/ivi_1.0.0.tar artifacts/out/ivi_2.0.0.tar --out experiments/r5/results/summary/A4_chunk_pairs.csv
```

**8-3. 서버 등록** (서버에서)

```bash
for v in 5.0.0 5.1.0 6.0.0 6.1.0; do scripts/release.sh ingest artifacts/out/ivi_$v.tar; done
```

**8-4. 크기별 초기 상태** (RPi. v1이 설치된 상태)

```bash
.venv/bin/python experiments/r5/prepare.py --only-extra --extra-state S_s200_v1:ivi_5.0.0 --extra-state S_s500_v1:ivi_6.0.0
```

**8-5. 측정** — 템플릿을 복사해 dedup / all 두 번 돌린다(시간이 부족하면 5회로 하고 원고에 적는다).

```bash
cp experiments/r5/configs/a4_size_template.yaml experiments/r5/configs/a4_size_dedup.yaml
```

```bash
sed -e 's/^name: a4_size_dedup/name: a4_size_all/' -e 's/^transfer: dedup/transfer: all/' experiments/r5/configs/a4_size_dedup.yaml > experiments/r5/configs/a4_size_all.yaml
```

```bash
.venv/bin/python experiments/r5/run_experiment.py experiments/r5/configs/a4_size_dedup.yaml
```

```bash
.venv/bin/python experiments/r5/run_experiment.py experiments/r5/configs/a4_size_all.yaml
```

```bash
.venv/bin/python experiments/r5/analyze.py experiments/r5/results/raw/a4_size_*.jsonl --out experiments/r5/results/summary/A4
```

| A4 산출물 | 파일 |
|---|---|
| 크기별 청크 수, 신규 청크, 중복 제거율, CCM 크기 | `A4_chunk_pairs.csv` |
| 전송 시간(all, dedup), static 시간, image loading 시간 | `A4/table8.csv`, `A4/transfer.csv`, `A4/dynamic_substeps.csv` |

A4를 하지 않으면 응답서에서 D7 문구로 대신한다.

---

## 9. 결과 전달과 정리

1. RPi의 `experiments/r5/results/` 폴더 전체를 압축해 공유 위치에 올린다. 원시 JSONL은 git에 올리지 않는다.

```bash
tar -czf results_$(hostname)_$(date +%Y%m%d).tar.gz experiments/r5/results
```

2. 함께 전달할 것:
   - `docs/r5/environment.md` (장비·도구·DB 버전, 6절 성능 설정 값)
   - `docs/r5/a3_isolation_current.md`, `a3_isolation_hardened.md`, `a3_calibration.json`
   - 커밋된 `policy.json`의 커밋 해시
3. 표와 그림은 `analyze.py` 결과(CSV·LaTeX)에서만 만든다. 원고 표를 손으로 고치지 않는다.
4. 기대와 다른 결정이 나오면 해당 실행의 로그(`results/raw/<NAME>_<시각>/<run_id>.log`)와 함께 보고한다.

---

## 10. 문제 해결

| 증상 | 원인과 조치 |
|---|---|
| preflight `MQTT broker` FAIL (`certificate verify failed`) | RPi와 서버 인증서가 서로 다른 생성본이다. 서버에서 1-3·1-5를 다시 하고 RPi에서 묶음을 다시 푼다 |
| preflight `Image repository` FAIL | 서버가 꺼져 있거나, `MUCA_BROKER_HOST`가 틀렸거나, 방화벽(8443·8883). `rejected the admin token`은 토큰 불일치 |
| preflight `clock vs server` FAIL | NTP (2-2) |
| preflight `releases ingested` FAIL | 3-3 등록 누락 |
| 결과가 `NO_UPDATE` | 서버에 해당 릴리스가 없다 (3-3) |
| `METADATA_EXPIRED` | 서버 `MUCA_TIMESTAMP_EXPIRES_HOURS`가 짧거나 RPi 시계가 틀렸다. replay 번들이 만료됐으면 `prepare.py --fresh`를 다시 실행 |
| `STATIC_TOOL_ERROR` | Trivy DB 없음 (`scripts/vehicle_setup.sh --trivy-db`). 실행 로그의 `FATAL` 줄을 확인 |
| benign이 `RUNTIME_UNEXPECTED_PROC` / `RUNTIME_NOT_OBSERVABLE` / `RUNTIME_TIMEOUT` | dynamic 보정 미완료 (5-1, 5-2) |
| 초기 상태 복원 시 `matches_snapshot: false` | 초기 상태 파일이 바뀌었다. `prepare.py --fresh` |
| 실행 도중 중단 | 같은 명령을 다시 실행한다(새 파일로 기록). 분석할 때 두 JSONL을 함께 넣는다 |
| 이미지 적재·컨테이너 기동이 매우 느림 | podman 저장소 드라이버가 `vfs`일 가능성 (2-4) |

---

## 부록. RPi 없이 PC에서 미리 연습하기

podman·trivy가 든 컨테이너가 차량 역할을 한다. x86 PC에서 테스트 이미지로 돌리므로 **시간 수치는 쓸 수 없고**, 절차와 결정만 확인하는 용도다. Docker와 인터넷 연결이 필요하다.

1. 서버를 PC에 띄운다. 1절을 그대로 하되 `MUCA_BROKER_HOST=127.0.0.1`로 두고 `scripts/gen_certs.sh 127.0.0.1`을 쓴다.

```bash
scripts/server_start.sh --broker docker
```

2. 차량 컨테이너를 띄운다(podman, trivy, Trivy DB 포함).

```bash
scripts/vehicle_container_test.sh up
```

3. 테스트용 기반 이미지를 만든다. 학내망처럼 HTTP apt가 막히면 https 미러를 인자로 준다.

```bash
scripts/vehicle_container_test.sh bases https://mirror.kakao.com/ubuntu
```

4. artifact를 빌드하고 서버에 등록한다.

```bash
scripts/vehicle_container_test.sh exec artifacts/build_artifacts.sh
```

```bash
for f in artifacts/out/ivi_*.tar; do scripts/release.sh ingest "$f"; done
```

5. 점검, 초기 상태, 실행:

```bash
scripts/vehicle_container_test.sh exec scripts/vehicle_preflight.sh
```

```bash
scripts/vehicle_container_test.sh exec "python3 experiments/r5/prepare.py --fresh"
```

```bash
scripts/vehicle_container_test.sh exec scripts/run_all_modes.sh
```

6. 끝나면 정리한다. `down`은 컨테이너가 root로 만든 파일의 소유자를 현재 사용자로 되돌린 뒤 컨테이너를 지운다.

```bash
scripts/vehicle_container_test.sh down && scripts/server_stop.sh
```

2026-11-30·12-01 PC 테스트에서 4개 설정 × 12개 artifact가 0-4 표와 모두 일치했다.
