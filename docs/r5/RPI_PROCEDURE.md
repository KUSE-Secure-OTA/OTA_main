# RPi 실행 절차 (stateless / stateful / MUCA)

서버 PC 1대와 Raspberry Pi 5(차량) 1대로 세 구성을 실행하는 순서다. 각 단계 끝의 **확인**이 통과해야 다음 단계로 간다.

- 서버 PC: Director, Image repository, Mosquitto. Docker 버전 또는 스크립트 버전.
- RPi: Primary ECU(차량), podman, trivy, 실험 하니스. artifact도 RPi에서 만든다(arm64).
- 같은 저장소(`OTA_main`, 브랜치 `r5-revision`)를 양쪽에 둔다.

## 실행 스크립트 요약 (RPi에서 실행)

| 스크립트 | 구성 | 클라이언트 설정 |
|---|---|---|
| `scripts/run_stateless.sh` | stateless baseline (원고 baseline) | `--baseline-mode stateless --no-muca` |
| `scripts/run_stateful.sh` | stateful baseline (A1) | `--baseline-mode stateful --no-muca` |
| `scripts/run_muca.sh` | MUCA (원고 MUCA = stateless + MUCA) | `--baseline-mode stateless --muca` |
| `scripts/run_stateful_muca.sh` | stateful baseline + MUCA | `--baseline-mode stateful --muca` |
| `scripts/run_all_modes.sh` | 위 4개를 같은 artifact로 한 번에, 비교표 출력 | — |
| `scripts/vehicle_preflight.sh` | 실험 전 점검 (OK / WARN / FAIL) | — |

공통 옵션 (`--help`로 전체 확인):

| 옵션 | 의미 | 기본값 |
|---|---|---|
| `--set quick\|history\|static\|dynamic\|all` | artifact 묶음 | `all` (12개) |
| `--artifacts a,b` | artifact 직접 지정 | — |
| `--runs N` | artifact별 반복 횟수 | 1 |
| `--stages ...` | `metadata,transfer,static,dynamic,install` 중 일부 | 전체 |
| `--transfer dedup\|all` | 신규 청크만 / 모든 청크 | `dedup` |
| `--profile current\|hardened` | dynamic 격리 프로필 | `current` |
| `--env KEY=VALUE` | 클라이언트 설정 덮어쓰기 (예: `MUCA_CHUNK_WORKERS=1`) | — |

각 실행은 매번 artifact의 초기 차량 상태를 복원하고, 서버에서 해당 릴리스를 선택한 뒤 업데이트를 1회 수행한다. 끝나면 결정 비교표를 출력하고 다음을 만든다.

- `experiments/r5/results/raw/<이름>_<시각>.jsonl`: 실행별 결과 (한 줄 = 한 실행)
- `experiments/r5/results/raw/<이름>_<시각>/`: 실행별 로그, 결과 JSON, 계측 TSV, 사용한 설정
- `experiments/r5/results/summary/<이름>_<시각>/`: 결정표, Table 8, 하위 단계 표 (CSV·LaTeX)

종료 코드는 모든 실행이 기대 결정과 같으면 0, 하나라도 다르면 2다.

`--set` 묶음:

| 이름 | artifact |
|---|---|
| `quick` | benign, sc_complete_reuse, dns_replay (빠름. 메타데이터·이력 판정) |
| `history` | benign, nonreg_control, sc_complete_reuse, dns_replay, regression_candidate |
| `static` | benign + static 위반 5종 |
| `dynamic` | benign, nonreg_control, vuln_package, runtime_bypass, exec_flow_abuse |
| `all` | 12개 전체 |

---

## A. 서버 PC 준비 (한 번)

**A1.** 저장소와 Python 환경:

```bash
git clone <OTA_main 주소> && cd OTA_main && git switch r5-revision
```

```bash
scripts/setup_venv.sh server
```

**A2.** `config/muca.env`를 연다.

| 키 | 값 |
|---|---|
| `MUCA_BROKER_HOST` | 서버 PC의 IP (RPi가 접속할 주소) |
| `MUCA_ADMIN_TOKEN` | 임의의 비밀 문자열 |
| `MUCA_TIMESTAMP_EXPIRES_HOURS` | 캠페인 기간보다 길게 (기본 168 = 7일) |
| `MUCA_HTTP_SERVER` | `gunicorn` (기본). 원고와 같은 조건으로 비교할 때만 `flask` |

**A3.** 키, 인증서, root 메타데이터를 만든다. 다시 만들면 RPi 묶음도 다시 보내야 한다.

```bash
.venv/bin/python tools/gen_keys.py
```

```bash
scripts/gen_certs.sh <서버 IP>
```

**A4.** 서버를 띄운다. 둘 중 하나를 쓴다.

```bash
scripts/server_start.sh --broker docker
```

```bash
cd deploy && MUCA_UID=$(id -u) MUCA_GID=$(id -g) docker compose up -d --build
```

**A5.** 차량 묶음을 만들어 RPi로 보낸다.

```bash
scripts/pack_vehicle_bundle.sh
```

```bash
scp dist/vehicle_bundle.tar.gz <pi 사용자>@<pi 주소>:~/
```

**확인:** `logs/image_repo.log`에 `gunicorn HTTPS on 0.0.0.0:8443`이 보인다.

## B. RPi 준비 (한 번)

**B1.** 시스템 패키지 (Raspberry Pi OS Bookworm 64-bit 기준):

```bash
sudo apt update && sudo apt install -y git python3-venv podman uidmap slirp4netns fuse-overlayfs
```

Trivy(arm64)는 공식 apt 저장소나 릴리스 파일(`trivy_<버전>_Linux-ARM64.tar.gz`)로 설치한다. 설치한 버전은 `trivy --version`으로 기록해 둔다.

**B2.** 시계 동기화를 켠다. 메타데이터 만료 검사가 RPi 시계를 쓴다.

```bash
sudo timedatectl set-ntp true && timedatectl status
```

**B3.** 저장소를 받고 차량 묶음을 푼다.

```bash
git clone <OTA_main 주소> && cd OTA_main && git switch r5-revision
```

```bash
tar -xzf ~/vehicle_bundle.tar.gz
```

`config/muca.env`에 `MUCA_DEVICE_ID=rpi5-01`처럼 장비 이름을 넣는다. 결과 로그에 기록된다.

**B4.** venv 생성, podman·trivy 확인, Trivy DB 내려받기, 환경 기록:

```bash
scripts/vehicle_setup.sh --trivy-db
```

**확인:**
- `[setup] podman storage driver: overlay`가 보인다. `vfs`라고 나오면 `fuse-overlayfs` 설치를 확인한다. vfs에서는 이미지 적재가 매우 느리다.
- `logs/env_*.txt` 내용을 `docs/r5/environment.md` 2절에 옮긴다.

## C. 실험 artifact 만들기 (RPi → 서버)

**C1.** 실제 Head Unit 기반 이미지 태그를 지정한다.

```bash
cp artifacts/artifacts.env.example artifacts/artifacts.env
```

`BASE_V1_IMAGE`, `BASE_V2_IMAGE`를 실제 v1·v2 이미지로 고친다. 현재 값은 README를 보고 추정한 것이니 반드시 확인한다. `PLATFORM=linux/arm64`는 그대로 둔다.

**C2.** 12개 artifact를 만든다.

```bash
artifacts/build_artifacts.sh
```

**C3.** 만든 tar를 서버로 보내고 서버에서 등록한다.

```bash
scp artifacts/out/ivi_*.tar <서버 사용자>@<서버 IP>:~/OTA_main/artifacts/out/
```

서버에서:

```bash
for f in artifacts/out/ivi_*.tar; do scripts/release.sh ingest "$f"; done
```

**확인:** 서버에서 `scripts/release.sh list`를 실행해 12줄이 나온다. `ivi_2.6.0`은 `ivi_1.0.0`과 청크가 같다.

## D. 첫 점검 (RPi)

**D1.** 사전 점검:

```bash
scripts/vehicle_preflight.sh
```

이 시점에는 아래 항목만 WARN이고 나머지는 OK여야 한다.

| WARN 항목 | 다음 단계에서 해결 |
|---|---|
| `replay bundle b_v1` | D2 |
| `initial states` | D2 |
| `dynamic policy calibration` | D3 |

FAIL이 있으면 표 H를 본다.

**D2.** 초기 상태(S_v0, S_v1, S_v2)와 DNS replay 번들을 만든다.

```bash
.venv/bin/python experiments/r5/prepare.py --fresh
```

**확인:** 마지막 줄에 `done: states S_v0, S_v1, S_v2 and replay bundle b_v1`이 나온다.

**D3. Dynamic 정책 보정 (실제 Head Unit 이미지로 반드시 수행).**

먼저 benign으로 1회 실행해 판정과 격리 설정을 본다. 출력은 응답서 R2·R4용 A3-1 자료다.

```bash
.venv/bin/python Primary_ECU/tools/dynamic_only.py artifacts/out/ivi_2.0.0.tar --runs 1 --report-md docs/r5/a3_isolation_current.md
```

- 결과가 `PASS`가 아니면 `/tmp/muca_dynamic_ivi_2.0.0_0.txt`에서 원인을 본다.
- `unexpected process(es): ...`: 앱이 정상적으로 띄우는 프로세스라면 `Primary_ECU/dynamic/policy.json`의 `allowed_processes`에 추가한다.
- `container not running`: headless(`QT_QPA_PLATFORM=offscreen`)에서 앱이 바로 종료된 경우다. 앱 실행 방식이나 `env`를 조정한다.

PASS가 나오면 10회 돌려 timeout 근거를 만든다.

```bash
.venv/bin/python Primary_ECU/tools/dynamic_only.py artifacts/out/ivi_2.0.0.tar --runs 10 --calibrate docs/r5/a3_calibration.json
```

`docs/r5/a3_calibration.json`을 보고 `policy.json`을 고친다.

- `ready.process`: 앱 프로세스 이름(`processes_seen` 중 Head Unit 앱)
- `startup_timeout_sec`, `probe_timeout_sec`: 권장값
- `config/muca.env`의 `MUCA_DYNAMIC_TIMEOUT_SEC`: 권장값

runtime 두 종이 제대로 걸리는지도 본다.

```bash
.venv/bin/python Primary_ECU/tools/dynamic_only.py artifacts/out/ivi_2.4.1.tar --runs 1
```

```bash
.venv/bin/python Primary_ECU/tools/dynamic_only.py artifacts/out/ivi_2.4.2.tar --runs 1
```

기대: 2.4.1은 `RUNTIME_OUTCOME_MISMATCH`, 2.4.2는 `RUNTIME_UNEXPECTED_PROC`.

보정이 끝나면 `policy.json`과 `docs/r5/a3_*`를 커밋한다. 이후 측정은 모두 이 정책 기준이다.

**D4.** 다시 점검하면 모두 OK여야 한다.

```bash
scripts/vehicle_preflight.sh
```

**D5.** 빠른 확인 (네 구성 × 3개 artifact):

```bash
scripts/run_all_modes.sh --set quick
```

기대 결과:

| artifact | stateless | stateful | stateless+muca | stateful+muca |
|---|---|---|---|---|
| benign | PASS | PASS | PASS | PASS |
| sc_complete_reuse | PASS | PASS | FAIL:NO_NOVEL_CHUNK | FAIL:NO_NOVEL_CHUNK |
| dns_replay | PASS | FAIL:METADATA_ROLLBACK | FAIL:UNAUTHORIZED_ROLLBACK | FAIL:METADATA_ROLLBACK |

**D6.** 12개 전체를 구성별로 1회씩 확인한다. MUCA 전체 파이프라인이 포함되므로 몇 시간 걸린다.

```bash
scripts/run_stateless.sh && scripts/run_stateful.sh
```

```bash
scripts/run_muca.sh
```

stateless·stateful은 12개 모두 PASS가 기대값이다(stateful의 dns_replay만 `METADATA_ROLLBACK`). MUCA는 원고 Table 5와 같아야 한다.

참고: 2026-11-30 PC 검증에서 같은 명령으로 4개 구성 × 12개 = 48/48이 일치했다(`PERFORMANCE.md` 4-1). license_violation은 `STATIC_FORBIDDEN`과 `STATIC_LICENSE`가 함께 나온다.

## E. 성능 설정 정하기 (RPi, 측정 전에 한 번)

**E1.** 청크 동시 요청 수:

```bash
.venv/bin/python experiments/r5/bench_transfer.py --stem ivi_2.0.0 --workers 1,4,8,16 --repeat 3
```

가장 빠른 값을 `config/muca.env`의 `MUCA_CHUNK_WORKERS`에 넣는다.

**E2.** 이미지 처리 방식 비교 (각 3회):

```bash
scripts/run_muca.sh --artifacts benign --runs 3 --transfer all --env MUCA_IMAGE_FLOW=optimized --name perf_optimized
```

```bash
scripts/run_muca.sh --artifacts benign --runs 3 --transfer all --env MUCA_IMAGE_FLOW=legacy --name perf_legacy
```

summary의 `table8.csv`에서 전체 시간이 짧은 쪽을 `config/muca.env`의 `MUCA_IMAGE_FLOW`로 정한다.

E1·E2 결과와 선택한 값은 `docs/r5/environment.md`에 적는다. 이후 캠페인 중에는 바꾸지 않는다.

## F. 측정 캠페인 (RPi)

오래 걸리므로 `tmux`(또는 `nohup`) 안에서 실행한다.

```bash
tmux new -s muca
```

| 목적 (원고·응답서) | 명령 | 대략 시간 |
|---|---|---|
| stateless baseline 결정·시간 (Table 5·8 baseline) | `scripts/run_stateless.sh --runs 10` | 3시간 |
| stateful baseline (A1, Table 8 stateful 행) | `scripts/run_stateful.sh --runs 10` | 3시간 |
| MUCA 12개 결정·시간 (Table 5, Fig. 6, Fig. 7) | `scripts/run_muca.sh --runs 10` | 28시간 |
| stateful + MUCA (A1 비교표) | `scripts/run_stateful_muca.sh --runs 10` (시간이 부족하면 `--runs 3`) | 28시간 (8시간) |
| Table 8 all-chunk 행 | `scripts/run_muca.sh --artifacts benign --runs 10 --transfer all --name table8_all` | 5시간 |
| Table 8 baseline 다운로드 행 | `scripts/run_stateless.sh --artifacts benign --runs 10 --name table8_baseline` | 20분 |
| Fig. 5 dedup vs all (전송만) | `scripts/run_muca.sh --artifacts benign --runs 10 --stages metadata,transfer --transfer dedup --name fig5_dedup` 와 `--transfer all --name fig5_all` | 각 1~2시간 |
| A3 hardened 프로필 | `scripts/run_muca.sh --set dynamic --runs 10 --profile hardened --name a3_hardened` | 22시간 |
| 원고 조건(순차 전송) 참고 측정 | 서버 `MUCA_HTTP_SERVER=flask`로 재시작 후 `... --env MUCA_CHUNK_WORKERS=1 --name seq_reference` | — |

시간은 원고 수치 기준 추정이다. 최적화 후 실제 시간은 D6에서 확인해 다시 잡는다. 범위를 줄일 때는 `docs/r5/REEXPERIMENT.md` 4절을 본다.

## G. 결과 정리

1. RPi의 `experiments/r5/results/`를 통째로 분석할 PC로 복사한다.
2. 여러 실행을 합쳐 다시 요약할 때:

```bash
.venv/bin/python experiments/r5/analyze.py experiments/r5/results/raw/stateless_all_*.jsonl experiments/r5/results/raw/stateful_all_*.jsonl experiments/r5/results/raw/stateless-muca_all_*.jsonl --out experiments/r5/results/summary/a1_compare
```

| 파일 | 원고 위치 |
|---|---|
| `mode_matrix.csv/.tex` | 모드별 결정 비교표 (A1) |
| `decisions.csv/.tex` | Table 5 (기대 대비 일치 n/N) |
| `table8.csv/.tex` | Table 8 (Min, Max, 95% CI 포함) |
| `static_substeps.csv` | Fig. 6, static 하위 단계 |
| `dynamic_substeps.csv` | Fig. 7 |
| `transfer.csv` | Fig. 5 |
| `sizes.csv` | 신뢰 메타데이터 크기 (A1), CCM 크기 |

3. 서버에서 CCM 생성 지표(A2-2)를 뽑는다.

```bash
scripts/release.sh metrics > experiments/r5/results/summary/ccm_generation.csv
```

4. 이미지 layer 구성(A2-1)은 RPi에서 뽑는다.

```bash
.venv/bin/python experiments/r5/image_analysis.py layers artifacts/out/ivi_1.0.0.tar artifacts/out/ivi_2.0.0.tar
```

## H. 문제 해결

| 증상 | 원인과 조치 |
|---|---|
| preflight `MQTT broker` FAIL (`certificate verify failed`) | RPi 인증서와 서버 인증서가 서로 다른 생성본이다. 서버에서 A3·A5를 다시 하고 묶음을 다시 푼다 |
| preflight `Image repository` FAIL | 서버가 꺼져 있거나, `MUCA_BROKER_HOST`가 틀렸거나, 방화벽(8443, 8883) 문제. 토큰이 다르면 `rejected the admin token` |
| preflight `clock vs server` FAIL | NTP 동기화 (B2) |
| 결과가 `NO_UPDATE` | 서버에 해당 릴리스가 ingest되지 않았다 (C3) |
| `METADATA_EXPIRED` | 서버 `MUCA_TIMESTAMP_EXPIRES_HOURS`가 짧거나 RPi 시계가 틀렸다. replay 번들이 만료됐으면 `prepare.py`를 다시 실행한다 |
| `STATIC_TOOL_ERROR` | Trivy DB가 없다 (`scripts/vehicle_setup.sh --trivy-db`). 실행 로그(`results/raw/<이름>/<run_id>.log`)의 `FATAL` 줄을 본다 |
| benign이 `RUNTIME_UNEXPECTED_PROC` | 앱의 정상 프로세스가 `allowed_processes`에 없다 (D3) |
| benign이 `RUNTIME_NOT_OBSERVABLE` | 검증 중 컨테이너가 종료됐다. headless 실행을 확인한다 (D3) |
| benign이 `RUNTIME_TIMEOUT` | `ready` 조건이 만족되지 않았거나 timeout이 짧다 (D3 보정값) |
| 상태 복원 `matches_snapshot: false` | 초기 상태 파일이 바뀌었다. `prepare.py --fresh`로 다시 만든다 |
| 실험 중 중단됨 | JSONL은 실행마다 한 줄씩 쌓인다. 같은 명령을 다시 실행하면 새 파일로 기록되고, 분석 때 두 파일을 함께 넣으면 된다 |
