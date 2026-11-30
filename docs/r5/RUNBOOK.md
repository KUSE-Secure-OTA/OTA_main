# R5 실험 환경 실행 절차 (RUNBOOK)

> RPi에서 단계별로 따라 하는 절차와 구성별 실행 스크립트(`run_stateless.sh`, `run_stateful.sh`, `run_muca.sh`, `run_stateful_muca.sh`, `run_all_modes.sh`, `vehicle_preflight.sh`)는 [RPI_PROCEDURE.md](RPI_PROCEDURE.md)에 있다. 이 문서는 구성 요소별 참고용이다.

서버(Docker 또는 스크립트)와 차량(Raspberry Pi 5, 스크립트)에 **같은 저장소**를 두고 실행한다.
모든 설정은 `config/muca.env` 한 파일에서 읽는다 (`config/muca.env.example` 참고).

```
서버 PC (Docker 또는 스크립트)                차량: Raspberry Pi 5
 ├ Mosquitto (8883, mTLS)        ◀──MQTT──▶  Primary_ECU/Prime_ECU.py
 ├ Image repository (HTTPS 8443) ◀──HTTPS──  (podman, trivy, venv)
 │   /meta /chunks /images /admin           experiments/r5/run_experiment.py
 ├ Director (MQTT)                          (하니스가 /admin API로 릴리스 선택)
 └ watchdog (src_add/stage 업로드 감시)
```

## 1. 공통 준비 (서버 PC에서 한 번)

```bash
git clone <OTA_main> && cd OTA_main && git switch r5-revision
```

```bash
scripts/setup_venv.sh server        # .venv + requirements/server.txt, config/muca.env 생성
```

`config/muca.env`에서 최소한 다음 값을 고친다.

| 키 | 값 |
|---|---|
| `MUCA_BROKER_HOST` | 서버 PC의 IP (차량이 접속하는 주소) |
| `MUCA_ADMIN_TOKEN` | 임의의 비밀 문자열 (서버·차량 동일) |
| `MUCA_TIMESTAMP_EXPIRES_HOURS` | 캠페인 기간을 덮는 값 (예: 168). DNS replay 번들이 만료되지 않아야 한다 |

키·인증서·root 메타데이터 생성 (개인키는 git에 올라가지 않는다):

```bash
.venv/bin/python tools/gen_keys.py
```

```bash
scripts/gen_certs.sh <서버 IP>
```

차량용 묶음 만들기 (root 메타데이터, VVM 키, MQTT 클라이언트 인증서, muca.env):

```bash
scripts/pack_vehicle_bundle.sh      # -> dist/vehicle_bundle.tar.gz
```

## 2. 서버 실행

### 2-a. Docker 버전

```bash
cd deploy && MUCA_UID=$(id -u) MUCA_GID=$(id -g) docker compose up -d --build
```

- `broker`(eclipse-mosquitto:2)와 `server`(Image repo + watchdog + Director) 두 컨테이너가 host 네트워크로 뜬다.
- 코드는 `/muca`로 bind mount되므로 메타데이터·청크·키가 저장소 폴더에 그대로 남는다.
- 로그: `docker compose logs -f server`

### 2-b. 스크립트 버전

```bash
scripts/server_start.sh --broker docker     # 또는 --broker system (mosquitto 설치 시)
```

```bash
scripts/server_stop.sh
```

로그와 PID는 `logs/`에 남는다.

### 2-c. 이미지 등록 (두 버전 공통)

artifact tar(`ivi_X.Y.Z.tar`, oci-archive 또는 docker save 결과)를 등록한다.

```bash
scripts/release.sh ingest artifacts/out/ivi_1.0.0.tar
```

```bash
scripts/release.sh list
```

- `ingest`: OCI 레이아웃 정규화 → 정규 tar(=target 파일, baseline용 `/images/`) → FastCDC 256 KB 청킹 → CCM 생성·ECU 키 서명.
- `activate <stem>`: 현재 릴리스 지정(두 repository의 Targets version +1, 재서명). `--rollback-authorized`는 Director가 서명하는 롤백 승인 플래그.
- 실험 중에는 하니스가 `/admin/activate`, `/admin/replay`를 호출하므로 직접 activate할 필요가 없다.
- `src_add/stage/`에 tar를 넣으면 watchdog이 ingest하고, 현재보다 높은 버전이면 activate한다(기존 동작).

## 3. 실험 artifact 만들기 (podman이 있는 장비, 보통 RPi)

```bash
cp artifacts/artifacts.env.example artifacts/artifacts.env    # BASE_V1_IMAGE, BASE_V2_IMAGE 지정
```

```bash
artifacts/build_artifacts.sh
```

`artifacts/out/`에 12개 artifact용 tar가 생긴다. 버전 대응은 `artifacts/manifest.json`과 스크립트 머리말 참고.
만든 tar를 서버로 복사해 하나씩 `scripts/release.sh ingest`한다.

## 4. 차량(RPi) 준비

```bash
git clone <OTA_main> && cd OTA_main && git switch r5-revision
```

```bash
tar -xzf vehicle_bundle.tar.gz      # 서버에서 만든 묶음
```

```bash
scripts/vehicle_setup.sh --trivy-db  # venv, podman/trivy 확인, Trivy vuln/Java DB 다운로드, 환경 기록(logs/env_*.txt)
```

Static 단계는 Trivy를 **오프라인으로만** 실행한다(`--skip-db-update --skip-java-db-update --offline-scan`). DB는 이 단계에서만 받는다. DB 버전은 `logs/trivy_db_*.json`에 남는다.

`logs/env_*.txt`의 내용을 `docs/r5/environment.md` 2절에 옮긴다.

단일 실행 (모드 확인용):

```bash
scripts/vehicle_run.sh --baseline-mode stateless --no-muca      # stateless baseline
```

```bash
scripts/vehicle_run.sh --baseline-mode stateful --muca          # stateful+muca
```

- stateful 모드는 신뢰 메타데이터 저장소가 있어야 한다(없으면 fail-closed): `scripts/state.sh init-trust`
- `--stages metadata,transfer,static,dynamic,install` 중 일부만 실행할 수 있다.
- 종료 코드: 0 PASS/PASS(WARN), 3 FAIL, 4 NO_UPDATE, 5 ERROR. 결과 JSON은 `--result-file`.

## 5. 실험 캠페인 (RPi에서 실행)

1) 초기 상태와 replay 번들 준비 (캠페인마다 1회, 처음에는 `--fresh`):

```bash
.venv/bin/python experiments/r5/prepare.py --fresh
```

만들어지는 것: `S_v0`(공장 상태), `b_v1`(ivi_1.0.0 배포 메타데이터 번들, 서버에 저장), `S_v1`(ivi_1.0.0 설치, 이력 v1, 보호 레이어 Lv1 승인), `S_v2`(ivi_2.0.0 설치, 이력 v1+v2, Lv2 승인·Lv1 security-revoked, 신뢰 메타데이터 포함).

2) 회귀 확인 (명세 1-6):

```bash
.venv/bin/python experiments/r5/run_experiment.py experiments/r5/configs/regression_check.yaml
```

3) A1 매트릭스 (빠른 판정용 → 전체 파이프라인):

```bash
.venv/bin/python experiments/r5/run_experiment.py experiments/r5/configs/a1_metadata_matrix.yaml
```

```bash
.venv/bin/python experiments/r5/run_experiment.py experiments/r5/configs/a1_stateful_matrix.yaml
```

4) 분석 (CSV + LaTeX):

```bash
.venv/bin/python experiments/r5/analyze.py experiments/r5/results/raw/a1_stateful_matrix_*.jsonl --out experiments/r5/results/summary/a1
```

매 실행마다: 초기 상태 복원(체크섬 기록) → 컨테이너 저장소 정리(`container_reset`) → 서버 릴리스/replay 선택 → 1회 업데이트 → `results/raw/<name>_<ts>.jsonl`에 한 줄. 실행별 stdout·결과 JSON·계측 TSV는 같은 이름의 폴더에 남는다.

원고 항목별 설정 파일(Table 5, Table 8, Fig. 5~7, A1, A3, A4)과 권장 순서는 [REEXPERIMENT.md](REEXPERIMENT.md) 2·4절에 있다.

## 6. A3 (동적 단계만)

현재 격리 설정 기록(A3-1)과 timeout 보정(A3-3), benign 이미지로 먼저:

```bash
.venv/bin/python Primary_ECU/tools/dynamic_only.py artifacts/out/ivi_2.0.0.tar --runs 1 --report-md docs/r5/a3_isolation_current.md
```

```bash
.venv/bin/python Primary_ECU/tools/dynamic_only.py artifacts/out/ivi_2.0.0.tar --runs 10 --calibrate calib.json
```

`calib.json`의 권장값과 `processes_seen`으로 `Primary_ECU/dynamic/policy.json`(`ready`, `allowed_processes`, timeout)을 확정한다. 강화 프로필 비교(A3-4):

```bash
.venv/bin/python Primary_ECU/tools/dynamic_only.py artifacts/out/ivi_2.4.1.tar --profile hardened --runs 10 --jsonl experiments/r5/results/raw/a3_hardened_runtime_bypass.jsonl
```

## 6-1. 실험 없이 얻는 지표 (A2-1, A2-2, A4)

```bash
.venv/bin/python experiments/r5/image_analysis.py layers artifacts/out/ivi_1.0.0.tar artifacts/out/ivi_2.0.0.tar
```

```bash
.venv/bin/python experiments/r5/image_analysis.py pair --name hu860 artifacts/out/ivi_1.0.0.tar artifacts/out/ivi_2.0.0.tar --avg-kb 256
```

```bash
scripts/release.sh metrics > experiments/r5/results/summary/ccm_generation.csv    # 서버에서
```

## 6-2. 성능 설정과 RPi 없이 기능 검증

청크 동시 요청 수, 이미지 I/O 흐름(optimized/legacy), podman 저장소 드라이버 확인, PC에서 podman·trivy 컨테이너로 전체 파이프라인을 돌리는 방법은 [PERFORMANCE.md](PERFORMANCE.md)에 있다.

## 7. 확인 사항

- 로컬(WSL2, Docker 브로커)에서 검증한 범위: 메타데이터 검증 전체, stateful 규칙, CCM 서명, 이력 정책, 청크·target 해시 검증, protected-content 판정, replay, 하니스·분석, Docker/스크립트 서버.
- podman·trivy 경로(적재, static, dynamic, 설치, artifact 빌드)는 PC의 podman 컨테이너에서 x86·테스트 이미지로 12개 artifact 모두 확인했다(PERFORMANCE.md 4-1). **RPi에서 남은 확인**: arm64·실제 Head Unit 이미지에서 headless 실행, dynamic 정책 보정, 저장소 드라이버, 시간 측정. 순서는 REEXPERIMENT.md 3절.
