# R5 구현 변경 내역 (main 31dc7ad1 → r5-revision)

원고 서술과 맞추기 위해 바꾼 동작, 새로 추가한 기능, 다시 측정해야 하는 항목을 정리한다.
**계측 방식(단계 완료 시 기록, 프로세스 단위 CPU·RSS, 샘플 간격)은 바꾸지 않았다.** 다만 검증 단계에
실제 검사가 추가되었으므로 이전 수치와 섞지 않고 다시 측정해야 한다(명세 기본 원칙 3).

## 1. 원고와 맞춘 동작 (코드에 없던 것)

| 원고 | 이전 (main) | R5 | 위치 |
|---|---|---|---|
| V-A1 청크 평균 256 KB | 1 MiB(테스트값) | 256 KiB, min/2·max×2, `MUCA_CDC_AVG_KB` | `OTA_Director_Server/src/utils/fastcdc_chunking.py` |
| III-A Director 만료 검사 | 없음 | timestamp/snapshot/targets 만료 검사 | `Primary_ECU/ecu/verifier.py` |
| III-A 바인딩 | 없음 | Director targets의 `vin`, ECU 식별자 검사 | 〃 |
| III-A 서명 | Image는 첫 서명만 | 모든 역할 threshold(서로 다른 key) 검사, root 자기서명 검사 | `muca_common/crypto.py` |
| III-A Image snapshot/targets | 만료·버전 검사 없음 | 만료, timestamp→snapshot 해시·길이·버전, snapshot→targets 버전 | `verifier.py` |
| III-A 교차 검증 | 마지막 target의 sha512만 반영 | 모든 target의 sha256·sha512·length | `verifier.py` |
| V-A2 Director 실패 시 중단 | 실패해도 Image 단계 진행(이전 update_target.json 사용) | Director 검증 성공 후에만 `primary/request` | `ecu/reporter.py`, `Prime_ECU.py` |
| III-B baseline target 해시·길이 | 없음 | 내려받은 target의 sha256·sha512·length 검사 | `ecu/installer.py` |
| V-A2 CCM 서명 검증 | 없음 | Image targets의 delegation 키로 서명·만료·이미지 바인딩 검사 | `verifier.py` |
| V-A2 청크별 해시 | 없음 | 다운로드 중 sha256 계산, 청크 ID와 비교 | `installer.py` |
| V-A2 최종 target 검증 | 없음 | 재조립 레이아웃 → 정규 tar → target 해시·길이 비교 | `muca_common/canon.py`, `installer.py` |
| IV-A ΔC(청크 해시) | blob digest 비교 | 누적 청크 해시 이력과 비교(`state/chunk_history.json`) | `ecu/history.py` |
| IV-A ΔV, rollback 승인 | 없음 | 차량이 설치 버전과 비교, ΔV≤0이면 Director 서명 `rollback_authorized` 필요 | `history.py`, `Director/src/targets_per_vehicle.py` |
| IV-A/V-A2 protected-content | 없음 | revoked 레이어가 있으면 이후 레이어(overwrite, whiteout, opaque)를 적용해 보호 경로의 유효 공급 레이어 판정 | `history.py`, `muca_common/oci.py` |
| V-A2 거부 시 이력 불변, 설치 후 커밋 | 이력 갱신 안 함 / 설치 전 갱신 | 설치 성공 후에만 청크 이력·승인 레이어·VVM(재서명) 커밋 | `Prime_ECU.py`, `ecu/vvm.py` |
| VI-A baseline | `uptane_Prime_ECU.py`의 `on_message = pass` | 같은 클라이언트에서 MUCA 단계만 끈 모드 | `uptane_Prime_ECU.py` |
| V-B5 오프라인 정책 기반 | Trivy가 검증 중 DB 갱신 가능 | `--skip-db-update --skip-java-db-update --offline-scan` 기본 (Q4 답변). DB는 `vehicle_setup.sh --trivy-db`로 미리 받음 | `Primary_ECU/static/run_all.sh` |
| V-C dynamic | 외부 k8s spawner만 | 로컬 Podman backend(읽기 전용 rootfs, 검증 probe, `podman top`·`/proc`, 쓰기 감지, Fig. 7 하위 구간) + 기존 spawner 선택 가능 | `ecu/dynamic.py`, `Primary_ECU/dynamic/policy.json` |

### 1-1. 2차 보강 (재실험 준비)

| 항목 | 내용 | 위치 |
|---|---|---|
| Dynamic 단일 실행 | probe를 실행 중인 같은 컨테이너에서 `podman exec`로 수행(원고 V-C3 "single container execution"). 컨테이너가 이미 끝났으면 별도 실행으로 대신하고 `via=separate_run`으로 기록 | `ecu/dynamic.py` |
| Dynamic 구간 | container startup = `podman run -d` → 정책 `ready` 조건 충족까지. runtime verification = 시작 스냅샷 + probe(`scenario_ms`) + 관찰 창(`observation_ms`, 기본 0 = 전후 스냅샷) + 쓰기 검사. teardown 별도 | `ecu/dynamic.py`, `dynamic/policy.json` |
| Dynamic 판정 추가 | probe timeout → `RUNTIME_TIMEOUT`, 실행 중이 아니어서 관찰 불가 → `RUNTIME_NOT_OBSERVABLE`(정책 `require_running`) | 〃 |
| 격리 설정 기록 (A3-1) | 매 실행 `podman inspect` 결과(NetworkMode, ReadonlyRootfs, Cap*, SecurityOpt, PidsLimit, Memory, NanoCpus, userns 등)와 잔여물을 결과 JSON에 저장 | 〃 |
| timeout 근거 (A3-3) | `dynamic_only.py --calibrate` (2 × 관찰 최대값), `--report-md` (격리 설정표) | `Primary_ECU/tools/dynamic_only.py` |
| CCM 전송 (A2-2) | `CCM Download`(시간, 바이트)와 `Delegated CCM Verification` 분리 기록. 서버 생성 지표는 `release.sh metrics` | `Prime_ECU.py`, `release.py` |
| 이미지 구성·크기 민감도 (A2-1, A4) | `image_analysis.py layers` / `pair` (서버와 같은 정규화·FastCDC 코드) | `experiments/r5/image_analysis.py` |
| 분석 | Table 8 행 집계(구간 합, 시간 가중 CPU·RSS, Min/Max/95% CI), 모드별 결정 비교표, static·dynamic 하위 단계, 전송·크기 표 | `experiments/r5/analyze.py` |
| 계측 | 시스템 전체 CPU·메모리 열 기본 기록(`MUCA_METRICS_SYSTEM=1`). 경과 시간을 샘플러 정지 전에 측정(이전에는 스레드 종료 대기 최대 10 ms / static 200 ms 포함) | `utils/metrics*.py` |
| 실험 설정 | `table5_muca`, `fig5_transfer(_all)`, `fig6_static`, `a3_dynamic_current/hardened`, `a4_size_template`, `prepare.py --extra-state`, `artifacts_extra`, 장비 ID 기록 | `experiments/r5/` |

재실험 대상과 순서는 `REEXPERIMENT.md`에 정리했다.

### 1-2. 성능 최적화 (3차, 상세는 `PERFORMANCE.md`)

| 항목 | 이전 | 현재 기본값 | 되돌리기 |
|---|---|---|---|
| 서버 HTTPS | Flask 개발 서버(단일 프로세스) | gunicorn 4 프로세스 × 8 스레드 | `MUCA_HTTP_SERVER=flask` |
| 청크 다운로드 | 순차 1개 연결, 재시도 없음 | 병렬 8개(keep-alive 연결 풀), 일시 오류 2회 재시도(해시 불일치는 재시도 안 함) | `MUCA_CHUNK_WORKERS=1`, `MUCA_CHUNK_RETRIES=0` |
| 재조립 | 청크 → 레이아웃 디렉터리 → 정규 tar (이미지 크기만큼 2번 기록) | 청크 → 정규 tar 직접 기록하면서 해시(1번 기록). protected-content 판정은 tar에서 직접 읽음 | `MUCA_IMAGE_FLOW=legacy` |
| static 입력 | `podman load` + `podman save`(docker-archive) | 검증된 target tar를 Trivy·정책 평가가 직접 읽음(서버가 Docker 호환 `manifest.json` 추가) | 〃 |
| dynamic 판정 보정 | — | 런타임 bind mount 파일(`/etc/hosts` 등) 오탐 제외, `--log-driver=k8s-file` 고정 | `policy.json` `diff_ignore`, `common_args` |
| 설치 | `podman load` 한 번 더 | dynamic 단계에서 적재한 이미지를 PASS 후 유지, 설치는 태그 변경만 | 〃 |
| Trivy 캐시 | 실행 간 공유(뒤 실행이 빨라짐) | 하니스가 실행마다 scan 캐시 삭제(실행 독립), 한 실행 안의 4회 호출은 공유 | 설정 `scan_cache_reset: false` |

### 1-3. R5 체크리스트(A1~A3) 보완

| 항목 | 내용 |
|---|---|
| A1 Root | 신뢰 저장소에 두 repository의 root 버전도 저장·검사 |
| A1 저장 시점 | 메타데이터 검증 성공 시점 유지(사용자 확인: 평가 범위는 설치 이전까지) |
| A1 계측 | 버전 비교를 `Stateful Check: Director / Image / CCM` 구간으로 분리 |
| A2 static | config 검사(ENTRYPOINT/CMD/history)를 `Static: config`로 분리. 하위 구간 시계를 단조 시계로 변경 |
| A3 | `dynamic_only.py --report-md`가 "Runtime isolation configuration" 표(항목 / 관찰값 / 목적, timeout 포함) 생성 |

## 2. 서버 쪽 변경

- **정규 OCI 레이아웃/tar**: 업로드 이미지를 정규화(docker 전용 파일 제거, index.json ref 고정)하고 결정적 tar를 target 파일로 쓴다. 차량이 같은 tar를 재구성해 target 해시를 확인할 수 있다. 같은 구성을 다른 이름으로 재배포하면 청크가 완전히 같아진다(complete-reuse 시나리오).
- **버전 단조 증가**: Director per-vehicle targets(이전: 항상 1), snapshot(이전: 항상 1), timestamp(이전: cwd 버그로 사실상 1). stateful baseline에 필요.
- **CCM 필드 추가**: `image`, `ecu`, `image_version`, `layers`, `version`. 서명 키 로드 실패 시 dummy 서명으로 진행하던 동작 제거.
- **Director targets**: `vin`, target별 `delegations.ccm`(CCM 경로), `rollback_authorized` 추가. baseline과 MUCA가 같은 Director 출력을 쓴다.
- **Image repository**: `/images/`(baseline 전체 이미지), `/admin/*`(실험 제어, 토큰), replay 모드(공격자 endpoint 역할로 캡처한 번들 제공).
- `release.py`: ingest / activate / capture / replay. watchdog은 이 모듈을 사용한다.
- MQTT paho 2.x 콜백 API로 통일, IP·인증서 경로를 `config/muca.env`로 분리.

## 3. 추가된 실행 환경

- `muca_common/`: 설정, 정규 tar, 서명 검증, OCI 분석 공용 모듈
- `scripts/`: venv, 서버 시작/정지, 릴리스, 차량 실행, 상태 도구, 환경 기록, 키/인증서
- `deploy/`: Docker compose(Mosquitto + 서버), Mosquitto mTLS 설정
- `artifacts/`: 12개 artifact 빌드 스크립트, 레이어 조합 도구, `manifest.json`(기대 결정)
- `experiments/r5/`: `prepare.py`(초기 상태·replay 번들), `run_experiment.py`(JSONL), `analyze.py`(CSV·LaTeX, 95% CI)
- `tests/`: 단위 테스트 21개 (dynamic 판정은 podman stub으로 검사)

## 4. 다시 측정해야 하는 것 / 수치에 영향

| 항목 | 영향 |
|---|---|
| Chunk-based verification | 청크별 해시 계산, 최종 target 정규 tar 생성·해시 추가 (`Final Target Verification` 별도 기록) |
| Stateless baseline | target 해시 검사 추가 (`Target Verification` 별도 기록, `Download Images`는 이전과 같은 구간) |
| 메타데이터 검증 | 만료·바인딩·CCM 서명 검사 추가 |
| Static | 호출은 동일(Trivy 4회 순차). `timings.tsv`로 하위 구간 기록. **오프라인 기본**(DB 갱신 없음) → 시간 변화 |
| Dynamic | backend가 바뀌면 이전 Fig. 7 수치와 비교 불가. spawner backend를 쓰면 이전 구조 유지 |
| 다운로드 병렬도 | main과 같은 순차(1) 기본값. `MUCA_CHUNK_WORKERS` |

## 5. 그대로 둔 것 (판단 보류, open_questions 참고)

- CPU·RSS는 프로세스 단위 열과 시스템 전체 열을 함께 기록한다. Table 8에 어느 쪽을 쓸지는 결정 필요(원고 수치는 프로세스 단위로 보임).
- 라이선스 정책(AGPL만 FAIL), WARN 목록 대소문자 문제(고치면 benign이 PASS(WARN)이 될 수 있음).
- Director timestamp 만료 단위(시간). `MUCA_TIMESTAMP_EXPIRES_HOURS`로 조정.
- 커밋된 인증서·개인키(main). 새 배포는 `scripts/gen_certs.sh`, `tools/gen_keys.py`로 생성한다.
