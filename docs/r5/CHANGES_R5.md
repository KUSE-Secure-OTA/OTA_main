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
| V-C dynamic | 외부 k8s spawner만 | 로컬 Podman backend(읽기 전용 rootfs, 검증 probe, `podman top`·`/proc`, 쓰기 감지, Fig. 7 하위 구간) + 기존 spawner 선택 가능 | `ecu/dynamic.py`, `Primary_ECU/dynamic/policy.json` |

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
- `tests/`: 단위 테스트 15개

## 4. 다시 측정해야 하는 것 / 수치에 영향

| 항목 | 영향 |
|---|---|
| Chunk-based verification | 청크별 해시 계산, 최종 target 정규 tar 생성·해시 추가 (`Final Target Verification` 별도 기록) |
| Stateless baseline | target 해시 검사 추가 (`Target Verification` 별도 기록, `Download Images`는 이전과 같은 구간) |
| 메타데이터 검증 | 만료·바인딩·CCM 서명 검사 추가 |
| Static | 호출은 동일(Trivy 4회). `timings.tsv`로 하위 구간 기록. `TRIVY_EXTRA_ARGS`는 기본 비어 있음 |
| Dynamic | backend가 바뀌면 이전 Fig. 7 수치와 비교 불가. spawner backend를 쓰면 이전 구조 유지 |
| 다운로드 병렬도 | main과 같은 순차(1) 기본값. `MUCA_CHUNK_WORKERS` |

## 5. 그대로 둔 것 (판단 보류, open_questions 참고)

- CPU·RSS는 프로세스 단위(원고 각주는 system-wide). `MUCA_METRICS_SYSTEM=1`로 시스템 전체 열을 추가로 기록할 수 있다.
- 라이선스 정책(AGPL만 FAIL), WARN 목록 대소문자 문제(고치면 benign이 PASS(WARN)이 될 수 있음).
- Director timestamp 만료 단위(시간). `MUCA_TIMESTAMP_EXPIRES_HOURS`로 조정.
- 커밋된 인증서·개인키(main). 새 배포는 `scripts/gen_certs.sh`, `tools/gen_keys.py`로 생성한다.
