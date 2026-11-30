# R5 재실험 필요 항목 정리

- 기준 코드: `r5-revision` 브랜치 (main `31dc7ad1` 이후 R5 구현).
- 목적: 원고가 주장하는 결과와 리뷰어가 요청한 실험(A1~A4)을 **stateless baseline, stateful baseline, MUCA** 세 구성으로 다시 얻는다.
- 원칙: 아래 "재실험 필요"로 표시된 수치는 R5 코드에서 새로 측정한 값만 쓴다. 이전 수치와 섞지 않는다(명세 기본 원칙 3). 원시 로그가 남아 있지 않으므로(Q5 답변) 원고의 모든 수치 표·그림은 새 측정으로 대체한다.

## 0. R5 체크리스트 대응 (2026-12-01)

| 항목 | 준비 상태 | 실행 (RPi) | 남은 것 |
|---|---|---|---|
| A1 stateful baseline | 구현 완료. Root·Timestamp·Snapshot·Targets(+CCM), 두 repository, 검증 성공 시 저장(사용자 확인) | `run_stateless.sh --runs 10`, `run_stateful.sh --runs 10`, `run_stateful_muca.sh --runs 10` | RPi 측정 |
| A2 지표 | layer 구성, Table 8 Min·Max·95% CI, CCM 생성·전송, static 6구간(SBOM/vuln/license/secret/config/policy), 설치 별도 | 위 실행 결과 + `image_analysis.py layers` + `release.sh metrics` | RPi 측정 |
| A3 격리 | 관찰값 기반 격리 설정표, timeout 보정, hardened 프로필 | `dynamic_only.py --report-md/--calibrate`, `run_muca.sh --artifacts benign,runtime_bypass,exec_flow_abuse --profile hardened --runs 10` | RPi에서 실제 이미지로 보정. **원고 당시(k8s spawner) 설정은 코드가 없어 확인 불가** → 새 구현 기준으로 기술 |
| A4 크기 민감도 | 분석 도구·템플릿·추가 초기 상태 준비 | `image_analysis.py pair`, `a4_size_template.yaml` | 같은 앱의 200/500 MB 이미지 제작 |

## 1. 왜 다시 재야 하는가 (코드 변경 → 영향받는 원고 항목)

| 변경 | 영향받는 원고 항목 | 이유 |
|---|---|---|
| 청크 평균 1 MiB → **256 KB** (K1) | Table 2, Fig. 5, Table 8 "Chunk-based" 행 | main 코드는 1 MiB였다. 청크 수, 요청 수, 전송 시간이 모두 달라진다 |
| Director·Image 메타데이터 검사 추가 (만료, 바인딩, threshold, 교차 검증) | Table 8 baseline 행, 메타데이터 단계 시간 | 검사 계산이 추가됐다 |
| baseline target 해시·길이 검사 추가 | Table 8 baseline 행 | `Target Verification` 구간이 생겼다 (`Download Images`와 별도 기록) |
| 청크별 SHA-256, 정규 tar 재구성과 최종 target 검증 추가 | Table 8 "Chunk-based" 행, Fig. 5 | 다운로드 중 해시 계산과 재조립 후 tar 생성·해시가 추가됐다 |
| ΔC를 blob digest → 청크 해시 이력으로, ΔV·rollback 승인, protected-content 판정 추가 | Table 5 (sc_complete_reuse, dns_replay, regression_candidate, nonreg_control) | 판정 근거가 원고 정의대로 바뀌었다. 결정은 같을 것으로 예상하지만 확인해야 한다 |
| **Trivy 오프라인 기본** (`--skip-db-update --skip-java-db-update --offline-scan`, Q4 답변) | Table 8 Static 행, Fig. 6, Table 4 CVE 예시 | DB 갱신 확인·다운로드가 빠져 static 시간이 달라진다. DB 버전이 바뀌면 탐지되는 CVE도 바뀐다 |
| Dynamic: 외부 k8s spawner → **로컬 Podman backend** (Q1 답변) | Table 8 Dynamic 행, Fig. 7, Table 5 runtime 2종 | 실행 구조 자체가 바뀌었다. 이전 수치와 비교할 수 없다 |
| Dynamic 판정 규칙 명시 (probe 기대 종료 코드, 허용 프로세스, 제한 경로, 관찰 불가 시 FAIL) | Table 5 runtime_bypass, exec_flow_abuse, benign | 정책 파일(`Primary_ECU/dynamic/policy.json`) 기준으로 결정이 난다 |
| **성능 최적화** (gunicorn 서버, 병렬 청크 8개, 청크→tar 직접 재조립, static이 target tar 직접 읽기, 이미지 적재 1회, 실행마다 Trivy scan 캐시 삭제; `PERFORMANCE.md`) | Table 8 전송·static·dynamic·설치 행, Fig. 5, Fig. 6, Fig. 7 | 같은 검사를 다른 I/O 경로로 수행한다. 원고 588.8 s / 335.3 s는 순차 다운로드 기준이다 |
| 계측: 시스템 전체 CPU·메모리 열 기본 기록, 경과 시간을 샘플러 정지 **전**에 측정 | Table 8 모든 행 | 이전 코드는 샘플러 스레드 종료 대기(최대 10 ms, static 200 ms)가 경과 시간에 들어갔다. 원고 수치 규모에서는 무시할 수준이지만 방법이 바뀌었으므로 섞지 않는다 |
| 서버 메타데이터 version 단조 증가, timestamp 만료 168시간 | (stateless 결정 영향 없음) | stateful baseline에 필요. 재측정 이유로 따로 들 필요는 없다 |

재측정이 **필요 없는** 원고 항목: Table 7(플랫폼 비교, 측정 아님), 정책·위협 모델 서술(III, IV), Table 1·3 등 설계 표. 다만 III-A·V-A2·V-C의 구현 서술은 R5 코드와 맞는지 `CHANGES_R5.md` 기준으로 문장 확인이 필요하다.

## 2. 원고·응답서 항목별 실험 계획

| # | 원고/응답서 항목 | 무엇을 얻나 | 설정 파일 (`experiments/r5/configs/`) 또는 도구 | 회수 |
|---|---|---|---|---|
| E0 | 회귀 확인 (명세 1-6) | 하니스·상태 복원이 원고 결정과 맞는지 | `regression_check.yaml` | 3 |
| E1 | **Table 5** (MUCA 12개 결정) | artifact별 결정·사유 코드, 10/10 일치 | `table5_muca.yaml` (stateless+muca, 전체 파이프라인) | 10 |
| E2 | **Table 8** (단계별 시간·CPU·RSS) + Min/Max/95% CI (A2) | baseline 행, all-chunk 행, static 행, dynamic 행 | `table8_all_chunks.yaml` (benign, all-chunk, 전체) | 10 |
| E3 | **Fig. 5** (all vs dedup 전송) | 전송 시간, 청크 수, 바이트 | `fig5_transfer.yaml`, `fig5_transfer_all.yaml` (전송까지만) + `image_analysis.py pair` | 10 |
| E4 | **Fig. 6** (static 6종 지연) + static 하위 단계 (A2) | SBOM / vuln / license / secret / policy 구간 | E1 결과에서 추출 가능. 따로 돌릴 때 `fig6_static.yaml` | 10 |
| E5 | **Fig. 7** (dynamic 하위 단계) | image loading / container startup / runtime verification / 잔여 구간 | E1·E2 결과에서 추출 (`dynamic_substeps.csv`) | 10 |
| E6 | **A1 결정 비교표** (stateless / stateful / stateful+muca) | 모드별 결정·사유, 신뢰 메타데이터 크기 | `a1_stateful_matrix.yaml` (빠른 판정: `a1_metadata_matrix.yaml`) | 10 |
| E7 | **A1 Table 8 stateful 행** | stateful baseline 시간·CPU·RSS | E6의 benign × stateful 실행 | 10 |
| E8 | **A2-1 이미지 구성** (Table 2 옆) | layer 수, layer별 압축·비압축 크기 | `experiments/r5/image_analysis.py layers` (실험 불필요) | — |
| E9 | **A2-2 CCM 생성·전송** | 서버 청킹·해시·직렬화·서명 시간, CCM 크기, 차량 CCM 다운로드 시간 | 서버 `scripts/release.sh metrics > ccm_metrics.csv`, 차량은 모든 MUCA 실행에서 `CCM Download` 기록 | — |
| E10 | **A3-1 현재 격리 설정** (R2 #1, R4 #4) | 실제 적용된 `podman inspect` 값, `podman info` | `Primary_ECU/tools/dynamic_only.py <benign tar> --runs 1 --report-md docs/r5/a3_isolation_current.md` | 1 |
| E11 | **A3-3 timeout 근거** | 기동·시나리오 최대값, 권장 timeout (2 × 최대) | `dynamic_only.py <benign tar> --runs 10 --calibrate calib.json` | 10 |
| E12 | **A3-4 hardened 재측정** | 결정 동일 여부, dynamic 시간 변화, 잔여물 없음 | 빠름: `dynamic_only.py --profile hardened` (5개 artifact). 전체: `a3_dynamic_hardened.yaml` / `a3_dynamic_current.yaml` | 10 |
| E13 | A4 크기 민감도 (선택) | 크기별 청크·신규 청크·중복 제거율·CCM 크기, 전송·static·loading 시간 | `image_analysis.py pair` + `a4_size_template.yaml` + `prepare.py --extra-state` | 5~10 |

분석은 모두 같은 명령으로 만든다.

```bash
.venv/bin/python experiments/r5/analyze.py experiments/r5/results/raw/<config>_*.jsonl --out experiments/r5/results/summary/<config>
```

출력: `decisions`, `mode_matrix`(모드별 결정 비교표), `stages`, `table8`(.csv/.tex), `static_substeps.csv`, `dynamic_substeps.csv`, `transfer.csv`, `sizes.csv`.

## 3. 측정 전에 RPi에서 처음 확인해야 하는 것

podman·trivy 경로는 PC의 podman 컨테이너에서 테스트 이미지로 12개 artifact 모두 기대 결정과 일치함을 확인했다(`PERFORMANCE.md` 4-1). RPi에서는 arm64·실제 Head Unit 이미지·시간을 확인한다. 순서:

0. 성능 설정 확정 (`PERFORMANCE.md` 3절): podman 저장소 드라이버 `overlay` 확인, `bench_transfer.py`로 `MUCA_CHUNK_WORKERS` 결정, `perf_flow_optimized/legacy.yaml` 비교로 `MUCA_IMAGE_FLOW` 결정.

1. `scripts/vehicle_setup.sh --trivy-db`: vuln DB와 Java DB를 받고 `logs/trivy_db_*.json`에 DB 버전을 남긴다. 이후 static은 오프라인으로만 돈다. DB가 없으면 static이 `STATIC_TOOL_ERROR`로 끝난다.
2. `artifacts/build_artifacts.sh`: 12개 artifact 생성 (`artifacts/artifacts.env`에 실제 v1·v2 기반 이미지 태그 필요).
3. `podman load`로 정규 OCI tar(서버 `image_storage/<stem>.tar`)가 적재되는지: `dynamic_only.py`에 그 tar를 넣어 1회 실행.
4. **Dynamic 정책 보정 (E11)**: benign으로 `--calibrate`를 돌려 다음을 확정한다.
   - `allowed_processes`: benign 실행에서 보이는 프로세스(`calib.json`의 `processes_seen`)를 반영한다.
   - `ready`: Head Unit 앱이 떠 있음을 나타내는 프로세스 이름이나 로그 줄. 비워 두면 컨테이너가 running 상태가 된 시점까지만 "container startup"으로 잰다.
   - `startup_timeout_sec`, `probe_timeout_sec`, `MUCA_DYNAMIC_TIMEOUT_SEC`: 권장값을 반영한다.
   - headless(`QT_QPA_PLATFORM=offscreen`)에서 앱이 종료되지 않고 계속 실행되는지 확인한다. 컨테이너가 끝나 버리면 프로세스를 관찰할 수 없어 `RUNTIME_NOT_OBSERVABLE`로 FAIL이 난다(정책 `require_running`).
5. E0 회귀 확인 → 결정이 Table 5와 같으면 캠페인을 시작한다.

정책 파일을 바꾸면 그 뒤의 dynamic 수치만 쓴다. 정책 파일은 결과 JSONL의 `git_commit`과 함께 커밋해 둔다.

## 4. 장비 시간 추정과 권장 순서

원고 수치를 기준으로 한 대략적인 회당 시간(장비·이미지·DB에 따라 달라진다):

| 경로 | 회당 시간 |
|---|---|
| baseline (stateless·stateful): 메타데이터 + 860 MB 다운로드 + target 검증 | 약 1~2분 |
| MUCA, 이력 단계에서 거부 (sc_complete_reuse, dns_replay) | 약 1분 |
| MUCA, 전송 후 protected-content에서 거부 (regression_candidate) | 약 6~7분 |
| MUCA, static에서 거부 (static 4종) | 약 8~9분 |
| MUCA, 전체 (benign, nonreg_control, vuln_package, runtime 2종) | 약 23~27분 |

| 순서 | 실험 | 대략 시간 (10회) | 비고 |
|---|---|---|---|
| 1 | E10, E11 (격리 설정·보정) | 3~4시간 | B2·응답서 R2/R4에 먼저 공유 |
| 2 | E0 회귀 확인 | 2~3시간 | |
| 3 | E2 Table 8 (all-chunk 전체) | 약 5시간 | Table 8 static·dynamic 행, Fig. 7도 여기서 |
| 4 | E3 Fig. 5 (전송만, all/dedup × baseline/MUCA) | 약 3시간 | |
| 5 | E1 Table 5 (stateless+muca 12종) | 약 28시간 | Fig. 6, Fig. 7, static 하위 단계도 여기서 |
| 6 | E6 A1 (stateless, stateful, stateful+muca) | 약 34시간 | stateful+muca가 대부분(E1과 같은 경로) |
| 7 | E12 hardened (`dynamic_only`, 5종) | 약 13시간 | 전체 파이프라인으로 하면 약 22시간 |
| 8 | E13 A4 (선택) | 크기 수에 비례 | |

E1(stateless+muca)과 E6의 stateful+muca는 dns_replay를 빼면 같은 경로를 다시 도는 것이다. 장비 시간이 부족하면 다음 중 하나를 고른다 (사람이 결정).

- **(a)** E1과 E6를 모두 10회 돈다. 약 62시간.
- **(b)** E6의 stateful+muca는 전체 파이프라인으로 3회만 돌고 결정 일치만 보고한다. 시간 수치는 E1·E2(stateless+muca)를 쓴다. 약 40시간.

## 5. 남은 사람 결정 (측정 결과에 영향)

| 항목 | 현재 기본값 | 결정할 것 |
|---|---|---|
| CPU·RSS 기준 (Q-M1) | 프로세스 단위(기존) + 시스템 전체 열 동시 기록 | Table 8 각주는 "system-wide"인데 원고 수치(RSS 44~170 MB)는 프로세스 단위 값으로 보인다. 표에 어느 열을 쓰고 각주를 어떻게 고칠지 |
| 격리 프로필 최종 선택 (명세 4-5) | `current` (`--read-only`) | `hardened` 채택 시 E1·E2·E6 dynamic 수치를 hardened로 잴지, 분리 보고할지 |
| 캠페인 범위 | — | 4절 (a)/(b), A4 수행 여부 |
| 다운로드 병렬도 (K2) | 8 (사용자 지시로 성능 최적화 우선) | RPi 벤치마크로 최종값 결정. 원고 수치(순차)와 비교할 때는 `MUCA_CHUNK_WORKERS=1`, `MUCA_HTTP_SERVER=flask`로 따로 측정할 수 있다 |
| 이미지 I/O 흐름 | optimized | RPi에서 legacy와 비교 후 결정 |
| license 정책 (Q-S1, Q-S2) | AGPL만 FAIL | **확인됨**: license artifact가 `STATIC_FORBIDDEN`에도 걸린다(첫 사유). artifact를 고칠지, 사유를 둘 다 보고할지 |
| RPi 시계 (K9) | — | NTP 동기화 (만료 검사가 시계에 의존) |
| 커밋된 개인키 (K8) | 새 배포는 키 재생성 | `main` 이력 정리 여부 |
