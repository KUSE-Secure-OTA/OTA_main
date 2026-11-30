# R5 성능 최적화와 PC 기능 검증 결과

원고 Table 8과 Fig. 7에서 시간이 가장 많이 드는 부분은 청크 전송(588.8 s / 335.3 s), dynamic의 이미지 적재(719.6 s)와 컨테이너 기동(111.2 s)이다. 아래 최적화는 모두 **검증 내용(무엇을 검사하는지)은 그대로 두고** 같은 검사를 더 빨리 하도록 바꾼 것이다. 바꾼 뒤의 수치는 다시 측정해야 하며, 이전 수치와 섞지 않는다.

## 1. 바꾼 것

| # | 대상 | 이전 | 현재 기본값 | 설정 |
|---|---|---|---|---|
| P1 | 서버 HTTPS | Flask 개발 서버(단일 프로세스) | gunicorn 멀티 프로세스(4 프로세스 × 8 스레드) | `MUCA_HTTP_SERVER=gunicorn\|flask`, `MUCA_HTTP_WORKERS`, `MUCA_HTTP_THREADS` |
| P2 | 청크 다운로드 | 순차 1개 연결, 재시도 없음 | 병렬 8개(keep-alive 연결 풀), 전송 오류만 2회 재시도 | `MUCA_CHUNK_WORKERS`, `MUCA_CHUNK_RETRIES` |
| P3 | 재조립 | 청크 → 레이아웃 디렉터리 → 정규 tar (이미지 크기만큼 2번 기록) | 청크 → 정규 tar 직접 기록 + 동시에 해시 (1번 기록). protected-content 판정은 tar에서 직접 읽음 | `MUCA_IMAGE_FLOW=optimized\|legacy` |
| P4 | static 입력 | `podman load` + `podman save`로 docker-archive 생성 | 검증된 target tar를 Trivy·정책 평가가 직접 읽음. 이를 위해 서버가 정규 레이아웃에 Docker 호환 `manifest.json`을 넣는다(`docker save` 25+와 같은 형식) | 〃 |
| P5 | 설치 | 설치 때 `podman load` 한 번 더 | dynamic 단계에서 적재한 이미지를 PASS일 때만 유지하고, 설치는 태그 변경만 | 〃 |
| P6 | 측정 독립성 | Trivy scan 캐시가 실행 간에 남아 뒤 실행이 빨라질 수 있음 | 하니스가 실행마다 scan 캐시만 삭제(DB 유지). 한 실행 안의 Trivy 4회 호출은 캐시 공유 | 설정 YAML `scan_cache_reset` |
| P7 | 기록 | — | 결과 JSON에 `chunk_workers`, `image_flow` 기록 | — |

보안 측면: P2는 청크마다 SHA-256을 계속 검사하고 해시 불일치는 재시도하지 않는다. P3은 같은 정규 tar를 만들어 target 해시·길이를 비교한다(단위 테스트로 바이트 단위 동일 확인). P5는 FAIL·중단 시 적재된 이미지를 지운다.

## 2. PC에서 측정한 결과 (WSL2, 87 MB 테스트 이미지, 참고용)

RPi 수치가 아니다. 경향만 본다.

### 2-1. 청크 전송 (359청크, `experiments/r5/bench_transfer.py`)

요청마다 20 ms 지연을 넣은 프록시로 네트워크 왕복을 흉내 냈다.

| 서버 | 클라이언트 동시 요청 1 | 4 | 8 | 16 |
|---|---|---|---|---|
| Flask 개발 서버 (이전) | 26.2 s | 8.5 s | 8.4 s | 8.4 s |
| gunicorn (현재) | 8.5 s | 2.3 s | 1.2 s | 0.7 s |

- 이전 서버는 동시 요청을 늘려도 약 4개 이상에서 빨라지지 않았다(단일 프로세스).
- 이전 서버는 순차일 때도 3배 느렸다. 연결을 재사용하지 못해 요청마다 TLS 연결을 다시 맺는 것으로 보인다. 원고의 요청당 약 173 ms(588.8 s / 3,394)가 여기서 나왔을 가능성이 있다(RPi에서 확인 필요).

### 2-2. 이미지 I/O 흐름 (benign, all-chunk, 3회 평균)

| 구간 | legacy | optimized |
|---|---|---|
| Reassemble + Final Target Verification | 175 ms | 149 ms |
| Prepare Static Archive (load + save) | 569 ms | 없음 |
| Static Verification | 554 ms | 1,439 ms |
| Dynamic: Image Loading | 131 ms | 131 ms |
| Install | 153 ms | 31 ms |

- static은 optimized가 더 느렸다. Trivy가 gzip 압축 레이어를 4번 호출마다 풀기 때문이다(legacy는 save된 비압축 docker-archive를 읽음).
- PC는 디스크가 빨라 쓰기 절감 효과가 작게 보인다. RPi(MicroSD)는 쓰기가 느리고 CPU도 느리므로 어느 쪽이 나은지 **RPi에서 `perf_flow_optimized.yaml` / `perf_flow_legacy.yaml`로 비교한 뒤 기본값을 정한다.**

## 3. RPi에서 먼저 확인할 것 (성능에 가장 큰 영향)

1. **podman 저장소 드라이버가 `overlay`인지** (`scripts/vehicle_setup.sh`가 경고를 출력한다). `vfs`이면 이미지 적재 때 레이어를 통째로 복사하고, 컨테이너마다 rootfs 전체를 복사한다. 원고의 Image Loading 720 s, Container Startup 111 s가 이 때문일 가능성이 있다.
2. 청크 동시 요청 수:

```bash
.venv/bin/python experiments/r5/bench_transfer.py --stem ivi_2.0.0 --workers 1,4,8,16 --repeat 3
```

가장 빠른 값을 `config/muca.env`의 `MUCA_CHUNK_WORKERS`에 넣는다.

3. 이미지 I/O 흐름 비교:

```bash
.venv/bin/python experiments/r5/run_experiment.py experiments/r5/configs/perf_flow_optimized.yaml
```

```bash
.venv/bin/python experiments/r5/run_experiment.py experiments/r5/configs/perf_flow_legacy.yaml
```

## 4. PC에서 podman·trivy 기능 검증 (RPi 없이)

`scripts/vehicle_container_test.sh`가 podman·trivy·Python이 든 privileged 컨테이너를 띄워 차량 역할을 한다(x86, 시간 비교 불가). 서버는 같은 PC에서 `MUCA_BROKER_HOST=127.0.0.1`로 띄운다.

```bash
scripts/vehicle_container_test.sh up
```

```bash
scripts/vehicle_container_test.sh bases          # 망에서 HTTP apt가 막히면: bases https://mirror.kakao.com/ubuntu
```

```bash
scripts/vehicle_container_test.sh exec artifacts/build_artifacts.sh
```

그다음 서버에서 `artifacts/out/*.tar`를 ingest하고, `exec python3 experiments/r5/prepare.py --fresh`, `exec python3 experiments/r5/run_experiment.py <config>` 순서로 실행한다.

`artifacts/testbase/`의 기반 이미지는 Ubuntu 22.04에 계속 실행되는 `Head_Unit_app` 스크립트와 더미 에셋을 넣은 대체 이미지다. 실제 Head Unit(Qt) 앱의 headless 동작은 RPi에서 실제 이미지로 확인해야 한다.

### 4-1. 2026-11-30 검증 결과 (podman 6.2.1, trivy 0.76.2, crun, cgroup v2)

`stateless+muca`, 전체 파이프라인(metadata → transfer → static → dynamic → install), Flask·gunicorn 서버 각각 1회:

| artifact | 결정 | 기대와 일치 |
|---|---|---|
| benign, nonreg_control | PASS (설치까지) | ✓ |
| sc_complete_reuse | FAIL `NO_NOVEL_CHUNK` | ✓ |
| dns_replay | FAIL `UNAUTHORIZED_ROLLBACK` | ✓ |
| regression_candidate | FAIL `REVOKED_LAYER_EFFECTIVE` | ✓ |
| forbidden_component / secret_leak / malicious_entrypoint | FAIL `STATIC_FORBIDDEN` / `STATIC_SECRET` / `STATIC_ENTRYPOINT` | ✓ |
| license_violation | FAIL, 사유 `STATIC_FORBIDDEN` + `STATIC_LICENSE` | ✓ (아래 참고) |
| vuln_package | PASS(WARN) | ✓ |
| runtime_bypass | FAIL `RUNTIME_OUTCOME_MISMATCH` | ✓ |
| exec_flow_abuse | FAIL `RUNTIME_UNEXPECTED_PROC` (+ 읽기 전용 쓰기 시도 감지) | ✓ |

baseline(stateless, stateful)에서 benign, dns_replay, sc_complete_reuse도 기대와 같았다(stateful만 dns_replay를 `METADATA_ROLLBACK`으로 거부).

이 검증에서 찾아 고친 문제:

| 문제 | 수정 |
|---|---|
| Trivy가 OCI 형식 tar(`--input`)를 읽지 못함 | 서버 정규 레이아웃에 Docker 호환 `manifest.json` 추가 (P4) |
| `--read-only`에서도 런타임이 `/etc/hosts` 등을 bind mount해 `podman diff`가 `C /etc`를 보고 → benign이 쓰기 위반으로 오탐 | 런타임 관리 파일(`diff_ignore`)과 그 상위 디렉터리 표시는 증거에서 제외 |
| podman 로그 드라이버가 journald인데 journald가 없으면 `podman logs`가 비어 쓰기 오류 문구를 못 읽음 | 검증 컨테이너에 `--log-driver=k8s-file` 고정 (`common_args`) |
| 최신 Python(3.15에서 확인)에서 `ssl.PROTOCOL_TLSv1_2`가 없어 MQTT 연결 실패 (RPi의 3.11은 영향 없음) | TLS 1.2 이상을 강제하는 공용 SSLContext(`muca_common/tls.py`) |
| 설치 시 `podman untag <ref>`가 모든 태그를 지움 | 해당 이름만 제거 |

확인된 사실 (열린 질문 Q-S1): license_violation artifact(`Containerfile.agpl`)는 `dpkg-dev` 설치로 금지 컴포넌트에도 걸린다. 첫 사유 코드가 `STATIC_FORBIDDEN`이 된다. 원고 Table 5에서 "License Policy Violation"으로 쓰려면 artifact에서 금지 컴포넌트가 들어오지 않게 하거나, 사유를 둘 다 적어야 한다.
