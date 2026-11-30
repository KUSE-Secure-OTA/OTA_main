# A2 지표 정의와 측정 방법

모든 차량 측 구간은 Primary ECU 프로세스에서 `time.perf_counter()`(단조 시계)로 잰다(ms). Static 하위 구간은 `run_all.sh`에서 `/proc/uptime`(단조, 10 ms 해상도)으로 잰다. 벽시계(`date`)는 NTP 보정 때 값이 튀어서 쓰지 않는다(PC 테스트에서 3 s 오차 확인). 구간이 끝날 때 한 행을 `metrics_*.tsv`에 쓰고, 하니스가 실행별 JSONL에 옮긴다.

## 자원 지표

| 열 | 정의 |
|---|---|
| `cpu_avg_pct`, `rss_avg_mb`, `rss_max_mb` | Primary ECU 프로세스(static은 프로세스 + 자식 트리)의 CPU %, RSS. 샘플 간격 0.01 s (static 0.2 s). 기존 방식 그대로 |
| `sys_cpu_avg_pct`, `sys_mem_used_avg_mb`, `sys_mem_used_max_mb` | 같은 구간의 시스템 전체 CPU %와 사용 메모리(`psutil.virtual_memory().used`). 0.05 s 간격(static 0.2 s). 구간이 간격보다 짧으면 비어 있다 |

Table 8 행 값(`analyze.py` `TABLE8_ROWS`): 한 실행에서 행에 속한 구간들의 시간을 더하고, CPU·RSS 평균은 구간 시간으로 가중 평균, RSS 최대는 최댓값을 쓴다. 실행 간 mean, SD, Min, Max, 95% CI(t 분포, n=10이면 t = 2.262)를 계산한다.

| Table 8 행 | 포함 구간 |
|---|---|
| Metadata verification | Director / Image Metadata Verification, Cross check, CCM Download, Delegated CCM Verification |
| Stateful metadata check (A1) | Stateful Check: Director / Image / CCM, Trusted Metadata Commit |
| Image transfer (baseline) | Download Images, Target Verification |
| Chunk-based verification | Download Chunks, Reassemble chunks, Final Target Verification |
| History + protected-content | History Comparison, Protected-Content Check |
| SBOM static verification | Static Verification (Prepare Static Archive는 별도 구간) |
| Dynamic verification | Dynamic Verification |
| Install (별도 보고) | Build container image / Install, Commit History |

## 하위 구간

| 지표 | 위치 | 기록 이름 |
|---|---|---|
| CCM 생성 (서버) | 정규화, 정규 tar, FastCDC 청킹·해시, CCM 직렬화, 서명 | `release.sh metrics` 열 `extract_normalize_sec` … `ccm_sign_sec`, `ccm_bytes` |
| CCM 전송 (차량) | delegated Targets 다운로드 | `CCM Download`, `info.ccm_wire_bytes` |
| 이력 비교 | 다운로드 전 ΔV·ΔC 판정 | `History Comparison` |
| protected-content | 재조립 후 | `Protected-Content Check` |
| Static 하위 단계 | Trivy 4회 순차 호출, config 검사(ENTRYPOINT/CMD/history), 나머지 정책 평가 | `Static: sbom / vuln / license / secret / config / policy` |
| Dynamic 하위 단계 (Fig. 7) | image loading, container startup, runtime verification, teardown; runtime 안의 scenario(probe)·observation | `Dynamic: …` |
| 신뢰 메타데이터 크기 (A1) | stateful 저장 파일 bytes | `info.trusted_store_bytes` |

## 원고 VI-A·VI-C 문장 초안

> Per-stage latency was measured on the Primary ECU with a monotonic clock and logged at stage completion. CPU utilization and resident memory of the update client were sampled during each stage (every 10 ms; 200 ms for the static stage, including child processes), and system-wide CPU utilization and used memory were recorded alongside. Each configuration was executed ten times after restoring the initial vehicle state; we report mean, standard deviation, minimum, maximum, and the 95% confidence interval of the mean (t-distribution).
