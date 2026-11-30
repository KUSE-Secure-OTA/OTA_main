# A1 설계: Stateful Uptane baseline

## 저장 내용

`Primary_ECU/state/trusted_metadata.json`

```json
{"schema": 1, "repos": {
  "director": {"timestamp": {"version": 41, "sha256": "...", "expires": "..."}, "snapshot": {...}, "targets": {...}},
  "image":    {"timestamp": {...}, "snapshot": {...}, "targets": {...},
               "delegated:targets/ivi/ivi_image/ivi_2.0.0.json": {...}}}}
```

- 저장소별(Director / Image), 역할별(root, timestamp, snapshot, targets, delegated Targets 문서별)로 마지막으로 신뢰한 `version`, canonical `signed`의 SHA-256, `expires`.
- delegated Targets(CCM)는 이미지별 별도 문서이므로 문서 경로를 키로 쓴다.
- root는 차량에 프로비저닝된 로컬 파일이며 회전(rotation)은 구현 범위 밖이다. 그래도 다른 역할과 같은 규칙으로 버전을 저장·검사한다(R5 체크리스트 A1: Root·Timestamp·Snapshot·Targets).

## 검사 규칙

기존 서명·만료·버전 연결·바인딩·교차 검증을 모두 통과한 뒤에 적용한다.

| 조건 | 결정 | 사유 코드 |
|---|---|---|
| 새 version < 저장된 version | 거부 | `METADATA_ROLLBACK` |
| 새 version = 저장된 version, 내용 다름 | 거부 | `METADATA_SAME_VERSION_MISMATCH` |
| 새 version = 저장된 version, 내용 같음 | 통과 | — |
| 새 version > 저장된 version | 통과 | — |
| 저장 파일 없음 | 거부(fail-closed) | `TRUSTED_STATE_MISSING` |
| 저장 파일 손상 | 거부(fail-closed) | `TRUSTED_STATE_CORRUPT` |

최초 프로비저닝: `scripts/state.sh init-trust` (또는 `Prime_ECU.py --init-trusted-store`).

## 저장 시점

**메타데이터 검증 성공 시점**(Uptane 표준 동작). 2026-12-01 사용자 확인: 평가 목표가 "설치 이전까지의 검증 성공"이므로 설치 성공 시점이 아니라 이 시점을 유지한다. 한 업데이트 주기의 모든 메타데이터(Director 3개, Image 3개, MUCA 모드에서는 CCM)가 검증된 뒤 한 번에 저장한다. 설치 성공 여부와 무관하다. 따라서 메타데이터 검증 후 MUCA 단계에서 거부된 경우에도 신뢰 메타데이터는 갱신된다(콘텐츠 이력은 갱신되지 않는다).

원자적 저장: 임시 파일 → `fsync` → `rename` → 디렉터리 `fsync`. 저장 후 파일 크기(bytes)를 결과 JSON `info.trusted_store_bytes`에 기록한다.

## 계측

버전 비교는 서명·만료·바인딩 검증과 분리해 `Stateful Check: Director / Image / CCM` 구간으로 기록하고, 저장은 `Trusted Metadata Commit` 구간이다. `analyze.py`의 Table 8 행 "Stateful metadata check (A1)"가 이 네 구간의 합이다. 저장 파일 크기는 `sizes.csv`의 `trusted_store_bytes`.

PC 테스트(2026-11-30, 3개 설정 × 12개 × 2회 = 72/72 일치)에서 저장 파일은 stateful 1,360 B, stateful+MUCA 1,559 B(CCM 항목 포함)였다.

## 서버 쪽 전제

stateful 검사가 정상 업데이트를 막지 않도록 Director per-vehicle targets·snapshot, Image snapshot·timestamp의 version이 단조 증가하도록 고쳤다(이전에는 1로 고정). 이 변경은 stateless baseline의 판정에는 영향이 없다.

## 모드

`--baseline-mode stateless|stateful` × `--muca|--no-muca` → `stateless`, `stateful`, `stateless+muca`, `stateful+muca`.

## 로컬 검증 결과 (WSL2, 소형 테스트 이미지, metadata+transfer 단계)

| artifact | stateless | stateful | stateless+muca | stateful+muca |
|---|---|---|---|---|
| benign | PASS | PASS | PASS | PASS |
| sc_complete_reuse | PASS | PASS | FAIL `NO_NOVEL_CHUNK` | FAIL `NO_NOVEL_CHUNK` |
| dns_replay | PASS | FAIL `METADATA_ROLLBACK` | FAIL `UNAUTHORIZED_ROLLBACK` | FAIL `METADATA_ROLLBACK` |

## 원고 III-A 문장 초안

> The stateful baseline additionally persists, per repository and per role, the version and digest of the most recently trusted metadata. After signature, expiration, binding and cross-repository checks succeed, metadata with a lower version than the stored one, or with the same version but different content, is rejected; otherwise the trusted state is updated atomically when metadata verification completes, independently of installation.
