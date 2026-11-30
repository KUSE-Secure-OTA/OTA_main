> **R5 (r5-revision)**: 팀원용 A1~A4 수행 가이드는 [docs/r5/TEAM_GUIDE_A1-A4.md](docs/r5/TEAM_GUIDE_A1-A4.md), RPi 실행 절차와 구성별 스크립트는 [docs/r5/RPI_PROCEDURE.md](docs/r5/RPI_PROCEDURE.md), 구성 요소 참고는 [docs/r5/RUNBOOK.md](docs/r5/RUNBOOK.md),
> 원고와 맞춘 변경 내역은 [docs/r5/CHANGES_R5.md](docs/r5/CHANGES_R5.md)를 본다.
> IP·인증서·모드 설정은 `config/muca.env`로 옮겨졌으므로 아래의 "IP 수정" 절차는 더 이상 필요 없다.

# Secure OTA System Setup & Execution Guide

본 문서는 **국민대학교 자동차융합대학 차량보안동아리 KUSE 2025-2  
`Secure OTA` 프로젝트**의 OTA 시스템 구성, 동작 구조, 실행 방법을 설명합니다.

---

## 1. 시스템 개요

본 프로젝트는 **Uptane 기반 Secure OTA 아키텍처**를 구현하며, 다음과 같은 구성 요소로 이루어져 있습니다.

| 구성 요소 | 역할 |
|---------|------|
| OEM Server | 컨테이너 이미지 Chunk 분할 및 Global Target 메타데이터 생성 |
| Image Repository | Chunk 저장 및 Manifest / Snapshot / Timestamp 제공 |
| Director Repository | Vehicle 상태 기반 Target 선별 및 Vehicle 전용 메타데이터 생성 |
| Primary ECU | OTA 요청, 메타데이터 검증, 이미지 다운로드 및 실행 |

---

## 2. 구성 요소별 설명

### 2.1 OEM Server (`chunking_watchdog.py`)

OTA 업데이트 대상 **컨테이너 이미지 압축 파일**을 감시하고,  
**FastCDC 기반 Chunk 분할** 및 **Manifest 생성**을 수행합니다.

**주요 디렉터리**
- `OTA_Director_Server/src_add/stage` : OTA 이미지 업로드 디렉터리

**동작 절차**
1. 컨테이너 이미지 FastCDC 기반 Chunk 분할 및 중복 제거
2. Global Target 메타데이터 생성
3. Image / Director Repository로 이미지 및 메타데이터 배포
4. Image Repository의 Chunk 및 Manifest 갱신

---

### 2.2 Image Repository (`Image_Repository_ver2.py`)

OTA 이미지 Chunk와 메타데이터를 관리 및 제공하는 서버입니다.

**주요 디렉터리**
- `OTA_Director_Server/Image_Repo/chunk_storage` : Chunk 저장소
- `OTA_Director_Server/Image_Repo/meta` : Manifest 및 메타데이터

**동작 절차**
1. Target 메타데이터 변경 시 Snapshot → Timestamp 메타데이터 순차 갱신
2. Flask 서버를 통해 Chunk 및 메타데이터 제공
3. Vehicle 메타데이터 요청 시 Timestamp 및 Base URL MQTT 전달
4. 기타 메타데이터 및 Chunk 파일은 HTTPS 제공

---

### 2.3 Director Repository (`main.py`)

Vehicle 상태 정보를 기반으로 **Vehicle 전용 업데이트 메타데이터**를 생성합니다.

**동작 절차**
1. Vehicle이 Publish한 VVM 수신
2. Global Target 메타데이터와 VVM 비교
3. Vehicle에 필요한 Target만 포함한 Target 메타데이터 생성
4. Snapshot 및 Timestamp 메타데이터 생성
5. 모든 메타데이터를 MQTT로 Vehicle에 Publish

---

### 2.4 Primary ECU (`Primary_ECU.py`)

OTA 요청, 검증, 다운로드 및 실행을 담당하는 ECU 측 구성 요소입니다.

**주요 디렉터리**
- `Primary_ECU/downloads` : 다운로드된 메타데이터 및 Chunk 저장

**동작 절차**
1. VVM Publish
2. Director Repository 메타데이터 서명 검증
3. Image Repository 메타데이터 서명 검증
4. Director / Image Target 메타데이터 교차 검증
5. Manifest 및 Chunk 다운로드
6. 컨테이너 이미지 재구성 및 실행

---

## 3. 컨테이너 이미지 준비

IVI 이미지는 Multi-Architecture(amd64 / arm64) 컨테이너 이미지로 빌드되어 있으며,  
OTA Chunking을 위해 OCI Archive 형식으로 변환하여 사용합니다.

```bash
# 아키텍처별 이미지 Pull
podman pull --arch arm64 hanbin6157/seame_hu_app:0.0.0
podman pull --arch amd64 hanbin6157/seame_hu_app:0.0.0

# OCI Archive 형식으로 저장
podman save --format oci-archive -o ivi_0.0.0.tar.xz seame_hu_app:0.0.0
```

---

## 4. 프로젝트 실행 방법

### 📌 Step 1. MQTT / HTTP 인증서 생성 및 배치

MQTT 브로커 및 Flask 서버 통신을 위해 필요한 인증서를 생성한 후,  
아래 경로에 배치합니다.

- `OTA_Director_Server/src/utils/certs`
- `Primary_ECU/utils/certs`

📎 인증서 생성 가이드  
https://www.notion.so/Linux-2484ccbeeb28809ca4dcd98faaedbfdd?pvs=21

---

### 📌 Step 2. MQTT 및 HTTP 서버 IP 설정

아래 파일에서 MQTT 브로커 및 HTTP 서버 IP 주소를  
실행 환경에 맞게 수정합니다.

- `OTA_Director_Server/src/Image_Repository_ver2.py`
- `Primary_ECU/Prime_ECU.py`

---

### 📌 Step 3. Server 측 프로그램 실행

```bash
python3 OTA_Director_Server/src/chunking_watchdog.py
python3 OTA_Director_Server/src/Image_Repository_ver2.py
python3 Director/main.py
```

---

### 📌 Step 4. OTA 이미지 배치

OTA 업데이트에 사용할 OCI Archive 파일을  
아래 디렉터리에 배치합니다.  
(파일명 규칙: `[ecu]_[version].tar`)

- `OTA_Director_Server/src_add/stage`

> Image Repository는 파일 변경을 감지하므로  
> **사전에 실행되어 있어야 합니다.**

---

### 📌 Step 5. Primary ECU 실행

```bash
python3 Primary_ECU/Prime_ECU.py

# 테스트 케이스 실행
SYSTEM_NAME=A TEST_CASE=test01 python3 Primary_ECU/Prime_ECU.py
```

---

### 📌 Step 6. 컨테이너 이미지 자동 빌드 및 실행

Primary ECU 실행과 동시에 OTA 다운로드가 진행되며,  
수신된 이미지 기반으로 컨테이너가 자동 빌드 및 실행됩니다.

---

## 5. 키 및 인증서 필수 체크 사항 ⚠️

### 5.1 Root Key 구성

최상위 디렉터리에 `root_keys` 디렉터리를 생성하고,  
아래 키 파일이 모두 존재해야 합니다.

```
root1.pem / root1_pub.pem
root2.pem / root2_pub.pem
root3.pem / root3_pub.pem
snapshot.pem / snapshot_pub.pem
targets.pem / targets_pub.pem
timestamp.pem / timestamp_pub.pem
```

### 5.2 메타데이터 키 생성 및 확인

1. `root.py` 실행 → Image / Director Repository Root 메타데이터 생성
2. 각 Repository에 Snapshot / Targets / Timestamp 키 쌍 존재 확인  
   - `OTA_Director_Server/keys`  
   - `Director/keys`
3. OTA 이미지별 Target 키 쌍 생성  
   - 예: `ivi.pem`, `ivi_pub.pem`
4. `Primary_ECU/make_vvm.py` 실행 → `root_vvm`, `vvm` 생성
5. MQTT / HTTPS 인증서 정상 여부 확인