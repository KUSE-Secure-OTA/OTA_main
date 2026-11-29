from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional, Union, Dict, Any, List
from urllib.parse import urljoin
from pathlib import Path
import os, shutil, json, subprocess
import requests
from utils.fastcdc_chunking import join_all_by_manifest
from utils.fastcdc_chunking import load_image_from_oci
from utils.fastcdc_chunking import load_image_from_tar
from utils.fastcdc_chunking import run_container
from make_vvm import load_or_create_ed25519_private_key, calc_ed25519_keyid_from_public_key, sign_block_ed25519
from utils.metrics import measure
from .storage import Storage

SYSTEM = os.environ.get("SYSTEM_NAME", "")
TC = os.environ.get("TEST_CASE", "")

@dataclass
class InstallResult:
    ok: bool
    reason: Optional[str] = None

class Installer:
    def __init__(self, storage: Storage):
        self.storage = storage

    def build_image_manifest_url(self, base_url, ecu, image_name):
        filename = f"{image_name}.json"
        return f"{base_url}/meta/targets/{ecu}/{ecu}_image/{filename}"
    
    def build_image_chunk_url(self, base_url, chunk_name):
        return f"{base_url}/chunks/{chunk_name}"


    # OCI DIR를 tar로 묶어 변환
    def convert_oci_dir_to_tar(self, oci_dir: str, out_tar: str):
        subprocess.run(
            ["tar", "-C", oci_dir, "-cf", out_tar, "."],
            check=True
        )

    # Static verification pipeline 실행
    def run_static_verification(self, archive_path: str):
        
        env = os.environ.copy()
        env["ARCHIVE"] = archive_path   # shell pipeline에서 사용할 환경 변수

        # static/run_all.sh 경로 자동 설정
        static_dir = os.path.join(os.path.dirname(__file__), "..", "static")
        runall = os.path.join(static_dir, "run_all.sh")

        print(f"[Primary ECU] Static Verification Start  ->  {archive_path}")
        
        result = subprocess.run(
            ["bash", runall, archive_path],
            env=env,
            capture_output=True,
            text=True
        )

        if result.returncode != 0:
            print(result.stdout)
            print(result.stderr)
            raise RuntimeError("Static verification FAILED for: " + archive_path)

        print("[Primary ECU] Static Verification PASSED")

    # Chunk 다운로드 및 재조립
    def download_chunk(self, update_images: List, base_url: str):
        # updated_ecu_versions = []
        # for t in update_images:
        #     with measure("Download Chunks", system_name=SYSTEM, test_case=TC):
        #         chunk_list = t["images"]["required_chunks"]

        #         for c in chunk_list:
        #             url = self.build_image_chunk_url(base_url, c)
        #             out_path = f"./downloads/chunk_storage/{c}"
        #             print(f"[Primary ECU] GET:  {url}")

        #             try:
        #                 with requests.get(url, stream=True, verify=False) as response:
        #                     response.raise_for_status()
        #                     with open(out_path, "wb") as f:
        #                         for chunk in response.iter_content(chunk_size=8192):
        #                             if chunk:
        #                                 f.write(chunk)
        #                 print(f"[OK] saved chunk -> {out_path}")
                    
        #             except Exception as e:
        #                 print(f"[FAIL] failed to download chunk {c} from {url}: {e}")

        #     # 재조립
        #     with measure("Reassemble chunks", system_name=SYSTEM, test_case=TC):
        #         image_name = t["images"]["image_name"]
        #         manifest_path = f"./downloads/{image_name}.json"
        #         oci_dir = f"./downloads/{image_name}"

        #         metrics, tt = join_all_by_manifest(
        #             manifest_path,
        #             oci_dir,
        #             "./downloads/chunk_storage"
        #         )
        #         print(f"[Primary ECU] Reassembled (OCI-DIR): {oci_dir}")

        updated_ecu_versions = []

        chunk_storage_dir = "./downloads/chunk_storage"
        os.makedirs(chunk_storage_dir, exist_ok=True)

        # 하나의 Session을 전체 chunk 다운로드 동안 유지
        with requests.Session() as session:
            adapter = HTTPAdapter(
                pool_connections=1,
                pool_maxsize=1,
                max_retries=0,
            )

            session.mount("https://", adapter)
            session.mount("http://", adapter)

            # 기존 동작을 유지하기 위한 설정입니다.
            # 실제 환경에서는 verify=False 대신 CA 인증서를 지정하는 것이 권장됩니다.
            session.verify = False

            # 이미 다운로드한 chunk를 다시 받지 않기 위한 실행 중 캐시
            downloaded_chunks = set()

            for t in update_images:
                failed_chunks = []

                with measure(
                    "Download Chunks",
                    system_name=SYSTEM,
                    test_case=TC,
                ):
                    chunk_list = t["images"]["required_chunks"]

                    for c in chunk_list:
                        # 동일 update_images 안에서 같은 chunk가 다시 등장한 경우
                        if c in downloaded_chunks:
                            print(
                                f"[Primary ECU] Skip duplicated chunk: {c}"
                            )
                            continue

                        url = self.build_image_chunk_url(base_url, c)
                        out_path = os.path.join(chunk_storage_dir, c)
                        temp_path = out_path + ".part"

                        print(f"[Primary ECU] GET: {url}")

                        try:
                            with session.get(
                                url,
                                stream=True,
                                timeout=(5, 60),
                            ) as response:
                                response.raise_for_status()

                                with open(temp_path, "wb") as f:
                                    for data in response.iter_content(
                                        chunk_size=256 * 1024
                                    ):
                                        if data:
                                            f.write(data)

                            # 다운로드가 정상 완료된 경우에만 최종 파일로 변경
                            os.replace(temp_path, out_path)

                            downloaded_chunks.add(c)

                            print(
                                f"[OK] saved chunk -> {out_path}"
                            )

                        except Exception as e:
                            failed_chunks.append(c)

                            # 이번에 생성한 불완전 파일 제거
                            if os.path.exists(temp_path):
                                os.remove(temp_path)

                            print(
                                f"[FAIL] failed to download chunk "
                                f"{c} from {url}: {e}"
                            )

                # 누락된 chunk가 있으면 해당 이미지를 재조립하지 않음
                if failed_chunks:
                    print(
                        f"[FAIL] Reassembly skipped. "
                        f"Missing chunks: {failed_chunks}"
                    )
                    continue

                # 재조립
                with measure(
                    "Reassemble chunks",
                    system_name=SYSTEM,
                    test_case=TC,
                ):
                    image_name = t["images"]["image_name"]
                    manifest_path = f"./downloads/{image_name}.json"
                    oci_dir = f"./downloads/{image_name}"

                    metrics, tt = join_all_by_manifest(
                        manifest_path,
                        oci_dir,
                        chunk_storage_dir,
                    )

                    print(
                        f"[Primary ECU] Reassembled "
                        f"(OCI-DIR): {oci_dir}"
                    )

                #updated_ecu_versions.append(image_name)
            
            # OCI DIR → OCI TAR 변환 (정적 검증 입력)
            archive_path = f"./downloads/{image_name}.tar"

            with measure("", system_name=SYSTEM, test_case=TC):
                self.convert_oci_dir_to_tar(oci_dir, archive_path)
                print(f"[Primary ECU] Packed OCI layout into archive: {archive_path}")

            # VVM Update
            with open("vvm.json", "r", encoding="utf-8") as f:
                vvm = json.load(f)

            for ecu in vvm["signed"]["ecu_version"]:
                if ecu.get("ecu_serial") == t["ecu"]:
                    ecu["target_image"]["filename"] = f"{image_name}.tar"
                    ecu["target_image"]["fileinfo"]["hashes"]["sha256"] = \
                        t["images"]["image_info"]["hashes"]["sha256"]
                    ecu["target_image"]["fileinfo"]["hashes"]["sha512"] = \
                        t["images"]["image_info"]["hashes"]["sha512"]
                    updated_ecu_versions.append(ecu)
                    break

            # Static Verification
            self.run_static_verification(str(Path(archive_path).resolve()))

            # 정적 통과 후, VVM 저장 
            with open("vvm.json", "w", encoding="utf-8") as f:
                json.dump(vvm, f, indent=2)
            print("[Primary ECU] Update VVM information")

            # 동적 실행
            # subprocess.run(["podman", "load", "-i", archive_path], check=True)
            # run_container()

        return updated_ecu_versions

    # Manifest 다운로드 -> 컨테이너 재조립을 위한 chunk 목록
    def download_manifest(self, update_images:List, base_url:str):
        
        for t in update_images:
            ecu = t["ecu"]
            image_name = t["images"]["image_name"]

            url = self.build_image_manifest_url(base_url, ecu, image_name)
            print(f"[Primary ECU] GET:  {url}")

            resp = requests.get(url, verify=False)
            if resp.status_code != 200:
                # 상황에 따라 raise / continue 등 정책 선택
                raise RuntimeError(f"Failed to fetch {url}: {resp.status_code}")

            image_meta = resp.json()
            save_path = Path(f"./downloads/{image_name}.json")
            save_path.write_text(json.dumps(image_meta, indent=2, ensure_ascii=False), encoding="utf-8")

            # 이미지 재활용 여부 확인
            installed_list_path = "./meta/installed_layers.json"
            if not os.path.exists(installed_list_path):
                installed = {"layers": []}
            else:
                with open(installed_list_path, 'r') as f:
                    installed = json.load(f)

            installed_hashes = set(installed.get("layers", []))

            chunks = image_meta["signed"]["chunks"]

            target_hashes = set()
            for key in chunks.keys():
                if key.startswith("blobs/sha256/"):
                    sha = key.split("blobs/sha256/")[1]
                    target_hashes.add(sha)

            new_layers = [h for h in target_hashes if h not in installed_hashes]

            if new_layers:
                installed_hashes.update(new_layers)

                # with open(installed_list_path, 'w') as f:
                #     json.dump({"layers": list(installed_hashes)}, f, indent=2)

                return list(installed_hashes)
            
            return []

    def download_image(self, update_images:List, base_url:str):
        with measure("Download Images", system_name=SYSTEM, test_case=TC):
            for image in update_images:
                image_name = image["images"]["image_name"]
                image_path = f"{base_url}/images/{image_name}.tar"
                out_path = f"./downloads/image_storage/{image_name}.tar"

                print(f"[Primary ECU] GET:      {image_path}")

                try:
                    with requests.get(image_path, stream=True, verify=False) as response:
                        response.raise_for_status()
                        with open(out_path, "wb") as f:
                            for image in response.iter_content(chunk_size=8192):
                                if image:
                                    f.write(image)
                    print(f"[OK] saved image -> {out_path}")
                except Exception as e:
                    print(f"[FAIL] failed to download chunk {image_name} from {image_path}: {e}")

        with measure("Build container image", system_name=SYSTEM, test_case=TC):
            load_image_from_tar(out_path)

        version = image_name.split('_')[1]
        major, minor, patch = map(int, version.split('.'))
        if major == 3:
            major = 0
        else:
            major -= 1
        version = f"{major}.{minor}.{patch}"
        # run_container(version)

    def update_info(self, layer_list, vvm_version):
        # 설치된 레이어 리스트 업데이트
        with open("./meta/installed_layers.json", 'w') as f:
            json.dump({"layers": layer_list}, f, indent=2)

        # VVM 업데이트
        ED25519_PRIVATE_KEY_PATH = Path("ed25519_private_key.pem")
        vin = "VIN-TEST-0001"
        primary_ecu_serial = "primary0"
        ed_private_key = load_or_create_ed25519_private_key(ED25519_PRIVATE_KEY_PATH)

        vvm_keyid = calc_ed25519_keyid_from_public_key(ed_private_key)

        now = datetime.now(timezone.utc)
        expires_str = (
            now + timedelta(days=365)
        ).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")

        signed = {
            "vin": vin,
            "primary_ecu_serial": primary_ecu_serial,
            "expires": expires_str,
            "ecu_version": vvm_version
        }

        signed["keyid"] = vvm_keyid
        sig = sign_block_ed25519(ed_private_key, signed)

        vvm_obj = {
            "signatures": [
                {
                    "keyid": vvm_keyid,
                    "sig": sig,
                }
            ],
            "signed": signed,
        }

        VVM_JSON_PATH = Path("vvm.json")

        VVM_JSON_PATH.write_text(
            json.dumps(vvm_obj, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        print(f"vvm.json 업데이트 완료: {VVM_JSON_PATH}")


    
    def install(self, image_path: str, version: str) -> InstallResult:
        try:
            staging = self.storage.staging_dir(version)
            os.makedirs(staging, exist_ok=True)
            shutil.copy2(image_path, os.path.join(staging, os.path.basename(image_path)))

            active = self.storage.active_symlink()
            if os.path.islink(active): os.unlink(active)
            os.symlink(staging, active)

            self.storage.write_version(version)
            return InstallResult(ok=True)
        except Exception as e:
            return InstallResult(ok=False, reason=str(e))

    def rollback(self):
        prev = self.storage.last_good_version()
        if not prev:
            raise RuntimeError("no previous version to rollback")
        active = self.storage.active_symlink()
        if os.path.islink(active): os.unlink(active)
        os.symlink(self.storage.staging_dir(prev), active)
