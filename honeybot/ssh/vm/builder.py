"""Cloud-Init NoCloud ISO creator and Golden QCOW2 Image Builder."""

from __future__ import annotations

import json
import platform
import shutil
import subprocess
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

from generator.ssh.schemas import OS_PROFILES

from .hypervisor import QemuBackend, VmLaunchSpec, find_host_binary


def create_cidata_iso(
    meta_data_path: str | Path,
    user_data_path: str | Path,
    out_iso_path: str | Path,
) -> Path:
    """Package cloud-init `meta-data` and `user-data` into a NoCloud `cidata.iso`."""
    meta = Path(meta_data_path)
    user = Path(user_data_path)
    out = Path(out_iso_path)
    if not meta.is_file() or not user.is_file():
        raise FileNotFoundError(f"Cloud-Init files not found: {meta}, {user}")
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()

    if shutil.which("cloud-localds"):
        subprocess.run(["cloud-localds", str(out), str(user), str(meta)], check=True)
        return out

    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp) / "cidata"
        stage.mkdir(parents=True, exist_ok=True)
        shutil.copy2(meta, stage / "meta-data")
        shutil.copy2(user, stage / "user-data")

        if platform.system() == "Darwin" and Path("/usr/bin/hdiutil").exists():
            subprocess.run(
                [
                    "/usr/bin/hdiutil",
                    "makehybrid",
                    "-iso",
                    "-joliet",
                    "-default-volume-name",
                    "cidata",
                    "-o",
                    str(out),
                    str(stage),
                ],
                check=True,
                capture_output=True,
            )
            return out

        for tool in ("xorriso", "genisoimage", "mkisofs"):
            exe = shutil.which(tool)
            if not exe:
                continue
            if tool == "xorriso":
                cmd = [exe, "-as", "mkisofs", "-output", str(out), "-volid", "cidata", "-joliet", "-rock", str(stage)]
            else:
                cmd = [exe, "-output", str(out), "-volid", "cidata", "-joliet", "-rock", str(stage)]
            subprocess.run(cmd, check=True)
            return out

    raise RuntimeError(
        "No ISO creation tool found (tried cloud-localds, hdiutil, xorriso, genisoimage, mkisofs)."
    )


class GoldenImageBuilder:
    """Builds a compacted deterministic `golden.qcow2` from a compiled SSH VM bundle."""

    def __init__(self, cache_dir: str | Path | None = None) -> None:
        self.cache_dir = Path(cache_dir or (Path.home() / ".cache" / "heillmpot" / "images"))
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    def ensure_base_image(
        self,
        os_profile: str,
        arch: str,
        explicit_base_image: str | Path | None = None,
    ) -> Path:
        if explicit_base_image:
            p = Path(explicit_base_image)
            if not p.is_file():
                raise FileNotFoundError(f"Base cloud image not found: {p}")
            return p

        prof = OS_PROFILES[os_profile]
        fname_key = "cloud_image_filename_arm64" if arch == "arm64" else "cloud_image_filename_x86_64"
        url_key = "cloud_image_url_arm64" if arch == "arm64" else "cloud_image_url_x86_64"
        dest = self.cache_dir / prof[fname_key]
        if dest.is_file():
            return dest

        url = prof[url_key]
        tmp_dest = dest.with_suffix(".downloading")
        urllib.request.urlretrieve(url, str(tmp_dest))
        tmp_dest.replace(dest)
        return dest

    def build_golden_image(
        self,
        bundle_dir: str | Path,
        out_qcow2: str | Path,
        *,
        base_image: str | Path | None = None,
        disk_size_gb: int = 10,
        memory_mb: int = 1536,
        vcpus: int = 2,
        poweroff_after_provision: bool = True,
    ) -> Path:
        """Provision Cloud-Init bundle once onto a base cloud image and compact into `golden.qcow2`."""
        qemu_img = find_host_binary("qemu-img")
        if not qemu_img:
            raise FileNotFoundError("`qemu-img` not found in PATH or /opt/homebrew/bin. Install QEMU to build VM images.")

        bdir = Path(bundle_dir)
        meta_manifest = json.loads((bdir / "metadata_manifest.json").read_text(encoding="utf-8"))
        os_profile = meta_manifest["os_profile"]
        arch = meta_manifest.get("arch", "x86_64")

        base_img = self.ensure_base_image(os_profile, arch, base_image)
        golden_path = Path(out_qcow2)
        golden_path.parent.mkdir(parents=True, exist_ok=True)

        user_data_src = bdir / "cloud-init" / "user-data"
        meta_data_src = bdir / "cloud-init" / "meta-data"

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            work_img = tmp_dir / "work.qcow2"
            subprocess.run(
                [qemu_img, "create", "-f", "qcow2", "-b", str(base_img.resolve()), "-F", "qcow2", str(work_img), f"{disk_size_gb}G"],
                check=True,
            )

            build_user_data = tmp_dir / "user-data"
            raw_ud = user_data_src.read_text(encoding="utf-8")
            if poweroff_after_provision and "power_state:" not in raw_ud:
                raw_ud += "\npower_state:\n  mode: poweroff\n  timeout: 60\n  condition: true\n"
            build_user_data.write_text(raw_ud, encoding="utf-8")

            iso_path = tmp_dir / "cidata.iso"
            create_cidata_iso(meta_data_src, build_user_data, iso_path)

            # Provisioning run permits outbound package installs (`use_user_net_restrict=False`)
            spec = VmLaunchSpec(
                instance_id=f"build-{meta_manifest.get('deployment_id', 'golden')}",
                disk_path=work_img,
                arch=arch,
                memory_mb=memory_mb,
                vcpus=vcpus,
                ssh_port=0,
                cidata_iso_path=iso_path,
                log_transport="remote-syslog",
                serial_log_path=tmp_dir / "provision.serial.log",
                uefi_vars_path=tmp_dir / "uefi-vars.fd" if arch == "arm64" else None,
                daemonize=False,
                use_user_net_restrict=False,
            )
            backend = QemuBackend()
            backend.prepare_uefi_vars(spec)
            cmd = backend.build_start_command(spec)
            subprocess.run(cmd, check=True)

            if golden_path.exists():
                golden_path.unlink()
            subprocess.run(
                [qemu_img, "convert", "-O", "qcow2", "-c", str(work_img), str(golden_path)],
                check=True,
            )

        manifest_out: dict[str, Any] = {
            "deployment_id": meta_manifest.get("deployment_id"),
            "os_profile": os_profile,
            "arch": arch,
            "log_transport": meta_manifest.get("log_transport", "virtio-serial"),
            "virtio_port_name": meta_manifest.get("virtio_port_name", "org.qemu.telemetry.0"),
            "immutable_audit": meta_manifest.get("immutable_audit", False),
            "honeyfile_paths": meta_manifest.get("honeyfile_paths", []),
            "golden_image": str(golden_path.resolve()),
        }
        golden_path.with_suffix(".golden.json").write_text(
            json.dumps(manifest_out, indent=2) + "\n", encoding="utf-8"
        )
        return golden_path
