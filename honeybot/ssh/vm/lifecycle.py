"""Fast Copy-on-Write QCOW2 linked-clone lifecycle manager (`spawn`, `reset`, `destroy`)."""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from .hypervisor import HypervisorBackend, LibvirtBackend, QemuBackend, VmLaunchSpec, find_host_binary


@dataclass
class VmInstanceRecord:
    """Host-only metadata for a linked-clone VM evaluation session."""

    instance_id: str
    deployment_id: str
    golden_image: str
    overlay_disk: str
    arch: Literal["arm64", "x86_64"]
    backend: Literal["qemu", "libvirt"]
    log_transport: Literal["virtio-serial", "remote-syslog"]
    virtio_port_name: str
    virtio_socket_path: str
    serial_log_path: str
    pid_file_path: str
    ssh_port: int
    participant_id: str
    session_id: str
    condition: str
    created_utc: str
    uefi_vars_path: str = ""


class VmLifecycleManager:
    """Manages fast ephemeral QCOW2 linked clones and host-side study metadata."""

    def __init__(self, runtime_dir: str | Path = "build/vm_instances") -> None:
        self.runtime_dir = Path(runtime_dir)
        self.runtime_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _backend(name: Literal["qemu", "libvirt"]) -> HypervisorBackend:
        return LibvirtBackend() if name == "libvirt" else QemuBackend()

    def _instance_dir(self, instance_id: str) -> Path:
        return self.runtime_dir / instance_id

    def meta_path(self, instance_id: str) -> Path:
        return self._instance_dir(instance_id) / "instance.meta.json"

    def build_clone_command(self, golden_image: Path, clone_disk: Path) -> list[str]:
        qemu_img = find_host_binary("qemu-img") or "qemu-img"
        return [
            qemu_img,
            "create",
            "-f",
            "qcow2",
            "-b",
            str(golden_image.resolve()),
            "-F",
            "qcow2",
            str(clone_disk),
        ]

    def spawn(
        self,
        golden_image: str | Path,
        instance_id: str,
        *,
        arch: Literal["arm64", "x86_64"] = "x86_64",
        deployment_id: str = "local-default",
        backend_name: Literal["qemu", "libvirt"] = "qemu",
        log_transport: Literal["virtio-serial", "remote-syslog"] = "virtio-serial",
        virtio_port_name: str = "org.qemu.telemetry.0",
        ssh_port: int = 2222,
        memory_mb: int = 1024,
        vcpus: int = 2,
        participant_id: str = "",
        session_id: str = "",
        condition: str = "",
        start_vm: bool = True,
    ) -> VmInstanceRecord:
        """Create a CoW linked clone from `golden_image` and optionally boot it."""
        golden = Path(golden_image)
        if not golden.is_file():
            raise FileNotFoundError(f"Golden image not found: {golden}")

        inst_dir = self._instance_dir(instance_id)
        if inst_dir.exists():
            self.destroy(instance_id, backend_name=backend_name)
        inst_dir.mkdir(parents=True, exist_ok=True)

        clone_disk = inst_dir / f"{instance_id}.qcow2"
        qemu_img = find_host_binary("qemu-img")
        if not qemu_img:
            raise FileNotFoundError("`qemu-img` not found in PATH or /opt/homebrew/bin.")
        subprocess.run(self.build_clone_command(golden, clone_disk), check=True)

        socket_path = inst_dir / "telemetry.sock"
        serial_log = inst_dir / "console.serial.log"
        pid_file = inst_dir / "qemu.pid"
        uefi_vars = inst_dir / f"{instance_id}.vars.fd" if arch == "arm64" else None

        record = VmInstanceRecord(
            instance_id=instance_id,
            deployment_id=deployment_id,
            golden_image=str(golden.resolve()),
            overlay_disk=str(clone_disk),
            arch=arch,
            backend=backend_name,
            log_transport=log_transport,
            virtio_port_name=virtio_port_name,
            virtio_socket_path=str(socket_path) if log_transport == "virtio-serial" else "",
            serial_log_path=str(serial_log),
            pid_file_path=str(pid_file),
            ssh_port=ssh_port,
            participant_id=participant_id,
            session_id=session_id or instance_id,
            condition=condition,
            created_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            uefi_vars_path=str(uefi_vars) if uefi_vars is not None else "",
        )
        self.meta_path(instance_id).write_text(json.dumps(asdict(record), indent=2) + "\n", encoding="utf-8")

        if start_vm:
            spec = VmLaunchSpec(
                instance_id=instance_id,
                disk_path=clone_disk,
                arch=arch,
                memory_mb=memory_mb,
                vcpus=vcpus,
                ssh_port=ssh_port,
                log_transport=log_transport,
                virtio_socket_path=socket_path if log_transport == "virtio-serial" else None,
                virtio_port_name=virtio_port_name,
                serial_log_path=serial_log,
                pid_file_path=pid_file,
                uefi_vars_path=uefi_vars,
                daemonize=True,
                use_user_net_restrict=True,
            )
            self._backend(backend_name).start(spec)
        return record

    def reset(self, instance_id: str, *, session_id: str = "", start_vm: bool = True) -> VmInstanceRecord:
        """Destroy dirty overlay disk and recreate a fresh linked clone from its golden image."""
        meta_p = self.meta_path(instance_id)
        if not meta_p.is_file():
            raise FileNotFoundError(f"Unknown VM instance: {instance_id}")
        old = json.loads(meta_p.read_text(encoding="utf-8"))
        self.destroy(instance_id, backend_name=old["backend"])
        return self.spawn(
            old["golden_image"],
            instance_id,
            arch=old["arch"],
            deployment_id=old["deployment_id"],
            backend_name=old["backend"],
            log_transport=old["log_transport"],
            virtio_port_name=old["virtio_port_name"],
            ssh_port=old["ssh_port"],
            participant_id=old.get("participant_id", ""),
            session_id=session_id or f"{instance_id}-{int(datetime.now(timezone.utc).timestamp())}",
            condition=old.get("condition", ""),
            start_vm=start_vm,
        )

    def destroy(self, instance_id: str, *, backend_name: Literal["qemu", "libvirt"] | None = None) -> None:
        inst_dir = self._instance_dir(instance_id)
        meta_p = self.meta_path(instance_id)
        b_name = backend_name
        pid_file: Path | None = inst_dir / "qemu.pid"
        vars_file: Path | None = None
        if meta_p.is_file():
            meta = json.loads(meta_p.read_text(encoding="utf-8"))
            b_name = b_name or meta.get("backend", "qemu")
            if meta.get("pid_file_path"):
                pid_file = Path(meta["pid_file_path"])
            if meta.get("uefi_vars_path"):
                vars_file = Path(meta["uefi_vars_path"])
        if b_name:
            self._backend(b_name).stop(instance_id, pid_file_path=pid_file)
        if vars_file is not None:
            vars_file.unlink(missing_ok=True)
        shutil.rmtree(inst_dir, ignore_errors=True)

    def status(self, instance_id: str) -> dict[str, object]:
        meta_p = self.meta_path(instance_id)
        if not meta_p.is_file():
            return {"instance_id": instance_id, "exists": False, "running": False}
        meta = json.loads(meta_p.read_text(encoding="utf-8"))
        running = self._backend(meta["backend"]).is_running(
            instance_id, Path(meta["pid_file_path"]) if meta.get("pid_file_path") else None
        )
        return {"instance_id": instance_id, "exists": True, "running": running, "meta": meta}

    def list_instances(self) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        for d in sorted(self.runtime_dir.iterdir()):
            if d.is_dir() and (d / "instance.meta.json").is_file():
                out.append(self.status(d.name))
        return out
