"""Hypervisor abstraction (`qemu` for local macOS HVF / Linux KVM, `libvirt` for clusters)."""

from __future__ import annotations

import os
import platform
import shutil
import signal
import subprocess
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

_TEMPLATE_PATH = Path(__file__).resolve().parent / "templates" / "libvirt_domain.xml.tpl"


def find_host_binary(name: str) -> str | None:
    """Resolve binary from PATH or common macOS Homebrew / system locations."""
    found = shutil.which(name)
    if found:
        return found
    for prefix in ("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"):
        cand = Path(prefix) / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


@dataclass
class VmLaunchSpec:
    """Host-side launch parameters for a single VM instance."""

    instance_id: str
    disk_path: Path
    arch: Literal["arm64", "x86_64"] = "x86_64"
    memory_mb: int = 1024
    vcpus: int = 2
    ssh_port: int = 2222
    cidata_iso_path: Path | None = None
    log_transport: Literal["virtio-serial", "remote-syslog"] = "virtio-serial"
    virtio_socket_path: Path | None = None
    virtio_port_name: str = "org.qemu.telemetry.0"
    serial_log_path: Path | None = None
    pid_file_path: Path | None = None
    uefi_vars_path: Path | None = None
    daemonize: bool = True
    libvirt_network: str = "isolated-ssh"
    use_user_net_restrict: bool = True


def _find_aarch64_firmware() -> Path | None:
    """Locate UEFI firmware (`edk2-aarch64-code.fd` / `AAVMF_CODE.fd`) if available."""
    candidates = [
        "/opt/homebrew/share/qemu/edk2-aarch64-code.fd",
        "/usr/local/share/qemu/edk2-aarch64-code.fd",
        "/usr/share/AAVMF/AAVMF_CODE.fd",
        "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd",
        "/usr/share/edk2/aarch64/QEMU_EFI-pflash.raw",
    ]
    for c in candidates:
        p = Path(c)
        if p.is_file():
            return p
    return None


def _find_aarch64_vars() -> Path | None:
    """Locate UEFI NVRAM vars template (`edk2-arm-vars.fd` / `AAVMF_VARS.fd`) if available."""
    candidates = [
        "/opt/homebrew/share/qemu/edk2-arm-vars.fd",
        "/usr/local/share/qemu/edk2-arm-vars.fd",
        "/usr/share/AAVMF/AAVMF_VARS.fd",
        "/usr/share/qemu-efi-aarch64/QEMU_VARS.fd",
        "/usr/share/edk2/aarch64/vars-template-pflash.raw",
    ]
    for c in candidates:
        p = Path(c)
        if p.is_file():
            return p
    return None


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


class HypervisorBackend(ABC):
    """Abstract hypervisor driver interface."""

    @abstractmethod
    def build_start_command(self, spec: VmLaunchSpec) -> list[str]:
        """Return exact subprocess argv used to boot the VM (useful for testing/dry-run)."""

    @abstractmethod
    def start(self, spec: VmLaunchSpec) -> int | None:
        """Start the VM instance and return host PID if applicable."""

    @abstractmethod
    def stop(self, instance_id: str, pid_file_path: Path | None = None) -> None:
        """Stop/destroy the running VM instance."""

    @abstractmethod
    def is_running(self, instance_id: str, pid_file_path: Path | None = None) -> bool:
        """Return True if the VM instance is currently active."""


class QemuBackend(HypervisorBackend):
    """Direct QEMU CLI backend supporting macOS ARM64 (`hvf`) and Linux (`kvm`/`tcg`)."""

    def __init__(self, *, qemu_binary: str | None = None) -> None:
        self.explicit_binary = qemu_binary

    @staticmethod
    def select_accel(arch: str) -> tuple[str, str]:
        """Choose `(accel, cpu)` for the current host OS and requested guest arch."""
        sys_os = platform.system()
        host_mach = platform.machine().lower()
        host_is_arm64 = host_mach in ("arm64", "aarch64")

        if sys_os == "Darwin":
            if arch == "arm64" and host_is_arm64:
                return "hvf", "host"
            return "tcg", "cortex-a72" if arch == "arm64" else "qemu64"

        if sys_os == "Linux" and Path("/dev/kvm").exists():
            if (arch == "arm64" and host_is_arm64) or (arch == "x86_64" and host_mach in ("x86_64", "amd64")):
                return "kvm", "host"
        return "tcg", "cortex-a72" if arch == "arm64" else "qemu64"

    def resolve_binary(self, arch: str) -> str:
        if self.explicit_binary:
            return self.explicit_binary
        name = "qemu-system-aarch64" if arch == "arm64" else "qemu-system-x86_64"
        return find_host_binary(name) or name

    def resolve_uefi_vars_path(self, spec: VmLaunchSpec) -> Path | None:
        if spec.arch != "arm64":
            return None
        if spec.uefi_vars_path is not None:
            return spec.uefi_vars_path
        if _find_aarch64_firmware() is not None and _find_aarch64_vars() is not None:
            return spec.disk_path.with_suffix(".vars.fd")
        return None

    def prepare_uefi_vars(self, spec: VmLaunchSpec) -> Path | None:
        """Create a writable per-VM copy of the UEFI NVRAM vars template if available."""
        if spec.arch != "arm64":
            return None
        vars_target = self.resolve_uefi_vars_path(spec)
        vars_tpl = _find_aarch64_vars()
        if vars_target is None or vars_tpl is None:
            return None
        if not vars_target.is_file():
            vars_target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(vars_tpl, vars_target)
        return vars_target

    def build_start_command(self, spec: VmLaunchSpec) -> list[str]:
        binary = self.resolve_binary(spec.arch)
        accel, cpu = self.select_accel(spec.arch)
        machine = "virt" if spec.arch == "arm64" else "q35"

        cmd: list[str] = [
            binary,
            "-name", f"guest={spec.instance_id}",
            "-machine", machine,
            "-accel", accel,
            "-cpu", cpu,
            "-m", str(spec.memory_mb),
            "-smp", str(spec.vcpus),
            "-display", "none",
        ]
        if spec.serial_log_path is None:
            cmd.append("-nographic")
        else:
            cmd.extend(["-monitor", "none"])

        if spec.arch == "arm64":
            fw = _find_aarch64_firmware()
            if fw is not None:
                cmd.extend(["-drive", f"if=pflash,format=raw,readonly=on,file={fw}"])
                vars_path = self.resolve_uefi_vars_path(spec)
                if vars_path is not None:
                    cmd.extend(["-drive", f"if=pflash,format=raw,file={vars_path}"])

        cmd.extend([
            "-drive", f"file={spec.disk_path},if=virtio,format=qcow2,cache=writeback",
        ])

        if spec.cidata_iso_path is not None:
            if spec.arch == "arm64":
                cmd.extend([
                    "-drive", f"file={spec.cidata_iso_path},if=virtio,format=raw,readonly=on",
                ])
            else:
                cmd.extend([
                    "-cdrom", str(spec.cidata_iso_path),
                ])

        # Egress-contained networking: SLIRP restrict=on allows SSH forward in, blocks guest->WAN/LAN
        restrict_flag = "on" if spec.use_user_net_restrict else "off"
        netdev_arg = f"user,id=net0,restrict={restrict_flag}"
        if spec.ssh_port > 0:
            netdev_arg += f",hostfwd=tcp:127.0.0.1:{spec.ssh_port}-:22"
        cmd.extend([
            "-netdev", netdev_arg,
            "-device", "virtio-net-pci,netdev=net0",
        ])

        if spec.serial_log_path is not None:
            cmd.extend(["-serial", f"file:{spec.serial_log_path}"])

        if spec.log_transport == "virtio-serial" and spec.virtio_socket_path is not None:
            cmd.extend([
                "-device", "virtio-serial-pci",
                "-chardev", f"socket,id=tele0,path={spec.virtio_socket_path},server=on,wait=off",
                "-device", f"virtserialport,chardev=tele0,name={spec.virtio_port_name}",
            ])

        if spec.pid_file_path is not None:
            cmd.extend(["-pidfile", str(spec.pid_file_path)])
        if spec.daemonize:
            cmd.append("-daemonize")
        return cmd

    def start(self, spec: VmLaunchSpec) -> int | None:
        cmd = self.build_start_command(spec)
        if not find_host_binary(cmd[0]):
            raise FileNotFoundError(
                f"QEMU binary '{cmd[0]}' not found in PATH or /opt/homebrew/bin. Install QEMU first (e.g. `brew install qemu`)."
            )
        self.prepare_uefi_vars(spec)
        if spec.serial_log_path:
            spec.serial_log_path.parent.mkdir(parents=True, exist_ok=True)
        if spec.virtio_socket_path:
            spec.virtio_socket_path.parent.mkdir(parents=True, exist_ok=True)
            if spec.virtio_socket_path.exists():
                spec.virtio_socket_path.unlink()

        if spec.daemonize:
            subprocess.run(cmd, check=True)
            if spec.pid_file_path and spec.pid_file_path.is_file():
                return int(spec.pid_file_path.read_text(encoding="utf-8").strip())
            return None

        proc = subprocess.Popen(cmd)
        return proc.pid

    def stop(self, instance_id: str, pid_file_path: Path | None = None) -> None:
        if pid_file_path and pid_file_path.is_file():
            try:
                pid = int(pid_file_path.read_text(encoding="utf-8").strip())
            except ValueError:
                pid = 0
            if _is_pid_alive(pid):
                try:
                    os.kill(pid, signal.SIGTERM)
                except OSError:
                    pass
                deadline = time.monotonic() + 3.0
                while _is_pid_alive(pid) and time.monotonic() < deadline:
                    time.sleep(0.1)
                if _is_pid_alive(pid):
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except OSError:
                        pass
            pid_file_path.unlink(missing_ok=True)

    def is_running(self, instance_id: str, pid_file_path: Path | None = None) -> bool:
        if not pid_file_path or not pid_file_path.is_file():
            return False
        try:
            pid = int(pid_file_path.read_text(encoding="utf-8").strip())
        except ValueError:
            return False
        return _is_pid_alive(pid)


class LibvirtBackend(HypervisorBackend):
    """Libvirt (`virsh`) domain backend for Linux KVM / university cluster deployments."""

    def render_domain_xml(self, spec: VmLaunchSpec) -> str:
        tpl = _TEMPLATE_PATH.read_text(encoding="utf-8")
        libvirt_arch = "aarch64" if spec.arch == "arm64" else "x86_64"
        machine = "virt" if spec.arch == "arm64" else "q35"
        domain_type = "kvm" if Path("/dev/kvm").exists() else "qemu"
        cpu_mode = "host-passthrough" if domain_type == "kvm" else "custom"

        loader_xml = ""
        if spec.arch == "arm64":
            fw = _find_aarch64_firmware() or Path("/usr/share/AAVMF/AAVMF_CODE.fd")
            loader_xml = f"<loader readonly='yes' type='pflash'>{fw}</loader>"

        cdrom_xml = ""
        if spec.cidata_iso_path is not None:
            cdrom_xml = (
                "<disk type='file' device='cdrom'>\n"
                "      <driver name='qemu' type='raw'/>\n"
                f"      <source file='{spec.cidata_iso_path}'/>\n"
                "      <target dev='sda' bus='scsi'/>\n"
                "      <readonly/>\n"
                "    </disk>"
            )

        virtio_channel_xml = ""
        if spec.log_transport == "virtio-serial" and spec.virtio_socket_path is not None:
            virtio_channel_xml = (
                "<channel type='unix'>\n"
                f"      <source mode='bind' path='{spec.virtio_socket_path}'/>\n"
                f"      <target type='virtio' name='{spec.virtio_port_name}'/>\n"
                "    </channel>"
            )

        serial_log = spec.serial_log_path or (spec.disk_path.parent / f"{spec.instance_id}.serial.log")
        return tpl.format(
            domain_type=domain_type,
            domain_name=spec.instance_id,
            memory_mb=spec.memory_mb,
            vcpus=spec.vcpus,
            libvirt_arch=libvirt_arch,
            machine=machine,
            loader_xml=loader_xml,
            cpu_mode=cpu_mode,
            disk_path=spec.disk_path,
            cdrom_xml=cdrom_xml,
            net_type="network",
            net_source_attr="network",
            net_source_val=spec.libvirt_network,
            serial_log_path=serial_log,
            virtio_channel_xml=virtio_channel_xml,
        )

    def build_start_command(self, spec: VmLaunchSpec) -> list[str]:
        return ["virsh", "start", spec.instance_id]

    def start(self, spec: VmLaunchSpec) -> int | None:
        if not shutil.which("virsh"):
            raise FileNotFoundError("`virsh` not found in PATH.")
        xml_path = spec.disk_path.parent / f"{spec.instance_id}.domain.xml"
        xml_path.write_text(self.render_domain_xml(spec), encoding="utf-8")
        subprocess.run(["virsh", "define", str(xml_path)], check=True)
        subprocess.run(["virsh", "start", spec.instance_id], check=True)
        return None

    def stop(self, instance_id: str, pid_file_path: Path | None = None) -> None:
        if shutil.which("virsh"):
            subprocess.run(["virsh", "destroy", instance_id], check=False)
            subprocess.run(["virsh", "undefine", instance_id], check=False)

    def is_running(self, instance_id: str, pid_file_path: Path | None = None) -> bool:
        if not shutil.which("virsh"):
            return False
        res = subprocess.run(["virsh", "domstate", instance_id], capture_output=True, text=True)
        return res.returncode == 0 and "running" in res.stdout.lower()
