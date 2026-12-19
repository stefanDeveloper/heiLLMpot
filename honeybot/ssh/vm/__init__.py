"""VM image builder, hypervisor backends, and ephemeral linked-clone lifecycle manager."""

from .builder import GoldenImageBuilder, create_cidata_iso
from .hypervisor import HypervisorBackend, LibvirtBackend, QemuBackend, VmLaunchSpec, find_host_binary
from .lifecycle import VmInstanceRecord, VmLifecycleManager

__all__ = [
    "GoldenImageBuilder",
    "HypervisorBackend",
    "LibvirtBackend",
    "QemuBackend",
    "VmInstanceRecord",
    "VmLaunchSpec",
    "VmLifecycleManager",
    "create_cidata_iso",
    "find_host_binary",
]
