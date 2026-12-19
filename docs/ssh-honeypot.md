# Pre-Generated KVM/QEMU VM SSH Honeypot

`heiLLMpot` includes an offline-generated, native-VM SSH honeypot pipeline (`generator/ssh/` + `honeybot/ssh/vm/` + `honeybot/ssh/collector/`) that runs real `systemd`, stock `openssh-server`, and real Linux userland inside an egress-isolated KVM/QEMU virtual machine—completely independent from the Web (`http`) honeypot.

## Design Overview

```mermaid
flowchart LR
    CTX["InstitutionContext + SshGenConfig"] --> PIPE["Multi-Stage LLM Agents<br>Host, FS, History, Logs, Critic"]
    PIPE --> COMP["Deterministic Compiler<br>generator/ssh/compiler.py"]
    COMP --> CI["Cloud-Init Bundle<br>cloud-init/ + payload/"]
    CI --> BUILD["Golden Image Builder<br>golden.qcow2 (ARM64 HVF / x86_64 KVM)"]
    BUILD --> CLONE["Ephemeral CoW Linked Clone<br>qemu-img -b golden.qcow2"]
    CLONE -- "virtio-serial (/dev/virtio-ports/org.qemu.telemetry.0) or remote-syslog" --> COL["Host Collector<br>honeybot/ssh/collector/"]
    COL -- "Host-Enriched JSONL / HTTPS" --> ORC["Orchestrator API + PostgreSQL"]
```

## Offline Cloud-Init VM Compiler (`generator/ssh/`)

- **`SshGenConfig` (`generator/ssh/config.py`)**: Independently configures `os_profile` (`ubuntu-24.04` or `debian-12`), `arch` (`arm64` or `x86_64`), `server_role`, `num_groups`, `num_users`, `num_sudo_users`, `dir_depth`, `files_per_user`, `bash_history_length`, `num_cron_jobs`, `history_span_days`, `log_transport` (`virtio-serial` or `remote-syslog`), and `immutable_audit` (`-e 2`).
- **Compiled VM Artifacts (`cloud-init/` + `payload/`)**:
  - `cloud-init/meta-data` & `cloud-init/user-data`: Self-contained `#cloud-config` installing `openssh-server`, `auditd`, `audispd-plugins`, `rsyslog`, and standard tools; unpacks `payload/overlay.tar.gz`, provisions users & `$6$` shadow hashes, initializes backdated Git repos, restores bottom-up backdated `mtime` values, and scrubs `/opt/.sys_stage` + cloud-init traces.
  - Dynamic `auditd` policy (`payload/audit_rules.conf`): Captures all interactive and `ssh user@host "cmd"` `execve` executions (`cmd_exec`), watches generated honeyfile paths (`-w <path> -p r -k honeyfile_read`), and optionally appends `-e 2` (`--immutable-audit`).
  - Stealth hygiene: Zero guest-visible paths, services, users, or device names contain `honeypot`, `heillmpot`, or `lure`.

## Golden Image, Linked Clones & Telemetry (`honeybot/ssh/`)

- **`honeybot/ssh/vm/`**:
  - `builder.py`: Packages `cidata.iso` (`hdiutil` on macOS, `cloud-localds`/`xorriso`/`genisoimage` on Linux) and compacts a provisioned VM into `golden.qcow2`.
  - `hypervisor.py`: Supports `QemuBackend` (`-accel hvf` on Apple Silicon ARM64, `-accel kvm` on Linux x86_64/ARM64, egress-contained `-netdev user,restrict=on,hostfwd=...`) and `LibvirtBackend` (`virsh` domain XML).
  - `lifecycle.py`: Spawns, resets, lists, and destroys fast Copy-on-Write linked clones while keeping all study metadata (`participant_id`, `session_id`, `condition`) strictly on the host side.
- **`honeybot/ssh/collector/`**:
  - Listens on per-VM `AF_UNIX` `virtio-serial` sockets (or TCP syslog fallback), decodes hex-encoded `auditd` `SYSCALL`/`EXECVE`/`PATH` + `sshd` logs, enriches every record with host-side `ts_host_utc`, `participant_id`, `session_id`, and `condition`, writes local JSONL, and ships batches to `orchestrator/`.

## Quick Commands

```bash
# 1. Generate a deterministic offline VM bundle for macOS M1 (ARM64 + virtio-serial)
python3 -m generator.ssh.cli --offline-fixture \
  --arch arm64 --log-transport virtio-serial \
  --num-users 4 --num-groups 3 --server-role dev-staging \
  --out build/ssh_bundle

# 2. Validate bundle offline (schemas, Cloud-Init, auditd watches, stealth hygiene)
python3 scripts/verify_ssh_honeypot.py --bundle build/ssh_bundle

# 3. Build golden.qcow2 + run M1 ARM64 QEMU linked-clone smoke test (requires QEMU)
brew install qemu   # macOS ARM64
python3 scripts/smoke_test_ssh_vm.py --arch arm64 --bundle build/ssh_bundle
```
