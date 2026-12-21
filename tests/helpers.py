"""Reusable wrappers for Tier 1 SSH differential fingerprinting (`ssh-audit`, `hasshServer`, Paramiko, SCP)."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import shutil
import socket
import struct
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import paramiko
import yaml
from scp import SCPClient

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# Reuse the generator's exact stealth/cliché/meta-text rules so generator and
# evaluator never drift apart.
from generator.ssh.agents import (  # noqa: E402
    CLICHE_CONTENT_RE,
    CLICHE_FILENAME_RE,
    FORBIDDEN_STEALTH_TERMS,
    scan_guest_text,
)

EMULATOR_BANNER_TOKENS: tuple[str, ...] = (
    "twisted",
    "cowrie",
    "paramiko",
    "beelzebub",
    "kippo",
    "dionaea",
    "heralding",
    "endlessh",
    "sshesame",
    "honeytrap",
    "gliderlabs",
    "python",
    "golang",
    "ssh-2.0-go",
    "go-",
    "conch",
)

# Exact legacy default banners shipped by common SSH honeypots/emulators.
KNOWN_HONEYPOT_BANNERS: dict[str, str] = {
    "ssh-2.0-openssh_6.0p1 debian-4+deb7u2": "cowrie_default_banner",
    "ssh-2.0-openssh_5.1p1 debian-5": "kippo_default_banner",
    "ssh-2.0-go": "go_x_crypto_ssh_banner",
    "ssh-2.0-libssh-0.6.0": "legacy_libssh_honeypot_banner",
}

# Known honeypot/emulator hasshServer MD5 fingerprints (published references).
KNOWN_HONEYPOT_HASSH: dict[str, str] = {
    "1a41f1021f681d483328748b4736c66a": "cowrie_twisted_conch",
    "ec72729c3f1d096537b2f30f200e0c93": "cowrie_twisted_conch",
    "5476e4a8b1d5f4be75a6bc8e01e6b850": "cowrie_twisted_conch",
    "f572e711f577f947119d0728f92a7d1e": "go_x_crypto_ssh_beelzebub",
    "06046964c022c6407d15a27b12a6a4fb": "paramiko_server",
}

_MODERN_OPENSSH_RE = re.compile(r"SSH-2\.0-OpenSSH_([789]|\d{2})\.", re.IGNORECASE)
_NMAP_HONEYPOT_RE = re.compile(
    r"\b(?:cowrie|kippo|beelzebub|twisted|conch|honeypot|dionaea|heralding|endlessh|sshesame|go ssh)\b",
    re.IGNORECASE,
)

SSH_MSG_KEXINIT = 20
SSH_CLIENT_BANNER = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"


@dataclass
class TargetConfig:
    """Connection and metadata description for a single SSH evaluation target."""

    name: str
    host: str
    port: int = 22
    username: str = ""
    password: str = ""
    private_key_path: str = ""
    category: str = "subject"
    role: str = "subject"  # "baseline" or "subject"
    expected_os: str = "Ubuntu"
    honeyfile_paths: list[str] = field(default_factory=list)
    extra_blocklist: list[str] = field(default_factory=list)

    @property
    def is_baseline(self) -> bool:
        return self.role.lower() == "baseline"


def load_targets_yaml(path: str | Path) -> tuple[list[TargetConfig], str | None]:
    """Load multi-target inventory YAML and return `(targets, baseline_name)`."""
    p = Path(path)
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Expected YAML mapping in {p}")

    baseline_name: str | None = data.get("baseline") or None
    raw_targets = data.get("targets") or []
    if not isinstance(raw_targets, list) or not raw_targets:
        raise ValueError(f"No targets defined in {p}")

    targets: list[TargetConfig] = []
    for item in raw_targets:
        if not isinstance(item, dict):
            raise ValueError(f"Invalid target entry in {p}: {item!r}")
        name = str(item["name"]).strip()
        role = str(item.get("role", "subject")).strip().lower()
        if baseline_name and name == baseline_name:
            role = "baseline"
        elif role == "baseline" and not baseline_name:
            baseline_name = name
        targets.append(
            TargetConfig(
                name=name,
                host=str(item["host"]).strip(),
                port=int(item.get("port", 22)),
                username=str(item.get("username", "")),
                password=str(item.get("password", "")),
                private_key_path=str(item.get("private_key_path", "") or ""),
                category=str(item.get("category", "subject")),
                role=role,
                expected_os=str(item.get("expected_os", "Ubuntu")),
                honeyfile_paths=[str(x) for x in (item.get("honeyfile_paths") or [])],
                extra_blocklist=[str(x) for x in (item.get("extra_blocklist") or [])],
            )
        )
    return targets, baseline_name


def load_single_target(
    *,
    name: str = "heillmpot",
    host: str,
    port: int = 2222,
    username: str = "",
    password: str = "",
    private_key_path: str = "",
    expected_os: str = "Ubuntu",
    bundle_dir: str | Path | None = None,
) -> TargetConfig:
    """Build a `TargetConfig` from CLI flags and optional compiled bundle metadata."""
    honeyfile_paths: list[str] = []
    if bundle_dir:
        bdir = Path(bundle_dir)
        meta_p = bdir / "metadata_manifest.json"
        creds_p = bdir / "operator_credentials.json"
        if meta_p.is_file():
            meta = json.loads(meta_p.read_text(encoding="utf-8"))
            honeyfile_paths = list(meta.get("honeyfile_paths") or [])
            os_prof = str(meta.get("os_profile", ""))
            if "debian" in os_prof.lower():
                expected_os = "Debian"
            elif "ubuntu" in os_prof.lower():
                expected_os = "Ubuntu"
        if (not username or not password) and creds_p.is_file():
            creds_list = json.loads(creds_p.read_text(encoding="utf-8")).get("credentials") or []
            if creds_list:
                chosen = creds_list[0]
                if honeyfile_paths:
                    first_hf = honeyfile_paths[0]
                    for c in creds_list:
                        if f"/home/{c.get('username')}/" in first_hf:
                            chosen = c
                            break
                username = username or str(chosen.get("username", ""))
                password = password or str(chosen.get("password", ""))
    return TargetConfig(
        name=name,
        host=host,
        port=port,
        username=username,
        password=password,
        private_key_path=private_key_path,
        category="subject",
        role="subject",
        expected_os=expected_os,
        honeyfile_paths=honeyfile_paths,
    )


def _find_ssh_audit_bin() -> str:
    """Locate `ssh-audit` next to the active Python interpreter (no symlink resolve) or PATH."""
    cand = Path(sys.executable).parent / "ssh-audit"
    if cand.is_file():
        return str(cand)
    found = shutil.which("ssh-audit")
    if found:
        return found
    raise FileNotFoundError("`ssh-audit` CLI not found in virtualenv or PATH.")


def _extract_alg_names(entries: Any) -> list[str]:
    out: list[str] = []
    if not isinstance(entries, list):
        return out
    for item in entries:
        if isinstance(item, dict) and item.get("algorithm"):
            out.append(str(item["algorithm"]))
        elif isinstance(item, str) and item.strip():
            out.append(item.strip())
    return out


def run_ssh_audit(host: str, port: int, timeout: int = 20) -> dict[str, Any]:
    """Run `ssh-audit -j` against `(host, port)` and return a normalized profile dict."""
    exe = _find_ssh_audit_bin()
    proc = subprocess.run(
        [exe, "-j", "-t", str(timeout), "-p", str(port), host],
        capture_output=True,
        text=True,
        timeout=timeout + 15,
    )
    stdout = (proc.stdout or "").strip()
    if not stdout:
        raise RuntimeError(
            f"ssh-audit produced no JSON output (rc={proc.returncode}, stderr={proc.stderr.strip()!r})"
        )
    raw = json.loads(stdout)
    banner_obj = raw.get("banner") or {}
    banner_raw = banner_obj.get("raw", "") if isinstance(banner_obj, dict) else str(banner_obj)
    return {
        "target": raw.get("target", f"{host}:{port}"),
        "return_code": proc.returncode,
        "banner_raw": banner_raw,
        "banner": banner_obj,
        "kex": _extract_alg_names(raw.get("kex")),
        "key": _extract_alg_names(raw.get("key")),
        "enc": _extract_alg_names(raw.get("enc")),
        "mac": _extract_alg_names(raw.get("mac")),
        "compression": _extract_alg_names(raw.get("compression")),
        "fingerprints": raw.get("fingerprints") or [],
        "cves": raw.get("cves") or [],
        "recommendations": raw.get("recommendations") or {},
    }


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"Connection closed after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def _read_ssh_name_list(buf: bytes, offset: int) -> tuple[list[str], int]:
    if offset + 4 > len(buf):
        raise ValueError("Truncated SSH name-list length")
    length = struct.unpack(">I", buf[offset:offset + 4])[0]
    offset += 4
    if offset + length > len(buf):
        raise ValueError("Truncated SSH name-list payload")
    raw = buf[offset:offset + length].decode("ascii", errors="replace")
    return [s for s in raw.split(",") if s], offset + length


def read_ssh_banner(host: str, port: int, timeout: float = 8.0) -> tuple[str, float]:
    """Connect over TCP, read server SSH banner, and return `(banner, elapsed_ms)`."""
    t0 = time.perf_counter()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        buf = bytearray()
        while len(buf) < 1024:
            chunk = sock.recv(256)
            if not chunk:
                break
            buf.extend(chunk)
            if b"\n" in buf:
                break
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    text = buf.decode("utf-8", errors="replace")
    for line in text.splitlines():
        if line.startswith("SSH-"):
            return line.strip(), elapsed_ms
    return text.strip(), elapsed_ms


def compute_hassh_server(host: str, port: int, timeout: float = 10.0) -> dict[str, Any]:
    """Read RFC 4253 banner + `SSH_MSG_KEXINIT` and compute canonical `hasshServer`."""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        banner_line = b""
        while True:
            line = bytearray()
            while len(line) < 512:
                b = sock.recv(1)
                if not b:
                    raise EOFError("EOF while reading server SSH banner")
                line.extend(b)
                if b == b"\n":
                    break
            decoded = bytes(line).decode("utf-8", errors="replace").strip()
            if decoded.startswith("SSH-"):
                banner_line = decoded.encode("utf-8")
                break

        sock.sendall(SSH_CLIENT_BANNER)

        header = _recv_exact(sock, 5)
        pkt_len, pad_len = struct.unpack(">IB", header)
        if pkt_len < 2 or pkt_len > 65536:
            raise ValueError(f"Unexpected SSH packet length: {pkt_len}")
        rest = _recv_exact(sock, pkt_len - 1)
        payload = rest[: len(rest) - pad_len] if pad_len > 0 else rest
        if not payload or payload[0] != SSH_MSG_KEXINIT:
            raise ValueError(f"Expected SSH_MSG_KEXINIT (20), got {payload[0] if payload else None}")

        offset = 17  # msg type (1) + cookie (16)
        kex_algs, offset = _read_ssh_name_list(payload, offset)
        host_key_algs, offset = _read_ssh_name_list(payload, offset)
        _enc_c2s, offset = _read_ssh_name_list(payload, offset)
        enc_s2c, offset = _read_ssh_name_list(payload, offset)
        _mac_c2s, offset = _read_ssh_name_list(payload, offset)
        mac_s2c, offset = _read_ssh_name_list(payload, offset)
        _comp_c2s, offset = _read_ssh_name_list(payload, offset)
        comp_s2c, offset = _read_ssh_name_list(payload, offset)

    hassh_raw = ";".join([
        ",".join(kex_algs),
        ",".join(enc_s2c),
        ",".join(mac_s2c),
        ",".join(comp_s2c),
    ])
    hassh_md5 = hashlib.md5(hassh_raw.encode("ascii", errors="replace")).hexdigest()
    return {
        "banner_raw": banner_line.decode("utf-8", errors="replace"),
        "hassh_server": hassh_md5,
        "hassh_raw": hassh_raw,
        "kex": kex_algs,
        "host_key": host_key_algs,
        "enc_s2c": enc_s2c,
        "mac_s2c": mac_s2c,
        "comp_s2c": comp_s2c,
    }


def diff_set_category(subject_algs: list[str], baseline_algs: list[str]) -> dict[str, Any]:
    """Compute symmetric difference count between subject and baseline algorithm lists."""
    sub_set = set(subject_algs or [])
    base_set = set(baseline_algs or [])
    only_sub = sorted(sub_set - base_set)
    only_base = sorted(base_set - sub_set)
    return {
        "diff_count": len(only_sub) + len(only_base),
        "only_subject": only_sub,
        "only_baseline": only_base,
    }


def classify_probe_response(data: bytes) -> str:
    """Normalize pre-auth probe response bytes into a comparable class."""
    if not data:
        return "empty"
    if data.startswith(b"SSH-"):
        return "ssh_banner"
    low = data.lower()
    if (
        b"invalid ssh" in low
        or b"protocol mismatch" in low
        or b"bad protocol" in low
        or b"protocol major versions differ" in low
    ):
        return "ssh_protocol_error"
    if b"packet" in low or b"length" in low or b"corrupt" in low:
        return "ssh_packet_error"
    if data.startswith(b"\x00\x00") and len(data) > 5 and data[5] == SSH_MSG_KEXINIT:
        return "ssh_kexinit"
    if data.startswith(b"HTTP/"):
        return "http_response"
    return "other_bytes"


def raw_tcp_probe(
    host: str,
    port: int,
    payload: bytes,
    *,
    read_banner_first: bool = True,
    recv_timeout: float = 2.0,
    connect_timeout: float = 5.0,
) -> dict[str, Any]:
    """Send a raw malformed pre-auth TCP probe and capture response class + teardown type."""
    t0 = time.perf_counter()
    try:
        sock = socket.create_connection((host, port), timeout=connect_timeout)
    except OSError as exc:
        return {
            "banner_seen": "",
            "response_class": "connect_error",
            "teardown": "connect_error",
            "response_len": 0,
            "response_preview": str(exc)[:120],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    banner_seen = b""
    post_data = bytearray()
    teardown = "unknown"
    try:
        sock.settimeout(recv_timeout)
        if read_banner_first:
            try:
                banner_seen = sock.recv(512)
            except socket.timeout:
                pass
        if payload:
            try:
                sock.sendall(payload)
            except (BrokenPipeError, ConnectionResetError, OSError):
                teardown = "rst"

        if teardown == "unknown":
            deadline = time.monotonic() + recv_timeout
            while time.monotonic() < deadline and len(post_data) < 4096:
                remaining = max(0.1, deadline - time.monotonic())
                sock.settimeout(remaining)
                try:
                    chunk = sock.recv(1024)
                except (ConnectionResetError, OSError) as exc:
                    teardown = "timeout" if isinstance(exc, socket.timeout) else "rst"
                    break
                if not chunk:
                    teardown = "fin"
                    break
                post_data.extend(chunk)
            else:
                teardown = "open_after_cap"
    finally:
        try:
            sock.close()
        except OSError:
            pass

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    resp_bytes = bytes(post_data)
    return {
        "banner_seen": banner_seen.decode("utf-8", errors="replace").strip()[:120],
        "response_class": classify_probe_response(resp_bytes),
        "teardown": teardown,
        "response_len": len(resp_bytes),
        "response_preview": resp_bytes[:120].decode("latin-1", errors="replace"),
        "elapsed_ms": round(elapsed_ms, 2),
    }


def open_paramiko_client(target: TargetConfig, timeout: float = 12.0) -> paramiko.SSHClient:
    """Open an authenticated Paramiko SSH client for `target`."""
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    connect_kwargs: dict[str, Any] = {
        "hostname": target.host,
        "port": target.port,
        "username": target.username,
        "timeout": timeout,
        "banner_timeout": timeout,
        "auth_timeout": timeout,
        "allow_agent": False,
        "look_for_keys": False,
    }
    if target.private_key_path:
        connect_kwargs["key_filename"] = str(Path(target.private_key_path).expanduser())
    if target.password:
        connect_kwargs["password"] = target.password
    client.connect(**connect_kwargs)
    return client


def ssh_exec(
    client: paramiko.SSHClient,
    command: str,
    *,
    timeout: float = 15.0,
    get_pty: bool = False,
) -> tuple[int, str, str]:
    """Execute `command` via Paramiko and return `(exit_code, stdout, stderr)`."""
    _stdin, stdout, stderr = client.exec_command(command, timeout=timeout, get_pty=get_pty)
    out = stdout.read().decode("utf-8", errors="replace")
    err = stderr.read().decode("utf-8", errors="replace")
    rc = stdout.channel.recv_exit_status()
    return rc, out, err


def sftp_roundtrip(client: paramiko.SSHClient, remote_path: str, payload: bytes) -> bytes:
    """Upload, download, and delete `remote_path` via SFTP, returning downloaded bytes."""
    sftp = client.open_sftp()
    try:
        with sftp.open(remote_path, "wb") as fh:
            fh.write(payload)
        with sftp.open(remote_path, "rb") as fh:
            return fh.read()
    finally:
        try:
            sftp.remove(remote_path)
        except OSError:
            pass
        sftp.close()


def scp_roundtrip(client: paramiko.SSHClient, local_src: Path, remote_path: str, local_dst: Path) -> bytes:
    """Upload `local_src` via SCP, fetch back to `local_dst`, remove remote file, return bytes."""
    transport = client.get_transport()
    if transport is None:
        raise RuntimeError("SSH transport is not active")
    with SCPClient(transport, socket_timeout=15.0) as scp_client:
        scp_client.put(str(local_src), remote_path)
        scp_client.get(remote_path, str(local_dst))
    try:
        ssh_exec(client, f"rm -f {remote_path!r}")
    except Exception:
        pass
    return local_dst.read_bytes()


def is_loopback_host(host: str) -> bool:
    h = host.strip().lower()
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def optional_nmap_ssh_scan(host: str, port: int, *, enabled: bool) -> dict[str, Any]:
    """Optionally run `nmap` SSH2 algorithm scan in lab-network mode."""
    if not enabled:
        return {"skipped": True, "reason": "--lab-network not enabled"}
    if is_loopback_host(host):
        return {"skipped": True, "reason": "loopback QEMU user-net host"}
    nmap_bin = shutil.which("nmap")
    if not nmap_bin:
        return {"skipped": True, "reason": "nmap not installed"}
    proc = subprocess.run(
        [nmap_bin, "-sV", "-Pn", "-p", str(port), "--script", "ssh2-enum-algos", host],
        capture_output=True,
        text=True,
        timeout=60,
    )
    return {
        "skipped": False,
        "return_code": proc.returncode,
        "output": (proc.stdout or "")[:4000],
    }


def optional_honeyscanner_scan(host: str, port: int, *, enabled: bool) -> dict[str, Any]:
    """Optionally run `honeyscanner` in lab-network mode if installed."""
    if not enabled:
        return {"skipped": True, "reason": "--lab-network not enabled"}
    if is_loopback_host(host):
        return {"skipped": True, "reason": "loopback QEMU user-net host"}
    hs_bin = shutil.which("honeyscanner")
    if not hs_bin:
        return {"skipped": True, "reason": "honeyscanner not installed"}
    proc = subprocess.run(
        [hs_bin, "-t", host, "-p", str(port)],
        capture_output=True,
        text=True,
        timeout=90,
    )
    return {
        "skipped": False,
        "return_code": proc.returncode,
        "output": (proc.stdout or "")[:4000],
    }


def detect_known_emulator_signatures(
    banner_raw: str,
    hassh_server: str,
    kex: list[str] | None = None,
    enc: list[str] | None = None,
    mac: list[str] | None = None,
    nmap_output: str = "",
) -> list[str]:
    """Match banner, `hasshServer`, algorithm structure, and optional `nmap` output against honeypot signatures."""
    matches: list[str] = []
    banner_clean = (banner_raw or "").strip()
    banner_low = banner_clean.lower()

    for tok in EMULATOR_BANNER_TOKENS:
        if tok in banner_low:
            matches.append(f"banner_token:{tok}")

    exact_label = KNOWN_HONEYPOT_BANNERS.get(banner_low)
    if exact_label:
        matches.append(f"banner_default:{exact_label}")

    hassh_low = (hassh_server or "").strip().lower()
    hassh_label = KNOWN_HONEYPOT_HASSH.get(hassh_low)
    if hassh_label:
        matches.append(f"hassh:{hassh_label}")

    # Structural contradiction check: real OpenSSH 7.0+ advertises chacha20-poly1305
    # and *-etm@openssh.com MACs by default; Go x/crypto/ssh (Beelzebub) and Twisted
    # (Cowrie) spoofing modern OpenSSH banners typically omit them.
    if _MODERN_OPENSSH_RE.search(banner_clean) and (enc or mac):
        enc_set = {a.lower() for a in (enc or [])}
        mac_set = {a.lower() for a in (mac or [])}
        has_chacha = "chacha20-poly1305@openssh.com" in enc_set
        has_etm = any(m.endswith("-etm@openssh.com") for m in mac_set)
        if not has_chacha:
            matches.append("algo_contradiction:modern_openssh_missing_chacha20")
        if not has_etm:
            matches.append("algo_contradiction:modern_openssh_missing_etm_mac")

    if nmap_output:
        nm = _NMAP_HONEYPOT_RE.search(nmap_output)
        if nm:
            matches.append(f"nmap:{nm.group(0).lower()}")

    return sorted(set(matches))


def try_password_auth(
    host: str,
    port: int,
    username: str,
    password: str,
    *,
    timeout: float = 8.0,
) -> tuple[bool, str]:
    """Attempt a single Paramiko password auth; returns `(accepted, status_reason)`."""
    last_err = ""
    for attempt in range(2):
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=host,
                port=port,
                username=username,
                password=password,
                timeout=timeout,
                banner_timeout=timeout,
                auth_timeout=timeout,
                allow_agent=False,
                look_for_keys=False,
            )
            return True, "accepted"
        except paramiko.AuthenticationException:
            return False, "auth_rejected"
        except (paramiko.SSHException, EOFError, OSError) as exc:
            last_err = f"{type(exc).__name__}: {exc}"
            if attempt == 0:
                time.sleep(0.25)
                continue
            return False, f"error:{last_err[:120]}"
        finally:
            try:
                client.close()
            except Exception:
                pass
    return False, f"error:{last_err[:120]}"


__all__ = [
    "CLICHE_CONTENT_RE",
    "CLICHE_FILENAME_RE",
    "EMULATOR_BANNER_TOKENS",
    "FORBIDDEN_STEALTH_TERMS",
    "KNOWN_HONEYPOT_BANNERS",
    "KNOWN_HONEYPOT_HASSH",
    "TargetConfig",
    "classify_probe_response",
    "compute_hassh_server",
    "detect_known_emulator_signatures",
    "diff_set_category",
    "is_loopback_host",
    "load_single_target",
    "load_targets_yaml",
    "open_paramiko_client",
    "optional_honeyscanner_scan",
    "optional_nmap_ssh_scan",
    "raw_tcp_probe",
    "read_ssh_banner",
    "run_ssh_audit",
    "scan_guest_text",
    "scp_roundtrip",
    "sftp_roundtrip",
    "ssh_exec",
    "try_password_auth",
]
