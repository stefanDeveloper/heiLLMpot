"""Normalize guest `sshd` and `auditd`/`audisp-syslog` lines into `TelemetryEvent`s."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Any

from honeybot.shared.telemetry import TelemetryEvent, utc_now_iso

_RFC5424_RE = re.compile(
    r"^<\d+>\d*\s+(\S+)\s+(\S+)\s+([^\s\[]+?)(?:\[(\d+)\])?:?(?:\s+-\s+-\s+|\s+)(.*)$"
)
_RFC3164_RE = re.compile(
    r"^(?:<\d+>)?(\S+)\s+(\S+)\s+([^\s\[]+?)(?:\[(\d+)\])?:\s+(.*)$"
)

_SSHD_ACCEPTED_RE = re.compile(
    r"Accepted\s+(\S+)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)",
    re.IGNORECASE,
)
_SSHD_FAILED_RE = re.compile(
    r"Failed\s+(\S+)\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)",
    re.IGNORECASE,
)
_SSHD_CLOSED_AUTH_RE = re.compile(
    r"(?:Connection closed|Disconnected) from (?:authenticating|invalid) user\s+(\S+)\s+(\S+)\s+port\s+(\d+)",
    re.IGNORECASE,
)
_SSHD_DISCONNECTED_RE = re.compile(
    r"(?:Disconnected from user\s+(\S+)\s+(\S+)\s+port\s+(\d+)|"
    r"(?:pam_unix\(sshd:session\):\s+)?session closed for user\s+(\S+))",
    re.IGNORECASE,
)
_SSHD_BANNER_RE = re.compile(
    r"Identification string.*?from\s+(\S+)|Did not receive identification string from\s+(\S+)",
    re.IGNORECASE,
)

_AUDIT_TYPE_RE = re.compile(r"type=([A-Z0-9_]+)\s+msg=audit\(([^:]+:(\d+))\):\s*(.*)$")
_KV_RE = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')


def _decode_audit_text(raw_val: str, *, allow_hex: bool = True) -> str:
    """Decode auditd quoted strings or (optionally) hex-encoded path/argv tokens."""
    val = raw_val.strip()
    if val.startswith('"') and val.endswith('"') and len(val) >= 2:
        return val[1:-1]
    if val in ("(null)", "?"):
        return ""
    if allow_hex and len(val) >= 2 and len(val) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", val):
        try:
            decoded = bytes.fromhex(val).replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
            return decoded
        except ValueError:
            pass
    return val


def _parse_kv(body: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in _KV_RE.finditer(body):
        out[m.group(1)] = m.group(2)
    return out


def _strip_syslog_header(line: str) -> tuple[str, str, str]:
    """Return `(guest_timestamp, programname, payload)`."""
    s = line.strip()
    m = _RFC5424_RE.match(s)
    if m:
        return m.group(1), m.group(3).lower(), m.group(5).strip()
    m = _RFC3164_RE.match(s)
    if m:
        return m.group(1), m.group(3).lower(), m.group(5).strip()
    return "", "", s


@dataclass
class _AuditTxn:
    serial: str
    guest_ts: str = ""
    syscall_kv: dict[str, str] = field(default_factory=dict)
    execve_kv: dict[str, str] = field(default_factory=dict)
    cwd: str = ""
    paths: list[tuple[str, str]] = field(default_factory=list)
    proctitle: str = ""


class GuestTelemetryParser:
    """Stateful line-by-line parser for guest `sshd` + `auditd`/`audispd` telemetry streams."""

    def __init__(
        self,
        *,
        node_id: str = "vm-ssh-1",
        deployment_id: str = "local-default",
        participant_id: str = "",
        condition: str = "",
        session_id: str = "vm-session",
    ) -> None:
        self.node_id = node_id
        self.deployment_id = deployment_id
        self.participant_id = participant_id
        self.condition = condition
        self.default_session_id = session_id

        self._active_client_ip: str = ""
        self._active_client_port: int = 0
        self._active_user: str = ""
        self._active_ssh_session: str = ""
        self._pending_audit: dict[str, _AuditTxn] = {}

    def _base_event(
        self,
        event_type: str,
        *,
        guest_ts: str = "",
        host_ts: str = "",
        session_ref: str = "",
        client_ip: str = "",
        client_port: int = 0,
        username: str = "",
        auth_method: str = "",
        success: bool | None = None,
        command: str = "",
        path: str = "",
        extra: dict[str, Any] | None = None,
    ) -> TelemetryEvent:
        now_h = host_ts or utc_now_iso()
        return TelemetryEvent(
            node_id=self.node_id,
            protocol="ssh",
            event_type=event_type,
            session_ref=session_ref or self._active_ssh_session or self.default_session_id,
            timestamp=guest_ts or now_h,
            ts_host_utc=now_h,
            deployment_id=self.deployment_id,
            participant_id=self.participant_id,
            condition=self.condition,
            service_type="ssh",
            client_ip=client_ip or self._active_client_ip,
            client_port=client_port or self._active_client_port,
            username=username or self._active_user,
            auth_method=auth_method,
            success=success,
            command=command,
            path=path,
            extra=extra or {},
        )

    def _flush_audit_txn(self, serial: str, host_ts: str = "") -> list[TelemetryEvent]:
        txn = self._pending_audit.pop(serial, None)
        if not txn or not txn.syscall_kv:
            return []

        key = _decode_audit_text(txn.syscall_kv.get("key", ""), allow_hex=False)
        uid = txn.syscall_kv.get("uid", "")
        auid = txn.syscall_kv.get("auid", "")
        pid = txn.syscall_kv.get("pid", "")
        exe = _decode_audit_text(txn.syscall_kv.get("exe", ""), allow_hex=False)

        if auid in ("4294967295", "-1", "unset") and key in ("audit-wazuh-c", "cmd_exec"):
            return []

        if key in ("audit-wazuh-c", "cmd_exec"):
            args: list[str] = []
            argc_s = txn.execve_kv.get("argc", "0")
            try:
                argc = int(argc_s)
            except ValueError:
                argc = 0
            for idx in range(argc):
                tok = txn.execve_kv.get(f"a{idx}")
                if tok is not None:
                    args.append(_decode_audit_text(tok))
            cmd_str = " ".join(args).strip() or txn.proctitle or exe
            if not cmd_str:
                return []
            return [
                self._base_event(
                    "ssh_command",
                    guest_ts=txn.guest_ts,
                    host_ts=host_ts,
                    command=cmd_str,
                    extra={
                        "cwd": txn.cwd,
                        "exe": exe,
                        "uid": uid,
                        "auid": auid,
                        "pid": pid,
                        "audit_serial": serial,
                        "audit_key": key,
                    },
                )
            ]

        if key in ("audit-wazuh-r", "honeyfile_read"):
            resolved = ""
            # Prefer non-PARENT PATH records (e.g., NORMAL) over directory PARENT records
            preferred = [p for p, nt in reversed(txn.paths) if nt.upper() != "PARENT"]
            fallback = [p for p, _nt in reversed(txn.paths)]
            for p in preferred + fallback:
                if p and p != "(null)":
                    resolved = p if p.startswith("/") or not txn.cwd else posixpath.normpath(posixpath.join(txn.cwd, p))
                    break
            if not resolved:
                return []
            return [
                self._base_event(
                    "ssh_honeyfile_read",
                    guest_ts=txn.guest_ts,
                    host_ts=host_ts,
                    path=resolved,
                    command=exe,
                    extra={
                        "cwd": txn.cwd,
                        "exe": exe,
                        "uid": uid,
                        "auid": auid,
                        "pid": pid,
                        "audit_serial": serial,
                        "audit_key": key,
                    },
                )
            ]

        return []

    def flush(self, host_ts: str = "") -> list[TelemetryEvent]:
        """Flush any buffered incomplete audit transactions."""
        out: list[TelemetryEvent] = []
        for serial in list(self._pending_audit.keys()):
            out.extend(self._flush_audit_txn(serial, host_ts=host_ts))
        return out

    def feed_line(self, raw_line: str, *, host_ts: str = "") -> list[TelemetryEvent]:
        """Parse a single line from virtio-serial or syslog and return normalized events."""
        line = raw_line.strip()
        if not line:
            return []
        now_h = host_ts or utc_now_iso()
        guest_ts, prog, body = _strip_syslog_header(line)

        # 1. Check auditd / audispd records
        am = _AUDIT_TYPE_RE.search(body)
        if am:
            rec_type = am.group(1)
            serial = am.group(3)
            kv_part = am.group(4)

            events: list[TelemetryEvent] = []
            # Evict stale incomplete transactions only if concurrent buffer exceeds 8 serials
            if serial not in self._pending_audit and len(self._pending_audit) >= 8:
                oldest_serial = next(iter(self._pending_audit))
                events.extend(self._flush_audit_txn(oldest_serial, host_ts=now_h))

            txn = self._pending_audit.get(serial)
            if txn is None:
                txn = _AuditTxn(serial=serial, guest_ts=guest_ts or now_h)
                self._pending_audit[serial] = txn

            kv = _parse_kv(kv_part)
            if rec_type == "SYSCALL":
                txn.syscall_kv = kv
                events.extend(self._maybe_emit_if_complete(serial, now_h))
                return events
            if rec_type == "EXECVE":
                txn.execve_kv = kv
                return events
            if rec_type == "CWD":
                txn.cwd = _decode_audit_text(kv.get("cwd", ""))
                return events
            if rec_type == "PATH":
                name = _decode_audit_text(kv.get("name", ""))
                nametype = _decode_audit_text(kv.get("nametype", "NORMAL"), allow_hex=False)
                if name:
                    txn.paths.append((name, nametype))
                return events
            if rec_type == "PROCTITLE":
                txn.proctitle = _decode_audit_text(kv.get("proctitle", ""))
                events.extend(self._flush_audit_txn(serial, host_ts=now_h))
                return events
            if rec_type == "EOE":
                events.extend(self._flush_audit_txn(serial, host_ts=now_h))
                return events
            return events

        # 2. Check sshd authentication & session lifecycle messages
        if "sshd" in prog or "sshd" in body or "pam_unix(sshd" in body:
            m = _SSHD_ACCEPTED_RE.search(body)
            if m:
                method, user, ip, port_s = m.group(1), m.group(2), m.group(3), m.group(4)
                port = int(port_s)
                self._active_client_ip = ip
                self._active_client_port = port
                self._active_user = user
                self._active_ssh_session = f"{self.default_session_id}:{ip}:{port}:{user}"
                return [
                    self._base_event(
                        "ssh_auth",
                        guest_ts=guest_ts,
                        host_ts=now_h,
                        session_ref=self._active_ssh_session,
                        client_ip=ip,
                        client_port=port,
                        username=user,
                        auth_method=method,
                        success=True,
                        extra={"raw": body},
                    ),
                    self._base_event(
                        "ssh_session_start",
                        guest_ts=guest_ts,
                        host_ts=now_h,
                        session_ref=self._active_ssh_session,
                        client_ip=ip,
                        client_port=port,
                        username=user,
                    ),
                ]

            m = _SSHD_FAILED_RE.search(body)
            if m:
                method, user, ip, port_s = m.group(1), m.group(2), m.group(3), m.group(4)
                port = int(port_s)
                return [
                    self._base_event(
                        "ssh_auth",
                        guest_ts=guest_ts,
                        host_ts=now_h,
                        session_ref=f"{self.default_session_id}:auth:{ip}:{port}",
                        client_ip=ip,
                        client_port=port,
                        username=user,
                        auth_method=method,
                        success=False,
                        extra={"raw": body},
                    )
                ]

            m = _SSHD_CLOSED_AUTH_RE.search(body)
            if m:
                user, ip, port_s = m.group(1), m.group(2), m.group(3)
                return [
                    self._base_event(
                        "ssh_auth",
                        guest_ts=guest_ts,
                        host_ts=now_h,
                        session_ref=f"{self.default_session_id}:auth:{ip}:{port_s}",
                        client_ip=ip,
                        client_port=int(port_s),
                        username=user,
                        auth_method="unknown",
                        success=False,
                        extra={"raw": body},
                    )
                ]

            m = _SSHD_DISCONNECTED_RE.search(body)
            if m:
                user = m.group(1) or m.group(4) or self._active_user
                ip = m.group(2) or self._active_client_ip
                port = int(m.group(3)) if m.group(3) else self._active_client_port
                ev = self._base_event(
                    "ssh_session_end",
                    guest_ts=guest_ts,
                    host_ts=now_h,
                    client_ip=ip,
                    client_port=port,
                    username=user,
                    extra={"raw": body},
                )
                return [ev]

            m = _SSHD_BANNER_RE.search(body)
            if m:
                ip = m.group(1) or m.group(2) or ""
                return [
                    self._base_event(
                        "ssh_auth",
                        guest_ts=guest_ts,
                        host_ts=now_h,
                        session_ref=f"{self.default_session_id}:probe:{ip}",
                        client_ip=ip,
                        success=False,
                        extra={"raw": body},
                    )
                ]

        return []

    def _maybe_emit_if_complete(self, serial: str, host_ts: str) -> list[TelemetryEvent]:
        # Wait for EXECVE/PATH/PROCTITLE unless already populated
        return []


def parse_guest_line(raw_line: str, **parser_kwargs: Any) -> list[TelemetryEvent]:
    """Convenience one-shot helper for single-line unit tests."""
    p = GuestTelemetryParser(**parser_kwargs)
    events = p.feed_line(raw_line)
    events.extend(p.flush())
    return events
