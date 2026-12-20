"""Host-side out-of-band telemetry listener for VM `virtio-serial` Unix sockets and syslog."""

from __future__ import annotations

import argparse
import json
import os
import socket
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from honeybot.shared.telemetry import (
    OrchestratorClient,
    OrchestratorConfig,
    TelemetryEvent,
    utc_now_iso,
)

from .parser import GuestTelemetryParser


@dataclass
class HostSessionContext:
    """Host-side experiment & deployment attribution (never stored inside guest VM)."""

    node_id: str = "vm-ssh-1"
    deployment_id: str = "local-default"
    participant_id: str = ""
    session_id: str = "vm-session"
    condition: str = ""


class TelemetrySink:
    """Thread-safe JSONL writer + optional Orchestrator batch shipper."""

    def __init__(
        self,
        jsonl_path: str | Path,
        orchestrator_client: OrchestratorClient | None = None,
    ) -> None:
        self.jsonl_path = Path(jsonl_path)
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self.orchestrator_client = orchestrator_client
        self._lock = threading.Lock()
        self.emitted_events: list[dict[str, Any]] = []

    def write_event(self, ev: TelemetryEvent) -> dict[str, Any]:
        wire = ev.to_wire_dict()
        # Write flattened researcher-friendly JSONL combining DTO + enriched raw fields
        record = json.loads(wire["raw_json"])
        if ev.username:
            record["username"] = ev.username
        if ev.auth_method:
            record["auth_method"] = ev.auth_method
        if ev.success is not None:
            record["success"] = ev.success
        if ev.command:
            record["command"] = ev.command
        if ev.path:
            record["path"] = ev.path
        if ev.duration_sec is not None:
            record["duration_sec"] = ev.duration_sec

        with self._lock:
            self.emitted_events.append(record)
            with open(self.jsonl_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        if self.orchestrator_client is not None:
            self.orchestrator_client.emit(ev)
        return record


class OutOfBandCollector:
    """Listens on host-side Unix domain sockets (`virtio-serial`) or TCP syslog."""

    def __init__(self, sink: TelemetrySink) -> None:
        self.sink = sink

    def _new_parser(self, ctx: HostSessionContext) -> GuestTelemetryParser:
        return GuestTelemetryParser(
            node_id=ctx.node_id,
            deployment_id=ctx.deployment_id,
            participant_id=ctx.participant_id,
            condition=ctx.condition,
            session_id=ctx.session_id,
        )

    def process_stream_lines(
        self,
        lines: list[str],
        ctx: HostSessionContext,
        parser: GuestTelemetryParser | None = None,
        *,
        flush_end: bool = True,
    ) -> list[dict[str, Any]]:
        p = parser or self._new_parser(ctx)
        written: list[dict[str, Any]] = []
        for ln in lines:
            host_ts = utc_now_iso()
            for ev in p.feed_line(ln, host_ts=host_ts):
                written.append(self.sink.write_event(ev))
        if flush_end:
            for ev in p.flush(host_ts=utc_now_iso()):
                written.append(self.sink.write_event(ev))
        return written

    def _handle_sock_conn(
        self,
        conn: socket.socket,
        ctx: HostSessionContext,
        stop_event: threading.Event,
    ) -> None:
        parser = self._new_parser(ctx)
        buf = b""
        conn.settimeout(0.5)
        try:
            while not stop_event.is_set():
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    for ev in parser.flush(host_ts=utc_now_iso()):
                        self.sink.write_event(ev)
                    continue
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    raw_line, buf = buf.split(b"\n", 1)
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if line:
                        host_ts = utc_now_iso()
                        for ev in parser.feed_line(line, host_ts=host_ts):
                            self.sink.write_event(ev)
            if buf.strip():
                line = buf.decode("utf-8", errors="replace").strip()
                for ev in parser.feed_line(line, host_ts=utc_now_iso()):
                    self.sink.write_event(ev)
            for ev in parser.flush(host_ts=utc_now_iso()):
                self.sink.write_event(ev)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def serve_unix_socket(
        self,
        socket_path: str | Path,
        ctx: HostSessionContext,
        stop_event: threading.Event,
        *,
        ready_event: threading.Event | None = None,
    ) -> None:
        """Bind an `AF_UNIX` server socket and ingest incoming telemetry lines."""
        sp = Path(socket_path)
        sp.parent.mkdir(parents=True, exist_ok=True)
        if sp.exists():
            sp.unlink()

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sp))
        os.chmod(sp, 0o660)
        srv.listen(16)
        srv.settimeout(0.25)
        if ready_event is not None:
            ready_event.set()
        try:
            while not stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                t = threading.Thread(
                    target=self._handle_sock_conn,
                    args=(conn, ctx, stop_event),
                    daemon=True,
                )
                t.start()
        finally:
            srv.close()
            sp.unlink(missing_ok=True)

    def connect_unix_socket(
        self,
        socket_path: str | Path,
        ctx: HostSessionContext,
        stop_event: threading.Event,
        *,
        connect_timeout_sec: float = 30.0,
    ) -> None:
        """Connect to a QEMU/libvirt `server=on` Unix socket and ingest lines until stop/EOF."""
        sp = Path(socket_path)
        deadline = time.monotonic() + connect_timeout_sec
        while not stop_event.is_set() and time.monotonic() < deadline:
            if not sp.exists():
                time.sleep(0.1)
                continue
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.connect(str(sp))
            except OSError:
                sock.close()
                time.sleep(0.2)
                continue
            self._handle_sock_conn(sock, ctx, stop_event)
            if stop_event.is_set():
                return
            time.sleep(0.2)

    def serve_remote_syslog(
        self,
        host: str,
        port: int,
        ctx: HostSessionContext,
        stop_event: threading.Event,
        *,
        ready_event: threading.Event | None = None,
    ) -> None:
        """Fallback TCP syslog listener for clusters without virtio-serial."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(32)
        srv.settimeout(0.25)
        if ready_event is not None:
            ready_event.set()
        try:
            while not stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                t = threading.Thread(
                    target=self._handle_sock_conn,
                    args=(conn, ctx, stop_event),
                    daemon=True,
                )
                t.start()
        finally:
            srv.close()


def _load_ctx_from_instance_meta(meta_path: Path) -> tuple[HostSessionContext, Path | None]:
    data = json.loads(meta_path.read_text(encoding="utf-8"))
    ctx = HostSessionContext(
        node_id=data.get("instance_id", "vm-ssh-1"),
        deployment_id=data.get("deployment_id", "local-default"),
        participant_id=data.get("participant_id", ""),
        session_id=data.get("session_id", data.get("instance_id", "vm-session")),
        condition=data.get("condition", ""),
    )
    raw_sock = str(data.get("virtio_socket_path", "")).strip()
    return ctx, (Path(raw_sock) if raw_sock else None)


def main() -> None:
    parser = argparse.ArgumentParser(description="Out-of-band host telemetry collector for SSH VMs.")
    parser.add_argument("--jsonl-out", default="build/telemetry/ssh_events.jsonl")
    parser.add_argument("--unix-socket", default="", help="Bind AF_UNIX socket at this path.")
    parser.add_argument("--connect-unix-socket", default="", help="Connect to QEMU/libvirt AF_UNIX socket.")
    parser.add_argument("--runtime-dir", default="", help="Watch VmLifecycleManager runtime dir for instances.")
    parser.add_argument("--remote-syslog-bind", default="", help="Optional host:port for fallback TCP syslog.")
    parser.add_argument("--node-id", default="vm-ssh-1")
    parser.add_argument("--deployment-id", default="local-default")
    parser.add_argument("--participant-id", default="")
    parser.add_argument("--session-id", default="vm-session")
    parser.add_argument("--condition", default="")
    parser.add_argument("--orchestrator-url", default="")
    parser.add_argument("--orchestrator-api-key", default="")
    args = parser.parse_args()

    orch_client: OrchestratorClient | None = None
    if args.orchestrator_url:
        orch_cfg = OrchestratorConfig(
            url=args.orchestrator_url,
            node_id=args.node_id,
            api_key=args.orchestrator_api_key,
            deployment_id=args.deployment_id,
            service_type="ssh",
        )
        orch_client = OrchestratorClient(orch_cfg)

    sink = TelemetrySink(args.jsonl_out, orchestrator_client=orch_client)
    collector = OutOfBandCollector(sink)
    stop_event = threading.Event()
    ctx = HostSessionContext(
        node_id=args.node_id,
        deployment_id=args.deployment_id,
        participant_id=args.participant_id,
        session_id=args.session_id,
        condition=args.condition,
    )

    try:
        if args.unix_socket:
            collector.serve_unix_socket(args.unix_socket, ctx, stop_event)
        elif args.connect_unix_socket:
            collector.connect_unix_socket(args.connect_unix_socket, ctx, stop_event)
        elif args.remote_syslog_bind:
            host, port_s = args.remote_syslog_bind.rsplit(":", 1)
            collector.serve_remote_syslog(host or "0.0.0.0", int(port_s), ctx, stop_event)
        elif args.runtime_dir:
            watched: set[str] = set()
            rdir = Path(args.runtime_dir)
            rdir.mkdir(parents=True, exist_ok=True)
            while not stop_event.is_set():
                for meta in rdir.glob("*/instance.meta.json"):
                    key = str(meta)
                    if key in watched:
                        continue
                    watched.add(key)
                    inst_ctx, sock_p = _load_ctx_from_instance_meta(meta)
                    if sock_p is not None:
                        threading.Thread(
                            target=collector.connect_unix_socket,
                            args=(sock_p, inst_ctx, stop_event),
                            daemon=True,
                        ).start()
                time.sleep(0.5)
        else:
            parser.error("Specify one of --unix-socket, --connect-unix-socket, --remote-syslog-bind, or --runtime-dir")
    except KeyboardInterrupt:
        stop_event.set()
    finally:
        if orch_client:
            orch_client.stop()


if __name__ == "__main__":
    main()
