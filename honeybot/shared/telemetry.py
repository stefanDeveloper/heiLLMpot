"""Shared Orchestrator telemetry client and event schemas (stdlib-only).

Matches the wire contract of the C++ Web forwarder (`POST /api/v1/events` with
`Authorization: Bearer <jwt>` and optional mTLS client certificates) while
supporting extended SSH event fields (`deployment_id`, `service_type`,
`source_ip`, `session_id`, `auth_method`, `success`, `duration_sec`).
Automatically exchanges `ORCHESTRATOR_API_KEY` at `/api/v1/nodes/register`
when `jwt_token` is not pre-configured.
"""

from __future__ import annotations

import json
import queue
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


@dataclass
class TelemetryEvent:
    """Wire-compatible telemetry event for Web and SSH honeypot services."""

    node_id: str
    protocol: str
    event_type: str
    session_ref: str
    timestamp: str = field(default_factory=utc_now_iso)
    ts_host_utc: str = ""
    deployment_id: str = ""
    participant_id: str = ""
    condition: str = ""
    service_type: str = ""
    client_ip: str = ""
    client_port: int = 0
    username: str = ""
    password: str = ""
    auth_method: str = ""
    success: bool | None = None
    command: str = ""
    duration_sec: float | None = None
    path: str = ""
    method: str = ""
    status_code: int | None = None
    user_agent: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def to_wire_dict(self) -> dict[str, Any]:
        svc = self.service_type or ("ssh" if self.protocol == "ssh" else "web")
        host_ts = self.ts_host_utc or self.timestamp
        raw_payload: dict[str, Any] = {
            "timestamp": self.timestamp,
            "ts_host_utc": host_ts,
            "node_id": self.node_id,
            "deployment_id": self.deployment_id,
            "participant_id": self.participant_id,
            "condition": self.condition,
            "service_type": svc,
            "protocol": self.protocol,
            "event_type": self.event_type,
            "session_id": self.session_ref,
            "session_ref": self.session_ref,
            "source_ip": self.client_ip,
            "client_ip": self.client_ip,
            "client_port": self.client_port,
        }
        if self.username:
            raw_payload["username"] = self.username
        if self.auth_method:
            raw_payload["auth_method"] = self.auth_method
        if self.success is not None:
            raw_payload["success"] = self.success
            if self.success:
                raw_payload["valid_credentials"] = True
        if self.command:
            raw_payload["command"] = self.command
        if self.duration_sec is not None:
            raw_payload["duration_sec"] = self.duration_sec
        if self.path:
            raw_payload["path"] = self.path
        if self.extra:
            raw_payload.update(self.extra)

        dto: dict[str, Any] = {
            "node_id": self.node_id,
            "deployment_id": self.deployment_id,
            "participant_id": self.participant_id,
            "condition": self.condition,
            "ts_host_utc": host_ts,
            "service_type": svc,
            "protocol": self.protocol,
            "event_type": self.event_type,
            "timestamp": self.timestamp,
            "session_ref": self.session_ref,
            "session_id": self.session_ref,
            "connection_id": self.session_ref,
            "client_ip": self.client_ip,
            "source_ip": self.client_ip,
            "client_port": self.client_port,
            "raw_json": json.dumps(raw_payload, ensure_ascii=False),
        }
        if self.username:
            dto["username"] = self.username
        if self.password:
            dto["password"] = self.password
        if self.auth_method:
            dto["auth_method"] = self.auth_method
        if self.success is not None:
            dto["success"] = self.success
        if self.command:
            dto["command"] = self.command
        if self.duration_sec is not None:
            dto["duration_sec"] = self.duration_sec
        if self.path:
            dto["path"] = self.path
        if self.method:
            dto["method"] = self.method
        if self.status_code is not None:
            dto["status_code"] = self.status_code
        if self.user_agent:
            dto["user_agent"] = self.user_agent
        return dto


@dataclass
class OrchestratorConfig:
    enabled: bool = True
    url: str = "http://orchestrator:8080"
    node_id: str = "node-local-1"
    deployment_id: str = "local-default"
    jwt_token: str = ""
    api_key: str = ""
    region: str = "local"
    client_cert: str = ""
    client_key: str = ""
    ca_cert: str = ""
    verify_tls: bool = True
    batch_size: int = 25
    flush_interval_sec: float = 3.0
    max_retries: int = 3
    jsonl_log_path: str = ""


class OrchestratorClient:
    """Thread-safe batching telemetry client for `/api/v1/events`."""

    def __init__(self, cfg: OrchestratorConfig):
        self.cfg = cfg
        self._queue: queue.Queue[TelemetryEvent] = queue.Queue(maxsize=10000)
        self._stop_event = threading.Event()
        self._log_lock = threading.Lock()
        self._ssl_ctx = self._build_ssl_context()
        self._worker: threading.Thread | None = None
        if cfg.enabled:
            self._worker = threading.Thread(target=self._loop, name="orchestrator-shipper", daemon=True)
            self._worker.start()

    def _build_ssl_context(self) -> ssl.SSLContext | None:
        if not self.cfg.url.lower().startswith("https://"):
            return None
        ctx = ssl.create_default_context(
            cafile=self.cfg.ca_cert if self.cfg.ca_cert and Path(self.cfg.ca_cert).exists() else None
        )
        if not self.cfg.verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        if (
            self.cfg.client_cert
            and self.cfg.client_key
            and Path(self.cfg.client_cert).exists()
            and Path(self.cfg.client_key).exists()
        ):
            ctx.load_cert_chain(certfile=self.cfg.client_cert, keyfile=self.cfg.client_key)
        return ctx

    def emit(self, event: TelemetryEvent) -> None:
        if not event.node_id:
            event.node_id = self.cfg.node_id
        if not event.deployment_id:
            event.deployment_id = self.cfg.deployment_id
        wire = event.to_wire_dict()

        if self.cfg.jsonl_log_path:
            try:
                Path(self.cfg.jsonl_log_path).parent.mkdir(parents=True, exist_ok=True)
                with self._log_lock, open(self.cfg.jsonl_log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(wire, ensure_ascii=False) + "\n")
            except OSError as exc:
                print(f"[shipper] local JSONL write error: {exc}", file=sys.stderr)

        if self.cfg.enabled:
            try:
                self._queue.put_nowait(event)
            except queue.Full:
                print("[shipper] queue full; dropping oldest event", file=sys.stderr)

    def stop(self) -> None:
        self._stop_event.set()
        if self._worker and self._worker.is_alive():
            self._worker.join(timeout=5.0)
        self.flush_now()

    def flush_now(self) -> int:
        batch: list[TelemetryEvent] = []
        while len(batch) < max(self.cfg.batch_size, 100):
            try:
                batch.append(self._queue.get_nowait())
            except queue.Empty:
                break
        if batch:
            self._post_batch(batch)
        return len(batch)

    def _loop(self) -> None:
        deadline = time.monotonic() + self.cfg.flush_interval_sec
        pending: list[TelemetryEvent] = []
        while not self._stop_event.is_set():
            timeout = max(0.05, deadline - time.monotonic())
            try:
                ev = self._queue.get(timeout=timeout)
                pending.append(ev)
            except queue.Empty:
                pass
            if len(pending) >= self.cfg.batch_size or (pending and time.monotonic() >= deadline):
                self._post_batch(pending)
                pending = []
                deadline = time.monotonic() + self.cfg.flush_interval_sec
        if pending:
            self._post_batch(pending)

    def _ensure_jwt_token(self, force_refresh: bool = False) -> str:
        if self.cfg.jwt_token and not force_refresh:
            return self.cfg.jwt_token
        if not self.cfg.api_key or not self.cfg.url:
            return self.cfg.jwt_token
        reg_url = self.cfg.url.rstrip("/") + "/api/v1/nodes/register"
        body = json.dumps({
            "node_id": self.cfg.node_id,
            "region": self.cfg.region,
            "ip_address": "",
            "api_key": self.cfg.api_key,
        }).encode("utf-8")
        req = urllib.request.Request(
            reg_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10, context=self._ssl_ctx) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                tok = str(data.get("jwt_token") or "")
                if tok:
                    self.cfg.jwt_token = tok
        except Exception as exc:
            print(f"[shipper] node token exchange failed at {reg_url}: {exc}", file=sys.stderr)
        return self.cfg.jwt_token

    def _post_batch(self, batch: list[TelemetryEvent]) -> bool:
        if not self.cfg.url:
            return False
        endpoint = self.cfg.url.rstrip("/") + "/api/v1/events"
        payload = json.dumps({
            "node_id": self.cfg.node_id,
            "events": [e.to_wire_dict() for e in batch],
        }).encode("utf-8")

        token = self._ensure_jwt_token()

        for attempt in range(1, self.cfg.max_retries + 1):
            headers = {
                "Content-Type": "application/json",
                "X-Node-Id": self.cfg.node_id,
            }
            if token:
                headers["Authorization"] = f"Bearer {token}"
            req = urllib.request.Request(endpoint, data=payload, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=10, context=self._ssl_ctx) as resp:
                    if 200 <= resp.status < 300:
                        return True
            except urllib.error.HTTPError as exc:
                if exc.code == 401 and self.cfg.api_key and attempt < self.cfg.max_retries:
                    token = self._ensure_jwt_token(force_refresh=True)
                    continue
                if attempt == self.cfg.max_retries:
                    print(f"[shipper] POST {endpoint} HTTP {exc.code} after {attempt} attempts", file=sys.stderr)
                else:
                    time.sleep(0.5 * (2 ** (attempt - 1)))
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                if attempt == self.cfg.max_retries:
                    print(
                        f"[shipper] POST {endpoint} failed after {attempt} attempts: {exc}",
                        file=sys.stderr,
                    )
                else:
                    time.sleep(0.5 * (2 ** (attempt - 1)))
        return False
