"""Loopback HTTP + SSE server for the ZK Rusto no Bitcoino Prover UI."""
from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

from .campaigns import load_campaigns
from .correlator import estimate_workload
from .telemetry import TelemetryCollector
from .runtime import RuntimeCollector


WEB_DIR = Path(__file__).resolve().parents[1] / "web"

STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/icon.svg": ("icon.svg", "image/svg+xml"),
    "/mecha-icon.webp": ("mecha-icon.webp", "image/webp"),
    "/mecha-hero.webp": ("mecha-hero.webp", "image/webp"),
    "/mecha-reactor.webp": ("mecha-reactor.webp", "image/webp"),
}


class ProverUIApp:
    def __init__(
        self,
        wsl_ark_base: Path | None = None,
        host_heartbeat_path: Path | None = None,
        pipeline_log_path: Path | None = None,
        ark_dir: Path | None = None,
    ) -> None:
        self.telemetry = TelemetryCollector(
            wsl_ark_base=wsl_ark_base,
            host_heartbeat_path=host_heartbeat_path,
            pipeline_log_path=pipeline_log_path,
        )
        self._ark_dir = ark_dir
        self.stop_event = threading.Event()
        self.runtime = RuntimeCollector(self.stop_event)

    def live_payload(self) -> dict[str, Any]:
        runtime = self.runtime.snapshot()
        progress_path = runtime.get("ark_progress_path")
        from .telemetry import DEFAULT_WSL_ARK_BASE
        if runtime["fresh"] and progress_path and self.telemetry.wsl_ark_base == DEFAULT_WSL_ARK_BASE:
            import os
            self.telemetry._observed_progress_path = Path(r"\\wsl.localhost\Ubuntu-24.04") / progress_path.lstrip("/") if os.name == "nt" else Path(progress_path)
        live = self.telemetry.snapshot()
        ark_running = runtime["fresh"] and bool(runtime.get("ark_processes"))
        wsl = live["wsl_prover"]
        if progress_path:
            wsl["progress_source"] = progress_path
        wsl.update(phase_running=ark_running, artifact_presence_is_verification=False,
                   completion=None, limits=None,
                   liveness={"mode":"process_observed" if ark_running else "inactive"},
                   status="process_observed" if ark_running else "inactive" if runtime["fresh"] else "unknown")
        live["runtime"] = runtime
        return live

    def campaigns_payload(self) -> dict[str, Any]:
        return load_campaigns(ark_dir=self._ark_dir)


class StoppableThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], RequestHandlerClass: Any, ui_app: ProverUIApp) -> None:
        super().__init__(server_address, RequestHandlerClass)
        self.ui_app = ui_app

    def shutdown(self) -> None:
        self.ui_app.stop_event.set()
        super().shutdown()


def make_handler(app: ProverUIApp) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "RBZKProverUI/0.2"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _check_loopback_host(self) -> bool:
            hosts = self.headers.get_all("Host") or []
            if len(hosts) != 1:
                return False
            raw = hosts[0].strip()
            if not raw or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in raw):
                return False
            if raw.startswith("["):
                end = raw.find("]")
                if end == -1:
                    return False
                host_part = raw[: end + 1].lower()
                rest = raw[end + 1 :]
                if rest:
                    if not rest.startswith(":"):
                        return False
                    port_str = rest[1:]
                    if not (
                        port_str.isascii()
                        and port_str.isdigit()
                        and 0 <= int(port_str) <= 65535
                    ):
                        return False
                return host_part == "[::1]"
            if ":" in raw:
                host_part, port_str = raw.split(":", 1)
                if not (
                    port_str.isascii()
                    and port_str.isdigit()
                    and 0 <= int(port_str) <= 65535
                ):
                    return False
            else:
                host_part = raw
            return host_part.lower() in ("127.0.0.1", "localhost")

        def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
            body = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _send_static(self, filename: str, content_type: str) -> None:
            target = WEB_DIR / filename
            if not target.exists():
                self._send_json({"error": "not_found"}, HTTPStatus.NOT_FOUND)
                return
            body = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'",
            )
            self.end_headers()
            self.wfile.write(body)

        def _serve_sse(self) -> None:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache, no-store")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            try:
                while not app.stop_event.is_set():
                    snap = app.live_payload()
                    frame = f"event: telemetry\ndata: {json.dumps(snap, separators=(',', ':'))}\n\n"
                    self.wfile.write(frame.encode("utf-8"))
                    self.wfile.flush()
                    if app.stop_event.wait(1.0):
                        break
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                return

        def do_GET(self) -> None:
            if not self._check_loopback_host():
                self._send_json({"error": "invalid_host"}, HTTPStatus.FORBIDDEN)
                return

            parsed = urlparse(self.path)
            route = parsed.path

            if route in STATIC_FILES:
                fname, ctype = STATIC_FILES[route]
                self._send_static(fname, ctype)
                return

            if route == "/api/health":
                self._send_json({"ok": True, "service": "rbzk-prover-ui"})
                return

            if route == "/api/stream":
                self._serve_sse()
                return

            if route == "/api/live":
                self._send_json(app.live_payload())
                return

            if route == "/api/campaigns":
                self._send_json(app.campaigns_payload())
                return

            if route == "/api/correlate":
                qs = {k: v[-1] for k, v in parse_qs(parsed.query).items() if v}
                try:
                    self._send_json(estimate_workload(qs))
                except (ValueError, TypeError) as exc:
                    self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return

            self._send_json({"error": "not_found"}, HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            if not self._check_loopback_host():
                self._send_json({"error": "invalid_host"}, HTTPStatus.FORBIDDEN)
                return

            parsed = urlparse(self.path)
            if parsed.path != "/api/correlate":
                self._send_json({"error": "not_found"}, HTTPStatus.NOT_FOUND)
                return

            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                length = 0
            if length <= 0 or length > 16384:
                self._send_json({"error": "invalid_body_size"}, HTTPStatus.BAD_REQUEST)
                return
            try:
                raw = self.rfile.read(length)
                data = json.loads(raw.decode("utf-8"))
                if not isinstance(data, dict):
                    raise ValueError("JSON object required")
                self._send_json(estimate_workload(data))
            except (ValueError, TypeError) as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    return Handler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8788,
    app: ProverUIApp | None = None,
) -> ThreadingHTTPServer:
    ui_app = app or ProverUIApp()
    return StoppableThreadingHTTPServer((host, port), make_handler(ui_app), ui_app)
