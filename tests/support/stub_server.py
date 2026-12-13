from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from flaskproof.contracts.scope import Origin


@dataclass(frozen=True, slots=True, kw_only=True)
class RecordedRequest:
    method: str
    path: str
    headers: tuple[tuple[str, str], ...]
    body: bytes


@dataclass(frozen=True, slots=True, kw_only=True)
class StubResponse:
    status: int = 200
    headers: tuple[tuple[str, str], ...] = (("Content-Type", "text/plain"),)
    body: bytes = b"ok"
    delay: float = 0.0
    raw_bytes: bytes | None = None


RouteHandler = Callable[[RecordedRequest], StubResponse]


class StubServer:
    def __init__(self) -> None:
        self._routes: dict[str, RouteHandler] = {}
        self.requests: list[RecordedRequest] = []
        self._lock = threading.Lock()
        self._server = self._build_server()
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def _build_server(self) -> ThreadingHTTPServer:
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return None

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(length) if length > 0 else b""
                rec = RecordedRequest(
                    method=self.command,
                    path=self.path,
                    headers=tuple((k, v) for k, v in self.headers.items()),
                    body=body,
                )
                with parent._lock:
                    parent.requests.append(rec)
                pure_path = urlsplit(self.path).path
                handler = parent._routes.get(self.path) or parent._routes.get(pure_path)
                resp = StubResponse(status=404, body=b"not found") if handler is None else handler(rec)
                if resp.delay > 0:
                    time.sleep(resp.delay)
                if resp.raw_bytes is not None:
                    self.connection.sendall(resp.raw_bytes)
                    return
                self.send_response(resp.status)
                for key, val in resp.headers:
                    self.send_header(key, val)
                self.send_header("Content-Length", str(len(resp.body)))
                self.end_headers()
                if resp.body:
                    self.wfile.write(resp.body)

            def do_GET(self) -> None:
                self._handle()

            def do_POST(self) -> None:
                self._handle()

        return ThreadingHTTPServer(("127.0.0.1", 0), _Handler)

    @property
    def origin(self) -> Origin:
        port = int(self._server.server_address[1])
        return Origin(scheme="http", host="127.0.0.1", port=port)

    @property
    def base_url(self) -> str:
        return self.origin.base_url

    def add_route(self, path: str, response: StubResponse | RouteHandler) -> None:
        if callable(response):
            self._routes[path] = response
        else:
            self._routes[path] = lambda _req, r=response: r

    def start(self) -> StubServer:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)

    def __enter__(self) -> StubServer:
        return self.start()

    def __exit__(self, *_args: object) -> None:
        self.stop()
