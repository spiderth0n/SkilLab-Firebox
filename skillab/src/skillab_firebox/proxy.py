"""Host-side secret proxy.

Secrets never enter the guest. The guest gets two values: the proxy URL and a random per-session token that is
revoked when the session ends. The proxy, on the host, does the privileged part:

- POST /v1/complete      run the model call on the host (where the provider key lives) and return the text.
- ANY  /forward/<alias>/  forward to an allowlisted upstream, injecting that upstream's secret headers on the host.

Anything else, a missing/expired token, or an alias the session was not granted gets 403/404. Authorization-type
headers the guest sends are dropped, and secret values are redacted from anything returned to the guest.
"""

from __future__ import annotations

import json
import secrets
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import httpx

TOKEN_HEADER = "X-Firebox-Token"
_DROP = {"authorization", "proxy-authorization", "cookie", "host", "content-length", "connection", "x-api-key",
         TOKEN_HEADER.lower()}


@dataclass
class Upstream:
    """An allowlisted upstream. `headers` hold the secrets and are only ever added on the host."""

    alias: str
    base_url: str
    headers: dict[str, str] = field(default_factory=dict)

    def __repr__(self) -> str:  # never print secret values
        return f"Upstream(alias={self.alias!r}, base_url={self.base_url!r}, headers={sorted(self.headers)})"


@dataclass
class _Session:
    completer: Callable[[dict[str, Any]], dict[str, Any]] | None
    aliases: frozenset[str]


class SecretProxy:
    def __init__(self, bind: str = "127.0.0.1", port: int = 0, upstreams: Iterable[Upstream] = (),
                 transport: httpx.BaseTransport | None = None):
        self.bind, self.port = bind, port
        self.upstreams = {u.alias: u for u in upstreams}
        self._sessions: dict[str, _Session] = {}
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._transport = transport
        self.log: list[dict[str, Any]] = []  # audit: method, path, status (never bodies or secrets)

    # lifecycle -------------------------------------------------------------------------------------------
    def start(self) -> SecretProxy:
        if self._server:
            return self
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):  # quiet
                pass

            def _handle(self):
                status, body, ctype = proxy._dispatch(self.command, self.path, dict(self.headers.items()), self._body())
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _body(self) -> bytes:
                n = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(n) if n else b""

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle

        self._server = ThreadingHTTPServer((self.bind, self.port), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, name="firebox-secret-proxy", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        with self._lock:
            self._sessions.clear()

    def guest_url(self, guest_host: str) -> str:
        return f"http://{guest_host}:{self.port}"

    # sessions --------------------------------------------------------------------------------------------
    def open_session(self, completer: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
                     aliases: Iterable[str] = ()) -> str:
        unknown = set(aliases) - set(self.upstreams)
        if unknown:
            raise ValueError(f"unknown upstream alias(es): {', '.join(sorted(unknown))}")
        token = "fbx_" + secrets.token_urlsafe(24)
        with self._lock:
            self._sessions[token] = _Session(completer, frozenset(aliases))
        return token

    def close_session(self, token: str) -> None:
        with self._lock:
            self._sessions.pop(token, None)

    @property
    def open_sessions(self) -> int:
        return len(self._sessions)

    # request handling ------------------------------------------------------------------------------------
    def _secret_values(self) -> list[str]:
        return [v for u in self.upstreams.values() for v in u.headers.values() if v]

    def _redact(self, data: bytes) -> bytes:
        for v in self._secret_values():
            data = data.replace(v.encode(), b"[redacted]")
        return data

    def _dispatch(self, method: str, path: str, headers: dict[str, str], body: bytes) -> tuple[int, bytes, str]:
        status, out, ctype = self._route(method, path, headers, body)
        self.log.append({"method": method, "path": path.split("?")[0], "status": status})
        return status, self._redact(out), ctype

    def _route(self, method: str, path: str, headers: dict[str, str], body: bytes) -> tuple[int, bytes, str]:
        token = next((v for k, v in headers.items() if k.lower() == TOKEN_HEADER.lower()), "")
        with self._lock:
            sess = self._sessions.get(token)
        if sess is None:
            return _err(403, "missing or expired Firebox session token")
        if path == "/v1/complete" and method == "POST":
            if sess.completer is None:
                return _err(404, "this session has no model access")
            try:
                req = json.loads(body or b"{}")
                return 200, json.dumps(sess.completer(req)).encode(), "application/json"
            except Exception as exc:  # noqa: BLE001 - report, never leak a traceback with host details
                return _err(502, f"model call failed: {type(exc).__name__}")
        if path.startswith("/forward/"):
            alias, _, rest = path[len("/forward/"):].partition("/")
            if alias not in sess.aliases or alias not in self.upstreams:
                return _err(403, f"upstream {alias!r} is not allowlisted for this session")
            up = self.upstreams[alias]
            fwd = {k: v for k, v in headers.items() if k.lower() not in _DROP}
            fwd.update(up.headers)  # secrets are added here, on the host
            with httpx.Client(transport=self._transport, timeout=60.0) as client:
                r = client.request(method, up.base_url.rstrip("/") + "/" + rest, headers=fwd, content=body or None)
            return r.status_code, r.content, r.headers.get("content-type", "application/octet-stream")
        return _err(404, "unknown proxy route")


def _err(status: int, msg: str) -> tuple[int, bytes, str]:
    return status, json.dumps({"error": msg}).encode(), "application/json"
