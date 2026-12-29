"""Local HTTP boundary, applied before FastAPI parses request bodies."""

from __future__ import annotations

import json
import re
import secrets

from pydantic import SecretStr
from starlette.datastructures import MutableHeaders
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def valid_token(token: SecretStr | None) -> bool:
    """Require the URL-safe format of token_urlsafe(32) or longer random values."""
    if token is None:
        return False
    value = token.get_secret_value()
    return (
        bool(re.fullmatch(r"[A-Za-z0-9_-]{43,128}", value))
        and len(set(value)) >= 12
        and value not in (value + value)[1:-1]
    )


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON field.")
    return result


def _error(code: int, detail: str) -> JSONResponse:
    headers = {"WWW-Authenticate": "Bearer"} if code == 401 else {}
    return JSONResponse({"detail": detail}, status_code=code, headers=headers)


class LocalAccess:
    def __init__(self, app: ASGIApp, port: int, token: SecretStr | None) -> None:
        self.app = app
        suffix = "" if port == 80 else f":{port}"
        self.hosts = {f"127.0.0.1{suffix}", f"localhost{suffix}"}
        self.token = token

    def _check(self, request: Request) -> JSONResponse | None:
        hosts = request.headers.getlist("host")
        if len(hosts) != 1 or hosts[0] not in self.hosts:
            return _error(400, "Invalid local host.")
        origins = request.headers.getlist("origin")
        if origins and origins != [f"http://{hosts[0]}"]:
            return _error(403, "Invalid local origin.")
        if not request.scope["path"].startswith("/api/"):
            return None
        if self.token is None:
            return _error(503, "Local API configuration unavailable.")
        auth = request.headers.getlist("authorization")
        scheme, _, value = auth[0].partition(" ") if len(auth) == 1 else ("", "", "")
        if (
            scheme.lower() != "bearer"
            or not value.isascii()
            or not secrets.compare_digest(value, self.token.get_secret_value())
        ):
            return _error(401, "Bearer authentication required.")
        options = request.query_params
        allowed = set()
        if request.method == "GET":
            path = request.scope["path"]
            if path.startswith("/api/scans"):
                allowed.update({"demo", "limit"})
            elif path == "/api/aws/history" or path.startswith("/api/live-reports"):
                allowed.add("limit")
        if (
            set(options) - allowed
            or len(options.multi_items()) != len(options)
            or ("limit" in options and not re.fullmatch(r"[1-9][0-9]{0,2}", options["limit"]))
            or (request.method != "GET" and request.scope["query_string"])
        ):
            return _error(422, "Unsupported or duplicate query option.")
        return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        started = False

        async def send_private(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                headers = MutableHeaders(scope=message)
                headers.update(_HEADERS)
                # Permit just the static tab icon on a validated dashboard origin.
                host = request.headers.get("host")
                if scope["path"] == "/" and message["status"] == 200 and host in self.hosts:
                    headers["Content-Security-Policy"] += f"; img-src http://{host}/favicon.svg"
            await send(message)

        request = Request(scope, receive)
        try:
            error = self._check(request)
            if error is not None:
                await error(scope, receive, send_private)
                return
            if not scope["path"].startswith("/api/"):
                await self.app(scope, receive, send_private)
                return

            # Bound chunked bodies too. Replay only after checking ambiguous JSON.
            body = bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > 16384:
                    await _error(413, "Request too large.")(scope, receive, send_private)
                    return
            if body:
                media = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                try:
                    if request.method != "POST" or media != "application/json":
                        raise ValueError("Unexpected body.")
                    json.loads(body.decode("utf-8"), object_pairs_hook=_unique_keys)
                except (ValueError, RecursionError):
                    await _error(422, "Invalid request body.")(scope, receive, send_private)
                    return

            consumed = False

            async def replay() -> Message:
                nonlocal consumed
                if consumed:
                    return await receive()
                consumed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}

            await self.app(scope, replay, send_private)
        except Exception:
            # Do not forward parser, SDK or filesystem exceptions to the HTTP server log.
            if not started:
                await _error(500, "Local operation failed.")(scope, receive, send_private)
