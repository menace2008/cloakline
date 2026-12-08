"""Integration tests for zero-dependency ASGI and WSGI helpers and middlewares."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from cloakline import Cloakline
from cloakline.adapters import (
    CloaklineASGIMiddleware,
    CloaklineWSGIMiddleware,
    sanitize_asgi_scope,
    sanitize_wsgi_environ,
    scrub_http_body,
)


def test_sanitize_scope_and_wsgi_environ() -> None:
    client = Cloakline()
    scope = {
        "type": "http",
        "headers": [
            (b"authorization", b"Bearer supersecrettoken123456"),
            (b"x-custom", b"alice@example.com"),
        ],
        "query_string": b"token=abc123&page=1",
    }
    safe_scope = sanitize_asgi_scope(scope, client)
    assert dict(safe_scope["headers"])[b"authorization"] == b"Bearer [REDACTED:HEADER]"
    assert dict(safe_scope["headers"])[b"x-custom"] == b"[REDACTED:EMAIL]"
    assert b"abc123" not in safe_scope["query_string"]
    assert b"page=1" in safe_scope["query_string"]

    environ = {
        "HTTP_AUTHORIZATION": "Bearer supersecrettoken123456",
        "QUERY_STRING": "api_key=xyz999&ok=true",
        "PATH_INFO": "/users/alice@example.com",
    }
    safe_env = sanitize_wsgi_environ(environ, client)
    assert safe_env["HTTP_AUTHORIZATION"] == "Bearer [REDACTED:HEADER]"
    assert "xyz999" not in safe_env["QUERY_STRING"]
    assert "ok=true" in safe_env["QUERY_STRING"]
    assert "alice@example.com" not in safe_env["PATH_INFO"]


def test_scrub_http_body_json_text_and_binary() -> None:
    client = Cloakline()
    json_body = b'{"email": "alice@example.com", "password": "secret"}'
    scrubbed_json = scrub_http_body(json_body, "application/json; charset=utf-8", client)
    parsed = json.loads(scrubbed_json.decode("utf-8"))
    assert parsed == {"email": "[REDACTED:EMAIL]", "password": "[REDACTED:PASSWORD]"}

    binary_payload = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
    assert scrub_http_body(binary_payload, "image/png", client) == binary_payload


def test_asgi_middleware_scrubs_response_and_exceptions() -> None:
    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        del receive
        if scope.get("path") == "/boom":
            raise RuntimeError("Failed with AKIAIOSFODNN7EXAMPLE")
        payload = json.dumps({"email": "alice@example.com"}).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"set-cookie", b"session=secret-cookie-val"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload, "more_body": False})

    middleware = CloaklineASGIMiddleware(
        app,
        cloakline=Cloakline(),
        scrub_response_headers=True,
    )

    sent: list[dict[str, Any]] = []

    async def _receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _send(msg: dict[str, Any]) -> None:
        sent.append(msg)

    asyncio.run(middleware({"type": "http", "path": "/ok"}, _receive, _send))
    start_headers = dict(sent[0]["headers"])
    body = json.loads(sent[1]["body"].decode("utf-8"))
    assert body == {"email": "[REDACTED:EMAIL]"}
    assert start_headers[b"set-cookie"] == b"[REDACTED:HEADER]"
    assert int(start_headers[b"content-length"]) == len(sent[1]["body"])

    with pytest.raises(RuntimeError) as exc_info:
        asyncio.run(middleware({"type": "http", "path": "/boom"}, _receive, _send))
    assert "AKIAIOSFODNN7EXAMPLE" not in str(exc_info.value)


def test_wsgi_middleware_scrubs_body_and_updates_content_length() -> None:
    def wsgi_app(environ: dict[str, Any], start_response: Any) -> list[bytes]:
        del environ
        body = b'{"token": "AKIAIOSFODNN7EXAMPLE"}'
        start_response(
            "200 OK",
            [
                ("Content-Type", "application/json"),
                ("Content-Length", str(len(body))),
            ],
        )
        return [body]

    wrapped = CloaklineWSGIMiddleware(wsgi_app, cloakline=Cloakline())
    captured: dict[str, Any] = {}

    def _start_response(
        status: str,
        headers: list[tuple[str, str]],
        exc_info: Any = None,
    ) -> None:
        captured["status"] = status
        captured["headers"] = dict(headers)
        captured["exc_info"] = exc_info

    chunks = list(wrapped({"REQUEST_METHOD": "GET"}, _start_response))
    body_bytes = b"".join(chunks)
    assert b"AKIAIOSFODNN7EXAMPLE" not in body_bytes
    assert int(captured["headers"]["Content-Length"]) == len(body_bytes)
