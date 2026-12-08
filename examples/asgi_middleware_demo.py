"""Minimal zero-dependency ASGI middleware demo."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from cloakline import Cloakline
from cloakline.adapters import CloaklineASGIMiddleware, sanitize_asgi_scope


async def sample_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
    """Sample ASGI endpoint echoing a sanitized request summary and user payload."""
    del receive
    safe_scope = sanitize_asgi_scope(scope)
    payload = json.dumps(
        {
            "query": safe_scope["query_string"].decode("utf-8"),
            "contact": "alice@example.com",
            "token": "AKIAIOSFODNN7EXAMPLE",
        }
    ).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": 200,
            "headers": [(b"content-type", b"application/json")],
        }
    )
    await send({"type": "http.response.body", "body": payload, "more_body": False})


async def _run_demo() -> None:
    wrapped = CloaklineASGIMiddleware(sample_app, cloakline=Cloakline())
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/debug",
        "query_string": b"api_key=supersecret&page=1",
        "headers": [(b"authorization", b"Bearer my-jwt-or-bearer-token-123456")],
    }

    async def _receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.body":
            print(message["body"].decode("utf-8"))

    await wrapped(scope, _receive, _send)


if __name__ == "__main__":
    asyncio.run(_run_demo())
