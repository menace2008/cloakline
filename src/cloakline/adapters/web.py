"""Zero-dependency ASGI and WSGI sanitization helpers and middlewares."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from typing import Any

from cloakline.engine import Cloakline

ASGIReceive = Callable[[], Awaitable[dict[str, Any]]]
ASGISend = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[dict[str, Any], ASGIReceive, ASGISend], Awaitable[None]]
WSGIStartResponse = Callable[[str, list[tuple[str, str]], Any], Any]
WSGIApp = Callable[[dict[str, Any], WSGIStartResponse], Iterable[bytes]]


def scrub_asgi_headers(
    headers: Iterable[tuple[bytes, bytes]],
    client: Cloakline | None = None,
) -> list[tuple[bytes, bytes]]:
    """Scrub ASGI ``(name, value)`` byte header pairs using Cloakline header policy."""
    active_client = client or Cloakline()
    decoded_pairs = [(name.decode("latin-1"), val.decode("latin-1")) for name, val in headers]
    scrubbed_list: list[tuple[bytes, bytes]] = []
    for name_str, val_str in decoded_pairs:
        scrubbed_map = active_client.scrub({name_str: val_str})
        if isinstance(scrubbed_map, Mapping):
            new_val = str(next(iter(scrubbed_map.values())))
        else:
            new_val = active_client.scrub_text(val_str)
        scrubbed_list.append((name_str.encode("latin-1"), new_val.encode("latin-1")))
    return scrubbed_list


def sanitize_asgi_scope(
    scope: Mapping[str, Any],
    client: Cloakline | None = None,
) -> dict[str, Any]:
    """Create a log-safe snapshot of an ASGI scope with headers and query string scrubbed."""
    active_client = client or Cloakline()
    sanitized = dict(scope)
    if "headers" in sanitized and isinstance(sanitized["headers"], Iterable):
        sanitized["headers"] = scrub_asgi_headers(sanitized["headers"], active_client)
    query_bytes = sanitized.get("query_string")
    if isinstance(query_bytes, bytes) and query_bytes:
        query_str = query_bytes.decode("utf-8", errors="replace")
        fake_url = f"http://localhost/?{query_str}"
        scrubbed_url = active_client.scrub_text(fake_url)
        _, _, new_query = scrubbed_url.partition("?")
        sanitized["query_string"] = new_query.encode("utf-8")
    return sanitized


def sanitize_wsgi_environ(
    environ: Mapping[str, Any],
    client: Cloakline | None = None,
) -> dict[str, Any]:
    """Create a log-safe snapshot of a WSGI environ mapping."""
    active_client = client or Cloakline()
    sanitized: dict[str, Any] = {}
    for key, value in environ.items():
        if key.startswith("HTTP_") and isinstance(value, str):
            header_name = key[5:].replace("_", "-").lower()
            scrubbed = active_client.scrub({header_name: value})
            if isinstance(scrubbed, Mapping):
                sanitized[key] = str(next(iter(scrubbed.values())))
            else:
                sanitized[key] = active_client.scrub_text(value)
        elif key == "QUERY_STRING" and isinstance(value, str) and value:
            scrubbed_url = active_client.scrub_text(f"http://localhost/?{value}")
            _, _, new_query = scrubbed_url.partition("?")
            sanitized[key] = new_query
        elif isinstance(value, str):
            sanitized[key] = active_client.scrub_text(value)
        else:
            sanitized[key] = value
    return sanitized


def scrub_http_body(
    body: bytes,
    content_type: str = "",
    client: Cloakline | None = None,
) -> bytes:
    """Scrub JSON or text HTTP body bytes; leave binary content unchanged."""
    if not body:
        return body
    active_client = client or Cloakline()
    lowered_ct = content_type.split(";")[0].strip().lower()
    is_json = lowered_ct == "application/json" or lowered_ct.endswith("+json")
    is_text = (
        lowered_ct.startswith("text/")
        or lowered_ct == "application/x-www-form-urlencoded"
        or lowered_ct == ""
    )

    if is_json:
        try:
            decoded = body.decode("utf-8")
            parsed = json.loads(decoded)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return body
        scrubbed_obj = active_client.scrub(parsed)
        return json.dumps(scrubbed_obj, ensure_ascii=False).encode("utf-8")

    if is_text and b"\x00" not in body:
        text = body.decode("utf-8", errors="replace")
        scrubbed_text = active_client.scrub_text(text)
        if scrubbed_text == text:
            return body
        return scrubbed_text.encode("utf-8")

    return body


def _get_header_ci(headers: Sequence[tuple[bytes, bytes]], target: bytes) -> str:
    target_lower = target.lower()
    for name, val in headers:
        if name.lower() == target_lower:
            return val.decode("latin-1")
    return ""


def _update_content_length_bytes(
    headers: list[tuple[bytes, bytes]],
    new_length: int,
) -> list[tuple[bytes, bytes]]:
    updated = [(k, v) for k, v in headers if k.lower() != b"content-length"]
    updated.append((b"content-length", str(new_length).encode("ascii")))
    return updated


class CloaklineASGIMiddleware:
    """Zero-dependency ASGI middleware for response scrubbing and safe error handling."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        cloakline: Cloakline | None = None,
        scrub_response_headers: bool = False,
        scrub_response_body: bool = True,
        max_body_bytes: int = 1_048_576,
    ) -> None:
        self._app = app
        self._cloakline = cloakline or Cloakline()
        self._scrub_response_headers = scrub_response_headers
        self._scrub_response_body = scrub_response_body
        self._max_body_bytes = max_body_bytes

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: ASGIReceive,
        send: ASGISend,
    ) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        start_message: dict[str, Any] | None = None
        body_chunks: list[bytes] = []
        buffered_size = 0
        bypass_buffering = False

        async def _send_wrapper(message: dict[str, Any]) -> None:
            nonlocal start_message, buffered_size, bypass_buffering
            msg_type = message.get("type")

            if msg_type == "http.response.start":
                headers: list[tuple[bytes, bytes]] = list(message.get("headers", ()))
                if self._scrub_response_headers:
                    headers = scrub_asgi_headers(headers, self._cloakline)
                content_type = _get_header_ci(headers, b"content-type")
                if not self._scrub_response_body or "text/event-stream" in content_type.lower():
                    bypass_buffering = True
                    await send({**message, "headers": headers})
                    return
                start_message = {**message, "headers": headers}
                return

            if msg_type == "http.response.body":
                if bypass_buffering or start_message is None:
                    await send(message)
                    return

                chunk = bytes(message.get("body", b""))
                more_body = bool(message.get("more_body", False))

                if buffered_size + len(chunk) > self._max_body_bytes:
                    # Flush buffered response unchanged if payload exceeds max_body_bytes.
                    bypass_buffering = True
                    await send(start_message)
                    for prev in body_chunks:
                        await send({"type": "http.response.body", "body": prev, "more_body": True})
                    body_chunks.clear()
                    await send(message)
                    return

                body_chunks.append(chunk)
                buffered_size += len(chunk)
                if more_body:
                    return

                full_body = b"".join(body_chunks)
                body_chunks.clear()
                headers = list(start_message.get("headers", ()))
                content_type = _get_header_ci(headers, b"content-type")
                scrubbed_body = scrub_http_body(full_body, content_type, self._cloakline)
                if scrubbed_body != full_body:
                    headers = _update_content_length_bytes(headers, len(scrubbed_body))
                    start_message["headers"] = headers
                await send(start_message)
                await send(
                    {"type": "http.response.body", "body": scrubbed_body, "more_body": False}
                )
                return

            await send(message)

        try:
            await self._app(scope, receive, _send_wrapper)
        except Exception as exc:
            scrubbed_exc = self._cloakline.scrub(exc)
            if isinstance(scrubbed_exc, Exception):
                raise scrubbed_exc from None
            raise RuntimeError(str(scrubbed_exc)) from None


class CloaklineWSGIMiddleware:
    """Zero-dependency WSGI middleware for response scrubbing and safe error handling."""

    def __init__(
        self,
        app: WSGIApp,
        *,
        cloakline: Cloakline | None = None,
        scrub_response_headers: bool = False,
        scrub_response_body: bool = True,
    ) -> None:
        self._app = app
        self._cloakline = cloakline or Cloakline()
        self._scrub_response_headers = scrub_response_headers
        self._scrub_response_body = scrub_response_body

    def __call__(
        self,
        environ: dict[str, Any],
        start_response: WSGIStartResponse,
    ) -> Iterable[bytes]:
        captured_status: str = "200 OK"
        captured_headers: list[tuple[str, str]] = []
        captured_exc_info: Any = None

        def _start_response(
            status: str,
            headers: list[tuple[str, str]],
            exc_info: Any = None,
        ) -> Any:
            nonlocal captured_status, captured_headers, captured_exc_info
            captured_status = status
            captured_headers = list(headers)
            captured_exc_info = exc_info
            return None

        response_iter: Iterable[bytes] | None = None
        try:
            response_iter = self._app(environ, _start_response)
            chunks = list(response_iter)
        except Exception as exc:
            scrubbed_exc = self._cloakline.scrub(exc)
            if isinstance(scrubbed_exc, Exception):
                raise scrubbed_exc from None
            raise RuntimeError(str(scrubbed_exc)) from None
        finally:
            close_fn = getattr(response_iter, "close", None)
            if callable(close_fn):
                close_fn()

        headers_out = list(captured_headers)
        if self._scrub_response_headers:
            byte_pairs = [(k.encode("latin-1"), v.encode("latin-1")) for k, v in headers_out]
            scrubbed_pairs = scrub_asgi_headers(byte_pairs, self._cloakline)
            headers_out = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in scrubbed_pairs]

        body = b"".join(chunks)
        if self._scrub_response_body:
            content_type = next(
                (v for k, v in headers_out if k.lower() == "content-type"),
                "",
            )
            scrubbed_body = scrub_http_body(body, content_type, self._cloakline)
            if scrubbed_body != body:
                body = scrubbed_body
                headers_out = [(k, v) for k, v in headers_out if k.lower() != "content-length"]
                headers_out.append(("Content-Length", str(len(body))))

        start_response(captured_status, headers_out, captured_exc_info)
        return [body]
