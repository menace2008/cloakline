"""Unit tests for cloakline.walker."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import NamedTuple

from cloakline.actions import build_default_actions
from cloakline.detectors import get_profile_detectors
from cloakline.types import Policy
from cloakline.walker import StructuredWalker


@dataclass(frozen=True)
class _UserRecord:
    username: str
    email: str
    api_key: str


class _TokenPair(NamedTuple):
    service: str
    email: str


class _StrictError(Exception):
    def __init__(self, code: int, *, detail: str) -> None:
        super().__init__(f"code={code} detail={detail}")
        self.code = code
        self.detail = detail


def _make_walker(policy: Policy | None = None) -> StructuredWalker:
    return StructuredWalker(
        detectors=get_profile_detectors("default"),
        policy=policy or Policy(),
        actions=build_default_actions(),
    )


def test_walker_does_not_mutate_inputs_and_handles_dag_vs_cycle() -> None:
    walker = _make_walker()

    shared = {"contact": "alice@example.com"}
    dag_input = {"primary": shared, "secondary": shared}
    scrubbed_dag, dag_report = walker.walk(dag_input)

    assert dag_input["primary"]["contact"] == "alice@example.com"
    assert scrubbed_dag["primary"]["contact"] == "[REDACTED:EMAIL]"
    assert scrubbed_dag["secondary"]["contact"] == "[REDACTED:EMAIL]"
    assert dag_report.cycles_detected == 0
    assert dag_report.total_findings == 2

    cyclic: dict[str, object] = {"email": "bob@example.com"}
    cyclic["self"] = cyclic
    scrubbed_cycle, cycle_report = walker.walk(cyclic)

    assert scrubbed_cycle["email"] == "[REDACTED:EMAIL]"
    assert scrubbed_cycle["self"] == "[CYCLE_DETECTED]"
    assert cycle_report.cycles_detected == 1


def test_walker_respects_depth_and_node_limits() -> None:
    shallow = _make_walker(Policy(max_depth=2))
    nested = {"a": {"b": {"c": "alice@example.com"}}}
    scrubbed, report = shallow.walk(nested)
    assert scrubbed == {"a": {"b": "[MAX_DEPTH_EXCEEDED]"}}
    assert report.max_depth_reached is True

    capped = _make_walker(Policy(max_nodes=2))
    many = ["a", "b", "c", "d"]
    scrubbed_many, capped_report = capped.walk(many)
    assert "[TRUNCATED]" in scrubbed_many
    assert capped_report.truncated is True


def test_walker_scrubs_urls_headers_keys_and_control_chars() -> None:
    walker = _make_walker(Policy(sanitize_control_chars=True))
    payload = {
        "password": "my-db-password",
        "headers": {
            "Authorization": "Bearer supersecrettoken123456",
            "X-Api-Key": "raw-header-key-value",
            "Content-Type": "application/json",
        },
        "callback": (
            "https://deploy:topsecret@db.internal:5432/app"
            "?api_key=abc123xyz&page=2&user=eve@example.com"
        ),
        "log_line": "hello\x1b[31m\r\nforged AKIAIOSFODNN7EXAMPLE",
    }

    scrubbed, report = walker.walk(payload)
    assert scrubbed["password"] == "[REDACTED:PASSWORD]"
    assert scrubbed["headers"]["Authorization"] == "Bearer [REDACTED:HEADER]"
    assert scrubbed["headers"]["X-Api-Key"] == "[REDACTED:HEADER]"
    assert scrubbed["headers"]["Content-Type"] == "application/json"
    assert "topsecret" not in scrubbed["callback"]
    assert "abc123xyz" not in scrubbed["callback"]
    assert "eve@example.com" not in scrubbed["callback"]
    assert "page=2" in scrubbed["callback"]
    assert "\x1b" not in scrubbed["log_line"]
    assert "\n" not in scrubbed["log_line"]
    assert "AKIAIOSFODNN7EXAMPLE" not in scrubbed["log_line"]
    assert report.has_findings is True


def test_walker_supports_dataclasses_namedtuples_bytes_logrecord_and_exceptions() -> None:
    walker = _make_walker()

    dc = _UserRecord(username="alice", email="alice@example.com", api_key="secret-xyz")
    scrubbed_dc, _ = walker.walk(dc)
    assert isinstance(scrubbed_dc, _UserRecord)
    assert scrubbed_dc.username == "alice"
    assert scrubbed_dc.email == "[REDACTED:EMAIL]"
    assert scrubbed_dc.api_key == "[REDACTED:API_KEY]"
    assert dc.api_key == "secret-xyz"

    nt = _TokenPair(service="billing", email="billing@example.com")
    scrubbed_nt, _ = walker.walk(nt)
    assert isinstance(scrubbed_nt, _TokenPair)
    assert scrubbed_nt.email == "[REDACTED:EMAIL]"

    scrubbed_bytes, _ = walker.walk(b"token AKIAIOSFODNN7EXAMPLE")
    assert isinstance(scrubbed_bytes, bytes)
    assert b"AKIAIOSFODNN7EXAMPLE" not in scrubbed_bytes

    record = logging.LogRecord(
        name="app",
        level=logging.INFO,
        pathname=__file__,
        lineno=10,
        msg="User %s failed login",
        args=("alice@example.com",),
        exc_info=None,
    )
    scrubbed_record, _ = walker.walk(record)
    assert isinstance(scrubbed_record, logging.LogRecord)
    assert record.args == ("alice@example.com",)
    assert scrubbed_record.args == ("[REDACTED:EMAIL]",)

    simple_exc = ValueError("Invalid token AKIAIOSFODNN7EXAMPLE")
    scrubbed_exc, _ = walker.walk(simple_exc)
    assert isinstance(scrubbed_exc, ValueError)
    assert "AKIAIOSFODNN7EXAMPLE" not in str(scrubbed_exc)

    strict_exc = _StrictError(500, detail="alice@example.com")
    scrubbed_strict, _ = walker.walk(strict_exc)
    assert isinstance(scrubbed_strict, str)
    assert "alice@example.com" not in scrubbed_strict
