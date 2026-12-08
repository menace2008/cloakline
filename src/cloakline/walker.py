"""Cycle-safe structured traversal and scrubbing engine for cloakline."""

from __future__ import annotations

import copy
import dataclasses
import datetime
import decimal
import logging
import pathlib
import re
import urllib.parse
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from cloakline.detectors.base import Detector, resolve_overlaps
from cloakline.exceptions import ConfigurationError
from cloakline.types import (
    Action,
    ActionType,
    Category,
    Finding,
    Match,
    Policy,
    RedactionReport,
    Severity,
    fingerprint_value,
)

_URL_RE = re.compile(
    r"(?i)\b(?:https?|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|amqps?|ftp)://[^\s<>\"'\]\)]+"
)
_AUTH_SCHEME_RE = re.compile(r"^(Bearer|Basic|Token|Digest)\s+(.+)$", re.IGNORECASE)
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

_PASSTHROUGH_TYPES = (
    datetime.date,
    datetime.datetime,
    datetime.time,
    datetime.timedelta,
    decimal.Decimal,
    pathlib.PurePath,
    uuid.UUID,
)


@dataclass
class _WalkStats:
    """Mutable traversal counters scoped to a single walk invocation."""

    findings: list[Finding]
    nodes_visited: int = 0
    max_depth_reached: bool = False
    truncated: bool = False
    cycles_detected: int = 0


def _sanitize_control_characters(text: str) -> str:
    """Neutralize ANSI escape sequences, carriage returns, newlines, and control bytes."""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    cleaned = cleaned.replace("\r", "\\r").replace("\n", "\\n")
    return _CONTROL_CHARS_RE.sub("", cleaned)


def _normalize_key(key: str) -> str:
    """Normalize dictionary/header keys for policy lookups."""
    return key.strip().lower().replace("-", "_")


class StructuredWalker:
    """Recursively traverse and scrub Python values without mutating caller inputs."""

    def __init__(
        self,
        *,
        detectors: Sequence[Detector],
        policy: Policy,
        actions: Mapping[ActionType, Action],
    ) -> None:
        self._detectors = tuple(detectors)
        self._policy = policy
        self._actions = dict(actions)
        self._validate_configured_actions()

    def _validate_configured_actions(self) -> None:
        required_types = {self._policy.default_action}
        for category in Category:
            required_types.add(self._policy.action_for(category))
        for action_type in required_types:
            if action_type not in self._actions:
                raise ConfigurationError(
                    f"No Action registered for configured ActionType {action_type.value!r}."
                )

    def _apply_action(self, match: Match, path: str, stats: _WalkStats) -> str:
        action_type = self._policy.action_for(match.category)
        action = self._actions.get(action_type) or self._actions[ActionType.REDACT]
        replacement = action.apply(match)
        stats.findings.append(
            Finding(
                detector_id=match.detector_id,
                category=match.category,
                severity=match.severity,
                action=action.action_type,
                start=match.start,
                end=match.end,
                replacement=replacement,
                path=path,
                confidence=match.confidence,
                fingerprint=fingerprint_value(match.text),
            )
        )
        return replacement

    def _scrub_url_match(
        self, url_text: str, base_offset: int, path: str, stats: _WalkStats
    ) -> str:
        try:
            parts = urllib.parse.urlsplit(url_text)
        except ValueError:
            return url_text

        changed = False
        netloc = parts.netloc

        if parts.password is not None:
            password_match = Match(
                detector_id="url_password",
                category=Category.URL,
                severity=Severity.HIGH,
                start=base_offset,
                end=base_offset + len(url_text),
                text=parts.password,
                label="URL_PASSWORD",
            )
            redacted_pw = self._apply_action(password_match, path, stats)
            username = parts.username or ""
            host_part = parts.hostname or ""
            if ":" in host_part and not host_part.startswith("["):
                host_part = f"[{host_part}]"
            port_part = f":{parts.port}" if parts.port is not None else ""
            netloc = f"{username}:{redacted_pw}@{host_part}{port_part}"
            changed = True

        query = parts.query
        if query:
            pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
            new_pairs: list[tuple[str, str]] = []
            query_changed = False
            for key, val in pairs:
                norm_key = key.strip().lower()
                if (
                    norm_key in self._policy.sensitive_query_params
                    and val
                    and not self._policy.is_allowlisted(val)
                ):
                    param_match = Match(
                        detector_id=f"url_param:{norm_key}",
                        category=Category.URL,
                        severity=Severity.HIGH,
                        start=base_offset,
                        end=base_offset + len(url_text),
                        text=val,
                        label="URL_PARAM",
                    )
                    val = self._apply_action(param_match, f"{path}?{key}" if path else key, stats)
                    query_changed = True
                new_pairs.append((key, val))
            if query_changed:
                # Keep bracketed placeholders readable in logs instead of percent-encoding.
                encoded_parts = [
                    f"{urllib.parse.quote_plus(k)}={v}"
                    if k.strip().lower() in self._policy.sensitive_query_params
                    else urllib.parse.urlencode([(k, v)])
                    for k, v in new_pairs
                ]
                query = "&".join(encoded_parts)
                changed = True

        if not changed:
            return url_text
        return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))

    def _scrub_urls_in_text(self, text: str, path: str, stats: _WalkStats) -> str:
        if "://" not in text or not self._policy.scrub_urls:
            return text
        parts: list[str] = []
        cursor = 0
        for url_match in _URL_RE.finditer(text):
            start, end = url_match.span()
            parts.append(text[cursor:start])
            parts.append(self._scrub_url_match(url_match.group(0), start, path, stats))
            cursor = end
        if cursor == 0:
            return text
        parts.append(text[cursor:])
        return "".join(parts)

    def scrub_string(self, text: str, path: str, stats: _WalkStats) -> str:
        """Detect and replace sensitive spans inside a single string."""
        if not text:
            return text

        working = text
        if len(working) > self._policy.max_string_length:
            working = working[: self._policy.max_string_length]
            stats.truncated = True

        working = self._scrub_urls_in_text(working, path, stats)

        candidates: list[Match] = []
        for detector in self._detectors:
            for candidate in detector.detect(working):
                if not self._policy.is_allowlisted(candidate.text):
                    candidates.append(candidate)

        resolved = resolve_overlaps(candidates)
        if resolved:
            out: list[str] = []
            cursor = 0
            for match in resolved:
                out.append(working[cursor : match.start])
                out.append(self._apply_action(match, path, stats))
                cursor = match.end
            out.append(working[cursor:])
            working = "".join(out)

        if self._policy.sanitize_control_chars:
            working = _sanitize_control_characters(working)
        return working

    def _scrub_sensitive_scalar(
        self,
        key: str,
        value: Any,
        *,
        is_header: bool,
        path: str,
        stats: _WalkStats,
    ) -> Any:
        text_val = (
            value.decode("utf-8", errors="replace")
            if isinstance(value, (bytes, bytearray))
            else str(value)
        )
        if not text_val or self._policy.is_allowlisted(text_val):
            return value

        category = Category.HEADER if is_header else Category.KEY_POLICY
        label = _normalize_key(key).upper() if not is_header else "HEADER"
        detector_id = f"header:{key.strip().lower()}" if is_header else f"key:{_normalize_key(key)}"

        if is_header:
            scheme_match = _AUTH_SCHEME_RE.match(text_val.strip())
            if scheme_match is not None:
                scheme = scheme_match.group(1)
                credential = scheme_match.group(2)
                match = Match(
                    detector_id=detector_id,
                    category=category,
                    severity=Severity.HIGH,
                    start=len(scheme) + 1,
                    end=len(text_val),
                    text=credential,
                    label=label,
                )
                return f"{scheme} {self._apply_action(match, path, stats)}"

        match = Match(
            detector_id=detector_id,
            category=category,
            severity=Severity.HIGH,
            start=0,
            end=len(text_val),
            text=text_val,
            label=label,
        )
        replacement = self._apply_action(match, path, stats)
        if self._policy.sanitize_control_chars:
            replacement = _sanitize_control_characters(replacement)
        return replacement

    def _is_sensitive_key(self, key: str) -> tuple[bool, bool]:
        lowered = key.strip().lower()
        normalized = _normalize_key(key)
        is_header = self._policy.scrub_headers and lowered in self._policy.sensitive_headers
        is_key = normalized in self._policy.sensitive_keys or lowered in self._policy.sensitive_keys
        return is_key, is_header

    def _walk(
        self,
        obj: Any,
        *,
        path: str,
        depth: int,
        active_ids: set[int],
        stats: _WalkStats,
    ) -> Any:
        if obj is None or isinstance(obj, (bool, int, float, *_PASSTHROUGH_TYPES)):
            return obj

        if stats.nodes_visited >= self._policy.max_nodes:
            stats.truncated = True
            return "[TRUNCATED]"
        stats.nodes_visited += 1

        if isinstance(obj, str):
            return self.scrub_string(obj, path, stats)

        if isinstance(obj, (bytes, bytearray)):
            decoded = bytes(obj).decode("utf-8", errors="replace")
            scrubbed = self.scrub_string(decoded, path, stats)
            if scrubbed == decoded:
                return obj
            return scrubbed.encode("utf-8")

        if depth >= self._policy.max_depth:
            stats.max_depth_reached = True
            return "[MAX_DEPTH_EXCEEDED]"

        obj_id = id(obj)
        if obj_id in active_ids:
            stats.cycles_detected += 1
            return "[CYCLE_DETECTED]"

        active_ids.add(obj_id)
        try:
            if isinstance(obj, Mapping):
                result: dict[Any, Any] = {}
                for raw_key, raw_val in obj.items():
                    key_str = str(raw_key)
                    child_path = f"{path}.{key_str}" if path else key_str
                    scrubbed_key = (
                        self.scrub_string(raw_key, child_path, stats)
                        if isinstance(raw_key, str)
                        else raw_key
                    )
                    is_key, is_header = self._is_sensitive_key(key_str)
                    if (is_key or is_header) and isinstance(
                        raw_val, (str, bytes, bytearray, int, float)
                    ):
                        result[scrubbed_key] = self._scrub_sensitive_scalar(
                            key_str,
                            raw_val,
                            is_header=is_header,
                            path=child_path,
                            stats=stats,
                        )
                    else:
                        result[scrubbed_key] = self._walk(
                            raw_val,
                            path=child_path,
                            depth=depth + 1,
                            active_ids=active_ids,
                            stats=stats,
                        )
                return result

            if isinstance(obj, list):
                return [
                    self._walk(
                        item,
                        path=f"{path}[{idx}]",
                        depth=depth + 1,
                        active_ids=active_ids,
                        stats=stats,
                    )
                    for idx, item in enumerate(obj)
                ]

            if isinstance(obj, tuple):
                scrubbed_items = tuple(
                    self._walk(
                        item,
                        path=f"{path}[{idx}]",
                        depth=depth + 1,
                        active_ids=active_ids,
                        stats=stats,
                    )
                    for idx, item in enumerate(obj)
                )
                if hasattr(obj, "_fields"):
                    try:
                        return type(obj)(*scrubbed_items)
                    except TypeError:
                        return scrubbed_items
                return scrubbed_items

            if isinstance(obj, set):
                return {
                    self._walk(
                        item,
                        path=f"{path}[]",
                        depth=depth + 1,
                        active_ids=active_ids,
                        stats=stats,
                    )
                    for item in obj
                }

            if isinstance(obj, frozenset):
                return frozenset(
                    self._walk(
                        item,
                        path=f"{path}[]",
                        depth=depth + 1,
                        active_ids=active_ids,
                        stats=stats,
                    )
                    for item in obj
                )

            if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
                field_updates: dict[str, Any] = {}
                fallback_dict: dict[str, Any] = {}
                for dc_field in dataclasses.fields(obj):
                    val = getattr(obj, dc_field.name)
                    child_path = f"{path}.{dc_field.name}" if path else dc_field.name
                    is_key, is_header = self._is_sensitive_key(dc_field.name)
                    if (is_key or is_header) and isinstance(
                        val, (str, bytes, bytearray, int, float)
                    ):
                        scrubbed_val = self._scrub_sensitive_scalar(
                            dc_field.name,
                            val,
                            is_header=is_header,
                            path=child_path,
                            stats=stats,
                        )
                    else:
                        scrubbed_val = self._walk(
                            val,
                            path=child_path,
                            depth=depth + 1,
                            active_ids=active_ids,
                            stats=stats,
                        )
                    fallback_dict[dc_field.name] = scrubbed_val
                    if dc_field.init:
                        field_updates[dc_field.name] = scrubbed_val
                try:
                    return dataclasses.replace(obj, **field_updates)
                except TypeError:
                    return fallback_dict

            if isinstance(obj, logging.LogRecord):
                record_copy = copy.copy(obj)
                if isinstance(record_copy.msg, str):
                    record_copy.msg = self.scrub_string(
                        record_copy.msg,
                        f"{path}.msg" if path else "msg",
                        stats,
                    )
                else:
                    record_copy.msg = self._walk(
                        record_copy.msg,
                        path=f"{path}.msg" if path else "msg",
                        depth=depth + 1,
                        active_ids=active_ids,
                        stats=stats,
                    )
                if record_copy.args is not None:
                    record_copy.args = self._walk(
                        record_copy.args,
                        path=f"{path}.args" if path else "args",
                        depth=depth + 1,
                        active_ids=active_ids,
                        stats=stats,
                    )
                if isinstance(record_copy.exc_text, str):
                    record_copy.exc_text = self.scrub_string(
                        record_copy.exc_text,
                        f"{path}.exc_text" if path else "exc_text",
                        stats,
                    )
                return record_copy

            if isinstance(obj, BaseException):
                scrubbed_args = tuple(
                    self._walk(
                        arg,
                        path=f"{path}.args[{idx}]" if path else f"args[{idx}]",
                        depth=depth + 1,
                        active_ids=active_ids,
                        stats=stats,
                    )
                    for idx, arg in enumerate(obj.args)
                )
                try:
                    return type(obj)(*scrubbed_args)
                except Exception:
                    message = self.scrub_string(str(obj), path, stats)
                    return f"{type(obj).__name__}: {message}"

            return obj
        finally:
            active_ids.discard(obj_id)

    def walk(self, data: Any) -> tuple[Any, RedactionReport]:
        """Scrub ``data`` recursively and return ``(sanitized_data, RedactionReport)``."""
        stats = _WalkStats(findings=[])
        sanitized = self._walk(data, path="", depth=0, active_ids=set(), stats=stats)
        report = RedactionReport(
            findings=tuple(stats.findings),
            nodes_visited=stats.nodes_visited,
            max_depth_reached=stats.max_depth_reached,
            truncated=stats.truncated,
            cycles_detected=stats.cycles_detected,
        )
        return sanitized, report
