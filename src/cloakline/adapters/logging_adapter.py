"""Standard library logging Filter and SanitizingFormatter adapters."""

from __future__ import annotations

import logging
from typing import Any

from cloakline.engine import Cloakline

_STANDARD_LOG_RECORD_ATTRS: frozenset[str] = frozenset(
    {
        "name",
        "msg",
        "args",
        "levelname",
        "levelno",
        "pathname",
        "filename",
        "module",
        "exc_info",
        "exc_text",
        "stack_info",
        "lineno",
        "funcName",
        "created",
        "msecs",
        "relativeCreated",
        "thread",
        "threadName",
        "processName",
        "process",
        "message",
        "asctime",
        "taskName",
    }
)


class CloaklineFilter(logging.Filter):
    """Logging filter that redacts secrets and PII on LogRecord fields in place."""

    def __init__(
        self,
        cloakline: Cloakline | None = None,
        *,
        name: str = "",
        scrub_extras: bool = True,
    ) -> None:
        super().__init__(name=name)
        self._cloakline = cloakline or Cloakline()
        self._scrub_extras = scrub_extras

    def filter(self, record: logging.LogRecord) -> bool:
        """Scrub message, args, cached exception text, and optional extra attributes."""
        scrubbed_record = self._cloakline.scrub(record)
        if isinstance(scrubbed_record, logging.LogRecord):
            record.msg = scrubbed_record.msg
            record.args = scrubbed_record.args
            record.exc_text = scrubbed_record.exc_text

        if self._scrub_extras:
            for attr, val in list(record.__dict__.items()):
                if attr in _STANDARD_LOG_RECORD_ATTRS:
                    continue
                record.__dict__[attr] = self._cloakline.scrub(val)

        return True


class SanitizingFormatter(logging.Formatter):
    """Logging formatter that scrubs a LogRecord copy and the final formatted output."""

    def __init__(
        self,
        fmt: str | None = None,
        datefmt: str | None = None,
        style: str = "%",
        *,
        cloakline: Cloakline | None = None,
        inner_formatter: logging.Formatter | None = None,
    ) -> None:
        super().__init__(fmt=fmt, datefmt=datefmt, style=style)  # type: ignore[arg-type]
        self._cloakline = cloakline or Cloakline()
        self._inner = inner_formatter

    def format(self, record: logging.LogRecord) -> str:
        """Format a sanitized copy of ``record`` and scrub any remaining formatted text."""
        scrubbed_record: Any = self._cloakline.scrub(record)
        target = scrubbed_record if isinstance(scrubbed_record, logging.LogRecord) else record
        rendered = self._inner.format(target) if self._inner is not None else super().format(target)
        return self._cloakline.scrub_text(rendered)
