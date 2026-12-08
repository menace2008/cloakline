"""Duck-typed adapters for structlog and loguru without third-party dependencies."""

from __future__ import annotations

from collections.abc import Callable, Mapping, MutableMapping
from typing import Any

from cloakline.engine import Cloakline


class StructlogProcessor:
    """Duck-typed structlog processor that scrubs event dictionaries cleanly."""

    def __init__(self, cloakline: Cloakline | None = None) -> None:
        self._cloakline = cloakline or Cloakline()

    def __call__(
        self,
        logger: Any,
        method_name: str,
        event_dict: MutableMapping[str, Any],
    ) -> Mapping[str, Any]:
        """Scrub and return a sanitized copy of ``event_dict``."""
        del logger, method_name
        scrubbed = self._cloakline.scrub(dict(event_dict))
        if isinstance(scrubbed, Mapping):
            return scrubbed
        return {"event": scrubbed}


def make_structlog_processor(cloakline: Cloakline | None = None) -> StructlogProcessor:
    """Create a structlog-compatible processor callable."""
    return StructlogProcessor(cloakline=cloakline)


def make_loguru_patcher(
    cloakline: Cloakline | None = None,
) -> Callable[[MutableMapping[str, Any]], None]:
    """Create a loguru-compatible ``patch()`` callback that scrubs record fields in place."""
    client = cloakline or Cloakline()

    def _patch(record: MutableMapping[str, Any]) -> None:
        message = record.get("message")
        if isinstance(message, str):
            record["message"] = client.scrub_text(message)
        extra = record.get("extra")
        if isinstance(extra, Mapping):
            scrubbed_extra = client.scrub(dict(extra))
            if isinstance(extra, MutableMapping) and isinstance(scrubbed_extra, Mapping):
                extra.clear()
                extra.update(scrubbed_extra)
            else:
                record["extra"] = scrubbed_extra

    return _patch
