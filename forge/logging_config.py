"""Logging setup with an optional structured JSON output.

Diagnostics always go through :mod:`logging` (never ``print``) to stderr, so command
output on stdout stays machine-parseable. JSON mode emits one object per line with
the standard fields plus any ``extra=`` keys passed by the caller.
"""

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Final, override

from forge.config import LogFormat, LogLevel

# Attributes every LogRecord has; anything else on a record came from ``extra=``.
_STANDARD_ATTRS: Final = frozenset(
    vars(logging.LogRecord("", 0, "", 0, "", None, None)).keys() | {"message", "asctime"}
)


class JsonFormatter(logging.Formatter):
    """Format log records as single-line JSON objects."""

    @override
    def format(self, record: logging.LogRecord) -> str:
        """Render ``record`` as JSON.

        Args:
            record: The record to format.

        Returns:
            A JSON object string with ``ts``, ``level``, ``logger``, ``msg``, any
            caller-supplied extra fields and, if present, ``exc_info``.
        """
        payload: dict[str, object] = {
            "ts": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        payload.update({k: v for k, v in vars(record).items() if k not in _STANDARD_ATTRS})
        if record.exc_info:
            payload["exc_info"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_logging(level: LogLevel, fmt: LogFormat) -> None:
    """Configure the root logger once for the process.

    Args:
        level: Minimum level to emit.
        fmt: Output format.
    """
    handler = logging.StreamHandler(sys.stderr)
    if fmt is LogFormat.JSON:
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logging.basicConfig(level=level.value, handlers=[handler], force=True)
