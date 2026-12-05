import json
import logging
import sys

import pytest

from forge.config import LogFormat, LogLevel
from forge.logging_config import JsonFormatter, configure_logging


def _record(msg: str, **extra: object) -> logging.LogRecord:
    record = logging.LogRecord("forge.test", logging.WARNING, __file__, 1, msg, None, None)
    for key, value in extra.items():
        setattr(record, key, value)
    return record


def test_json_formatter_emits_standard_and_extra_fields() -> None:
    line = JsonFormatter().format(_record("hello", model="m1", attempts=2))
    payload = json.loads(line)
    assert payload["msg"] == "hello"
    assert payload["level"] == "WARNING"
    assert payload["logger"] == "forge.test"
    assert payload["model"] == "m1"
    assert payload["attempts"] == 2
    assert "exc_info" not in payload


def _boom() -> None:
    raise RuntimeError("boom")


def test_json_formatter_includes_exception() -> None:
    try:
        _boom()
    except RuntimeError:
        record = logging.LogRecord(
            "forge.test", logging.ERROR, __file__, 1, "failed", None, sys.exc_info()
        )
    payload = json.loads(JsonFormatter().format(record))
    assert "RuntimeError: boom" in payload["exc_info"]


def test_json_formatter_stringifies_unserialisable_extras() -> None:
    payload = json.loads(JsonFormatter().format(_record("x", obj=object())))
    assert payload["obj"].startswith("<object object")


@pytest.mark.parametrize(
    ("fmt", "formatter_type"),
    [(LogFormat.JSON, JsonFormatter), (LogFormat.TEXT, logging.Formatter)],
)
def test_configure_logging_installs_one_stderr_handler(
    fmt: LogFormat, formatter_type: type[logging.Formatter]
) -> None:
    configure_logging(LogLevel.DEBUG, fmt)
    root = logging.getLogger()
    assert root.level == logging.DEBUG
    assert len(root.handlers) == 1
    assert type(root.handlers[0].formatter) is formatter_type
