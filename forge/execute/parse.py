"""Parse dataset files into flat events (``dict[str, str]``).

Every supported format ends up in the same shape: a flat mapping from field name to text,
which the loader stores as one SQLite row. Nested JSON keys are joined with ``.`` (so
CloudTrail's ``userIdentity.arn`` becomes a column of that exact name, matching how Sigma
rules address nested fields); Windows XML events are flattened the way Sigma's Windows
rules expect (``EventID``, ``Channel``, ``Provider_Name`` and one field per
``<EventData><Data Name=...>``).

All input is untrusted: XML goes through :mod:`defusedxml` (no entity expansion, no DTDs),
lines are length-bounded and nesting depth is capped.

Example:
    >>> flatten({"a": {"b": 1, "c": [1, 2]}, "d": True, "e": None})
    {'a.b': '1', 'a.c': '[1, 2]', 'd': 'true'}
"""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Final

# Imported for the type only: every parse goes through defusedxml's hardened parser.
from xml.etree.ElementTree import Element

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import ParseError, fromstring

from forge.datasets.manifest import DatasetFormat
from forge.errors import ForgeError

MAX_LINE_BYTES: Final = 4 * 1024 * 1024
MAX_DEPTH: Final = 32
MAX_RECORDS_FILE_BYTES: Final = 256 * 1024 * 1024

# <Event> sections holding rendered display text rather than event fields.
_SKIPPED_SECTIONS: Final = frozenset({"RenderingInfo"})


class DatasetParseError(ForgeError):
    """Raised when a dataset file cannot be parsed; the message names file and line."""


def flatten(document: dict[str, object]) -> dict[str, str]:
    """Flatten a JSON object into dotted keys with text values.

    Lists are kept whole as JSON text, booleans become ``true``/``false`` (what Sigma rules
    compare against) and ``null`` values are dropped, so an absent field and a null field
    both read as SQL ``NULL``.

    Args:
        document: A decoded JSON object.

    Returns:
        The flat event.

    Raises:
        DatasetParseError: If nesting is deeper than ``MAX_DEPTH``.
    """
    flat: dict[str, str] = {}
    _flatten_into(flat, "", document, 0)
    return flat


def _flatten_into(flat: dict[str, str], prefix: str, value: object, depth: int) -> None:
    if depth > MAX_DEPTH:
        msg = f"JSON nesting deeper than {MAX_DEPTH} levels at {prefix!r}"
        raise DatasetParseError(msg)
    if isinstance(value, dict):
        for key, item in value.items():
            _flatten_into(flat, f"{prefix}.{key}" if prefix else str(key), item, depth + 1)
    elif value is None:
        return
    elif isinstance(value, bool):
        flat[prefix] = "true" if value else "false"
    elif isinstance(value, str):
        flat[prefix] = value
    elif isinstance(value, list):
        flat[prefix] = json.dumps(value, ensure_ascii=False)
    else:
        flat[prefix] = str(value)


def _local(tag: str) -> str:
    """Strip an XML namespace: ``{ns}EventID`` -> ``EventID``."""
    return tag.rsplit("}", 1)[-1]


def flatten_windows_event(root: Element) -> dict[str, str]:
    """Flatten one parsed Windows ``<Event>`` element.

    ``<System>`` children contribute their text under their tag name and each attribute as
    ``<Tag>_<Attribute>`` (``Provider_Name``, ``TimeCreated_SystemTime``). ``<EventData>``
    ``<Data Name="X">`` items contribute ``X``; unnamed ``<Data>`` items are collected as a
    JSON list under ``Data``. ``<UserData>`` leaves contribute their tag name.

    Args:
        root: The ``<Event>`` element.

    Returns:
        The flat event.
    """
    flat: dict[str, str] = {}
    for section in root:
        name = _local(section.tag)
        if name == "System":
            _system_fields(flat, section)
        elif name == "EventData":
            _event_data_fields(flat, section)
        elif name not in _SKIPPED_SECTIONS:
            _leaf_fields(flat, section)
    return flat


def _system_fields(flat: dict[str, str], system: Element) -> None:
    for child in system:
        tag = _local(child.tag)
        if child.text and child.text.strip():
            flat[tag] = child.text.strip()
        for attr, value in child.attrib.items():
            flat[f"{tag}_{_local(attr)}"] = value


def _event_data_fields(flat: dict[str, str], event_data: Element) -> None:
    unnamed: list[str] = []
    for item in event_data:
        name = item.attrib.get("Name")
        text = item.text or ""
        if name:
            flat[name] = text
        elif text:
            unnamed.append(text)
    if unnamed:
        flat["Data"] = json.dumps(unnamed, ensure_ascii=False)


def _leaf_fields(flat: dict[str, str], element: Element) -> None:
    for node in element.iter():
        if len(node) == 0 and node.text and node.text.strip():
            flat[_local(node.tag)] = node.text.strip()


def _lines(path: Path) -> Iterator[tuple[int, str]]:
    """Yield ``(line number, decoded line)`` with line endings kept."""
    with path.open("rb") as fh:
        for number, raw in enumerate(fh, start=1):
            if len(raw) > MAX_LINE_BYTES:
                msg = f"{path}:{number}: line longer than {MAX_LINE_BYTES} bytes"
                raise DatasetParseError(msg)
            try:
                yield number, raw.decode("utf-8-sig" if number == 1 else "utf-8")
            except UnicodeDecodeError as exc:
                msg = f"{path}:{number}: not valid UTF-8 ({exc})"
                raise DatasetParseError(msg) from exc


def _xml_documents(path: Path) -> Iterator[tuple[int, str]]:
    """Split a file into ``<Event>`` documents.

    Most events sit on one line, but a field value may contain raw newlines (scheduled
    task XML in event 4698, for example), so text accumulates until a line ends with
    ``</Event>``. A literal ``</Event>`` cannot occur inside a value: XML escapes ``<``.
    """
    buffer: list[str] = []
    size = start = 0
    for number, line in _lines(path):
        if not buffer:
            if not line.strip():
                continue
            start = number
        buffer.append(line)
        size += len(line)
        if size > MAX_LINE_BYTES:
            msg = f"{path}:{start}: event longer than {MAX_LINE_BYTES} bytes"
            raise DatasetParseError(msg)
        if line.rstrip().endswith("</Event>"):
            yield start, "".join(buffer).strip()
            buffer, size = [], 0
    if buffer:
        msg = f"{path}:{start}: file ends inside an unterminated <Event>"
        raise DatasetParseError(msg)


def _xml_events(path: Path) -> Iterator[dict[str, str]]:
    for number, document in _xml_documents(path):
        try:
            root = fromstring(document, forbid_dtd=True)
        except (ParseError, DefusedXmlException) as exc:
            msg = f"{path}:{number}: invalid or unsafe XML ({exc})"
            raise DatasetParseError(msg) from exc
        # A document ending in "</Event>" that parses is necessarily an <Event> element.
        yield flatten_windows_event(root)


def _json_object(path: Path, number: int, text: str) -> dict[str, object]:
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        msg = f"{path}:{number}: invalid JSON ({exc.msg})"
        raise DatasetParseError(msg) from exc
    if not isinstance(value, dict):
        msg = f"{path}:{number}: expected a JSON object, got {type(value).__name__}"
        raise DatasetParseError(msg)
    return value


def _json_line_events(path: Path) -> Iterator[dict[str, str]]:
    for number, line in _lines(path):
        if line.strip():
            yield flatten(_json_object(path, number, line.strip()))


def _json_record_events(path: Path) -> Iterator[dict[str, str]]:
    size = path.stat().st_size
    if size > MAX_RECORDS_FILE_BYTES:
        msg = f"{path}: {size} bytes exceeds the {MAX_RECORDS_FILE_BYTES}-byte limit"
        raise DatasetParseError(msg)
    document = _json_object(path, 1, path.read_text(encoding="utf-8-sig"))
    records = document.get("Records")
    if not isinstance(records, list):
        msg = f"{path}: expected a top-level 'Records' list"
        raise DatasetParseError(msg)
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            msg = f"{path}: Records[{index}] is not a JSON object"
            raise DatasetParseError(msg)
        yield flatten(record)


def iter_events(path: Path, fmt: DatasetFormat) -> Iterator[dict[str, str]]:
    """Yield the flat events of a dataset file.

    Args:
        path: The dataset file.
        fmt: Its format, from the manifest.

    Yields:
        One flat event per record, in file order.

    Raises:
        DatasetParseError: On the first malformed, oversized or unsafe record.
    """
    readers = {
        DatasetFormat.XML_WINEVENTLOG: _xml_events,
        DatasetFormat.JSON_LINES: _json_line_events,
        DatasetFormat.JSON_RECORDS: _json_record_events,
    }
    yield from readers[fmt](path)
