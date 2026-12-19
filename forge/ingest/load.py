"""Load a report from a URL or a local file into :class:`~forge.ingest.convert.ReportText`."""

from dataclasses import dataclass
from pathlib import Path

import httpx

from forge.ingest.convert import ReportText, detect_format, to_text
from forge.ingest.errors import IngestError
from forge.ingest.fetch import fetch_report


@dataclass(frozen=True, slots=True)
class IngestLimits:
    """Bounds applied to every report.

    Attributes:
        max_bytes: Largest report accepted, in bytes.
        max_pdf_pages: Largest PDF accepted, in pages.
    """

    max_bytes: int
    max_pdf_pages: int


def is_url(source: str) -> bool:
    """Whether ``source`` looks like a URL rather than a file path.

    Example:
        >>> is_url("https://example.org/report"), is_url("reports/a.pdf")
        (True, False)
    """
    return "://" in source


def load_report(source: str, limits: IngestLimits, http: httpx.Client | None = None) -> ReportText:
    """Fetch or read a report and convert it to text.

    Args:
        source: An http(s) URL or a local file path.
        limits: Size limits.
        http: HTTP client, required for URLs.

    Returns:
        The report text with its format and SHA-256.

    Raises:
        IngestError: If the source cannot be read, is too large or yields no text.
    """
    if is_url(source):
        if http is None:
            msg = f"An HTTP client is needed to fetch {source}"
            raise IngestError(msg)
        fetched = fetch_report(source, http, max_bytes=limits.max_bytes)
        data, media_type = fetched.data, fetched.content_type
    else:
        data, media_type = read_bounded_file(Path(source), limits.max_bytes), ""
    fmt = detect_format(data, media_type=media_type, name=source)
    return to_text(data, fmt, source=source, max_pdf_pages=limits.max_pdf_pages)


def read_bounded_file(path: Path, max_bytes: int) -> bytes:
    """Read a local file, refusing anything larger than ``max_bytes``.

    Raises:
        IngestError: If the file is missing, unreadable or too large.
    """
    try:
        size = path.stat().st_size
        if size > max_bytes:
            msg = f"{path} is {size} bytes; the limit is {max_bytes} (FORGE_INGEST_MAX_BYTES)"
            raise IngestError(msg)
        return path.read_bytes()
    except OSError as exc:
        msg = f"Cannot read {path}: {exc}"
        raise IngestError(msg) from exc
