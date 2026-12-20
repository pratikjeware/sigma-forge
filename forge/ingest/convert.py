"""Convert report bytes (HTML, PDF, Markdown, plain text) into clean text.

* HTML goes through trafilatura, which strips navigation, boilerplate and scripts and
  keeps headings and tables as Markdown, so section structure survives for chunking.
* PDF goes through pypdfium2 (Google's PDFium), page by page, with a page limit. PDFium
  is built without JavaScript or XFA in the pypdfium2 wheels, so parsing a document
  never runs code embedded in it. See ADR 0010 for why not PyMuPDF.
* Markdown and plain text are decoded as UTF-8 and kept as they are.

APIs verified against trafilatura 2.4.0 (``trafilatura.extract``) and pypdfium2 5.15.2
(``PdfDocument``, ``PdfPage.get_textpage``, ``PdfTextPage.get_text_range``).
"""

import hashlib
import re
import unicodedata
import warnings
from dataclasses import dataclass
from enum import StrEnum
from pathlib import PurePosixPath
from typing import Final
from urllib.parse import urlsplit

import pypdfium2

from forge.ingest.errors import IngestError

with warnings.catch_warnings():
    # trafilatura.downloads probes urllib3's optional SOCKS support at import time and
    # urllib3 warns when PySocks is absent. Sigma Forge never uses trafilatura's
    # downloader (forge.ingest.fetch fetches with httpx), so only this exact warning is
    # ignored (matched by its message; urllib3 is not a direct dependency, so its
    # warning class is not imported), only for this import. Tracked in issue #13.
    warnings.filterwarnings("ignore", "SOCKS support in urllib3")
    import trafilatura

_BLANK_RUN: Final = re.compile(r"\n{3,}")
_TRAILING_SPACE: Final = re.compile(r"[ \t]+\n")


class ReportFormat(StrEnum):
    """Formats :func:`to_text` understands."""

    HTML = "html"
    PDF = "pdf"
    MARKDOWN = "markdown"
    TEXT = "text"


_MEDIA_TYPES: Final = {
    "text/html": ReportFormat.HTML,
    "application/xhtml+xml": ReportFormat.HTML,
    "application/pdf": ReportFormat.PDF,
    "text/markdown": ReportFormat.MARKDOWN,
    "text/x-markdown": ReportFormat.MARKDOWN,
    "text/plain": ReportFormat.TEXT,
}
_SUFFIXES: Final = {
    ".html": ReportFormat.HTML,
    ".htm": ReportFormat.HTML,
    ".pdf": ReportFormat.PDF,
    ".md": ReportFormat.MARKDOWN,
    ".markdown": ReportFormat.MARKDOWN,
    ".txt": ReportFormat.TEXT,
}


@dataclass(frozen=True, slots=True)
class ReportText:
    """A report converted to text.

    Attributes:
        source: Where it came from (URL or file path), for provenance.
        format: The detected input format.
        text: Normalised text (Markdown for HTML input).
        sha256: Hex SHA-256 of the original bytes, so a result can be tied to a snapshot.
    """

    source: str
    format: ReportFormat
    text: str
    sha256: str


def detect_format(data: bytes, *, media_type: str = "", name: str = "") -> ReportFormat:
    """Work out a report's format from its bytes, media type and file name.

    The PDF magic number wins over everything else; then the media type; then the file
    or URL path suffix; then a sniff for an HTML document.

    Args:
        data: The raw bytes.
        media_type: The HTTP ``Content-Type`` media type, if known.
        name: A file path or URL, if known.

    Returns:
        The detected format; plain text when nothing more specific matches.

    Example:
        >>> detect_format(b"%PDF-1.7 ...")
        <ReportFormat.PDF: 'pdf'>
        >>> detect_format(b"# Title", name="report.md")
        <ReportFormat.MARKDOWN: 'markdown'>
    """
    if data.startswith(b"%PDF-"):
        return ReportFormat.PDF
    if media_type in _MEDIA_TYPES:
        return _MEDIA_TYPES[media_type]
    path = urlsplit(name).path if "://" in name else name
    suffix = PurePosixPath(path).suffix.lower()
    if suffix in _SUFFIXES:
        return _SUFFIXES[suffix]
    head = data[:1024].lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html")):
        return ReportFormat.HTML
    return ReportFormat.TEXT


def to_text(data: bytes, fmt: ReportFormat, *, source: str, max_pdf_pages: int) -> ReportText:
    """Convert report bytes of a known format to normalised text.

    Args:
        data: The raw bytes (the caller has already bounded their size).
        fmt: The format, usually from :func:`detect_format`.
        source: URL or path, recorded for provenance and error messages.
        max_pdf_pages: Refuse PDFs with more pages than this.

    Returns:
        The text and its provenance.

    Raises:
        IngestError: If the bytes cannot be decoded or yield no text.
    """
    if fmt is ReportFormat.HTML:
        text = _html_to_text(data, source)
    elif fmt is ReportFormat.PDF:
        text = _pdf_to_text(data, source, max_pdf_pages)
    else:
        text = _decode(data, source)
    text = normalise(text)
    if not text:
        msg = f"{source} contains no extractable text"
        raise IngestError(msg)
    return ReportText(source=source, format=fmt, text=text, sha256=hashlib.sha256(data).hexdigest())


def normalise(text: str) -> str:
    r"""Apply Unicode NFC, unify line endings and collapse runs of blank lines.

    Example:
        >>> normalise("a  \r\n\r\n\r\n\r\nb")
        'a\n\nb'
    """
    text = unicodedata.normalize("NFC", text).replace("\r\n", "\n").replace("\r", "\n")
    text = _TRAILING_SPACE.sub("\n", text.replace("\x00", ""))
    return _BLANK_RUN.sub("\n\n", text).strip()


def _decode(data: bytes, source: str) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        msg = f"{source} is not valid UTF-8 text: {exc}"
        raise IngestError(msg) from exc


def _html_to_text(data: bytes, source: str) -> str:
    text = trafilatura.extract(
        data,
        output_format="markdown",
        include_tables=True,
        include_comments=False,
        favor_recall=True,
    )
    if text is None:
        msg = f"trafilatura found no main content in {source}"
        raise IngestError(msg)
    return text


def _pdf_to_text(data: bytes, source: str, max_pages: int) -> str:
    try:
        pdf = pypdfium2.PdfDocument(data)
    except pypdfium2.PdfiumError as exc:
        msg = f"{source} is not a readable PDF: {exc}"
        raise IngestError(msg) from exc
    try:
        if len(pdf) > max_pages:
            msg = (
                f"{source} has {len(pdf)} pages; the limit is {max_pages} "
                "(FORGE_INGEST_MAX_PDF_PAGES)"
            )
            raise IngestError(msg)
        return "\n\n".join(_page_text(pdf, i) for i in range(len(pdf)))
    finally:
        pdf.close()


def _page_text(pdf: pypdfium2.PdfDocument, index: int) -> str:
    page = pdf[index]
    try:
        textpage = page.get_textpage()
        try:
            return str(textpage.get_text_range())
        finally:
            textpage.close()
    finally:
        page.close()
