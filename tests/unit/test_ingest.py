import itertools
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import respx

from forge.ingest.chunk import Chunk, chunk_text, estimate_tokens
from forge.ingest.convert import ReportFormat, detect_format, normalise, to_text
from forge.ingest.errors import IngestError
from forge.ingest.fetch import check_url, fetch_report
from forge.ingest.load import IngestLimits, is_url, load_report, read_bounded_file
from tests.attack_factories import minimal_pdf

FIXTURES = Path(__file__).parent.parent / "fixtures" / "reports"
LIMITS = IngestLimits(max_bytes=1_000_000, max_pdf_pages=5)
URL = "https://reports.example.test/advisory.html"


@pytest.fixture
def web() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as router:
        yield router


def html_bytes() -> bytes:
    return (FIXTURES / "advisory.html").read_bytes()


# --- fetch -------------------------------------------------------------------------------


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://example.test/x", "https://"])
def test_check_url_rejects_non_http_or_hostless(url: str) -> None:
    with pytest.raises(IngestError, match="Refusing to fetch"):
        check_url(url)


def test_fetch_report_returns_body_and_media_type(web: respx.MockRouter) -> None:
    web.get(URL).respond(
        200, content=b"<html>x</html>", headers={"content-type": "text/html; charset=utf-8"}
    )
    with httpx.Client() as http:
        fetched = fetch_report(URL, http, max_bytes=100)
    assert fetched.data == b"<html>x</html>"
    assert fetched.content_type == "text/html"
    assert len(fetched.sha256) == 64


def test_fetch_report_rejects_oversized_body(web: respx.MockRouter) -> None:
    web.get(URL).respond(200, content=b"x" * 101)
    with httpx.Client() as http, pytest.raises(IngestError, match="larger than 100 bytes"):
        fetch_report(URL, http, max_bytes=100)


def test_fetch_report_rejects_error_status(web: respx.MockRouter) -> None:
    web.get(URL).respond(404)
    with httpx.Client() as http, pytest.raises(IngestError, match="HTTP 404"):
        fetch_report(URL, http, max_bytes=100)


def test_fetch_report_wraps_transport_errors(web: respx.MockRouter) -> None:
    web.get(URL).mock(side_effect=httpx.ConnectError("refused"))
    with httpx.Client() as http, pytest.raises(IngestError, match="Could not fetch"):
        fetch_report(URL, http, max_bytes=100)


# --- convert -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "media_type", "name", "expected"),
    [
        (b"%PDF-1.4 ...", "text/html", "", ReportFormat.PDF),
        (b"<p>x</p>", "text/html", "", ReportFormat.HTML),
        (b"x", "application/pdf", "", ReportFormat.PDF),
        (b"# T", "", "notes/report.md", ReportFormat.MARKDOWN),
        (b"x", "", "https://example.test/a/report.htm?x=1", ReportFormat.HTML),
        (b"  <!DOCTYPE html><html>", "", "", ReportFormat.HTML),
        (b"plain words", "", "", ReportFormat.TEXT),
        (b"plain words", "application/octet-stream", "file.bin", ReportFormat.TEXT),
    ],
)
def test_detect_format(data: bytes, media_type: str, name: str, expected: ReportFormat) -> None:
    assert detect_format(data, media_type=media_type, name=name) is expected


def test_html_conversion_keeps_content_and_tables_and_drops_boilerplate() -> None:
    report = to_text(html_bytes(), ReportFormat.HTML, source="advisory.html", max_pdf_pages=5)
    assert report.format is ReportFormat.HTML
    assert "whoami /all" in report.text
    assert "| T1033 |" in report.text
    assert "Technical Details" in report.text
    assert "tracking" not in report.text
    assert "Privacy policy" not in report.text


def test_html_without_main_content_fails_loudly() -> None:
    with pytest.raises(IngestError, match="no main content"):
        to_text(b"<html><body></body></html>", ReportFormat.HTML, source="x", max_pdf_pages=5)


def test_pdf_conversion_extracts_text() -> None:
    data = minimal_pdf("Actors ran whoami on the host")
    report = to_text(data, ReportFormat.PDF, source="a.pdf", max_pdf_pages=5)
    assert report.text == "Actors ran whoami on the host"


def test_pdf_page_limit() -> None:
    with pytest.raises(IngestError, match="the limit is 0"):
        to_text(minimal_pdf("x"), ReportFormat.PDF, source="a.pdf", max_pdf_pages=0)


def test_corrupt_pdf_fails_loudly() -> None:
    with pytest.raises(IngestError, match="not a readable PDF"):
        to_text(b"%PDF-1.4 garbage", ReportFormat.PDF, source="bad.pdf", max_pdf_pages=5)


def test_text_must_be_utf8() -> None:
    with pytest.raises(IngestError, match="not valid UTF-8"):
        to_text(b"\xff\xfe\xfa", ReportFormat.TEXT, source="t.txt", max_pdf_pages=5)


def test_blank_text_is_rejected() -> None:
    with pytest.raises(IngestError, match="no extractable text"):
        to_text(b" \n\n ", ReportFormat.MARKDOWN, source="t.md", max_pdf_pages=5)


def test_normalise_strips_nul_and_collapses_blank_lines() -> None:
    assert normalise("a\x00b \r\n\r\n\r\n\rc") == "ab\n\nc"


# --- load --------------------------------------------------------------------------------


def test_is_url() -> None:
    assert is_url("http://x.test/")
    assert not is_url("C:/reports/a.pdf")


def test_load_report_from_file(tmp_path: Path) -> None:
    path = tmp_path / "report.md"
    path.write_text("# Report\n\nActors ran whoami.", encoding="utf-8")
    report = load_report(str(path), LIMITS)
    assert report.format is ReportFormat.MARKDOWN
    assert report.source == str(path)


def test_load_report_from_url(web: respx.MockRouter) -> None:
    web.get(URL).respond(200, content=html_bytes(), headers={"content-type": "text/html"})
    with httpx.Client() as http:
        report = load_report(URL, LIMITS, http)
    assert "whoami" in report.text


def test_load_report_url_needs_client() -> None:
    with pytest.raises(IngestError, match="HTTP client is needed"):
        load_report(URL, LIMITS)


def test_read_bounded_file_limits_and_missing(tmp_path: Path) -> None:
    big = tmp_path / "big.txt"
    big.write_bytes(b"x" * 11)
    with pytest.raises(IngestError, match="the limit is 10"):
        read_bounded_file(big, 10)
    with pytest.raises(IngestError, match="Cannot read"):
        read_bounded_file(tmp_path / "missing.txt", 10)


# --- chunk -------------------------------------------------------------------------------


def test_estimate_tokens_rounds_up() -> None:
    assert estimate_tokens("") == 0
    assert estimate_tokens("abcd") == 1
    assert estimate_tokens("abcde") == 2


def test_blank_text_gives_no_chunks() -> None:
    assert chunk_text(" \n\n ") == []


def test_short_text_is_one_chunk() -> None:
    assert chunk_text("one\n\ntwo") == [Chunk(index=0, text="one\n\ntwo")]


def test_chunks_respect_the_size_limit_and_overlap() -> None:
    paragraphs = [f"Paragraph {i} " + "word " * 30 for i in range(40)]
    chunks = chunk_text("\n\n".join(paragraphs), max_tokens=200, overlap_tokens=60)
    assert len(chunks) > 1
    assert all(c.estimated_tokens <= 200 for c in chunks)
    assert [c.index for c in chunks] == list(range(len(chunks)))
    for before, after in itertools.pairwise(chunks):
        last = before.text.split("\n\n")[-1]
        assert after.text.startswith(last)
    joined = " ".join(c.text for c in chunks)
    assert all(p.strip() in joined for p in paragraphs)


def test_long_paragraph_is_split_at_sentences_and_words() -> None:
    sentence = "Actors ran a long command. "
    giant_word = "x" * 100
    text = sentence * 20 + giant_word
    chunks = chunk_text(text, max_tokens=20, overlap_tokens=0)
    assert all(c.estimated_tokens <= 20 for c in chunks)
    assert "".join(c.text for c in chunks).replace(" ", "") == text.replace(" ", "")


@pytest.mark.parametrize(("size", "overlap"), [(0, 0), (100, -1), (100, 50)])
def test_invalid_chunk_sizes(size: int, overlap: int) -> None:
    with pytest.raises(IngestError, match="Invalid chunk sizes"):
        chunk_text("x", max_tokens=size, overlap_tokens=overlap)
