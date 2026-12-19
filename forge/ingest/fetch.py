"""Bounded HTTP fetching of threat reports.

Reports come from the open web, so every fetch is treated as untrusted input: only
``http`` and ``https`` URLs are accepted, the body is streamed with a hard size cap,
the request has a timeout (set on the injected :class:`httpx.Client`), and redirects
are limited by the client. The caller decides how to convert the bytes; this module
never interprets them.
"""

import hashlib
from dataclasses import dataclass
from typing import Final
from urllib.parse import urlsplit

import httpx

from forge.ingest.errors import IngestError

ALLOWED_SCHEMES: Final = frozenset({"http", "https"})


@dataclass(frozen=True, slots=True)
class FetchedReport:
    """Raw bytes of a fetched report.

    Attributes:
        url: The URL that was requested.
        content_type: The response's media type without parameters, lower-cased
            (empty if the server sent none).
        data: The response body (already decoded from any transfer compression).
    """

    url: str
    content_type: str
    data: bytes

    @property
    def sha256(self) -> str:
        """Hex SHA-256 of :attr:`data`, used to pin report snapshots."""
        return hashlib.sha256(self.data).hexdigest()


def check_url(url: str) -> None:
    """Reject URLs Sigma Forge will not fetch.

    Args:
        url: The URL to check.

    Raises:
        IngestError: If the scheme is not http(s) or the URL has no host.

    Example:
        >>> check_url("https://www.cisa.gov/")
        >>> check_url("file:///etc/passwd")  # doctest: +ELLIPSIS
        Traceback (most recent call last):
        ...
        forge.ingest.errors.IngestError: Refusing to fetch 'file:///etc/passwd': only http...
    """
    parts = urlsplit(url)
    if parts.scheme.lower() not in ALLOWED_SCHEMES:
        msg = f"Refusing to fetch {url!r}: only http and https URLs are supported"
        raise IngestError(msg)
    if not parts.hostname:
        msg = f"Refusing to fetch {url!r}: the URL has no host"
        raise IngestError(msg)


def fetch_report(url: str, http: httpx.Client, *, max_bytes: int) -> FetchedReport:
    """Download one report with a size cap.

    Args:
        url: An http(s) URL.
        http: HTTP client; its timeout and redirect policy apply. Injected so tests can
            mock the transport.
        max_bytes: Abort once the decoded body grows past this many bytes.

    Returns:
        The body and its media type.

    Raises:
        IngestError: For a rejected URL, a network failure, a non-200 status or an
            oversized body.
    """
    check_url(url)
    try:
        with http.stream("GET", url) as resp:
            if resp.status_code != httpx.codes.OK:
                msg = f"GET {url} returned HTTP {resp.status_code}"
                raise IngestError(msg)
            data = _read_bounded(resp, url, max_bytes)
            content_type = resp.headers.get("content-type", "")
    except httpx.HTTPError as exc:
        msg = f"Could not fetch {url}: {exc}"
        raise IngestError(msg) from exc
    media_type = content_type.split(";", 1)[0].strip().lower()
    return FetchedReport(url=url, content_type=media_type, data=data)


def _read_bounded(resp: httpx.Response, url: str, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    size = 0
    for chunk in resp.iter_bytes():
        size += len(chunk)
        if size > max_bytes:
            msg = (
                f"{url} is larger than {max_bytes} bytes; raise FORGE_INGEST_MAX_BYTES to allow it"
            )
            raise IngestError(msg)
        chunks.append(chunk)
    return b"".join(chunks)
