"""Idempotent, checksummed download of the datasets listed in the manifest.

Datasets are never committed to git (``datasets/data/`` is ignored). This module fetches
each file from its pinned URL, streams it to a temporary file while hashing it, aborts as
soon as it grows past the size the manifest declares, and only then atomically moves it
into place if the SHA-256 matches. A file that is already present with the right hash is
not downloaded again, so re-running a download is cheap and safe.
"""

import hashlib
import logging
import os
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import IO, Final

import httpx

from forge.datasets.manifest import DatasetEntry, Manifest
from forge.errors import ForgeError

logger = logging.getLogger(__name__)

_CHUNK: Final = 1024 * 1024


class DownloadError(ForgeError):
    """Raised when a dataset cannot be fetched or fails its integrity check."""


class DownloadStatus(StrEnum):
    """What :func:`download_dataset` did."""

    DOWNLOADED = "downloaded"
    PRESENT = "present"


@dataclass(frozen=True)
class DownloadResult:
    """Outcome of one dataset download.

    Attributes:
        dataset_id: The manifest id.
        path: Where the verified file now lives.
        status: Whether it was fetched or already present.
    """

    dataset_id: str
    path: Path
    status: DownloadStatus


def sha256_file(path: Path) -> str:
    """Return the hex SHA-256 of a file, read in 1 MiB chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_dataset(
    entry: DatasetEntry, url: str, dest_dir: Path, http: httpx.Client
) -> DownloadResult:
    """Ensure one dataset file is present in ``dest_dir`` with the expected checksum.

    Args:
        entry: The manifest entry to fetch.
        url: Its pinned URL (:meth:`~forge.datasets.manifest.Manifest.url_for`).
        dest_dir: Directory for dataset files (created if missing).
        http: HTTP client; injected so tests can mock the transport.

    Returns:
        Where the file is and whether it had to be downloaded.

    Raises:
        DownloadError: On HTTP failure, an oversized body or a checksum mismatch. Nothing
            is left behind at the destination path in that case.
    """
    target = dest_dir / entry.file_name
    if target.is_file() and sha256_file(target) == entry.sha256:
        return DownloadResult(entry.id, target, DownloadStatus.PRESENT)
    try:
        dest_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=dest_dir, prefix=f".{entry.id}.", suffix=".part")
    except OSError as exc:
        msg = f"Cannot create {dest_dir}: {exc}"
        raise DownloadError(msg) from exc
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            digest = _stream(entry, url, http, fh)
        if digest != entry.sha256:
            msg = (
                f"Checksum mismatch for {entry.id}: expected {entry.sha256}, got {digest}. "
                "The upstream file changed or the download was corrupted."
            )
            raise DownloadError(msg)
        tmp.replace(target)
    except OSError as exc:
        msg = f"Cannot write {target}: {exc}"
        raise DownloadError(msg) from exc
    finally:
        # After a successful replace the temporary path is gone; on any failure this
        # removes the partial file so a broken download never looks complete.
        tmp.unlink(missing_ok=True)
    logger.info("downloaded dataset", extra={"dataset": entry.id, "bytes": entry.size_bytes})
    return DownloadResult(entry.id, target, DownloadStatus.DOWNLOADED)


def _stream(entry: DatasetEntry, url: str, http: httpx.Client, sink: IO[bytes]) -> str:
    digest = hashlib.sha256()
    received = 0
    try:
        with http.stream("GET", url) as response:
            if response.status_code != httpx.codes.OK:
                msg = f"GET {url} returned HTTP {response.status_code}"
                raise DownloadError(msg)
            for chunk in response.iter_bytes(_CHUNK):
                received += len(chunk)
                if received > entry.size_bytes:
                    msg = (
                        f"{entry.id} is larger than the {entry.size_bytes} bytes the "
                        "manifest declares; refusing to continue."
                    )
                    raise DownloadError(msg)
                digest.update(chunk)
                sink.write(chunk)
    except httpx.HTTPError as exc:
        msg = f"Downloading {entry.id} from {url} failed: {exc}"
        raise DownloadError(msg) from exc
    return digest.hexdigest()


def download_all(
    manifest: Manifest, entries: Iterable[DatasetEntry], dest_dir: Path, http: httpx.Client
) -> list[DownloadResult]:
    """Download every entry, stopping at the first failure.

    Args:
        manifest: The manifest the entries come from (it supplies the pinned URLs).
        entries: Entries to fetch.
        dest_dir: Directory for dataset files.
        http: HTTP client.

    Returns:
        One result per entry, in order.

    Raises:
        DownloadError: As soon as any entry fails.
    """
    return [download_dataset(e, manifest.url_for(e), dest_dir, http) for e in entries]
