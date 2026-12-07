from pathlib import Path

import httpx
import pytest
import respx

from forge.datasets.download import (
    DownloadError,
    DownloadStatus,
    download_all,
    download_dataset,
    sha256_file,
)
from forge.datasets.manifest import parse_manifest
from tests.factories import entry, manifest_yaml, sha256

URL = "https://media.githubusercontent.com/media/splunk/attack_data/x/datasets/d.log"
BODY = b"<Event/>\n" * 100


@pytest.fixture
def http() -> httpx.Client:
    return httpx.Client()


def test_downloads_and_verifies(tmp_path: Path, http: httpx.Client) -> None:
    with respx.mock:
        respx.get(URL).respond(content=BODY)
        result = download_dataset(entry("d", BODY), URL, tmp_path / "data", http)
    assert result.status is DownloadStatus.DOWNLOADED
    assert result.path.read_bytes() == BODY
    assert [p.name for p in (tmp_path / "data").iterdir()] == ["d.log"]


def test_present_file_is_not_downloaded_again(tmp_path: Path, http: httpx.Client) -> None:
    (tmp_path / "d.log").write_bytes(BODY)
    with respx.mock:
        route = respx.get(URL).respond(content=BODY)
        result = download_dataset(entry("d", BODY), URL, tmp_path, http)
    assert result.status is DownloadStatus.PRESENT
    assert not route.called


def test_stale_file_is_replaced(tmp_path: Path, http: httpx.Client) -> None:
    (tmp_path / "d.log").write_bytes(b"old")
    with respx.mock:
        respx.get(URL).respond(content=BODY)
        result = download_dataset(entry("d", BODY), URL, tmp_path, http)
    assert result.status is DownloadStatus.DOWNLOADED
    assert sha256_file(result.path) == sha256(BODY)


def test_checksum_mismatch_leaves_nothing(tmp_path: Path, http: httpx.Client) -> None:
    expected = entry("d", BODY)
    with respx.mock:
        respx.get(URL).respond(content=b"X" * len(BODY))
        with pytest.raises(DownloadError, match="Checksum mismatch"):
            download_dataset(expected, URL, tmp_path, http)
    assert list(tmp_path.iterdir()) == []


def test_oversized_body_is_aborted(tmp_path: Path, http: httpx.Client) -> None:
    with respx.mock:
        respx.get(URL).respond(content=BODY + b"extra")
        with pytest.raises(DownloadError, match="larger than"):
            download_dataset(entry("d", BODY), URL, tmp_path, http)
    assert list(tmp_path.iterdir()) == []


def test_http_error_status(tmp_path: Path, http: httpx.Client) -> None:
    with respx.mock:
        respx.get(URL).respond(status_code=404)
        with pytest.raises(DownloadError, match="HTTP 404"):
            download_dataset(entry("d", BODY), URL, tmp_path, http)


def test_transport_error(tmp_path: Path, http: httpx.Client) -> None:
    with respx.mock:
        respx.get(URL).mock(side_effect=httpx.ConnectError("refused"))
        with pytest.raises(DownloadError, match="refused"):
            download_dataset(entry("d", BODY), URL, tmp_path, http)


def test_destination_cannot_be_created(tmp_path: Path, http: httpx.Client) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("not a directory")
    with pytest.raises(DownloadError, match="Cannot create"):
        download_dataset(entry("d", BODY), URL, blocker / "sub", http)


def test_unwritable_target_leaves_no_partial_file(tmp_path: Path, http: httpx.Client) -> None:
    (tmp_path / "d.log").mkdir()  # A directory where the file should go: replace() fails.
    with respx.mock:
        respx.get(URL).respond(content=BODY)
        with pytest.raises(DownloadError, match="Cannot write"):
            download_dataset(entry("d", BODY), URL, tmp_path, http)
    assert [p.name for p in tmp_path.iterdir()] == ["d.log"]


def test_download_all_uses_manifest_urls(tmp_path: Path, http: httpx.Client) -> None:
    manifest = parse_manifest(manifest_yaml([entry("a", BODY), entry("b", BODY)]))
    with respx.mock:
        for e in manifest.datasets:
            respx.get(manifest.url_for(e)).respond(content=BODY)
        results = download_all(manifest, manifest.datasets, tmp_path, http)
    assert [r.dataset_id for r in results] == ["a", "b"]
