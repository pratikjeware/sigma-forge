"""Download the pinned ATT&CK Enterprise STIX bundle and verify its checksum.

The release is pinned (version, URL and SHA-256) so extraction results and validator
decisions are reproducible: ATT&CK revokes and renames techniques between releases
(v19 alone revoked dozens of Defense Evasion techniques). The file is written to a
temporary file while hashing and moved into place only when the hash matches.
"""

import hashlib
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Final

import httpx

from forge.attack.catalog import AttackDataError

_CHUNK: Final = 1024 * 1024


@dataclass(frozen=True, slots=True)
class PinnedRelease:
    """A specific ATT&CK bundle.

    Attributes:
        version: ATT&CK version, e.g. ``19.2``.
        url: Where to fetch it.
        sha256: Expected hex SHA-256 of the file.
        size: Expected size in bytes (the download aborts past it).
    """

    version: str
    url: str
    sha256: str
    size: int

    @property
    def filename(self) -> str:
        """The upstream file name."""
        return f"enterprise-attack-{self.version}.json"


# Checked 2026-12-19 against mitre-attack/attack-stix-data, enterprise-attack/ folder.
ENTERPRISE_19_2: Final = PinnedRelease(
    version="19.2",
    url=(
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
        "enterprise-attack/enterprise-attack-19.2.json"
    ),
    sha256="dc1639caa5501d720e280cf1cbd8fbe009884a0c9b3e6e9ed9d0c25166c3d8f4",
    size=53_835_637,
)


def ensure_bundle(release: PinnedRelease, path: Path, http: httpx.Client) -> bool:
    """Make sure ``path`` holds the pinned bundle, downloading it if needed.

    Args:
        release: Which bundle to fetch.
        path: Destination file.
        http: HTTP client (its timeout applies); injected for tests.

    Returns:
        ``True`` if the file was downloaded, ``False`` if it was already present and valid.

    Raises:
        AttackDataError: On HTTP failure, oversize or checksum mismatch; nothing is
            left at ``path`` in that case.
    """
    if path.is_file() and _sha256(path) == release.sha256:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".attack-", suffix=".part")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as out:
            digest = _stream(release, http, out)
        if digest != release.sha256:
            msg = f"Checksum mismatch for {release.url}: expected {release.sha256}, got {digest}"
            raise AttackDataError(msg)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)
    return True


def _stream(release: PinnedRelease, http: httpx.Client, out: BinaryIO) -> str:
    digest = hashlib.sha256()
    size = 0
    try:
        with http.stream("GET", release.url) as resp:
            if resp.status_code != httpx.codes.OK:
                msg = f"GET {release.url} returned HTTP {resp.status_code}"
                raise AttackDataError(msg)
            for chunk in resp.iter_bytes(_CHUNK):
                size += len(chunk)
                if size > release.size:
                    msg = f"{release.url} is larger than the expected {release.size} bytes"
                    raise AttackDataError(msg)
                digest.update(chunk)
                out.write(chunk)
    except httpx.HTTPError as exc:
        msg = f"Could not download {release.url}: {exc}"
        raise AttackDataError(msg) from exc
    return digest.hexdigest()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()
