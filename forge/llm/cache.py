"""On-disk cache of deterministic LLM responses.

Benchmarks must be reproducible (``forge bench --cached``), so every deterministic
request (temperature 0, fixed seed) is cached under a key derived from the model name
and a SHA-256 hash of the canonical request payload. Entries are plain JSON files,
written atomically so a crash never leaves a truncated entry behind.
"""

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel, ValidationError

from forge.errors import ForgeError


class CacheError(ForgeError):
    """Raised when a cache entry cannot be read or written."""


class CachedResponse(BaseModel):
    """What the cache stores for one request.

    Attributes:
        model: Model tag that produced the response.
        content: Raw assistant message content (a JSON document for structured calls).
        eval_count: Number of generated tokens reported by the server.
        eval_duration_ns: Generation time reported by the server, in nanoseconds.
        aborted: Whether the server aborted the generation (the model repeated itself),
            so a cached run fails the same call the same way.
    """

    model: str
    content: str
    eval_count: int
    eval_duration_ns: int
    aborted: bool = False


class ResponseCache(Protocol):
    """Interface the LLM client depends on, so tests can inject an in-memory cache."""

    def get(self, key: str) -> CachedResponse | None:
        """Return the cached response for ``key`` or ``None`` on a miss."""
        ...

    def put(self, key: str, value: CachedResponse) -> None:
        """Store ``value`` under ``key``."""
        ...


def cache_key(model: str, payload: dict[str, object]) -> str:
    """Derive a stable cache key from a model name and request payload.

    Args:
        model: Model tag.
        payload: The full request body; key order does not matter.

    Returns:
        ``"<sha256 of model>-<sha256 of canonical payload>"`` as hex, safe to use as a
        file name whatever characters the model tag contains.

    Example:
        >>> cache_key("m", {"b": 1, "a": 2}) == cache_key("m", {"a": 2, "b": 1})
        True
    """
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    model_hash = hashlib.sha256(model.encode()).hexdigest()[:16]
    return f"{model_hash}-{hashlib.sha256(canonical.encode()).hexdigest()}"


class FileResponseCache:
    """A :class:`ResponseCache` backed by one JSON file per entry in a directory."""

    def __init__(self, directory: Path) -> None:
        """Create a cache rooted at ``directory`` (created lazily on first write).

        Args:
            directory: Where entries are stored.
        """
        self._dir = directory

    def _path(self, key: str) -> Path:
        if not key or any(c not in "0123456789abcdef-" for c in key):
            msg = f"Refusing malformed cache key {key!r}; keys come from cache_key()."
            raise CacheError(msg)
        return self._dir / f"{key}.json"

    def get(self, key: str) -> CachedResponse | None:
        """Read an entry.

        Args:
            key: A key produced by :func:`cache_key`.

        Returns:
            The cached response, or ``None`` if there is no entry.

        Raises:
            CacheError: If the key is malformed or the entry is corrupt.
        """
        path = self._path(key)
        if not path.is_file():
            return None
        try:
            return CachedResponse.model_validate_json(path.read_bytes())
        except ValidationError as exc:
            msg = f"Corrupt cache entry {path}; delete it to re-query the model."
            raise CacheError(msg) from exc

    def put(self, key: str, value: CachedResponse) -> None:
        """Write an entry atomically.

        Args:
            key: A key produced by :func:`cache_key`.
            value: The response to store.

        Raises:
            CacheError: If the key is malformed or the entry cannot be written.
        """
        path = self._path(key)
        try:
            self._dir.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(dir=self._dir, suffix=".tmp")
            tmp = Path(tmp_name)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(value.model_dump_json())
                tmp.replace(path)
            finally:
                # After a successful replace the temp path no longer exists; otherwise
                # remove the partial file so failures leave no debris behind.
                tmp.unlink(missing_ok=True)
        except OSError as exc:
            msg = f"Cannot write cache entry {path}: {exc}"
            raise CacheError(msg) from exc
