"""A small exact-search vector index stored as one ``.npz`` file.

The corpora are small (about 700 active ATT&CK techniques now, a few thousand SigmaHQ
rules), so brute-force cosine similarity with numpy is exact, needs no server and
answers in well under a millisecond. ADR 0012 records why this replaces Chroma.

The file holds the L2-normalised vectors, the item IDs and a JSON metadata record
(embedding model, corpus name and a hash of the indexed documents). Loading checks the
metadata so an index built with another model or from other documents is never used by
mistake. ``allow_pickle`` stays off, so loading a file cannot execute code.
"""

import hashlib
import json
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import numpy as np
import numpy.typing as npt
from pydantic import BaseModel, ConfigDict, ValidationError

from forge.errors import ForgeError

_MATRIX_NDIM: Final = 2


class VectorIndexError(ForgeError):
    """An index is missing, stale, corrupt or built with different settings."""


class IndexMeta(BaseModel):
    """What an index was built from.

    Attributes:
        corpus: Name and version of the corpus, e.g. ``attack-enterprise-19.2``.
        model: Embedding model tag.
        documents_sha256: Hash of the indexed IDs and texts (see :func:`documents_hash`).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    corpus: str
    model: str
    documents_sha256: str


def documents_hash(documents: Mapping[str, str]) -> str:
    """Hash IDs and texts in ID order, so any change to the corpus changes the hash.

    Example:
        >>> documents_hash({"b": "2", "a": "1"}) == documents_hash({"a": "1", "b": "2"})
        True
    """
    digest = hashlib.sha256()
    for key in sorted(documents):
        digest.update(json.dumps([key, documents[key]], ensure_ascii=False).encode())
    return digest.hexdigest()


@dataclass(frozen=True)
class VectorIndex:
    """IDs and their unit-length vectors.

    Attributes:
        meta: Provenance of the index.
        ids: Item IDs, one per row of :attr:`vectors`.
        vectors: ``float32`` matrix of shape ``(len(ids), dim)``, rows L2-normalised.
    """

    meta: IndexMeta
    ids: tuple[str, ...]
    vectors: npt.NDArray[np.float32]

    @classmethod
    def build(
        cls, meta: IndexMeta, ids: Sequence[str], vectors: Sequence[Sequence[float]]
    ) -> "VectorIndex":
        """Create an index, normalising the vectors.

        Raises:
            VectorIndexError: If the counts differ, the vectors are ragged or one is all zeros.
        """
        if len(ids) != len(vectors) or not ids:
            msg = f"Cannot build an index from {len(ids)} ids and {len(vectors)} vectors"
            raise VectorIndexError(msg)
        try:
            matrix = np.asarray(vectors, dtype=np.float32)
        except ValueError as exc:
            msg = "Embedding vectors have different lengths"
            raise VectorIndexError(msg) from exc
        return cls(meta=meta, ids=tuple(ids), vectors=_normalise(matrix))

    def search(
        self, query: Sequence[float], k: int, *, include: Collection[str] | None = None
    ) -> list[tuple[str, float]]:
        """Return the ``k`` most similar items by cosine similarity, best first.

        Args:
            query: The query vector.
            k: How many items to return at most.
            include: Only consider these IDs (all items when ``None``); used to filter
                SigmaHQ rules by log source before ranking.

        Raises:
            VectorIndexError: If the query has the wrong dimension or is all zeros.
        """
        q = _normalise(np.asarray([query], dtype=np.float32))
        if q.shape[1] != self.vectors.shape[1]:
            msg = f"Query has {q.shape[1]} dimensions; the index has {self.vectors.shape[1]}"
            raise VectorIndexError(msg)
        scores = self.vectors @ q[0]
        order = np.argsort(-scores, kind="stable")
        if include is not None:
            wanted = set(include)
            order = np.asarray([i for i in order if self.ids[i] in wanted], dtype=np.intp)
        return [(self.ids[i], float(scores[i])) for i in order[: max(k, 0)]]

    def save(self, path: Path) -> None:
        """Write the index to ``path`` (an ``.npz`` file), creating parent directories."""
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("wb") as fh:
            np.savez(
                fh,
                vectors=self.vectors,
                ids=np.asarray(self.ids, dtype=np.str_),
                meta=np.asarray(self.meta.model_dump_json()),
            )

    @classmethod
    def load(
        cls, path: Path, expected: IndexMeta, *, rebuild: str = "forge attack index"
    ) -> "VectorIndex":
        """Read an index and check it matches ``expected``.

        Args:
            path: The ``.npz`` file.
            expected: The metadata an up-to-date index carries.
            rebuild: The command that rebuilds this index, named in error messages.

        Raises:
            VectorIndexError: If the file is missing or corrupt, or was built from another
                corpus, model or document set.
        """
        try:
            with np.load(path, allow_pickle=False) as data:
                meta = IndexMeta.model_validate_json(str(data["meta"]))
                ids = tuple(str(i) for i in data["ids"])
                vectors = np.asarray(data["vectors"], dtype=np.float32)
        except (OSError, KeyError, ValueError, ValidationError) as exc:
            msg = f"Cannot read index {path}: {exc}. Rebuild it with `{rebuild}`."
            raise VectorIndexError(msg) from exc
        if meta != expected:
            msg = (
                f"Index {path} was built for {meta.corpus} with {meta.model}; expected "
                f"{expected.corpus} with {expected.model} and the current documents. "
                f"Rebuild it with `{rebuild}`."
            )
            raise VectorIndexError(msg)
        if vectors.ndim != _MATRIX_NDIM or vectors.shape[0] != len(ids):
            msg = f"Index {path} is corrupt: {vectors.shape} vectors for {len(ids)} ids"
            raise VectorIndexError(msg)
        return cls(meta=meta, ids=ids, vectors=vectors)


def _normalise(matrix: npt.NDArray[np.float32]) -> npt.NDArray[np.float32]:
    if matrix.ndim != _MATRIX_NDIM:
        msg = f"Expected a 2-D matrix of vectors, got shape {matrix.shape}"
        raise VectorIndexError(msg)
    norms = np.linalg.norm(matrix, axis=1, keepdims=True)
    if np.any(norms == 0):
        msg = "An embedding vector is all zeros and cannot be normalised"
        raise VectorIndexError(msg)
    return (matrix / norms).astype(np.float32)
