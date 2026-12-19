from pathlib import Path
from typing import Any

import numpy as np
import pytest

from forge.rag.attack_index import (
    AttackRetriever,
    EmbeddingConfig,
    attack_documents,
    attack_index_meta,
    build_attack_index,
    technique_document,
)
from forge.rag.vector_index import IndexMeta, VectorIndex, VectorIndexError, documents_hash
from tests.attack_factories import catalog

META = IndexMeta(corpus="c-1", model="m", documents_sha256="h")
CONFIG = EmbeddingConfig(model="embed-test")


class KeywordEmbedder:
    """Deterministic fake embedder: one dimension per keyword, counted in the text."""

    KEYWORDS = ("powershell", "whoami", "disable", "scan", "command")

    def __init__(self) -> None:
        """Record calls."""
        self.calls: list[tuple[str, list[str]]] = []

    def embed(self, model: str, inputs: list[str]) -> list[list[float]]:
        """Count keywords per input (plus a constant so no vector is all zeros)."""
        self.calls.append((model, inputs))
        return [[float(t.lower().count(k)) for k in self.KEYWORDS] + [0.1] for t in inputs]


# --- vector index ------------------------------------------------------------------------


def test_search_ranks_by_cosine() -> None:
    index = VectorIndex.build(META, ["a", "b", "c"], [[1, 0], [0, 1], [1, 1]])
    hits = index.search([1, 0.1], k=2)
    assert [h[0] for h in hits] == ["a", "c"]
    assert hits[0][1] == pytest.approx(0.995, abs=1e-3)
    assert index.search([1, 0], k=0) == []


def test_save_and_load_round_trip(tmp_path: Path) -> None:
    index = VectorIndex.build(META, ["a", "b"], [[3, 4], [0, 2]])
    path = tmp_path / "sub" / "i.npz"
    index.save(path)
    loaded = VectorIndex.load(path, META)
    assert loaded.ids == ("a", "b")
    assert np.allclose(loaded.vectors, np.asarray([[0.6, 0.8], [0.0, 1.0]]))


def test_load_rejects_other_metadata_and_bad_files(tmp_path: Path) -> None:
    path = tmp_path / "i.npz"
    VectorIndex.build(META, ["a"], [[1, 0]]).save(path)
    with pytest.raises(VectorIndexError, match="Rebuild it"):
        VectorIndex.load(path, META.model_copy(update={"model": "other"}))
    with pytest.raises(VectorIndexError, match="Cannot read index"):
        VectorIndex.load(tmp_path / "missing.npz", META)
    garbage = tmp_path / "garbage.npz"
    garbage.write_bytes(b"not an npz")
    with pytest.raises(VectorIndexError, match="Cannot read index"):
        VectorIndex.load(garbage, META)


def test_load_rejects_mismatched_ids(tmp_path: Path) -> None:
    path = tmp_path / "i.npz"
    with path.open("wb") as fh:
        np.savez(
            fh,
            vectors=np.ones((2, 2), dtype=np.float32),
            ids=np.asarray(["a"]),
            meta=np.asarray(META.model_dump_json()),
        )
    with pytest.raises(VectorIndexError, match="corrupt"):
        VectorIndex.load(path, META)


@pytest.mark.parametrize(
    ("ids", "vectors", "message"),
    [
        ([], [], "Cannot build"),
        (["a"], [[1], [2]], "Cannot build"),
        (["a", "b"], [[1, 2], [1]], "different lengths"),
        (["a"], [[0, 0]], "all zeros"),
        (["a"], [[[1]]], "2-D"),
    ],
)
def test_build_rejects_bad_input(ids: list[str], vectors: Any, message: str) -> None:
    with pytest.raises(VectorIndexError, match=message):
        VectorIndex.build(META, ids, vectors)


def test_search_rejects_wrong_dimension() -> None:
    index = VectorIndex.build(META, ["a"], [[1, 0]])
    with pytest.raises(VectorIndexError, match="dimensions"):
        index.search([1, 0, 0], k=1)


def test_documents_hash_changes_with_content() -> None:
    assert documents_hash({"a": "1"}) != documents_hash({"a": "2"})


# --- ATT&CK index ------------------------------------------------------------------------


def test_technique_document_includes_detection_and_log_sources(tmp_path: Path) -> None:
    doc = technique_document(catalog(tmp_path).techniques["T1059.001"])
    assert doc.startswith("T1059.001 PowerShell\nTactics: execution\nPlatforms: Windows")
    assert "Detection: Detects powershell.exe" in doc
    assert "Log sources: WinEventLog:Sysmon EventCode=1; WinEventLog:Security EventCode=4688" in doc


def test_documents_cover_only_active_techniques(tmp_path: Path) -> None:
    assert sorted(attack_documents(catalog(tmp_path))) == [
        "T1033",
        "T1059",
        "T1059.001",
        "T1595",
        "T1685",
    ]


def test_build_index_and_retrieve(tmp_path: Path) -> None:
    c = catalog(tmp_path)
    embedder = KeywordEmbedder()
    index = build_attack_index(c, embedder, CONFIG)
    assert index.meta == attack_index_meta(c, CONFIG)
    assert index.meta.corpus == "attack-enterprise-99.1"
    assert all(text.startswith("search_document: ") for text in embedder.calls[0][1])
    retriever = AttackRetriever(c, index, embedder, CONFIG)
    top = retriever.candidates("The actor ran PowerShell", k=1)
    assert [t.id for t in top] == ["T1059.001"]
    assert embedder.calls[-1] == ("embed-test", ["search_query: The actor ran PowerShell"])
    many = retriever.candidates_many(["whoami", "disable the antivirus"], k=1)
    assert [[t.id for t in ts] for ts in many] == [["T1033"], ["T1685"]]


def test_index_meta_changes_with_prefixes(tmp_path: Path) -> None:
    c = catalog(tmp_path)
    other = EmbeddingConfig(model="embed-test", document_prefix="")
    assert attack_index_meta(c, CONFIG) != attack_index_meta(c, other)
