"""Dense retrieval of candidate ATT&CK techniques for a report chunk.

Each active technique becomes one document: ID, name, tactics, platforms, the start of
its description, its detection-strategy analytics and the log sources they name (the
README's "name, description, detection notes, data sources"). Documents and queries get
the task prefixes the embedding model expects (``search_document:`` and
``search_query:`` for nomic-embed-text), configurable for other models.

The extractor prompt lists the retrieved techniques as candidates, which keeps a 7-8B
model from inventing IDs and gives it the current (v19) names and IDs.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Protocol

from forge.attack.catalog import AttackCatalog, Technique
from forge.rag.vector_index import IndexMeta, VectorIndex, documents_hash

DESCRIPTION_CHARS: Final = 1200
DETECTION_CHARS: Final = 800
MAX_LOG_SOURCES: Final = 8
EMBED_BATCH: Final = 32


class Embedder(Protocol):
    """What the retriever needs from an embedding client (``OllamaClient`` satisfies it)."""

    def embed(self, model: str, inputs: list[str]) -> list[list[float]]:
        """Return one vector per input."""
        ...


@dataclass(frozen=True, slots=True)
class EmbeddingConfig:
    """How texts are embedded.

    Attributes:
        model: Embedding model tag.
        document_prefix: Prepended to every indexed document.
        query_prefix: Prepended to every query.
    """

    model: str
    document_prefix: str = "search_document: "
    query_prefix: str = "search_query: "


def technique_document(technique: Technique) -> str:
    """Render the text indexed for one technique.

    Example:
        >>> t = Technique(
        ...     "T1059.001",
        ...     "PowerShell",
        ...     "Adversaries may abuse PowerShell.",
        ...     ("execution",),
        ...     ("Windows",),
        ... )
        >>> print(technique_document(t))
        T1059.001 PowerShell
        Tactics: execution
        Platforms: Windows
        Adversaries may abuse PowerShell.
    """
    lines = [
        f"{technique.id} {technique.name}",
        f"Tactics: {', '.join(technique.tactics)}",
        f"Platforms: {', '.join(technique.platforms)}",
        technique.description[:DESCRIPTION_CHARS],
    ]
    if technique.detection:
        lines.append(f"Detection: {' '.join(technique.detection)[:DETECTION_CHARS]}")
    if technique.log_sources:
        lines.append(f"Log sources: {'; '.join(technique.log_sources[:MAX_LOG_SOURCES])}")
    return "\n".join(lines)


def attack_documents(catalog: AttackCatalog) -> dict[str, str]:
    """Documents for every active technique, keyed by technique ID."""
    return {t.id: technique_document(t) for t in catalog.active()}


def attack_index_meta(catalog: AttackCatalog, config: EmbeddingConfig) -> IndexMeta:
    """The metadata an up-to-date index for this catalogue and model must carry."""
    documents = {
        key: config.document_prefix + text for key, text in attack_documents(catalog).items()
    }
    return IndexMeta(
        corpus=f"attack-enterprise-{catalog.version}",
        model=config.model,
        documents_sha256=documents_hash(documents),
    )


def build_attack_index(
    catalog: AttackCatalog, embedder: Embedder, config: EmbeddingConfig
) -> VectorIndex:
    """Embed every active technique and return the index.

    Args:
        catalog: The ATT&CK release.
        embedder: Embedding client.
        config: Model and prefixes.

    Returns:
        An index whose metadata matches :func:`attack_index_meta`.
    """
    documents = attack_documents(catalog)
    ids = sorted(documents)
    vectors: list[list[float]] = []
    for start in range(0, len(ids), EMBED_BATCH):
        batch = [config.document_prefix + documents[i] for i in ids[start : start + EMBED_BATCH]]
        vectors.extend(embedder.embed(config.model, batch))
    return VectorIndex.build(attack_index_meta(catalog, config), ids, vectors)


class AttackRetriever:
    """Finds candidate techniques for a piece of report text."""

    def __init__(
        self,
        catalog: AttackCatalog,
        index: VectorIndex,
        embedder: Embedder,
        config: EmbeddingConfig,
    ) -> None:
        """Create a retriever.

        Args:
            catalog: The release the index was built from.
            index: The technique index.
            embedder: Embedding client for queries.
            config: Model and prefixes (the same as at build time).
        """
        self._catalog = catalog
        self._index = index
        self._embedder = embedder
        self._config = config

    def candidates(self, text: str, k: int) -> list[Technique]:
        """Return the ``k`` techniques most similar to ``text``, best first."""
        return self.candidates_many([text], k)[0]

    def candidates_many(self, texts: Sequence[str], k: int) -> list[list[Technique]]:
        """Like :meth:`candidates`, for several texts in one embedding call."""
        queries = [self._config.query_prefix + t for t in texts]
        vectors = self._embedder.embed(self._config.model, queries)
        return [self._lookup(self._index.search(v, k)) for v in vectors]

    def _lookup(self, hits: Sequence[tuple[str, float]]) -> list[Technique]:
        techniques: Mapping[str, Technique] = self._catalog.techniques
        return [techniques[tid] for tid, _ in hits if tid in techniques]
