"""Retrieval of similar SigmaHQ rules, filtered by log source, as generation examples.

Each SigmaHQ detection rule becomes one document: title, description, log source and
the YAML of its detection block (README M3: "embed title + description + detection
block; filter by logsource at query time"). The vector index holds only rule IDs; the
corpus (parsed from the pinned SigmaHQ checkout) supplies log sources and texts. At
query time only rules whose log source equals the target's are ranked, so a CloudTrail
TTP never gets Windows examples.

Evaluation passes ``exclude_ids`` with the dataset's reference rule, so the model is
never shown the rule it is scored against (ADR 0017).
"""

import logging
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import yaml

from forge.errors import ForgeError
from forge.rag.attack_index import EMBED_BATCH, Embedder, EmbeddingConfig
from forge.rag.vector_index import IndexMeta, VectorIndex, documents_hash

logger = logging.getLogger(__name__)

CORPUS_NAME: Final = "sigmahq-rules"
DOCUMENT_CHARS: Final = 2000
EXAMPLE_CHARS: Final = 1500
MAX_RULE_FILE_BYTES: Final = 256 * 1024
SKIPPED_STATUSES: Final = frozenset({"deprecated", "unsupported"})
REBUILD: Final = "forge sigma index"

LogSourceKey = tuple[str | None, str | None, str | None]


class SigmaCorpusError(ForgeError):
    """The SigmaHQ checkout is missing or holds no usable rules."""


def logsource_key(logsource: Mapping[str, object]) -> LogSourceKey:
    """``(product, category, service)``, lower-cased, ``None`` where absent.

    Example:
        >>> logsource_key({"product": "Windows", "category": "process_creation"})
        ('windows', 'process_creation', None)
    """
    product, category, service = (logsource.get(k) for k in ("product", "category", "service"))
    return _lower(product), _lower(category), _lower(service)


def _lower(value: object) -> str | None:
    return str(value).lower() if value is not None else None


@dataclass(frozen=True, slots=True)
class SigmaRuleDoc:
    """One SigmaHQ rule as the retriever knows it.

    Attributes:
        id: The rule's ``id``.
        path: Path relative to the rules directory.
        logsource: Its ``(product, category, service)``.
        document: The text that is embedded.
        example: The compact YAML shown to the model as an example.
    """

    id: str
    path: str
    logsource: LogSourceKey
    document: str
    example: str


def _dump(data: object) -> str:
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=4096)


def rule_doc(rule: Mapping[str, object], path: str) -> SigmaRuleDoc | None:
    """Build the document for a parsed rule, or ``None`` if it is not a usable rule."""
    logsource, detection, rule_id = rule.get("logsource"), rule.get("detection"), rule.get("id")
    if not isinstance(logsource, dict) or not isinstance(detection, dict) or not rule_id:
        return None
    if rule.get("status") in SKIPPED_STATUSES:
        return None
    title, description = str(rule.get("title", "")), str(rule.get("description", ""))
    ls = {k: logsource[k] for k in ("product", "category", "service") if k in logsource}
    document = "\n".join(
        [
            title,
            description,
            "logsource: " + yaml.safe_dump(ls, default_flow_style=True).strip(),
            _dump({"detection": detection}),
        ]
    )[:DOCUMENT_CHARS]
    example = _dump(
        {"title": title, "logsource": ls, "detection": detection, "tags": rule.get("tags", [])}
    )[:EXAMPLE_CHARS]
    return SigmaRuleDoc(str(rule_id), path, logsource_key(ls), document, example)


@dataclass(frozen=True)
class SigmaCorpus:
    """The SigmaHQ rules available as examples, keyed by rule ID."""

    rules: Mapping[str, SigmaRuleDoc]

    @classmethod
    def from_directory(cls, rules_dir: Path) -> "SigmaCorpus":
        """Parse every ``*.yml`` rule under ``rules_dir`` (sorted, so builds are stable).

        Files that are too large, not YAML or not detection rules are skipped and
        counted in a log message; a duplicate ID keeps the first file.

        Raises:
            SigmaCorpusError: If the directory is missing or yields no rule.
        """
        if not rules_dir.is_dir():
            msg = f"SigmaHQ rules directory {rules_dir} not found; run scripts/toolchain_smoke.sh."
            raise SigmaCorpusError(msg)
        rules: dict[str, SigmaRuleDoc] = {}
        skipped = 0
        for path in sorted(rules_dir.rglob("*.yml")):
            doc = _load(path, rules_dir)
            if doc is None or doc.id in rules:
                skipped += 1
                continue
            rules[doc.id] = doc
        if not rules:
            msg = f"No Sigma detection rules found under {rules_dir}"
            raise SigmaCorpusError(msg)
        logger.info("loaded SigmaHQ corpus", extra={"rules": len(rules), "skipped": skipped})
        return cls(rules)

    def documents(self) -> dict[str, str]:
        """The embedded text of every rule, keyed by rule ID."""
        return {rule_id: doc.document for rule_id, doc in self.rules.items()}

    def ids_for(self, logsource: Mapping[str, object]) -> frozenset[str]:
        """IDs of the rules whose log source equals ``logsource``."""
        key = logsource_key(logsource)
        return frozenset(rule_id for rule_id, doc in self.rules.items() if doc.logsource == key)

    def id_of_path(self, relative_path: str) -> str | None:
        """The ID of the rule stored at ``relative_path`` (as in ``reference_rule``)."""
        return next((d.id for d in self.rules.values() if d.path == relative_path), None)


def _load(path: Path, root: Path) -> SigmaRuleDoc | None:
    try:
        if path.stat().st_size > MAX_RULE_FILE_BYTES:
            return None
        # libyaml's safe loader (bundled in the locked PyYAML wheels) parses the ~3,000
        # rules about three times faster than yaml.safe_load.
        data = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.CSafeLoader)
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        logger.warning("skipping unreadable rule", extra={"path": str(path)})
        return None
    if not isinstance(data, dict):
        return None
    return rule_doc(data, path.relative_to(root).as_posix())


def sigma_index_meta(corpus: SigmaCorpus, config: EmbeddingConfig) -> IndexMeta:
    """The metadata an up-to-date index of this corpus and model must carry."""
    documents = {k: config.document_prefix + v for k, v in corpus.documents().items()}
    return IndexMeta(
        corpus=CORPUS_NAME, model=config.model, documents_sha256=documents_hash(documents)
    )


def build_sigma_index(
    corpus: SigmaCorpus, embedder: Embedder, config: EmbeddingConfig
) -> VectorIndex:
    """Embed every rule of the corpus and return the index."""
    documents = corpus.documents()
    ids = sorted(documents)
    vectors: list[list[float]] = []
    for start in range(0, len(ids), EMBED_BATCH):
        batch = [config.document_prefix + documents[i] for i in ids[start : start + EMBED_BATCH]]
        vectors.extend(embedder.embed(config.model, batch))
    return VectorIndex.build(sigma_index_meta(corpus, config), ids, vectors)


class SigmaRetriever:
    """Finds SigmaHQ rules similar to a TTP within one log source."""

    def __init__(
        self,
        corpus: SigmaCorpus,
        index: VectorIndex,
        embedder: Embedder,
        config: EmbeddingConfig,
    ) -> None:
        """Create a retriever over an index built from ``corpus`` with ``config``."""
        self._corpus = corpus
        self._index = index
        self._embedder = embedder
        self._config = config

    def examples(
        self,
        text: str,
        logsource: Mapping[str, object],
        k: int,
        exclude_ids: Collection[str] = (),
    ) -> list[SigmaRuleDoc]:
        """The ``k`` rules for ``logsource`` most similar to ``text``, best first.

        Args:
            text: What the rule should detect (the TTP rendered as text).
            logsource: The target log source.
            k: How many examples to return at most.
            exclude_ids: Rule IDs never to return (the evaluation's reference rules).

        Returns:
            Fewer than ``k`` examples when the log source has few rules; none when it
            has none (no embedding call is made then).
        """
        allowed = self._corpus.ids_for(logsource) - set(exclude_ids)
        if not allowed or k <= 0:
            return []
        [vector] = self._embedder.embed(self._config.model, [self._config.query_prefix + text])
        hits = self._index.search(vector, k, include=allowed)
        return _docs(self._corpus.rules, (rule_id for rule_id, _ in hits))


def _docs(rules: Mapping[str, SigmaRuleDoc], ids: Iterable[str]) -> list[SigmaRuleDoc]:
    return [rules[i] for i in ids if i in rules]
