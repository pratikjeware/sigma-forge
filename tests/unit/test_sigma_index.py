from pathlib import Path

import pytest

from forge.rag.attack_index import EmbeddingConfig
from forge.rag.sigma_index import (
    SigmaCorpus,
    SigmaCorpusError,
    SigmaRetriever,
    build_sigma_index,
    logsource_key,
    rule_doc,
    sigma_index_meta,
)
from forge.rag.vector_index import IndexMeta, VectorIndex, VectorIndexError

KEYWORDS = ("whoami", "accesskey", "powershell")
CONFIG = EmbeddingConfig(model="embed")


class KeywordEmbedder:
    """Embeds texts as keyword counts and counts its calls."""

    def __init__(self) -> None:
        """Start with no calls."""
        self.calls = 0

    def embed(self, model: str, inputs: list[str]) -> list[list[float]]:
        """One keyword-count vector per input."""
        self.calls += 1
        return [[float(t.lower().count(k)) for k in KEYWORDS] + [0.1] for t in inputs]


def write_rule(
    root: Path, rel: str, rule_id: str, logsource: str, match: str, **extra: str
) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        f"title: Rule {rule_id}",
        f"id: {rule_id}",
        "description: Sample.",
        f"logsource: {logsource}",
    ]
    lines += [f"detection: {{sel: {{{match}}}, condition: sel}}", "tags: [attack.t1033]"]
    lines += [f"{k}: {v}" for k, v in extra.items()]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


@pytest.fixture
def rules(tmp_path: Path) -> Path:
    root = tmp_path / "rules"
    proc = "{product: windows, category: process_creation}"
    write_rule(root, "windows/a.yml", "id-whoami", proc, "CommandLine|contains: whoami")
    write_rule(root, "windows/b.yml", "id-ps", proc, "Image|endswith: powershell.exe")
    write_rule(
        root, "windows/c.yml", "id-ps2", proc, "CommandLine: powershell -enc", status="deprecated"
    )
    write_rule(root, "windows/d.yml", "id-whoami", proc, "Image: dup.exe")
    write_rule(
        root,
        "aws/e.yml",
        "id-key",
        "{product: aws, service: cloudtrail}",
        "eventName: CreateAccessKey",
    )
    (root / "broken.yml").write_text("title: [unclosed\n")
    (root / "list.yml").write_text("- 1\n")
    (root / "notrule.yml").write_text("title: no detection\n")
    return root


def test_corpus_skips_unusable_files(rules: Path) -> None:
    corpus = SigmaCorpus.from_directory(rules)
    assert sorted(corpus.rules) == ["id-key", "id-ps", "id-whoami"]
    assert corpus.rules["id-whoami"].path == "windows/a.yml"
    assert corpus.ids_for({"product": "Windows", "category": "process_creation"}) == {
        "id-whoami",
        "id-ps",
    }
    assert corpus.id_of_path("aws/e.yml") == "id-key"
    assert corpus.id_of_path("nope.yml") is None
    doc = corpus.rules["id-key"]
    assert "logsource: {product: aws, service: cloudtrail}" in doc.document
    assert "eventName: CreateAccessKey" in doc.example


def test_corpus_errors(tmp_path: Path) -> None:
    with pytest.raises(SigmaCorpusError, match="toolchain_smoke"):
        SigmaCorpus.from_directory(tmp_path / "missing")
    (tmp_path / "empty").mkdir()
    with pytest.raises(SigmaCorpusError, match="No Sigma detection rules"):
        SigmaCorpus.from_directory(tmp_path / "empty")


def test_oversized_rules_are_skipped(rules: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("forge.rag.sigma_index.MAX_RULE_FILE_BYTES", 10)
    with pytest.raises(SigmaCorpusError):
        SigmaCorpus.from_directory(rules)


def test_rule_doc_rejects_non_rules() -> None:
    assert rule_doc({"title": "x"}, "x.yml") is None
    assert logsource_key({"service": "Okta"}) == (None, None, "okta")


def test_index_and_retrieve_within_logsource(rules: Path, tmp_path: Path) -> None:
    corpus = SigmaCorpus.from_directory(rules)
    embedder = KeywordEmbedder()
    index = build_sigma_index(corpus, embedder, CONFIG)
    index.save(tmp_path / "i.npz")
    loaded = VectorIndex.load(tmp_path / "i.npz", sigma_index_meta(corpus, CONFIG))
    retriever = SigmaRetriever(corpus, loaded, embedder, CONFIG)
    proc = {"product": "windows", "category": "process_creation"}
    found = retriever.examples("ran whoami /priv", proc, 1)
    assert [d.id for d in found] == ["id-whoami"]
    assert [d.id for d in retriever.examples("whoami", proc, 5, ["id-whoami"])] == ["id-ps"]
    calls = embedder.calls
    assert retriever.examples("x", {"product": "linux"}, 3) == []
    assert retriever.examples("x", proc, 0) == []
    assert embedder.calls == calls


def test_stale_index_names_rebuild_command(rules: Path, tmp_path: Path) -> None:
    corpus = SigmaCorpus.from_directory(rules)
    build_sigma_index(corpus, KeywordEmbedder(), CONFIG).save(tmp_path / "i.npz")
    other = IndexMeta(corpus="sigmahq-rules", model="other", documents_sha256="x")
    with pytest.raises(VectorIndexError, match="forge sigma index"):
        VectorIndex.load(tmp_path / "i.npz", other, rebuild="forge sigma index")


def test_search_include_filter() -> None:
    index = VectorIndex.build(
        IndexMeta(corpus="c", model="m", documents_sha256="h"),
        ["a", "b", "c"],
        [[1.0, 0.0], [0.9, 0.1], [0.0, 1.0]],
    )
    assert [i for i, _ in index.search([1.0, 0.0], 2)] == ["a", "b"]
    assert [i for i, _ in index.search([1.0, 0.0], 2, include={"b", "c"})] == ["b", "c"]
    assert index.search([1.0, 0.0], 2, include=set()) == []
