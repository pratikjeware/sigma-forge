import hashlib
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Literal

import httpx
import pytest
import respx
import yaml

from forge.attack.catalog import AttackCatalog
from forge.bench.extraction import (
    BenchConfig,
    bench_result,
    evaluation_chunks,
    score_report,
    score_reports,
)
from forge.bench.gold import (
    GoldError,
    GoldReport,
    fetch_snapshot,
    gold_labels,
    load_gold,
    prepare_eval_text,
)
from forge.bench.metrics import Counts, compare, macro_f1, micro, parents
from forge.extract.extractor import ExtractedTTP, ExtractionResult, RejectedTTP
from forge.ingest.chunk import Chunk
from forge.ingest.convert import ReportFormat, ReportText
from forge.models import TTP, LogSource
from tests.attack_factories import catalog

CONTENT = b"# Report\n\nActors ran whoami."
SHA = hashlib.sha256(CONTENT).hexdigest()
CONFIG = BenchConfig("m", "e", 15, 1500, 150, 0.0, 42, 8192)


def report(
    rid: str = "aa00-001a",
    split: Literal["dev", "test"] = "test",
    techniques: list[str] | None = None,
) -> GoldReport:
    return GoldReport(
        id=rid,
        title="Synthetic",
        publisher="Test",
        url=f"https://example.test/{rid}",
        snapshot=f"https://web.archive.org/web/20260101000000id_/https://example.test/{rid}",
        sha256=SHA,
        split=split,
        techniques=techniques or ["T1033", "T1059.001", "T1562.001", "T1595", "T1000", "T1451"],
    )


def extracted(*ids: str) -> ExtractionResult:
    ttps = tuple(
        ExtractedTTP(
            ttp=TTP(
                technique_id=i,
                technique_name="n",
                tactic="execution",
                description="d",
                platform="windows",
                suggested_logsource=LogSource(),
                observables=[],
                evidence_quote="q",
                confidence=0.5,
            ),
            chunks=(0,),
            from_hint=i == "T1059",
        )
        for i in ids
    )
    rejected = (RejectedTTP(0, "T9999", "unknown technique id"),) * 2
    return ExtractionResult(
        ttps=ttps, rejected=rejected, chunks=1, behaviours=4, llm_calls=2, cached_calls=0
    )


@pytest.fixture
def attack(tmp_path: Path) -> AttackCatalog:
    return catalog(tmp_path)


# --- metrics -----------------------------------------------------------------------------


def test_counts_edge_cases() -> None:
    assert Counts(0, 0, 0).precision == 0.0
    assert Counts(0, 0, 0).recall == 0.0
    assert Counts(0, 0, 0).f1 == 0.0
    assert Counts(1, 0, 0).f1 == 1.0
    assert Counts(1, 2, 3) + Counts(1, 1, 1) == Counts(2, 3, 4)


def test_compare_parents_micro_macro() -> None:
    assert compare({"T1"}, set()) == Counts(0, 1, 0)
    assert parents(["T1059.001", "T1059"]) == {"T1059"}
    assert micro([Counts(1, 0, 1), Counts(2, 2, 0)]) == Counts(3, 2, 1)
    assert micro([]) == Counts(0, 0, 0)
    assert macro_f1([]) == 0.0


# --- gold --------------------------------------------------------------------------------


def write_gold(path: Path, reports: list[GoldReport]) -> Path:
    data = {"attack_version": "99.1", "reports": [r.model_dump() for r in reports]}
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_load_and_select(tmp_path: Path) -> None:
    gold = load_gold(write_gold(tmp_path / "g.yaml", [report("a-1", "dev"), report("b-2")]))
    assert [r.id for r in gold.select()] == ["a-1", "b-2"]
    assert [r.id for r in gold.select(split="dev")] == ["a-1"]
    assert [r.id for r in gold.select(["b-2"])] == ["b-2"]
    with pytest.raises(GoldError, match="Unknown gold report id"):
        gold.select(["zz"])


def test_load_rejects_duplicates_and_bad_files(tmp_path: Path) -> None:
    with pytest.raises(GoldError, match="Duplicate"):
        load_gold(write_gold(tmp_path / "d.yaml", [report("a-1"), report("a-1")]))
    bad = tmp_path / "bad.yaml"
    bad.write_text("attack_version: 1\nreports: []\n", encoding="utf-8")
    with pytest.raises(GoldError, match="Invalid gold file"):
        load_gold(bad)
    with pytest.raises(GoldError, match="Invalid gold file"):
        load_gold(tmp_path / "missing.yaml")


def test_committed_gold_set_is_valid() -> None:
    gold = load_gold(Path(__file__).parents[2] / "bench" / "gold" / "ttps.yaml")
    assert len(gold.reports) == 15
    assert {r.split for r in gold.reports} == {"dev", "test"}
    assert len(gold.select(split="dev")) == 5


def test_gold_labels_normalise_and_exclude(attack: AttackCatalog) -> None:
    labels = gold_labels(report(), attack)
    assert labels.techniques == {"T1033", "T1059.001", "T1685"}
    assert dict(labels.excluded) == {
        "T1000": "deprecated",
        "T1451": "not an Enterprise ATT&CK technique",
        "T1595": "pre-compromise tactic only",
    }


def test_prepare_eval_text_removes_answer_key_and_boilerplate() -> None:
    text = "\n\n".join(
        [
            "# Advisory",
            "## Summary",
            "Actors ran whoami [T1033] and used tactic TA0007 (T1059.001).",
            "## Indicators of Compromise",
            "| hash | 0123 |",
            "## MITRE ATT&CK Tactics and Techniques",
            "| Discovery | T1033 |",
            "MITIGATIONS",
            "Restrict PowerShell. Sigma tag attack.t1059.001 here.",
            "**Disclaimer**",
            "No warranty.",
            "### Appendix: Commands",
            "whoami /all",
            "### Appendix A \u2013 Indicators of Compromise",
            "1.2.3.4",
        ]
    )
    prepared = prepare_eval_text(text)
    assert "whoami" in prepared
    assert "whoami /all" in prepared
    for gone in (
        "T1033",
        "TA0007",
        "T1059",
        "t1059",
        "0123",
        "No warranty",
        "1.2.3.4",
        "| Discovery",
        "Restrict PowerShell",
    ):
        assert gone not in prepared


def test_long_lines_starting_like_headings_are_not_sections() -> None:
    text = "Intro.\n\n" + "MITRE ATT&CK is a knowledge base " + "of behaviours " * 10 + "\n\nKept."
    assert "Kept." in prepare_eval_text(text)


# --- snapshots ---------------------------------------------------------------------------


@pytest.fixture
def web() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as router:
        yield router


def test_fetch_snapshot_verifies_and_caches(web: respx.MockRouter, tmp_path: Path) -> None:
    r = report()
    route = web.get(r.snapshot).respond(200, content=CONTENT)
    with httpx.Client() as http:
        assert fetch_snapshot(r, tmp_path, http, max_bytes=1000) == CONTENT
        assert fetch_snapshot(r, tmp_path, http, max_bytes=1000) == CONTENT
    assert route.call_count == 1
    assert (tmp_path / f"{SHA}.bin").read_bytes() == CONTENT


def test_fetch_snapshot_rejects_changed_content(web: respx.MockRouter, tmp_path: Path) -> None:
    r = report()
    web.get(r.snapshot).respond(200, content=b"changed")
    with httpx.Client() as http, pytest.raises(GoldError, match="expected"):
        fetch_snapshot(r, tmp_path, http, max_bytes=1000)
    assert list(tmp_path.iterdir()) == []


def test_fetch_snapshot_rejects_stale_cache(tmp_path: Path) -> None:
    r = report()
    (tmp_path / f"{SHA}.bin").write_bytes(b"tampered")
    with httpx.Client() as http, pytest.raises(GoldError, match="stale cache entry"):
        fetch_snapshot(r, tmp_path, http, max_bytes=1000)


# --- bench -------------------------------------------------------------------------------


def test_score_report(attack: AttackCatalog) -> None:
    score = score_report(report(), extracted("T1033", "T1059", "T1105"), attack)
    assert score.gold == ["T1033", "T1059.001", "T1685"]
    assert score.predicted == ["T1033", "T1059", "T1105"]
    assert (score.technique.tp, score.technique.fp, score.technique.fn) == (2, 1, 1)
    assert (score.exact.tp, score.exact.fp, score.exact.fn) == (1, 2, 2)
    assert score.rejections == {"unknown technique id": 2}
    assert score.from_hint == 1
    assert score.behaviours == 4


def test_score_reports_and_summary(attack: AttackCatalog) -> None:
    seen: list[Sequence[Chunk]] = []

    def load_text(r: GoldReport) -> ReportText:
        return ReportText(r.url, ReportFormat.MARKDOWN, "Actors ran whoami [T1033].", SHA)

    def extract(chunks: Sequence[Chunk]) -> ExtractionResult:
        seen.append(chunks)
        return extracted("T1033")

    reports = [report("a-1", "dev"), report("b-2", "test", ["T1033"])]
    scores = list(score_reports(reports, load_text, extract, attack, CONFIG))
    assert seen[0][0].text == "Actors ran whoami ."
    result = bench_result(scores, attack.version, CONFIG)
    assert result.overall.reports == 2
    assert result.by_split["test"].technique_micro.f1 == 1.0
    assert result.by_split["dev"].technique_micro.recall == pytest.approx(1 / 3, abs=1e-4)
    assert result.num_ctx == 8192
    assert result.attack_version == "99.1"


def test_evaluation_chunks_use_config() -> None:
    text = ReportText("s", ReportFormat.TEXT, "\n\n".join(["word " * 300] * 4), SHA)
    small = BenchConfig("m", "e", 15, 400, 0, 0.0, 42, 8192)
    assert len(evaluation_chunks(text, small)) == 4
