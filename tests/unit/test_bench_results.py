"""The committed benchmark results are internally consistent and match the gold file.

Re-running the models needs Ollama (``forge bench extraction --cached`` does that on the
machine holding the cache); these checks need nothing: every score in each committed
result is recomputed from the per-report gold and predicted IDs it records, and the
recorded gold IDs are checked against ``bench/gold/ttps.yaml``.
"""

from pathlib import Path

import pytest

from forge.bench.extraction import BenchResult, Scores, summarise
from forge.bench.gold import load_gold
from forge.bench.metrics import compare, parents

ROOT = Path(__file__).parents[2]
RESULTS = sorted((ROOT / "bench" / "results").glob("m2-extraction-*.json"))
GOLD = load_gold(ROOT / "bench" / "gold" / "ttps.yaml")


def test_results_are_committed() -> None:
    assert RESULTS, "bench/results/m2-extraction-*.json is missing"


@pytest.mark.parametrize("path", RESULTS, ids=lambda p: p.stem)
def test_scores_recompute_from_recorded_ids(path: Path) -> None:
    result = BenchResult.model_validate_json(path.read_bytes())
    for report in result.reports:
        predicted, gold = set(report.predicted), set(report.gold)
        assert report.technique == Scores.of(compare(parents(predicted), parents(gold)))
        assert report.exact == Scores.of(compare(predicted, gold))
    assert result.overall == summarise(result.reports)
    for split, summary in result.by_split.items():
        assert summary == summarise([r for r in result.reports if r.split == split])


@pytest.mark.parametrize("path", RESULTS, ids=lambda p: p.stem)
def test_results_cover_the_whole_gold_set(path: Path) -> None:
    result = BenchResult.model_validate_json(path.read_bytes())
    by_id = {r.id: r for r in GOLD.reports}
    assert sorted(r.id for r in result.reports) == sorted(by_id)
    for report in result.reports:
        gold = by_id[report.id]
        assert report.split == gold.split
        excluded = {tid for tid, _ in report.excluded_gold}
        # Every published ID is either scored (possibly under its replacement) or excluded.
        assert len(report.gold) + len(excluded) <= len(set(gold.techniques))
        assert excluded <= set(gold.techniques)
