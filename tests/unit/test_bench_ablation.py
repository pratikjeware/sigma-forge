from pathlib import Path

import pytest
import yaml

from forge.bench.ablation import (
    AblationError,
    CellConfig,
    CellResult,
    Experiments,
    Variant,
    cell_outcome,
    cell_result,
    load_experiments,
    summarise_cell,
)
from forge.bench.charts import F1_CHART, VALIDITY_CHART, ChartError, render_charts
from forge.bench.detection import ReferenceSummary
from forge.bench.extraction import BenchResult as ExtractionResult
from forge.bench.report import (
    BLOCK_END,
    BLOCK_START,
    ReportError,
    build_summary,
    render_table,
    replace_block,
)
from forge.generate.generator import Attempt, AttemptKind, GenerationResult
from forge.score import RuleTest, Score
from forge.validate.findings import error
from tests.generation_factories import ttp

GOOD = Score.from_counts(malicious=2, benign=10, tp=2, fp=0)
HALF = Score.from_counts(malicious=2, benign=10, tp=1, fp=0)
NO_RAG = Variant(id="no-rag", description="Nothing", examples_k=0, show_fields=False)
FULL = Variant(id="full", description="Everything", examples_k=3, show_fields=True)


def experiments(models: tuple[str, ...] = ("a", "b")) -> Experiments:
    return Experiments(version=1, models=list(models), variants=[NO_RAG, FULL])


def config(model: str = "a", variant: Variant = FULL) -> CellConfig:
    return CellConfig(
        model=model,
        variant=variant,
        embed_model="e",
        attack_version="19.2",
        sigma_corpus_sha256="0" * 64,
        max_repairs=3,
        max_dynamic_repairs=3,
        min_recall=0.8,
        max_false_positives=0,
        temperature=0.0,
        seed=42,
        num_ctx=8192,
        think=None,
    )


def repaired() -> GenerationResult:
    """A first draft with an unknown field, a static repair, then a dynamic repair."""
    attempts = (
        Attempt(None, "bad", (error("fields.unknown", "x"),), eval_duration_ns=500_000_000),
        Attempt(
            None,
            "half",
            (),
            kind=AttemptKind.STATIC,
            test=RuleTest(HALF),
            eval_count=10,
            eval_duration_ns=1_000_000_000,
        ),
        Attempt(
            None,
            "good",
            (),
            kind=AttemptKind.DYNAMIC,
            test=RuleTest(GOOD),
            eval_count=5,
            failure=None,
        ),
    )
    return GenerationResult(ttp(), "windows/process_creation", (), attempts, 2)


def failed() -> GenerationResult:
    attempt = Attempt(None, None, (), failure="model answer does not match the RuleDraft schema")
    return GenerationResult(ttp(), "windows/process_creation", (), (attempt,))


def cell(
    model: str = "a", variant: Variant = FULL, ids: tuple[str, ...] = ("t1", "t2")
) -> CellResult:
    outcomes = [
        cell_outcome(ids[0], repaired(), {"single_shot": None, "static": HALF, "final": GOOD}),
        *[
            cell_outcome(i, failed(), {"single_shot": None, "static": None, "final": None})
            for i in ids[1:]
        ],
    ]
    return cell_result(config(model, variant), outcomes)


def grid(models: tuple[str, ...] = ("a", "b")) -> dict[tuple[str, str], CellResult]:
    return {(m, v.id): cell(m, v) for m in models for v in (NO_RAG, FULL)}


def test_load_experiments(tmp_path: Path) -> None:
    path = tmp_path / "e.yaml"
    path.write_text(yaml.safe_dump(experiments().model_dump()))
    loaded = load_experiments(path)
    assert [(c.model, c.variant.id) for c in loaded.cells()] == [
        ("a", "no-rag"),
        ("a", "full"),
        ("b", "no-rag"),
        ("b", "full"),
    ]
    assert [(c.model, c.variant.id) for c in loaded.cells(["b"], ["full"])] == [("b", "full")]
    with pytest.raises(AblationError, match="c, nope"):
        loaded.cells(["c"], ["nope"])


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("version: 1\nmodels: [a, a]\nvariants: []\n", "Invalid"),
        ("version: 2\nmodels: [a]\nvariants: []\n", "Invalid"),
        (": [", "Invalid"),
        (
            yaml.safe_dump({"version": 1, "models": ["a", "a"], "variants": [FULL.model_dump()]}),
            "Duplicate model",
        ),
        (
            yaml.safe_dump({"version": 1, "models": ["a"], "variants": [FULL.model_dump()] * 2}),
            "Duplicate variant",
        ),
    ],
)
def test_invalid_experiments(tmp_path: Path, content: str, message: str) -> None:
    path = tmp_path / "e.yaml"
    path.write_text(content)
    with pytest.raises(AblationError, match=message):
        load_experiments(path)
    with pytest.raises(AblationError, match="Invalid"):
        load_experiments(tmp_path / "missing.yaml")


def test_cell_outcome_and_summary() -> None:
    record = cell()
    first = record.tasks[0]
    assert first.field_hallucination
    assert first.static_repairs == 1
    assert first.generation_s == 1.5
    assert first.detection.dynamic_repairs == 1
    assert first.failure is None
    assert record.tasks[1].failure is not None
    s = record.summary
    assert s.static_pass_rate == {"single_shot": 0.0, "static": 0.5, "final": 0.5}
    assert s.zero_hit_rate == {"single_shot": 1.0, "static": 0.5, "final": 0.5}
    assert s.field_hallucination_rate == 0.5
    assert s.mean_attempts == 2.0
    assert s.mean_tokens == 7.5
    assert s.mean_generation_s == 0.75
    assert s.failed_calls == 1
    assert s.detection.mean_f1["final"] == 0.5
    empty = summarise_cell([])
    assert empty.static_pass_rate["final"] == 0.0
    assert empty.mean_tokens == 0.0


def test_build_summary_and_table() -> None:
    reference = ReferenceSummary(
        rules=46, median_f1=1.0, mean_f1=0.919, zero_hit_rate=0.043, mean_noise_per_10k=0.98
    )
    summary = build_summary(experiments(), grid(), {}, reference)
    assert [(c.model, c.variant) for c in summary.cells][:2] == [("a", "no-rag"), ("a", "full")]
    assert summary.extraction_f1 == {}
    table = render_table(summary)
    assert "| a | Everything | 0.00 → 0.50 | 0.50 | 0.000 (0.000) | 0.333 (0.333) |" in table
    assert "| 0.50 | +0.500 | 2.0 | 8 | 0.8 |" in table
    assert "over 2 generation tasks" in table
    assert "median F1 1.000 (mean 0.919)" in table
    assert "extraction" not in table


def test_build_summary_rejects_missing_stale_and_uneven_cells() -> None:
    results = grid()
    del results[("b", "full")]
    with pytest.raises(ReportError, match="No result for model 'b', variant 'full'"):
        build_summary(experiments(), results, {}, None)
    stale = grid()
    stale[("b", "full")] = cell("b", FULL.model_copy(update={"examples_k": 5}))
    with pytest.raises(ReportError, match="other settings"):
        build_summary(experiments(), stale, {}, None)
    uneven = grid()
    uneven[("b", "full")] = cell("b", FULL, ids=("t1",))
    with pytest.raises(ReportError, match="different task sets"):
        build_summary(experiments(), uneven, {}, None)


def test_replace_block() -> None:
    doc = f"intro\n{BLOCK_START}\nold\n{BLOCK_END}\nrest\n"
    assert replace_block(doc, "new\n") == f"intro\n{BLOCK_START}\nnew\n{BLOCK_END}\nrest\n"
    with pytest.raises(ReportError, match="needs the lines"):
        replace_block("no markers", "t")
    with pytest.raises(ReportError, match="needs the lines"):
        replace_block(f"{BLOCK_END}\n{BLOCK_START}", "t")


def test_charts_are_reproducible_svg() -> None:
    summary = build_summary(experiments(), grid(), {}, None)
    charts = render_charts(summary)
    assert set(charts) == {F1_CHART, VALIDITY_CHART}
    assert charts == render_charts(summary)
    f1 = charts[F1_CHART]
    assert f1.startswith("<?xml")
    assert "Static + dynamic repair" in f1
    assert "<dc:date>" not in f1
    assert "First drafts using an unknown field" in charts[VALIDITY_CHART]


def test_charts_refuse_more_series_than_colours() -> None:
    models = ("a", "b", "c", "d")
    summary = build_summary(experiments(models), grid(models), {}, None)
    with pytest.raises(ChartError, match="at most 3"):
        render_charts(summary)


def test_summary_includes_extraction_f1() -> None:
    committed = Path(__file__).parents[2] / "bench" / "results" / "m2-extraction-llama3.1-8b.json"
    extraction = ExtractionResult.model_validate_json(committed.read_bytes())
    summary = build_summary(experiments(), grid(), {"a": extraction, "c": extraction}, None)
    assert summary.extraction_f1 == {"a": 0.6325}
    assert "held-out reports): a 0.632." in render_table(summary)
