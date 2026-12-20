import datetime
import json
import sqlite3
from pathlib import Path

import pytest

from forge.bench.detection import (
    DetectionBenchConfig,
    DetectionBenchResult,
    ReferenceOutcome,
    detection_outcome,
    reference_record,
    stage_rules,
    summarise_detection,
)
from forge.generate.generator import Attempt, AttemptKind, GenerationResult
from forge.runs import RunStore, RunStoreError
from forge.score import RuleTest, Score
from forge.validate.findings import error
from tests.generation_factories import ttp

GOOD = Score.from_counts(malicious=2, benign=10, tp=2, fp=0)
HALF = Score.from_counts(malicious=2, benign=10, tp=1, fp=0)
CLOCK = datetime.datetime(2026, 12, 20, 6, 0, tzinfo=datetime.UTC)


def result(*attempts: Attempt, selected: int = -1) -> GenerationResult:
    return GenerationResult(ttp(), "windows/process_creation", (), attempts, selected)


def failed() -> Attempt:
    return Attempt(None, "bad", (error("fields.unknown", "x"),))


def passing(rule: str, score: Score | None, kind: AttemptKind = AttemptKind.FIRST) -> Attempt:
    return Attempt(None, rule, (), kind=kind, test=RuleTest(score))


def config() -> DetectionBenchConfig:
    return DetectionBenchConfig(
        model="m",
        embed_model="e",
        attack_version="19.2",
        sigma_corpus_sha256="0" * 64,
        examples_k=3,
        max_repairs=3,
        max_dynamic_repairs=3,
        min_recall=0.8,
        max_false_positives=0,
        temperature=0.0,
        seed=42,
        num_ctx=8192,
        think=None,
    )


def test_stage_rules() -> None:
    r = result(
        failed(), passing("a", HALF, AttemptKind.STATIC), passing("b", GOOD, AttemptKind.DYNAMIC)
    )
    assert stage_rules(r) == {"single_shot": None, "static": "a", "final": "b"}
    assert stage_rules(result(failed())) == {"single_shot": None, "static": None, "final": None}


def test_outcome_summary_and_acceptance() -> None:
    improved = detection_outcome(
        "a",
        result(passing("a", HALF), passing("b", GOOD, AttemptKind.DYNAMIC)),
        {"single_shot": HALF, "static": HALF, "final": GOOD},
    )
    assert improved.f1 == {"single_shot": 0.6667, "static": 0.6667, "final": 1.0}
    assert improved.final_attempt == 1
    assert improved.dev == GOOD
    unchanged = detection_outcome(
        "b", result(failed()), {"single_shot": None, "static": None, "final": None}
    )
    assert unchanged.f1["final"] == 0.0
    assert unchanged.dev is None
    summary = summarise_detection([improved, unchanged])
    assert summary.median_f1["final"] == 0.5
    assert summary.mean_gain == pytest.approx(0.1667, abs=1e-4)
    assert (summary.improved, summary.worsened, summary.unchanged) == (1, 0, 1)
    assert summary.zero_hit_rate == 0.5
    assert summary.mean_dynamic_repairs == 0.5
    record = DetectionBenchResult(config=config(), summary=summary, tasks=[improved, unchanged])
    assert record.meets_acceptance
    flat = DetectionBenchResult(
        config=config(), summary=summarise_detection([unchanged]), tasks=[unchanged]
    )
    assert not flat.meets_acceptance


def test_empty_summaries() -> None:
    assert summarise_detection([]).tasks == 0
    assert reference_record([]).summary.median_f1 == 0.0


def test_reference_record() -> None:
    rules = [
        ReferenceOutcome(
            id="a", reference_rule="r.yml", rule_sha256="0", dev=GOOD, held_out=GOOD, error=None
        ),
        ReferenceOutcome(
            id="b", reference_rule="s.yml", rule_sha256="1", dev=None, held_out=None, error="x"
        ),
    ]
    summary = reference_record(rules).summary
    assert (summary.rules, summary.median_f1, summary.zero_hit_rate) == (2, 0.5, 0.5)
    assert summary.mean_noise_per_10k == 0.0


def test_run_store_records_every_attempt(tmp_path: Path) -> None:
    runs = RunStore(sqlite3.connect(":memory:"), clock=lambda: CLOCK)
    run_id = runs.start("bench detection", {"model": "m"})
    r = result(
        failed(),
        passing("a", HALF, AttemptKind.STATIC),
        passing("b", None, AttemptKind.DYNAMIC),
        selected=1,
    )
    runs.record(run_id, "t1", r, {"single_shot": None, "static": HALF, "final": HALF})
    rows = runs.connection.execute(
        "SELECT idx, kind, selected, rule_yaml, findings, dev_score FROM attempts ORDER BY idx"
    ).fetchall()
    assert [(i, k, s) for i, k, s, *_ in rows] == [
        (0, "first", 0),
        (1, "static-repair", 1),
        (2, "dynamic-repair", 0),
    ]
    assert json.loads(rows[0][4])[0]["code"] == "fields.unknown"
    assert json.loads(rows[1][5])["f1"] == HALF.f1
    assert rows[2][5] is None
    started, config_json = runs.connection.execute("SELECT started_at, config FROM runs").fetchone()
    assert started == CLOCK.isoformat()
    assert json.loads(config_json) == {"model": "m"}
    stages = dict(runs.connection.execute("SELECT stage, score FROM held_out_scores").fetchall())
    assert stages["single_shot"] is None
    with pytest.raises(RunStoreError, match="Cannot record task t1"):
        runs.record(run_id, "t1", r, {})
    runs.close()


def test_run_store_open(tmp_path: Path) -> None:
    runs = RunStore.open(tmp_path / "sub" / "runs.sqlite")
    assert runs.start("x", {}) == 1
    runs.close()
    (tmp_path / "dir.sqlite").mkdir()
    with pytest.raises(RunStoreError, match="Cannot open run database"):
        RunStore.open(tmp_path / "dir.sqlite")
