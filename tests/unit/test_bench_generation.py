import datetime
from pathlib import Path

import pytest
import yaml

from forge.attack.catalog import AttackCatalog
from forge.bench.generation import (
    GenerationBenchConfig,
    GenerationBenchError,
    GenerationTask,
    bench_result,
    load_tasks,
    outcome,
    run_tasks,
    summarise,
    task_stamp,
    task_ttp,
)
from forge.fields.dictionary import DictionaryLogSource, load_dictionaries
from forge.generate.generator import Attempt, GenerationResult
from forge.validate.findings import error, warning
from tests.attack_factories import catalog as make_catalog
from tests.generation_factories import ttp

REPO = Path(__file__).resolve().parents[2]
TASK = GenerationTask(
    id="t1033_task",
    technique_id="T1033",
    tactic="discovery",
    logsource=DictionaryLogSource(product="windows", category="process_creation"),
    description="The actor ran whoami /priv.",
)


@pytest.fixture
def attack(tmp_path: Path) -> AttackCatalog:
    return make_catalog(tmp_path)


def write_tasks(tmp_path: Path, tasks: list[dict[str, object]]) -> Path:
    path = tmp_path / "tasks.yaml"
    path.write_text(yaml.safe_dump({"version": 1, "tasks": tasks}), encoding="utf-8")
    return path


def test_load_and_select(tmp_path: Path) -> None:
    task = TASK.model_dump(mode="json")
    tasks = load_tasks(write_tasks(tmp_path, [task, {**task, "id": "other"}]))
    assert [t.id for t in tasks.select()] == ["t1033_task", "other"]
    assert [t.id for t in tasks.select(["other"])] == ["other"]
    with pytest.raises(GenerationBenchError, match="Unknown generation task"):
        tasks.select(["nope"])


def test_load_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    task = TASK.model_dump(mode="json")
    with pytest.raises(GenerationBenchError, match="Duplicate"):
        load_tasks(write_tasks(tmp_path, [task, task]))
    with pytest.raises(GenerationBenchError, match="Cannot load"):
        load_tasks(write_tasks(tmp_path, [{**task, "technique_id": "X1"}]))
    with pytest.raises(GenerationBenchError, match="Cannot load"):
        load_tasks(tmp_path / "missing.yaml")
    monkeypatch.setattr("forge.bench.generation.MAX_TASKS_BYTES", 5)
    with pytest.raises(GenerationBenchError, match="larger than"):
        load_tasks(write_tasks(tmp_path, [task]))


def test_task_ttp(attack: AttackCatalog) -> None:
    result = task_ttp(TASK, attack)
    assert result.technique_name == "System Owner/User Discovery"
    assert result.platform == "windows"
    assert result.evidence_quote == TASK.description
    assert result.suggested_logsource.category == "process_creation"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"technique_id": "T1562.001"}, "not a current ATT&CK technique"),
        ({"tactic": "execution"}, "not a tactic of T1033"),
        (
            {"logsource": DictionaryLogSource(product="cisco", service="asa")},
            "not a known platform",
        ),
    ],
)
def test_task_ttp_errors(attack: AttackCatalog, change: dict[str, object], message: str) -> None:
    with pytest.raises(GenerationBenchError, match=message):
        task_ttp(TASK.model_copy(update=change), attack)


def test_task_stamp_is_stable() -> None:
    day = datetime.date(2026, 1, 1)
    first = task_stamp("a", "me", day)()
    assert first == task_stamp("a", "me", day)()
    assert first.id.version == 4
    assert first.id != task_stamp("b", "me", day)().id


def result(*attempts: Attempt) -> GenerationResult:
    return GenerationResult(
        ttp=ttp(), logsource="windows/process_creation", example_ids=("e",), attempts=attempts
    )


BAD = Attempt(draft=None, rule_yaml="x", findings=(error("fields.unknown", "m"),), eval_count=3)
GOOD = Attempt(draft=None, rule_yaml="x", findings=(warning("ioc.only", "m"),), eval_count=2)
FAILED = Attempt(draft=None, rule_yaml=None, findings=(), failure="schema")


def test_outcomes_and_summary() -> None:
    repaired = outcome(TASK, result(BAD, GOOD))
    assert repaired.passed
    assert not repaired.passed_first
    assert repaired.field_hallucination
    assert repaired.first_errors == ["fields.unknown"]
    assert repaired.final_errors == []
    assert repaired.final_warnings == ["ioc.only"]
    assert repaired.eval_count == 5
    single = outcome(TASK.model_copy(update={"id": "b"}), result(GOOD))
    failed = outcome(TASK.model_copy(update={"id": "c"}), result(FAILED))
    assert failed.failure == "schema"
    assert not failed.passed
    summary = summarise([repaired, single, failed])
    assert summary.tasks == 3
    assert summary.passed == 2
    assert summary.passed_first == 1
    assert summary.static_pass_rate == 0.6667
    assert summary.static_pass_rate_first == 0.3333
    assert summary.field_hallucination_rate == 0.3333
    assert summary.mean_repairs == 0.3333
    assert summary.failed_calls == 1
    assert summary.first_error_codes == {"fields.unknown": 1}
    assert summary.passed_by_logsource == {"windows/process_creation": 2}
    assert summarise([]).static_pass_rate == 0.0


def test_bench_result_and_acceptance() -> None:
    config = GenerationBenchConfig(
        model="m",
        embed_model="e",
        attack_version="99.1",
        sigma_corpus_sha256="h",
        examples_k=3,
        max_repairs=3,
        temperature=0.0,
        seed=42,
        num_ctx=8192,
    )
    passing = [outcome(TASK, result(GOOD))]
    assert bench_result(passing, config).meets_acceptance
    failing = [outcome(TASK, result(FAILED))]
    assert not bench_result(failing, config).meets_acceptance


def test_run_tasks_yields_in_order() -> None:
    seen = [o.id for o, _ in run_tasks([TASK], lambda _: result(GOOD))]
    assert seen == ["t1033_task"]


def test_committed_tasks_match_manifest_and_dictionaries() -> None:
    tasks = load_tasks(REPO / "bench" / "generation" / "tasks.yaml").tasks
    manifest = yaml.safe_load((REPO / "datasets" / "manifest.yaml").read_text())
    assert [t.id for t in tasks] == [d["id"] for d in manifest["datasets"]]
    dictionaries = load_dictionaries(REPO / "field_dictionaries")
    for task in tasks:
        assert dictionaries.for_logsource(task.logsource.as_sigma()) is not None, task.id
