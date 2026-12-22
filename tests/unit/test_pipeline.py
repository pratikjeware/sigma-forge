import datetime
import uuid
from pathlib import Path

from forge.bench.generation import load_tasks
from forge.convert.targets import ConversionStatus, RuleConverter, Target
from forge.datasets.manifest import Manifest, load_manifest
from forge.execute.sqlite_exec import logsource_table
from forge.generate.draft import RuleMetadata
from forge.generate.generator import GeneratorConfig, RuleGenerator
from forge.llm.client import LLMSchemaError
from forge.models import LogSource
from forge.pipeline import DetectionPipeline, find_dataset
from tests.attack_factories import catalog as make_catalog
from tests.detection_factories import CANARY, timed_store
from tests.factories import entry, manifest_yaml
from tests.generation_factories import ScriptedChat, draft, ttp
from tests.rule_factories import dictionaries, validator

REPO = Path(__file__).resolve().parents[2]
STAMP = RuleMetadata(id=uuid.UUID(int=9, version=4), date=datetime.date(2026, 1, 2), author="T")
NARROW = draft(
    selections=[
        {
            "name": "selection",
            "conditions": [
                {"field": "CommandLine", "modifiers": ["contains"], "values": ["/fo list"]}
            ],
        }
    ]
)


def manifest(*ids: str) -> Manifest:
    return Manifest.model_validate_json(manifest_yaml([entry(i, b"x") for i in ids]))


def pipeline(tmp_path: Path, chat: ScriptedChat, *ids: str) -> DetectionPipeline:
    chain = validator(tmp_path, make_catalog(tmp_path))
    generator = RuleGenerator(chat, chain, None, GeneratorConfig(model="m"), lambda: STAMP)
    store = timed_store(tmp_path)
    converter = RuleConverter([Target.SPLUNK, Target.ESQL])
    return DetectionPipeline(generator, dictionaries(), manifest(*ids), store, converter)


def test_find_dataset_matches_technique_and_table() -> None:
    catalogue = manifest("a", "b")
    loaded = {"a": "windows_security", "b": "windows_sysmon"}
    assert find_dataset(catalogue, loaded, ttp("T1033"), "windows_sysmon") == "b"
    assert find_dataset(catalogue, loaded, ttp(), None) is None
    assert find_dataset(catalogue, loaded, ttp("T1059"), "windows_sysmon") is None
    assert find_dataset(catalogue, {}, ttp("T1033"), "windows_sysmon") is None


def test_rule_for_another_behaviour_of_the_technique_is_not_tested(tmp_path: Path) -> None:
    other = ttp().model_copy(
        update={
            "description": "Queried the logged-in users.",
            "evidence_quote": "query currently logged-in users",
            "observables": [],
        }
    )
    chat = ScriptedChat([NARROW])  # would be repaired if it were tested on whoami /priv
    record = pipeline(tmp_path, chat, "whoami").run(other).record
    assert record is not None
    assert record.dataset_id is None
    assert record.held_out is None
    assert record.dynamic_repairs == 0


def test_committed_datasets_are_found_from_their_own_behaviour() -> None:
    catalogue = load_manifest(REPO / "datasets" / "manifest.yaml")
    loaded = {d.id: d.logsource.table for d in catalogue.datasets}
    found = {}
    for task in load_tasks(REPO / "bench" / "generation" / "tasks.yaml").tasks:
        behaviour = ttp(task.technique_id).model_copy(
            update={
                "description": task.description,
                "evidence_quote": task.description,
                "observables": list(task.observables),
            }
        )
        table = logsource_table(task.logsource.as_sigma())
        found[task.id] = find_dataset(catalogue, loaded, behaviour, table)
    assert found == {task_id: task_id for task_id in found}


def test_repairs_on_dev_scores_held_out_and_converts(tmp_path: Path) -> None:
    chat = ScriptedChat([NARROW, draft()])
    outcome = pipeline(tmp_path, chat, "whoami").run(ttp())
    record = outcome.record
    assert record is not None
    assert outcome.not_emitted is None
    assert record.rule_id == str(STAMP.id)
    assert record.title == "Whoami Privilege Listing"
    assert record.dataset_id == "whoami"
    assert record.dynamic_repairs == 1
    assert record.static_repairs == 0
    assert record.attempts == 2
    assert record.dev is not None
    assert record.dev.recall == 1.0
    assert record.held_out is not None
    assert (record.held_out.tp, record.held_out.malicious) == (2, 2)
    assert [c.status for c in record.conversions] == [ConversionStatus.OK] * 2
    assert len(record.positive) == 4
    assert record.converted == 2
    # Only dev events reached the model.
    assert not any(CANARY in m.content for call in chat.calls for m in call)


def test_loose_logsource_is_mapped(tmp_path: Path) -> None:
    loose = ttp(logsource=LogSource(category="process"))
    outcome = pipeline(tmp_path, ScriptedChat([draft()]), "whoami").run(loose)
    record = outcome.record
    assert record is not None
    assert record.logsource == "windows/process_creation"
    assert "alias match" in (record.logsource_note or "")
    exact = pipeline(tmp_path / "x", ScriptedChat([draft()]), "whoami").run(ttp()).record
    assert exact is not None
    assert exact.logsource_note is None


def test_untested_without_dataset(tmp_path: Path) -> None:
    outcome = pipeline(tmp_path, ScriptedChat([draft()]), "unrelated").run(ttp())
    record = outcome.record
    assert record is not None
    assert record.dataset_id is None
    assert record.held_out is None
    assert record.dev is None
    assert record.positive == ()
    assert "no labelled dataset" in (record.tests_note or "")


def test_ttps_without_a_rule(tmp_path: Path) -> None:
    linux = ttp(logsource=LogSource(product="linux", service="auditd"))
    skipped = pipeline(tmp_path, ScriptedChat([]), "whoami").run(linux)
    assert skipped.result is None
    assert skipped.not_emitted is not None
    assert "no field dictionary for log source" in skipped.not_emitted.reason
    invalid = draft(field_name="CommandLineX")
    failed = pipeline(tmp_path, ScriptedChat([invalid] * 4), "whoami").run(ttp())
    assert failed.record is None
    assert failed.not_emitted is not None
    assert failed.not_emitted.reason.startswith("failed static validation after 1 repair(s)")
    unusable = pipeline(tmp_path, ScriptedChat([LLMSchemaError("bad")]), "whoami").run(ttp())
    assert unusable.not_emitted is not None
    assert "no usable model answer" in unusable.not_emitted.reason
