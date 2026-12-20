import json
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import respx
import yaml
from typer.testing import CliRunner

from forge.cli import app
from forge.cli_generate import model_slug
from tests.attack_factories import write_bundle
from tests.factories import entry, manifest_yaml
from tests.generation_factories import draft, ttp
from tests.rule_factories import rule_yaml

runner = CliRunner()
OLLAMA = "http://127.0.0.1:11434"
KEYWORDS = ("whoami", "accesskey", "powershell")
DICTIONARY = """\
logsource: {product: windows, category: process_creation}
description: Process creation.
fields: [Image, CommandLine, ParentImage]
"""
TASK_ID = "t1033_whoami"


def fake_embeddings(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content)
    vectors = [[float(t.lower().count(k)) for k in KEYWORDS] + [0.1] for t in body["input"]]
    return httpx.Response(200, json={"model": body["model"], "embeddings": vectors})


ANSWERS: list[dict[str, object]] = []


def fake_chat(request: httpx.Request) -> httpx.Response:
    answer = ANSWERS.pop(0) if ANSWERS else draft()
    message = {"content": json.dumps(answer)}
    return httpx.Response(
        200, json={"model": "m", "message": message, "eval_count": 4, "eval_duration": 1}
    )


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    write_bundle(tmp_path / "attack" / "bundle.json")
    rules = tmp_path / "rules" / "windows"
    rules.mkdir(parents=True)
    (rules / "ref.yml").write_text(rule_yaml())
    (rules / "other.yml").write_text(
        rule_yaml().replace(
            "0f1c8a10-2b3c-4d5e-8f70-123456789abc", "11111111-2222-4333-8444-555555555555"
        )
    )
    (tmp_path / "dicts").mkdir()
    (tmp_path / "dicts" / "windows_process_creation.yaml").write_text(DICTIONARY)
    task = {
        "id": TASK_ID,
        "technique_id": "T1033",
        "tactic": "discovery",
        "logsource": {"product": "windows", "category": "process_creation"},
        "description": "The actor ran whoami /priv.",
    }
    (tmp_path / "tasks.yaml").write_text(yaml.safe_dump({"version": 1, "tasks": [task]}))
    dataset = entry(TASK_ID, b"x", reference_rule="windows/ref.yml")
    (tmp_path / "manifest.yaml").write_text(manifest_yaml([dataset]))
    for name, value in {
        "ATTACK_BUNDLE": "attack/bundle.json",
        "SIGMA_RULES_DIR": "rules",
        "SIGMA_INDEX": "sigma/index.npz",
        "FIELD_DICTIONARIES_DIR": "dicts",
        "GENERATION_TASKS": "tasks.yaml",
        "DATASETS_MANIFEST": "manifest.yaml",
        "CACHE_DIR": "llm",
        "PYSIGMA_CACHE_DIR": "pysigma",
        "EVENTS_DB": "events.sqlite",
    }.items():
        monkeypatch.setenv(f"FORGE_{name}", str(tmp_path / value))
    ANSWERS.clear()
    return tmp_path


@pytest.fixture
def mocks() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as router:
        router.post(f"{OLLAMA}/api/embed").mock(side_effect=fake_embeddings)
        router.post(f"{OLLAMA}/api/chat").mock(side_effect=fake_chat)
        yield router


def test_fields_list_and_suggest(env: Path) -> None:
    listed = runner.invoke(app, ["fields", "list"])
    assert listed.exit_code == 0, listed.output
    assert "windows/process_creation" in listed.output
    assert "3 fields" in listed.output
    reference = runner.invoke(app, ["fields", "reference"])
    assert reference.exit_code == 0, reference.output
    assert "`Image`, `CommandLine`, `ParentImage`" in reference.output
    suggested = runner.invoke(
        app, ["fields", "suggest", "windows_process_creation", "--table", "windows_sysmon"]
    )
    assert suggested.exit_code == 0, suggested.output
    unknown = runner.invoke(app, ["fields", "suggest", "nope"])
    assert unknown.exit_code == 1
    assert "no field dictionary named 'nope'" in unknown.output


def test_fields_list_without_dictionaries(env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORGE_FIELD_DICTIONARIES_DIR", str(env / "none"))
    result = runner.invoke(app, ["fields", "list"])
    assert result.exit_code == 1
    assert "No field dictionaries" in result.output


def test_validate_command(env: Path) -> None:
    good = env / "good.yml"
    good.write_text(rule_yaml())
    bad = env / "bad.yml"
    bad.write_text(rule_yaml(tags="    - attack.execution\n    - attack.t1033\n"))
    ok = runner.invoke(
        app, ["validate", str(good), "--technique", "T1033", "--tactic", "discovery"]
    )
    assert ok.exit_code == 0, ok.output
    assert "[ok]" in ok.output
    failed = runner.invoke(app, ["validate", str(good), str(bad)])
    assert failed.exit_code == 1
    assert "tags.tactic-mismatch" in failed.output
    usage = runner.invoke(app, ["validate", str(good), "--technique", "T1033"])
    assert usage.exit_code == 2
    missing = runner.invoke(app, ["validate", str(env / "missing.yml")])
    assert missing.exit_code == 1
    assert "Cannot read rule file" in missing.output


def test_generate_needs_index(env: Path, mocks: respx.MockRouter) -> None:
    ttps = env / "ttps.json"
    ttps.write_text(json.dumps([ttp().model_dump()]))
    result = runner.invoke(app, ["generate", str(ttps)])
    assert result.exit_code == 1
    assert "forge sigma index" in result.output


def test_index_generate_and_skip(env: Path, mocks: respx.MockRouter) -> None:
    indexed = runner.invoke(app, ["sigma", "index"])
    assert indexed.exit_code == 0, indexed.output
    assert "indexed 2 SigmaHQ rules" in indexed.output
    cloud = ttp().model_copy(
        update={
            "suggested_logsource": ttp().suggested_logsource.model_copy(update={"product": "aws"})
        }
    )
    ttps = env / "ttps.json"
    ttps.write_text(
        json.dumps([{**ttp().model_dump(), "chunks": [0], "replaced_ids": []}, cloud.model_dump()])
    )
    ANSWERS.extend([draft(field_name="CmdLine"), draft()])
    result = runner.invoke(app, ["generate", str(ttps), "--out", str(env / "out"), "--model", "m"])
    assert result.exit_code == 0, result.output
    assert "[skip] T1033: no field dictionary" in result.output
    assert "repairs=1 first draft failed" in result.output
    [written] = (env / "out").iterdir()
    assert written.name == "t1033_whoami_privilege_listing.yml"
    assert "Image|endswith" in written.read_text()


def test_generate_reports_failures(env: Path, mocks: respx.MockRouter) -> None:
    runner.invoke(app, ["sigma", "index"])
    ttps = env / "ttps.json"
    ttps.write_text(json.dumps(ttp().model_dump()))
    ANSWERS.extend([draft(field_name="CmdLine")] * 4)
    result = runner.invoke(app, ["generate", str(ttps), "--out", str(env / "out")])
    assert result.exit_code == 1
    assert "0 of 1 rules passed" in result.output
    assert "fields.unknown" in result.output


def test_generate_rejects_bad_ttp_file(env: Path) -> None:
    ttps = env / "ttps.json"
    ttps.write_text('[{"technique_id": "nope"}]')
    result = runner.invoke(app, ["generate", str(ttps)])
    assert result.exit_code == 1
    assert "Cannot read TTPs" in result.output


def test_bench_generation_writes_and_reproduces(env: Path, mocks: respx.MockRouter) -> None:
    runner.invoke(app, ["sigma", "index"])
    out = env / "result.json"
    rules_out = env / "rules_out"
    result = runner.invoke(
        app,
        ["bench", "generation", "--model", "m", "--out", str(out), "--rules-out", str(rules_out)],
    )
    assert result.exit_code == 0, result.output
    assert "static pass rate 1.000 (1/1)" in result.output
    assert "meets the bar" in result.output
    record = json.loads(out.read_text())
    assert record["tasks"][0]["example_ids"] == ["11111111-2222-4333-8444-555555555555"]
    assert (rules_out / f"{TASK_ID}.yml").is_file()
    again = runner.invoke(
        app, ["bench", "generation", "--model", "m", "--out", str(out), "--cached"]
    )
    assert again.exit_code == 0, again.output
    assert "[ok] reproduced" in again.output


def test_bench_generation_cached_mismatch(env: Path, mocks: respx.MockRouter) -> None:
    runner.invoke(app, ["sigma", "index"])
    out = env / "result.json"
    runner.invoke(app, ["bench", "generation", "--model", "m", "--out", str(out)])
    record = json.loads(out.read_text())
    record["seed"] = 7
    out.write_text(json.dumps(record))
    mismatch = runner.invoke(
        app, ["bench", "generation", "--model", "m", "--out", str(out), "--cached"]
    )
    assert mismatch.exit_code == 1
    assert "does not reproduce" in mismatch.output
    unreadable = runner.invoke(
        app, ["bench", "generation", "--model", "m", "--out", str(env / "nope.json"), "--cached"]
    )
    assert unreadable.exit_code == 1


def test_bench_generation_task_without_dictionary(env: Path, mocks: respx.MockRouter) -> None:
    runner.invoke(app, ["sigma", "index"])
    (env / "dicts" / "windows_process_creation.yaml").write_text(
        DICTIONARY.replace("process_creation", "registry_set")
    )
    result = runner.invoke(
        app, ["bench", "generation", "--model", "m", "--out", str(env / "r.json")]
    )
    assert result.exit_code == 1
    assert "no field dictionary for windows/process_creation" in result.output


def test_slug() -> None:
    assert model_slug("Qwen2.5:7B-Instruct") == "qwen2.5-7b-instruct"
