import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from forge.cli import app
from forge.execute.loader import EventStore
from tests.detection_factories import CANARY, other_lines, whoami_lines
from tests.factories import entry
from tests.generation_factories import draft
from tests.unit.test_cli_generate import OLLAMA, TASK_ID, env, fake_embeddings

__all__ = ["env"]  # the fixture is used by name

runner = CliRunner()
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
ANSWERS: list[dict[str, object]] = []
REQUESTS: list[str] = []


def fake_chat(request: httpx.Request) -> httpx.Response:
    REQUESTS.append(request.content.decode())
    answer = ANSWERS.pop(0) if ANSWERS else draft()
    message = {"content": json.dumps(answer)}
    return httpx.Response(
        200, json={"model": "m", "message": message, "eval_count": 4, "eval_duration": 1}
    )


@pytest.fixture
def loaded(env: Path) -> Path:
    store = EventStore.open(env / "events.sqlite")
    for dataset_id, lines in ((TASK_ID, whoami_lines()), ("other", other_lines())):
        content = ("\n".join(lines) + "\n").encode()
        path = env / f"{dataset_id}.log"
        path.write_bytes(content)
        store.load(entry(dataset_id, content), path)
    store.close()
    ANSWERS.clear()
    REQUESTS.clear()
    return env


@pytest.fixture
def mocks() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as router:
        router.post(f"{OLLAMA}/api/embed").mock(side_effect=fake_embeddings)
        router.post(f"{OLLAMA}/api/chat").mock(side_effect=fake_chat)
        yield router


def test_score_command(loaded: Path) -> None:
    rule = loaded / "rules" / "windows" / "ref.yml"
    result = runner.invoke(app, ["score", str(rule), "--dataset", TASK_ID])
    assert result.exit_code == 0, result.output
    assert "dev: TP 2/2, FP 0/2" in result.output
    assert "held-out: TP 2/2, FP 0/2" in result.output
    only = runner.invoke(app, ["score", str(rule), "--dataset", TASK_ID, "--split", "held-out"])
    assert only.output.startswith("held-out:")
    narrow = loaded / "narrow.yml"
    narrow.write_text(rule.read_text().replace("'/priv'", "'/fo list'"))
    partial = runner.invoke(app, ["score", str(narrow), "--dataset", TASK_ID, "--split", "dev"])
    assert "dev: TP 1/2" in partial.output
    missing = runner.invoke(app, ["score", str(rule), "--dataset", "nope"])
    assert missing.exit_code == 1
    assert "not loaded" in missing.output


def test_score_command_rule_cannot_run(loaded: Path) -> None:
    rule = loaded / "kw.yml"
    rule.write_text(
        "title: K\nlogsource:\n    product: windows\n    category: process_creation\n"
        "detection:\n    keywords:\n        - whoami\n    condition: keywords\n"
    )
    result = runner.invoke(app, ["score", str(rule), "--dataset", TASK_ID])
    assert result.exit_code == 1
    assert "cannot run" in result.output


def test_bench_reference_writes_and_checks(loaded: Path) -> None:
    out = loaded / "reference.json"
    result = runner.invoke(app, ["bench", "reference", "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert "1 reference rules: held-out median F1 1.000" in result.output
    record = json.loads(out.read_text())
    assert record["rules"][0]["held_out"]["tp"] == 2
    checked = runner.invoke(app, ["bench", "reference", "--out", str(out), "--check"])
    assert checked.exit_code == 0, checked.output
    record["rules"][0]["rule_sha256"] = "0"
    out.write_text(json.dumps(record))
    mismatch = runner.invoke(app, ["bench", "reference", "--out", str(out), "--check"])
    assert mismatch.exit_code == 1
    assert "does not reproduce" in mismatch.output


def test_bench_reference_needs_loaded_datasets(env: Path) -> None:
    result = runner.invoke(app, ["bench", "reference", "--out", str(env / "r.json")])
    assert result.exit_code == 1
    assert "not loaded" in result.output


def test_bench_detection_repairs_on_dev_and_scores_held_out(
    loaded: Path, mocks: respx.MockRouter
) -> None:
    runner.invoke(app, ["sigma", "index"])
    ANSWERS.extend([NARROW, draft()])
    out = loaded / "detection.json"
    rules_out = loaded / "final"
    result = runner.invoke(
        app,
        ["bench", "detection", "--model", "m", "--out", str(out), "--rules-out", str(rules_out)],
    )
    assert result.exit_code == 0, result.output
    assert "held-out F1 single_shot=0.00 static=0.00 final=1.00 dynamic repairs=1" in result.output
    assert "meets it" in result.output
    record = json.loads(out.read_text())
    assert record["summary"]["median_f1"] == {"single_shot": 0.0, "static": 0.0, "final": 1.0}
    assert record["tasks"][0]["held_out"]["final"]["tp"] == 2
    assert (rules_out / f"{TASK_ID}.yml").is_file()
    # The held-out events never reached the model.
    assert REQUESTS
    assert not any(CANARY in r for r in REQUESTS)
    runs = sqlite3.connect(loaded / ".forge-cache" / "runs.sqlite")
    assert runs.execute("SELECT count(*) FROM attempts").fetchone() == (2,)
    runs.close()
    again = runner.invoke(
        app, ["bench", "detection", "--model", "m", "--out", str(out), "--cached"]
    )
    assert again.exit_code == 0, again.output
    assert "[ok] reproduced" in again.output


def test_bench_detection_without_gain_and_errors(loaded: Path, mocks: respx.MockRouter) -> None:
    runner.invoke(app, ["sigma", "index"])
    out = loaded / "d.json"
    result = runner.invoke(app, ["bench", "detection", "--model", "m", "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert "does not meet it" in result.output
    unreadable = runner.invoke(
        app, ["bench", "detection", "--model", "m", "--out", str(loaded / "nope.json"), "--cached"]
    )
    assert unreadable.exit_code == 1
    (loaded / "dicts" / "windows_process_creation.yaml").write_text(
        "logsource: {product: windows, category: registry_set}\n"
        "description: R.\nfields: [TargetObject]\n"
    )
    no_dictionary = runner.invoke(app, ["bench", "detection", "--model", "m", "--out", str(out)])
    assert no_dictionary.exit_code == 1
    assert "no field dictionary" in no_dictionary.output
