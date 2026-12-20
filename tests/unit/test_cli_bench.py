import json
from pathlib import Path

import pytest
import respx
import yaml
from typer.testing import CliRunner

from forge.bench.report import BLOCK_END, BLOCK_START
from forge.cli import app
from tests.generation_factories import draft
from tests.unit.test_cli_detection import ANSWERS, NARROW, REQUESTS, loaded, mocks
from tests.unit.test_cli_generate import TASK_ID, env

__all__ = ["env", "loaded", "mocks"]  # fixtures used by name

runner = CliRunner()
VARIANTS = [
    {"id": "no-rag", "description": "Nothing", "examples_k": 0, "show_fields": False},
    {"id": "full", "description": "Examples and fields", "examples_k": 3, "show_fields": True},
]
CELLS = ("m6-m-no-rag.json", "m6-m-full.json")


@pytest.fixture
def bench(loaded: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (loaded / "experiments.yaml").write_text(
        yaml.safe_dump({"version": 1, "models": ["m"], "variants": VARIANTS})
    )
    (loaded / "README.md").write_text(f"# Results\n{BLOCK_START}\n{BLOCK_END}\nEnd.\n")
    monkeypatch.setenv("FORGE_EXPERIMENTS", str(loaded / "experiments.yaml"))
    monkeypatch.setenv("FORGE_RESULTS_DIR", str(loaded / "results"))
    return loaded


def test_ablation_report_and_cached_reproduction(bench: Path, mocks: respx.MockRouter) -> None:
    assert runner.invoke(app, ["sigma", "index"]).exit_code == 0
    ANSWERS.extend([NARROW, draft()])  # the no-rag cell repairs once on dev
    result = runner.invoke(app, ["bench", "ablation"])
    assert result.exit_code == 0, result.output
    assert "m no-rag: static pass 1.000, field hallucination 0.000" in result.output
    results = bench / "results"
    assert sorted(p.name for p in results.iterdir()) == sorted(CELLS)
    no_rag = json.loads((results / CELLS[0]).read_text())
    assert no_rag["config"]["variant"]["id"] == "no-rag"
    assert no_rag["tasks"][0]["detection"]["dynamic_repairs"] == 1
    # The no-rag cell's first prompt had neither examples nor the field list.
    first_no_rag = json.loads(REQUESTS[0])["messages"][1]["content"]
    assert "Allowed fields" not in first_no_rag
    assert "(none for this log source)" in first_no_rag

    report = runner.invoke(app, ["bench", "report"])
    assert report.exit_code == 0, report.output
    readme = (bench / "README.md").read_text()
    assert "| m | Nothing | 1.00 → 1.00 |" in readme
    assert readme.endswith(f"{BLOCK_END}\nEnd.\n")
    assert (results / "m6-f1-by-stage.svg").is_file()
    summary = json.loads((results / "m6-summary.json").read_text())
    assert [c["variant"] for c in summary["cells"]] == ["no-rag", "full"]

    checked = runner.invoke(app, ["bench", "report", "--check"])
    assert checked.exit_code == 0, checked.output
    reproduced = runner.invoke(app, ["bench", "--cached"])
    assert reproduced.exit_code == 0, reproduced.output
    assert reproduced.output.count("[ok] reproduced") == 2
    assert "match the results" in reproduced.output

    (bench / "README.md").write_text(readme.replace("1.00 → 1.00", "0.99 → 1.00"))
    stale = runner.invoke(app, ["bench", "--cached"])
    assert stale.exit_code == 1
    assert "README.md does not match the results" in stale.output
    assert runner.invoke(app, ["bench", "report", "--check"]).exit_code == 1


def test_ablation_only_one_cell_and_cached_mismatch(bench: Path, mocks: respx.MockRouter) -> None:
    runner.invoke(app, ["sigma", "index"])
    out = bench / "scratch"
    args = ["bench", "ablation", "--variant", "full", "--only", TASK_ID, "--out-dir", str(out)]
    assert runner.invoke(app, args).exit_code == 0
    assert [p.name for p in out.iterdir()] == ["m6-m-full.json"]
    record = json.loads((out / "m6-m-full.json").read_text())
    record["summary"]["mean_tokens"] = 99.0
    (out / "m6-m-full.json").write_text(json.dumps(record))
    mismatch = runner.invoke(app, [*args, "--cached"])
    assert mismatch.exit_code == 1
    assert "does not reproduce" in mismatch.output
    unknown = runner.invoke(app, ["bench", "ablation", "--model", "other"])
    assert unknown.exit_code == 1
    assert "Not in the experiment file: other" in unknown.output


def test_report_needs_every_cell(bench: Path) -> None:
    result = runner.invoke(app, ["bench", "report"])
    assert result.exit_code == 1
    assert "No result for model 'm', variant 'no-rag'" in result.output
    (bench / "results").mkdir()
    (bench / "results" / CELLS[0]).write_text("{}")
    corrupt = runner.invoke(app, ["bench", "report"])
    assert corrupt.exit_code == 1
    assert "Cannot read the result file" in corrupt.output


def test_bench_group_usage(bench: Path) -> None:
    help_text = runner.invoke(app, ["bench"])
    assert help_text.exit_code == 0
    assert "ablation" in help_text.output
    misplaced = runner.invoke(app, ["bench", "--cached", "report"])
    assert misplaced.exit_code == 2
    assert "after the subcommand" in misplaced.output
    no_cells = runner.invoke(app, ["bench", "--cached"])
    assert no_cells.exit_code == 1
