import ast
import datetime
import io
import sqlite3
import zipfile
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest
from typer.testing import CliRunner

from forge.cli import app
from forge.cli_ui import APP, streamlit_command
from forge.convert.targets import Target
from forge.generate.generator import Attempt, AttemptKind
from forge.output.emit import emit
from forge.runs import RunStore, RunStoreError, StoredAttempt, StoredRun
from forge.score import RuleTest
from forge.ui.views import (
    attempt_views,
    bundle,
    plain,
    run_label,
    score_rows,
    stored_attempts,
)
from forge.validate.findings import error, warning
from tests.detection_factories import CANARY
from tests.generation_factories import draft
from tests.output_factories import run_record
from tests.unit.test_cli_detection import NARROW
from tests.unit.test_cli_generate import env
from tests.unit.test_cli_run import (
    DRAFTS,
    REPORT_URL,
    REQUESTS,
    detections_repo,
    fake_gh,
    git,
    ready,
)
from tests.unit.test_runs_bench_detection import GOOD, HALF, result

__all__ = ["env", "ready"]  # fixtures are used by name

runner = CliRunner()
TIMEOUT_S = 60
RUNS_DB = Path(".forge-cache/runs.sqlite")  # the default, under each test's working directory
# Streamlit calls whose text argument is rendered as Markdown (labels, headings, alerts).
MARKDOWN_CALLS = frozenset(
    {
        "button",
        "caption",
        "dataframe_label",
        "download_button",
        "error",
        "expander",
        "header",
        "info",
        "markdown",
        "multiselect",
        "radio",
        "selectbox",
        "status",
        "subheader",
        "success",
        "tabs",
        "text_input",
        "title",
        "update",
        "warning",
        "write",
    }
)


def open_app() -> AppTest:
    at = AppTest.from_file(str(APP), default_timeout=TIMEOUT_S)
    at.run()
    assert not at.exception
    return at


def start_run(source: str) -> AppTest:
    at = open_app()
    at.text_input[0].input(source).run()
    at.button[0].click().run()
    assert not at.exception
    return at


def texts(at: AppTest) -> list[str]:
    return [t.value for t in at.text]


def test_new_run_shows_steps_iterations_and_conversions(ready: Path) -> None:
    DRAFTS.extend([NARROW, draft()])
    at = start_run(REPORT_URL)
    shown = texts(at)
    assert shown[0] == f"1 TTP(s) extracted from {REPORT_URL}"
    assert shown[1].startswith("[ok] T1033      windows/process_creation   held-out F1 1.000")
    summary = (
        "Run #1: 1 TTP(s), 1 rule(s), 0 not emitted; extraction llama3.1:8b, "
        "generation qwen2.5-coder:7b"
    )
    assert summary in shown
    assert any(t.endswith("dev TP 1, FP 0, FN 1, P 1.000, R 0.500, F1 0.667") for t in shown)
    code = [c.value for c in at.code]
    assert code[0].startswith("title: Whoami Privilege Listing")
    (diff,) = [c for c in code if c.startswith("--- #1\n+++ #2")]
    assert "\n-id: " in diff
    assert "\n+id: " in diff
    assert any(c.startswith("DeviceProcessEvents") for c in code)
    assert [s.label for s in at.status] == ["Run finished"]
    assert [b.label for b in at.button] == ["Run", "Write files to the output directory"]
    assert at.expander[0].label == "T1033 Whoami Privilege Listing"
    assert not any(CANARY in r for r in REQUESTS)


def test_new_run_writes_files_and_opens_a_pull_request(
    ready: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = detections_repo(ready)
    log = fake_gh(ready, monkeypatch)
    at = start_run(REPORT_URL)
    at.text_input[2].input(str(repo / "detections")).run()
    at.button[1].click().run()
    assert not at.exception
    assert any(
        t.startswith(f"Written to {repo / 'detections'}; summary reports/run-") for t in texts(at)
    )
    assert [b.label for b in at.button][-1] == "Open a pull request"
    at.button[-1].click().run()
    assert not at.exception
    assert [s.value for s in at.success] == ["Pull request opened"]
    assert at.code[-1].value == "https://github.test/o/r/pull/9"
    assert git(repo, "branch", "--show-current").startswith("forge/aa99-001a-")
    assert "pr create --head forge/aa99-001a-" in log.read_text()


def test_pull_request_failure_is_shown(ready: Path) -> None:
    at = start_run(REPORT_URL)
    at.text_input[2].input(str(ready / "not-a-repo")).run()
    at.button[1].click().run()
    at.button[-1].click().run()
    assert not at.exception
    (shown,) = at.error
    assert "find the repo" in shown.value


def test_failed_run_and_rule_less_run(ready: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    missing = start_run(str(ready / "missing-report.pdf"))
    assert [s.label for s in missing.status] == ["The run failed"]
    assert len(missing.error) == 1
    DRAFTS.extend([draft(field_name="CommandLineX")] * 4)
    monkeypatch.setenv("FORGE_KUSTO_TOOLCHAIN_DIR", str(ready / "missing"))
    at = open_app()
    at.multiselect[0].set_value([Target.SPLUNK]).run()
    at.text_input[0].input(REPORT_URL).run()
    at.button[0].click().run()
    assert not at.exception
    assert any(t.startswith("Not emitted: failed static validation") for t in texts(at))
    assert [w.value for w in at.warning] == [
        "No rule passed validation; there is nothing to write."
    ]


def test_past_runs_page(ready: Path) -> None:
    empty = open_app()
    empty.sidebar.radio[0].set_value("Past runs").run()
    assert "No run database at" in empty.info[0].value
    DRAFTS.extend([NARROW, draft()])
    start_run(REPORT_URL)
    at = open_app()
    at.sidebar.radio[0].set_value("Past runs").run()
    assert not at.exception
    chosen = at.selectbox[0].value
    assert isinstance(chosen, StoredRun)
    assert chosen.command == "run"
    assert at.selectbox[1].value == "000-T1033"
    headings = [h.value for h in at.subheader]
    assert headings == [plain("#1 first"), plain("#2 dynamic-repair (final)")]
    assert at.code[1].value.startswith("--- #1\n+++ #2")
    store = RunStore.open(RUNS_DB)
    store.start("bench detection", {"model": "m"})
    store.close()
    no_tasks = open_app()
    no_tasks.sidebar.radio[0].set_value("Past runs").run()
    assert [i.value for i in no_tasks.info] == ["This run recorded no task."]


def test_past_runs_page_with_an_empty_database() -> None:
    RunStore.open(RUNS_DB).close()
    at = open_app()
    at.sidebar.radio[0].set_value("Past runs").run()
    assert [i.value for i in at.info] == ["No run has been recorded yet."]


def test_invalid_configuration_is_shown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORGE_TEMPERATURE", "hot")
    at = open_app()
    assert len(at.error) == 1
    assert at.error[0].value.startswith(r"Invalid configuration\: FORGE\_TEMPERATURE\:")


def _text_is_safe(node: ast.expr) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.Call):
        return isinstance(node.func, ast.Name) and node.func.id == "plain"
    if isinstance(node, ast.JoinedStr):
        return all(
            isinstance(v, ast.Constant)
            or (isinstance(v, ast.FormattedValue) and _text_is_safe(v.value))
            for v in node.values
        )
    if isinstance(node, ast.List):
        return all(_text_is_safe(e) for e in node.elts)
    return isinstance(node, ast.Name) and node.id.isupper()  # module constants


def test_untrusted_text_reaches_markdown_only_through_plain() -> None:
    tree = ast.parse(APP.read_text())
    checked = 0
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        if node.func.attr not in MARKDOWN_CALLS:
            continue
        texts_ = [*node.args[:1], *(k.value for k in node.keywords if k.arg == "label")]
        for arg in texts_:
            assert _text_is_safe(arg), f"line {node.lineno}: {ast.unparse(arg)}"
            checked += 1
    assert checked >= 15


def test_plain_escapes_markdown_and_cuts() -> None:
    assert plain("**x** <img src=x> :smile:") == r"\*\*x\*\* \<img src\=x\> \:smile\:"
    assert plain("line one\n\nline two") == "line one line two"
    assert plain("x" * 200) == "x" * 119 + "…"


def test_attempt_views_status_and_diffs() -> None:
    r = result(
        Attempt(None, None, (), failure="model answer does not match the RuleDraft schema"),
        Attempt(None, "a: 1\n", (error("fields.unknown", "x"), warning("ioc.only", "y"))),
        Attempt(None, "a: 2\n", (), kind=AttemptKind.STATIC, test=RuleTest(HALF)),
        Attempt(
            None, "a: 3\n", (), kind=AttemptKind.DYNAMIC, test=RuleTest(None, error="no table")
        ),
        Attempt(None, "a: 3\n", (), kind=AttemptKind.DYNAMIC, test=RuleTest(GOOD)),
        selected=-1,
    )
    views = attempt_views(stored_attempts(r))
    assert [v.heading for v in views] == [
        "#1 first",
        "#2 first",
        "#3 static-repair",
        "#4 dynamic-repair",
        "#5 dynamic-repair (final)",
    ]
    assert views[0].status == "no usable answer: model answer does not match the RuleDraft schema"
    assert views[1].status == "1 error(s); 1 warning(s)"
    assert views[2].status.endswith("dev TP 1, FP 0, FN 1, P 1.000, R 0.500, F1 0.667")
    assert views[3].status.endswith("dev test failed: no table")
    assert (views[0].diff, views[1].diff) == ("", "")
    assert views[2].diff == "--- #2\n+++ #3\n@@ -1 +1 @@\n-a: 1\n+a: 2\n"
    assert views[4].diff == ""
    assert stored_attempts(result()) == []


def test_score_rows() -> None:
    rows = score_rows({"dev": GOOD, "held-out": None})
    assert rows[0] == {
        "split": "dev",
        "tp": 2,
        "fp": 0,
        "fn": 0,
        "precision": "1.000",
        "recall": "1.000",
        "f1": "1.000",
        "noise_per_10k": "0.000",
    }
    assert set(rows[1].values()) == {"held-out", "n/a"}


def test_run_label_and_bundle(tmp_path: Path) -> None:
    run = StoredRun(7, "2026-12-20T10:00:00+00:00", "bench detection", {}, ("a", "b"))
    assert run_label(run) == "#7  2026-12-20 10:00  bench detection    (2 tasks)"
    written = emit(tmp_path / "out", run_record())
    with zipfile.ZipFile(io.BytesIO(bundle(written))) as archive:
        names = archive.namelist()
        assert len(names) == 5
        assert names[-1].startswith("reports/run-")
        assert archive.read(names[0]).decode().startswith("title: Whoami Privilege Listing")


def test_run_store_reader(tmp_path: Path) -> None:
    path = tmp_path / "runs.sqlite"
    with pytest.raises(RunStoreError, match="No run database"):
        RunStore.open(path, read_only=True)
    clock = datetime.datetime(2026, 12, 20, 6, 0, tzinfo=datetime.UTC)
    store = RunStore(sqlite3.connect(path), lambda: clock)
    run_id = store.start("run", {"model": "m"})
    attempts = result(
        Attempt(None, "a", (error("fields.unknown", "x"),)),
        Attempt(None, "b", (), kind=AttemptKind.STATIC, test=RuleTest(GOOD)),
    )
    store.record(run_id, "000-T1033", attempts, {"final": GOOD, "static": None})
    store.close()
    reader = RunStore.open(path, read_only=True)
    (run,) = reader.runs()
    assert run == StoredRun(run_id, clock.isoformat(), "run", {"model": "m"}, ("000-T1033",))
    stored = reader.attempts(run_id, "000-T1033")
    assert stored == stored_attempts(attempts)
    assert isinstance(stored[0], StoredAttempt)
    assert reader.held_out(run_id, "000-T1033") == {"final": GOOD, "static": None}
    with pytest.raises(RunStoreError, match="Cannot record"):
        reader.record(run_id, "001-T1059", attempts, {})
    reader.connection.close()
    with pytest.raises(RunStoreError, match="Cannot read the run database"):
        reader.runs()


def test_streamlit_command_binds_loopback_only() -> None:
    command = streamlit_command(8600)
    options = dict(zip(command[5::2], command[6::2], strict=True))
    assert command[4] == str(APP)
    assert options == {
        "--server.address": "127.0.0.1",
        "--server.port": "8600",
        "--server.headless": "true",
        "--server.enableXsrfProtection": "true",
        "--server.enableCORS": "true",
        "--server.fileWatcherType": "none",
        "--browser.gatherUsageStats": "false",
        "--client.toolbarMode": "minimal",
    }


class _Done:
    def __init__(self, returncode: int) -> None:
        self.returncode = returncode


def test_ui_command(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(args: list[str], *, check: bool) -> _Done:
        calls.append(args)
        return _Done(0 if len(calls) == 1 else 3)

    monkeypatch.setattr("subprocess.run", fake_run)
    ok = runner.invoke(app, ["ui", "--port", "8600"])
    assert ok.exit_code == 0, ok.output
    assert "Sigma Forge UI on http://127.0.0.1:8600" in ok.output
    assert calls[0] == streamlit_command(8600)
    failed = runner.invoke(app, ["ui"])
    assert failed.exit_code == 1
    assert "Streamlit exited with status 3" in failed.output
    assert runner.invoke(app, ["ui", "--port", "80"]).exit_code == 2

    def interrupted(args: list[str], *, check: bool) -> _Done:
        raise KeyboardInterrupt

    monkeypatch.setattr("subprocess.run", interrupted)
    assert runner.invoke(app, ["ui"]).exit_code == 0
    monkeypatch.setattr("importlib.util.find_spec", lambda name: None)
    missing = runner.invoke(app, ["ui"])
    assert missing.exit_code == 2
    assert "uv sync --extra ui" in missing.output
