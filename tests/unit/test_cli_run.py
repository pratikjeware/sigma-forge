import json
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from forge.cli import app
from forge.execute.loader import EventStore
from forge.proc import run_command
from tests.detection_factories import CANARY, other_lines, whoami_lines
from tests.factories import entry
from tests.generation_factories import draft
from tests.rule_factories import rule_yaml
from tests.unit.test_cli_detection import NARROW
from tests.unit.test_cli_generate import OLLAMA, TASK_ID, env

__all__ = ["env"]  # the fixture is used by name

runner = CliRunner()
REPORT_URL = "https://reports.example.test/advisories/aa99-001a"
REPORT = b"# Advisory\n\nThe actors ran whoami /priv to list their privileges."
KQL_TOOLCHAIN = Path(__file__).resolve().parents[2] / "toolchains" / "kusto"
KEYWORDS = ("whoami", "accesskey", "powershell")
BEHAVIOURS: dict[str, object] = {
    "behaviours": [
        {
            "behaviour": "Listed privileges with whoami.",
            "evidence_quote": "The actors ran whoami /priv to list their privileges.",
            "platform": "windows",
            # Loose, as llama3.1:8b answers on real reports: no product, "process".
            "suggested_logsource": {"category": "process"},
            "observables": [{"type": "command_line", "value": "whoami /priv"}],
            "technique_hint": "T1033",
        },
    ]
}
MAPPINGS: dict[str, object] = {
    "techniques": [{"technique_id": "T1033", "tactic": "discovery", "confidence": 0.9}]
}
DRAFTS: list[dict[str, object]] = []
REQUESTS: list[str] = []


def fake_embeddings(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content)
    vectors = [[float(t.lower().count(k)) for k in KEYWORDS] + [0.1] for t in body["input"]]
    return httpx.Response(200, json={"model": body["model"], "embeddings": vectors})


def fake_chat(request: httpx.Request) -> httpx.Response:
    REQUESTS.append(request.content.decode())
    properties = json.loads(request.content)["format"]["properties"]
    if "behaviours" in properties:
        answer: dict[str, object] = BEHAVIOURS
    elif "techniques" in properties:
        answer = MAPPINGS
    else:
        answer = DRAFTS.pop(0) if DRAFTS else draft()
    message = {"content": json.dumps(answer)}
    return httpx.Response(
        200, json={"model": "m", "message": message, "eval_count": 4, "eval_duration": 1}
    )


@pytest.fixture
def ready(env: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    store = EventStore.open(env / "events.sqlite")
    for dataset_id, lines in ((TASK_ID, whoami_lines()), ("other", other_lines())):
        content = ("\n".join(lines) + "\n").encode()
        path = env / f"{dataset_id}.log"
        path.write_bytes(content)
        store.load(entry(dataset_id, content), path)
    store.close()
    monkeypatch.setenv("FORGE_ATTACK_INDEX", str(env / "attack" / "index.npz"))
    monkeypatch.setenv("FORGE_KUSTO_TOOLCHAIN_DIR", str(KQL_TOOLCHAIN))
    DRAFTS.clear()
    REQUESTS.clear()
    with respx.mock(assert_all_called=False) as router:
        router.post(f"{OLLAMA}/api/embed").mock(side_effect=fake_embeddings)
        router.post(f"{OLLAMA}/api/chat").mock(side_effect=fake_chat)
        router.get(REPORT_URL).respond(
            200, content=REPORT, headers={"content-type": "text/markdown"}
        )
        for command in (["attack", "index"], ["sigma", "index"]):
            done = runner.invoke(app, command)
            assert done.exit_code == 0, done.output
        yield env


def git(cwd: Path, *args: str) -> str:
    done = run_command(["git", *args], cwd=cwd)
    assert done.ok, done.stderr
    return done.stdout


def detections_repo(root: Path) -> Path:
    origin = root / "origin.git"
    git(root, "init", "-q", "--bare", str(origin))
    repo = root / "detections-repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.email", "tests@example.test")
    git(repo, "config", "user.name", "Tests")
    (repo / "README.md").write_text("detections\n")
    git(repo, "add", "README.md")
    git(repo, "commit", "-q", "-m", "init")
    git(repo, "remote", "add", "origin", str(origin))
    return repo


def fake_gh(root: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    bin_dir = root / "bin"
    bin_dir.mkdir()
    log = root / "gh.log"
    gh = bin_dir / "gh"
    gh.write_text(
        f'#!/bin/sh\necho "$@" >> {log}\ncat >> {log}\necho https://github.test/o/r/pull/9\n'
    )
    gh.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{Path('/usr/bin')}:{Path('/bin')}")
    return log


def test_run_end_to_end_opens_a_pull_request(ready: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = detections_repo(ready)
    log = fake_gh(ready, monkeypatch)
    DRAFTS.extend([NARROW, draft()])
    out = repo / "detections"
    result = runner.invoke(app, ["run", REPORT_URL, "--model", "m", "--out", str(out), "--pr"])
    assert result.exit_code == 0, result.output
    assert "1 TTP(s) extracted" in result.output
    assert "[ok] T1033      windows/process_creation   held-out F1 1.000; 4/4 conversions" in (
        result.output
    )
    assert "[ok] pull request: https://github.test/o/r/pull/9" in result.output
    rules = list((out / "rules" / "discovery").glob("*.yml"))
    assert [r.name for r in rules] == ["whoami_privilege_listing.yml"]
    branch = git(repo, "branch", "--show-current").strip()
    assert branch.startswith("forge/aa99-001a-")
    committed = git(repo, "show", "--name-only", "--format=", "HEAD").split()
    assert len(committed) == 5
    assert committed[0].startswith("detections/reports/")
    gh_log = log.read_text()
    assert "pr create --head forge/aa99-001a-" in gh_log
    assert "| T1033 | Whoami Privilege Listing" in gh_log
    assert "SPL ok, Lucene ok, ES\\|QL ok, KQL ok" in gh_log
    (report_file,) = [p for p in (out / "reports").glob("*.md") if not p.name.startswith("run-")]
    report = report_file.read_text()
    assert "alias match, ADR 0027" in report
    assert "## Conversions" in report
    assert "DeviceProcessEvents" in report
    assert not any(CANARY in r for r in REQUESTS)


def test_run_fails_fast_and_without_rules(ready: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    not_a_repo = runner.invoke(
        app, ["run", REPORT_URL, "--out", str(ready / "plain"), "--pr", "--target", "splunk"]
    )
    assert not_a_repo.exit_code == 1
    assert "find the repo" in not_a_repo.output
    assert REQUESTS == []
    monkeypatch.setenv("FORGE_KUSTO_TOOLCHAIN_DIR", str(ready / "missing"))
    no_kql = runner.invoke(app, ["run", REPORT_URL])
    assert no_kql.exit_code == 1
    assert "KQL toolchain is not set up" in no_kql.output
    DRAFTS.extend([draft(field_name="CommandLineX")] * 4)
    nothing = runner.invoke(app, ["run", REPORT_URL, "--target", "splunk"])
    assert nothing.exit_code == 1
    assert "[--] T1033      failed static validation after 1 repair(s)" in nothing.output
    assert "no rule passed validation" in nothing.output


def test_convert_command(ready: Path) -> None:
    rule = ready / "rule.yml"
    rule.write_text(rule_yaml())
    done = runner.invoke(app, ["convert", str(rule)])
    assert done.exit_code == 0, done.output
    assert "[ok] Splunk SPL (pipeline splunk_windows;" in done.output
    assert "[ok] Microsoft KQL (pipeline microsoft_xdr;" in done.output
    keywords = ready / "kw.yml"
    keywords.write_text(
        rule_yaml(detection="    keywords:\n        - whoami\n    condition: keywords\n")
    )
    failed = runner.invoke(app, ["convert", str(keywords), "--target", "esql"])
    assert failed.exit_code == 1
    assert "[failed] Elastic ES|QL" in failed.output
    missing = runner.invoke(app, ["convert", str(ready / "nope.yml")])
    assert missing.exit_code == 1
