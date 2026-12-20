import json
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import respx
import yaml
from typer.testing import CliRunner

from forge.bench import prompt_suite
from forge.bench.prompt_suite import (
    BehavioursCase,
    GenerationCase,
    MappingCase,
    PromptSuiteBaseline,
    PromptSuiteError,
    Resources,
    call_api,
    case_messages,
    changed_prompts,
    describe_models,
    get_assert,
    grade,
    parse_case,
    prompt,
    prompt_fingerprint,
    record_run,
    stage_model,
    suite_cases,
)
from forge.cli import app
from forge.config import load_settings
from forge.generate.generator import FAILURE_SCHEMA
from tests.generation_factories import draft
from tests.unit.test_cli_generate import OLLAMA, TASK_ID, env

__all__ = ["env"]  # fixture used by name

runner = CliRunner()
REPORT = "The actors ran whoami /priv on the server. Later they cleared the logs."
BEHAVIOURS = {"stage": "behaviours", "report": REPORT, "expect": ["whoami"]}
MAPPING = {
    "stage": "mapping",
    "behaviour": "Listed privileges.",
    "evidence": "ran whoami /priv",
    "candidates": ["T1059", "T1033"],
    "expect": ["T1033"],
}
GENERATION = {"stage": "generation", "task": TASK_ID, "examples": ["windows/ref.yml"]}
SUITE = {
    "tests": [
        {"description": "b", "vars": {"case": BEHAVIOURS}},
        {"description": "m", "vars": {"case": MAPPING}},
    ]
}


def behaviour(quote: str, text: str = "Ran whoami.") -> dict[str, object]:
    return {
        "behaviour": text,
        "evidence_quote": quote,
        "platform": "windows",
        "suggested_logsource": {"product": "windows"},
        "observables": [],
        "technique_hint": "",
    }


def mapping(*ids: str) -> str:
    picks = [{"technique_id": i, "tactic": "discovery", "confidence": 0.9} for i in ids]
    return json.dumps({"techniques": picks})


@pytest.fixture
def res(env: Path) -> Iterator[Resources]:
    prompt_suite._default_resources.cache_clear()
    yield Resources(load_settings())
    prompt_suite._default_resources.cache_clear()


@pytest.fixture
def suite(tmp_path: Path) -> Path:
    path = tmp_path / "bench" / "promptfoo" / "promptfooconfig.yaml"
    path.parent.mkdir(parents=True)
    path.write_text(yaml.safe_dump(SUITE))
    return path


def test_parse_case() -> None:
    assert isinstance(parse_case(BEHAVIOURS), BehavioursCase)
    assert isinstance(parse_case(MAPPING), MappingCase)
    assert isinstance(parse_case(GENERATION), GenerationCase)
    with pytest.raises(PromptSuiteError, match="Invalid prompt-suite case"):
        parse_case({"stage": "other"})
    with pytest.raises(PromptSuiteError, match="Invalid"):
        parse_case({**MAPPING, "candidates": ["not-an-id"]})


def test_case_messages(res: Resources) -> None:
    first = case_messages(parse_case(BEHAVIOURS), res)
    assert REPORT in first[1].content
    second = case_messages(parse_case(MAPPING), res)
    assert "- T1033 System Owner/User Discovery (discovery)" in second[1].content
    third = case_messages(parse_case(GENERATION), res)
    assert "Allowed fields: Image, CommandLine, ParentImage" in third[1].content
    assert "Whoami" in third[1].content  # the example rule
    with pytest.raises(PromptSuiteError, match="not a current ATT&CK technique"):
        case_messages(parse_case({**MAPPING, "candidates": ["T1089"]}), res)
    with pytest.raises(PromptSuiteError, match=r"not in the SigmaHQ corpus: nope\.yml"):
        case_messages(parse_case({**GENERATION, "examples": ["nope.yml"]}), res)


def test_case_for_log_source_without_dictionary(res: Resources, env: Path) -> None:
    tasks = yaml.safe_load((env / "tasks.yaml").read_text())
    tasks["tasks"][0]["logsource"] = {"product": "linux", "service": "auditd"}
    (env / "tasks.yaml").write_text(yaml.safe_dump(tasks))
    with pytest.raises(PromptSuiteError, match="no field dictionary"):
        case_messages(parse_case(GENERATION), res)


def test_grade_behaviours(res: Resources) -> None:
    case = parse_case(BEHAVIOURS)
    good = json.dumps({"behaviours": [behaviour("ran whoami /priv on the server")]})
    assert grade(case, good, res).passed
    invented = json.dumps(
        {"behaviours": [behaviour("ran whoami /priv"), behaviour("dumped LSASS memory")]}
    )
    result = grade(case, invented, res)
    assert not result.passed
    assert result.score == 1.0
    assert "1 quote(s) not in the excerpt" in result.reason
    missed = grade(case, json.dumps({"behaviours": []}), res)
    assert (missed.passed, missed.score, missed.reason) == (False, 0.0, "not covered: whoami")
    assert "does not match the schema" in grade(case, "{}", res).reason


def test_grade_mapping(res: Resources) -> None:
    case = parse_case(MAPPING)
    assert grade(case, mapping("T1033"), res).reason == "picked T1033"
    wrong = grade(case, mapping("T1059", "T9999"), res)
    assert not wrong.passed
    assert wrong.reason == "missed T1033; picked non-candidates T9999"


def test_grade_generation(res: Resources) -> None:
    case = parse_case(GENERATION)
    assert grade(case, json.dumps(draft()), res).passed
    unknown = grade(case, json.dumps(draft(field_name="CommandLin")), res)
    assert unknown.reason == "validation errors: fields.unknown"
    condition = draft()
    condition["condition"] = "selection and missing"
    assert grade(case, json.dumps(condition), res).reason == "validation errors: sigma.condition"
    same: dict[str, object] = {
        "name": "s",
        "conditions": [{"field": "Image", "modifiers": [], "values": ["a"]}],
    }
    duplicate = draft(selections=[same, same])
    assert "cannot be rendered" in grade(case, json.dumps(duplicate), res).reason


@pytest.fixture
def ollama() -> Iterator[respx.MockRouter]:
    def chat(request: httpx.Request) -> httpx.Response:
        content = mapping("T1033")
        reply = {"model": "m", "message": {"content": content}, "eval_count": 1}
        return httpx.Response(200, json=reply)

    with respx.mock(assert_all_called=False) as router:
        router.post(f"{OLLAMA}/api/chat").mock(side_effect=chat)
        yield router


def test_promptfoo_entry_points(res: Resources, ollama: respx.MockRouter) -> None:
    context = {"vars": {"case": MAPPING}}
    messages = json.loads(prompt(context))
    assert [m["role"] for m in messages] == ["system", "user"]
    answer = call_api("ignored", {"config": {"model": "x"}}, context)
    assert answer["metadata"] == {"stage": "mapping", "model": "x", "cached": False}
    request = json.loads(ollama.calls[0].request.content)
    assert request["format"]["title"] == "MappingAnswer"
    assert request["options"]["num_ctx"] == 8192
    assert get_assert(str(answer["output"]), context) == {
        "pass": True,
        "score": 1.0,
        "reason": "picked T1033",
    }
    assert "no `case` variable" in str(call_api("p", {}, {"vars": {}})["error"])
    failed = get_assert("{}", {})
    assert failed["pass"] is False
    with pytest.raises(PromptSuiteError):
        prompt({})


def test_fingerprint_and_changes(suite: Path) -> None:
    hashes = prompt_fingerprint(suite)
    assert "forge/generate/prompts/generate_system_no_fields.md" in hashes
    assert "forge/extract/prompts/mapping_user.md" in hashes
    assert suite.as_posix() in hashes
    record = PromptSuiteBaseline(
        models={"mapping": "m"}, passed=(), known_failures={}, prompts=hashes
    )
    assert changed_prompts(record, hashes) == []
    with pytest.raises(PromptSuiteError, match="Cannot read the prompt suite"):
        prompt_fingerprint(suite.parent / "missing.yaml")


def promptfoo_output(*results: tuple[str, bool, str, str], errors: int = 0) -> bytes:
    rows = [
        {
            "success": ok,
            "testCase": {"description": name},
            "response": {"metadata": {"stage": stage, "model": m}},
            "gradingResult": {"reason": "ok" if ok else f"{name} missed"},
        }
        for name, ok, stage, m in results
    ]
    passed = sum(ok for _, ok, _, _ in results)
    stats = {"successes": passed, "failures": len(results) - passed, "errors": errors}
    return json.dumps({"results": {"stats": stats, "results": rows}}).encode()


B_PASS = ("b", True, "behaviours", "a")
M_PASS = ("m", True, "mapping", "m")
M_FAIL = ("m", False, "mapping", "m")


def test_record_run(suite: Path) -> None:
    baseline = record_run(promptfoo_output(B_PASS, M_FAIL), None, suite)
    assert baseline.models == {"behaviours": "a", "mapping": "m"}
    assert (baseline.passed, baseline.known_failures) == (("b",), {"m": "m missed"})
    assert describe_models(baseline) == "behaviours=a, mapping=m"
    better = record_run(promptfoo_output(B_PASS, M_PASS), baseline, suite)
    assert (better.passed, better.known_failures) == (("b", "m"), {})
    with pytest.raises(PromptSuiteError, match=r"Regressed since the baseline: m \(m missed\)"):
        record_run(promptfoo_output(B_PASS, M_FAIL), better, suite)


def test_record_run_refuses_bad_runs(suite: Path) -> None:
    with pytest.raises(PromptSuiteError, match="1 error"):
        record_run(promptfoo_output(B_PASS, M_PASS, errors=1), None, suite)
    with pytest.raises(PromptSuiteError, match="suite's 2 cases exactly"):
        record_run(promptfoo_output(B_PASS), None, suite)
    with pytest.raises(PromptSuiteError, match="suite's 2 cases exactly"):
        record_run(promptfoo_output(B_PASS, ("x", True, "mapping", "m")), None, suite)
    with pytest.raises(PromptSuiteError, match="one model per stage"):
        record_run(promptfoo_output(("b", True, "mapping", "a"), M_PASS), None, suite)
    with pytest.raises(PromptSuiteError, match="no stage and model metadata"):
        record_run(promptfoo_output(B_PASS, ("m", True, "other", "m")), None, suite)
    with pytest.raises(PromptSuiteError, match="Not a promptfoo output"):
        record_run(b"{}", None, suite)


def test_suite_cases(suite: Path) -> None:
    assert suite_cases(suite) == ["b", "m"]
    suite.write_text(yaml.safe_dump({"tests": [*SUITE["tests"], {"description": "b"}]}))
    with pytest.raises(PromptSuiteError, match="description of its own"):
        suite_cases(suite)
    suite.write_text("tests: []\n")
    with pytest.raises(PromptSuiteError, match="has no tests"):
        suite_cases(suite)
    suite.write_text("- a list\n")
    with pytest.raises(PromptSuiteError, match="Cannot read"):
        suite_cases(suite)


def test_bench_prompts_command(suite: Path, tmp_path: Path) -> None:
    usage = runner.invoke(app, ["bench", "prompts"])
    assert usage.exit_code == 2
    missing = runner.invoke(app, ["bench", "prompts", "--check"])
    assert missing.exit_code == 1
    output = tmp_path / "out.json"
    output.write_bytes(promptfoo_output(B_PASS, M_PASS))
    recorded = runner.invoke(app, ["bench", "prompts", "--record", str(output)])
    assert recorded.exit_code == 0, recorded.output
    assert "[ok] baseline recorded with behaviours=a, mapping=m: 2 passing" in recorded.output
    checked = runner.invoke(app, ["bench", "prompts", "--check"])
    assert checked.exit_code == 0, checked.output
    assert "2 passing, 0 known failures" in checked.output
    output.write_bytes(promptfoo_output(B_PASS, M_FAIL))
    regressed = runner.invoke(app, ["bench", "prompts", "--record", str(output)])
    assert regressed.exit_code == 1
    assert "Regressed since the baseline" in regressed.output
    suite.write_text(yaml.safe_dump({"tests": [*SUITE["tests"], {"description": "n"}]}))
    changed = runner.invoke(app, ["bench", "prompts", "--check"])
    assert changed.exit_code == 1
    assert "bench/promptfoo/promptfooconfig.yaml" in changed.output


def test_bench_prompts_records_known_failures(suite: Path, tmp_path: Path) -> None:
    output = tmp_path / "out.json"
    output.write_bytes(promptfoo_output(B_PASS, M_FAIL))
    recorded = runner.invoke(app, ["bench", "prompts", "--record", str(output)])
    assert recorded.exit_code == 0, recorded.output
    assert "1 passing, 1 known failures" in recorded.output
    assert "[--] m: m missed" in recorded.output


def chat_replies(*contents: str) -> Iterator[httpx.Response]:
    for content in contents:
        reply = {"model": "m", "message": {"content": content}, "eval_count": 1}
        yield httpx.Response(200, json=reply)


def test_generation_case_runs_static_repair(res: Resources) -> None:
    context = {"vars": {"case": GENERATION}}
    bad = json.dumps(draft(field_name="CommandLin"))
    with respx.mock() as router:
        route = router.post(f"{OLLAMA}/api/chat")
        route.side_effect = chat_replies(bad, json.dumps(draft()))
        answer = call_api("ignored", {"config": {"model": "x"}}, context)
        first = json.loads(router.calls[0].request.content)
    meta = {"stage": "generation", "model": "x", "cached": False, "repairs": 1}
    assert answer["metadata"] == meta
    assert first["messages"] == [m.model_dump() for m in case_messages(parse_case(GENERATION), res)]
    assert get_assert(str(answer["output"]), context)["pass"] is True


def test_stage_model(res: Resources) -> None:
    settings = res.settings
    models = {"models": {"mapping": "llama3.1:8b"}, "model": "m"}
    assert stage_model(models, "mapping", settings) == "llama3.1:8b"
    assert stage_model(models, "generation", settings) == "m"
    assert stage_model({}, "behaviours", settings) == settings.model
    with pytest.raises(PromptSuiteError, match="must map stages"):
        stage_model({"models": {"extraction": "m"}}, "mapping", settings)
    error = call_api("p", {"config": {"models": ["m"]}}, {"vars": {"case": MAPPING}})
    assert "must map stages" in str(error["error"])


def test_generation_case_without_draft_fails_not_errors(res: Resources) -> None:
    context = {"vars": {"case": GENERATION}}
    with respx.mock() as router:
        router.post(f"{OLLAMA}/api/chat").side_effect = chat_replies("not json")
        answer = call_api("ignored", {"config": {"model": "x"}}, context)
    assert answer["output"] == ""
    metadata = answer["metadata"]
    assert isinstance(metadata, dict)
    assert metadata["failure"] == FAILURE_SCHEMA
    assert get_assert("", context)["pass"] is False
