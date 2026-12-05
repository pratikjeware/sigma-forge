import httpx
import pytest
import respx
from pydantic import ValidationError

from forge.llm.client import GenerationOptions, OllamaClient, StructuredResult
from forge.llm.smoke import SMOKE_PROMPT, SmokeAnswer, SmokeReport, run_smoke_check

GOOD = '{"technique_id": "T1059.001", "tactic": "execution", "confidence": 0.9}'


@pytest.mark.parametrize("technique_id", ["T1059", "T1059.001"])
def test_valid_technique_ids(technique_id: str) -> None:
    answer = SmokeAnswer(technique_id=technique_id, tactic="execution", confidence=0.5)
    assert answer.technique_id == technique_id


@pytest.mark.parametrize("technique_id", ["1059", "T105", "T1059.1", "t1059", "T1059.001x"])
def test_invalid_technique_ids(technique_id: str) -> None:
    with pytest.raises(ValidationError, match="ATT&CK technique ID"):
        SmokeAnswer(technique_id=technique_id, tactic="execution", confidence=0.5)


@pytest.mark.parametrize("confidence", [-0.1, 1.1])
def test_confidence_bounds(confidence: float) -> None:
    with pytest.raises(ValidationError):
        SmokeAnswer(technique_id="T1059", tactic="execution", confidence=confidence)


def test_schema_has_no_regex_pattern() -> None:
    properties = SmokeAnswer.model_json_schema()["properties"]
    assert all("pattern" not in spec for spec in properties.values())


def test_run_smoke_check_repeats_and_averages() -> None:
    durations = iter([1_000_000_000, 2_000_000_000])

    def reply(request: httpx.Request) -> httpx.Response:
        assert SMOKE_PROMPT.split("\n")[0] in request.content.decode()
        return httpx.Response(
            200,
            json={
                "model": "m",
                "message": {"content": GOOD},
                "eval_count": 40,
                "eval_duration": next(durations),
            },
        )

    with (
        respx.mock(base_url="http://o.test") as mock,
        httpx.Client(base_url="http://o.test") as http,
    ):
        mock.post("/api/chat").mock(side_effect=reply)
        report = run_smoke_check(OllamaClient(http), "m", 2, GenerationOptions())
    assert len(report.results) == 2
    assert report.mean_tokens_per_second == pytest.approx((40 + 20) / 2)


def test_mean_ignores_cached_and_untimed_runs() -> None:
    answer = SmokeAnswer(technique_id="T1059", tactic="execution", confidence=0.5)

    def result(duration: int, *, cached: bool) -> StructuredResult[SmokeAnswer]:
        return StructuredResult(answer, "m", 10, duration, cached)

    report = SmokeReport("m", [result(1_000_000_000, cached=True), result(0, cached=False)])
    assert report.mean_tokens_per_second is None
    report = SmokeReport("m", [result(1_000_000_000, cached=False)])
    assert report.mean_tokens_per_second == pytest.approx(10.0)


def test_runs_must_be_positive() -> None:
    with httpx.Client() as http, pytest.raises(ValueError, match="runs must be >= 1"):
        run_smoke_check(OllamaClient(http), "m", 0, GenerationOptions())
