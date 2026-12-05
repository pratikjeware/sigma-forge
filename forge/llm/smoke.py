"""Structured-output smoke check for a local model.

``forge llm check`` uses this to prove that a model honours a JSON schema and to record
its generation throughput (tokens per second) on the current machine, which is the M0
acceptance check for the LLM runtime. The task is deliberately tiny and unambiguous:
it measures plumbing and speed, not detection quality.
"""

import re
from dataclasses import dataclass
from typing import Annotated, Final

from pydantic import BaseModel, ConfigDict, Field, field_validator

from forge.llm.client import ChatMessage, GenerationOptions, OllamaClient, StructuredResult

_TECHNIQUE_ID: Final = re.compile(r"T\d{4}(\.\d{3})?")

SMOKE_PROMPT: Final = (
    "You are a detection engineer. Read the sentence and return JSON matching the schema.\n"
    'Sentence: "The actor ran powershell.exe -enc <base64> to download a second stage."\n'
    "Give the single best MITRE ATT&CK technique ID, its tactic in lowercase, and your "
    "confidence between 0 and 1."
)


# The technique ID format is enforced by a validator rather than a JSON-schema
# ``pattern`` because not every Ollama grammar backend supports regex patterns; the
# validator still rejects malformed answers. The class docstring is kept short because
# pydantic copies it into the schema's ``description``, which is sent to the model.
class SmokeAnswer(BaseModel):
    """The ATT&CK technique that best matches the sentence."""

    model_config = ConfigDict(extra="forbid")

    technique_id: str
    tactic: Annotated[str, Field(min_length=1, max_length=64)]
    confidence: Annotated[float, Field(ge=0.0, le=1.0)]

    @field_validator("technique_id")
    @classmethod
    def _check_technique_id(cls, value: str) -> str:
        if not _TECHNIQUE_ID.fullmatch(value):
            msg = f"not an ATT&CK technique ID (expected T1234 or T1234.001): {value!r}"
            raise ValueError(msg)
        return value


@dataclass(frozen=True, slots=True)
class SmokeReport:
    """Outcome of :func:`run_smoke_check` across one or more runs.

    Attributes:
        model: Model tag tested.
        results: One structured result per run.
    """

    model: str
    results: list[StructuredResult[SmokeAnswer]]

    @property
    def mean_tokens_per_second(self) -> float | None:
        """Mean throughput over uncached runs that reported timings, if any."""
        rates = [
            r.tokens_per_second
            for r in self.results
            if not r.cached and r.tokens_per_second is not None
        ]
        return sum(rates) / len(rates) if rates else None


def run_smoke_check(
    client: OllamaClient, model: str, runs: int, options: GenerationOptions
) -> SmokeReport:
    """Run the structured-output smoke prompt ``runs`` times against ``model``.

    Args:
        client: Configured Ollama client. Pass one without a cache to measure real speed.
        model: Model tag to test.
        runs: Number of repetitions (at least 1).
        options: Sampling options.

    Returns:
        A report with every validated answer and timing.

    Raises:
        ValueError: If ``runs`` is less than 1.
        forge.llm.client.LLMError: If any call fails or returns an invalid answer.
    """
    if runs < 1:
        msg = f"runs must be >= 1, got {runs}"
        raise ValueError(msg)
    messages = [ChatMessage(role="user", content=SMOKE_PROMPT)]
    results = [client.chat_structured(model, messages, SmokeAnswer, options) for _ in range(runs)]
    return SmokeReport(model=model, results=results)
