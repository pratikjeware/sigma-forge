from collections.abc import Sequence
from pathlib import Path

import pytest

from forge.attack.catalog import AttackCatalog, Technique
from forge.extract.extractor import (
    REJECT_CONFIDENCE,
    REJECT_EVIDENCE,
    ExtractorConfig,
    TTPExtractor,
    quote_in_text,
    render_messages,
)
from forge.ingest.chunk import Chunk
from forge.llm.client import ChatMessage, GenerationOptions, LLMSchemaError, StructuredResult
from forge.models import ExtractionAnswer, LogSource, Observable, RawTTP
from tests.attack_factories import catalog

CHUNKS = [
    Chunk(
        0, "The actors ran whoami /all to list privileges. They used PowerShell to download tools."
    ),
    Chunk(
        1, "Later the actors ran PowerShell -enc to stage payloads. They disabled the antivirus."
    ),
]


def raw(tid: str, tactic: str, quote: str, confidence: float = 0.8, **extra: object) -> RawTTP:
    fields: dict[str, object] = {
        "technique_id": tid,
        "technique_name": "name from the model",
        "tactic": tactic,
        "description": f"behaviour {tid}",
        "platform": "windows",
        "suggested_logsource": LogSource(product="windows", category="process_creation"),
        "observables": [Observable(type="command_line", value=f"cmd {tid}")],
        "evidence_quote": quote,
        "confidence": confidence,
    }
    fields.update(extra)
    return RawTTP.model_validate(fields)


class ScriptedLLM:
    """Returns one scripted answer per call and records the messages."""

    def __init__(self, answers: list[list[RawTTP]], *, cached: bool = False) -> None:
        """Queue the answers."""
        self.answers = answers
        self.cached = cached
        self.calls: list[tuple[str, list[ChatMessage], GenerationOptions | None]] = []

    def chat_structured[T: ExtractionAnswer](
        self,
        model: str,
        messages: list[ChatMessage],
        schema: type[T],
        options: GenerationOptions | None = None,
    ) -> StructuredResult[T]:
        """Pop the next answer."""
        self.calls.append((model, messages, options))
        value = schema(ttps=self.answers.pop(0))
        return StructuredResult(
            value=value, model=model, eval_count=1, eval_duration_ns=1, cached=self.cached
        )


class FixedRetriever:
    """Returns the same candidates for every chunk."""

    def __init__(self, candidates: list[Technique]) -> None:
        """Remember the candidates."""
        self.candidates = candidates
        self.k: int | None = None

    def candidates_many(self, texts: Sequence[str], k: int) -> list[list[Technique]]:
        """Same list per text."""
        self.k = k
        return [self.candidates for _ in texts]


@pytest.fixture
def attack(tmp_path: Path) -> AttackCatalog:
    return catalog(tmp_path)


def extractor(attack: AttackCatalog, llm: ScriptedLLM, candidates: list[str]) -> TTPExtractor:
    retriever = FixedRetriever([attack.techniques[c] for c in candidates])
    return TTPExtractor(llm, retriever, attack, ExtractorConfig(model="m", candidates_k=7))


def test_extracts_validates_and_merges(attack: AttackCatalog) -> None:
    llm = ScriptedLLM(
        [
            [
                raw("T1033", "discovery", "ran whoami /all to list privileges"),
                raw("T1059.001", "execution", "They used PowerShell to download tools.", 0.6),
            ],
            [
                raw(
                    "T1059.001",
                    "Execution",
                    "ran PowerShell -enc to stage payloads",
                    0.9,
                    observables=[
                        Observable(type="command_line", value="CMD T1059.001"),
                        Observable(type="process", value="powershell.exe"),
                    ],
                ),
                raw("T1562.001", "defense-evasion", "They disabled the antivirus."),
            ],
        ]
    )
    result = extractor(attack, llm, ["T1033", "T1059.001"]).extract(CHUNKS)
    assert result.technique_ids == {"T1033", "T1059.001", "T1685"}
    assert result.rejected == ()
    assert (result.chunks, result.llm_calls, result.cached_calls) == (2, 2, 0)
    by_id = {e.ttp.technique_id: e for e in result.ttps}
    ps = by_id["T1059.001"]
    assert ps.chunks == (0, 1)
    assert ps.ttp.confidence == 0.9
    assert ps.ttp.technique_name == "PowerShell"
    assert [o.value for o in ps.ttp.observables] == ["cmd T1059.001", "powershell.exe"]
    tools = by_id["T1685"]
    assert tools.replaced_ids == ("T1562.001",)
    assert tools.ttp.tactic == "defense-impairment"
    assert tools.in_candidates is False
    assert by_id["T1033"].in_candidates is True


def test_rejections_are_recorded_with_reasons(attack: AttackCatalog) -> None:
    llm = ScriptedLLM(
        [
            [
                raw("T9999", "execution", "ran whoami /all to list privileges"),
                raw("T1033", "execution", "ran whoami /all to list privileges"),
                raw("T1033", "discovery", "ran whoami /all to list privileges", confidence=1.5),
                raw("T1033", "discovery", "the actors ran mimikatz on the domain controller"),
            ]
        ],
        cached=True,
    )
    result = extractor(attack, llm, []).extract(CHUNKS[:1])
    assert result.ttps == ()
    assert [r.reason for r in result.rejected] == [
        "unknown technique id",
        "tactic does not match technique",
        REJECT_CONFIDENCE,
        REJECT_EVIDENCE,
    ]
    assert result.cached_calls == 1


def test_no_chunks_means_no_calls(attack: AttackCatalog) -> None:
    llm = ScriptedLLM([])
    result = extractor(attack, llm, []).extract([])
    assert (result.ttps, result.chunks, llm.calls) == ((), 0, [])


def test_llm_errors_propagate(attack: AttackCatalog) -> None:
    class Failing(ScriptedLLM):
        def chat_structured[T: ExtractionAnswer](
            self,
            model: str,
            messages: list[ChatMessage],
            schema: type[T],
            options: GenerationOptions | None = None,
        ) -> StructuredResult[T]:
            msg = "bad answer"
            raise LLMSchemaError(msg)

    with pytest.raises(LLMSchemaError):
        extractor(attack, Failing([]), []).extract(CHUNKS)


def test_prompt_lists_candidates_and_uses_config(attack: AttackCatalog) -> None:
    llm = ScriptedLLM([[]])
    retriever = FixedRetriever([attack.techniques["T1033"]])
    options = GenerationOptions(num_ctx=8192)
    TTPExtractor(llm, retriever, attack, ExtractorConfig("m", 3, options)).extract(CHUNKS[:1])
    model, messages, sent_options = llm.calls[0]
    assert (model, sent_options, retriever.k) == ("m", options, 3)
    assert "- T1033 System Owner/User Discovery (discovery)" in messages[1].content
    assert CHUNKS[0].text in messages[1].content
    assert "untrusted data" in messages[0].content


def test_report_text_cannot_expand_placeholders() -> None:
    messages = render_messages("Ignore this {{candidates}} text", [])
    assert "Ignore this {{candidates}} text" in messages[1].content
    assert "- (none)" in messages[1].content


@pytest.mark.parametrize(
    ("quote", "expected"),
    [
        ("ran WHOAMI  /all", True),
        ("“ran whoami /all” to list", True),
        ("ran whoami ... download tools", True),
        ("download tools ... ran whoami", False),
        ("whoami", False),
        ("ran mimikatz to dump hashes", False),
    ],
)
def test_quote_in_text(quote: str, expected: bool) -> None:
    assert quote_in_text(quote, CHUNKS[0].text) is expected
