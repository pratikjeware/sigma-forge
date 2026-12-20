"""Rule drafts, TTPs and a scripted chat client for generator tests (authored here)."""

from collections.abc import Sequence
from dataclasses import dataclass, field

from pydantic import BaseModel

from forge.llm.client import (
    ChatMessage,
    GenerationOptions,
    LLMError,
    StructuredResult,
)
from forge.models import TTP, LogSource, Observable


def ttp(
    technique_id: str = "T1033",
    tactic: str = "discovery",
    logsource: LogSource | None = None,
) -> TTP:
    """A whoami TTP."""
    return TTP(
        technique_id=technique_id,
        technique_name="System Owner/User Discovery",
        tactic=tactic,
        description="The actor ran whoami /priv to list privileges.",
        platform="windows",
        suggested_logsource=logsource or LogSource(product="windows", category="process_creation"),
        observables=[Observable(type="command_line", value="whoami /priv")],
        evidence_quote="ran whoami /priv",
        confidence=1.0,
    )


def draft(
    field_name: str = "CommandLine",
    tags: Sequence[str] = ("attack.discovery", "attack.t1033"),
    selections: list[dict[str, object]] | None = None,
) -> dict[str, object]:
    """A draft answer as the model would return it (JSON-compatible)."""
    return {
        "title": "Whoami Privilege Listing",
        "description": "Detects whoami /priv.",
        "selections": selections
        or [
            {
                "name": "selection",
                "conditions": [
                    {"field": "Image", "modifiers": ["endswith"], "values": ["\\whoami.exe"]},
                    {"field": field_name, "modifiers": ["contains"], "values": ["/priv"]},
                ],
            }
        ],
        "condition": "selection",
        "falsepositives": ["Administrators"],
        "level": "medium",
        "tags": list(tags),
    }


@dataclass
class ScriptedChat:
    """Answers chat calls from a list.

    A dict is validated against the requested schema; an exception instance is raised.
    """

    answers: list[dict[str, object] | LLMError]
    calls: list[list[ChatMessage]] = field(default_factory=list)

    def chat_structured[T: BaseModel](
        self,
        model: str,
        messages: list[ChatMessage],
        schema: type[T],
        options: GenerationOptions | None = None,
    ) -> StructuredResult[T]:
        """Record the conversation and return (or raise) the next scripted answer."""
        self.calls.append(messages)
        answer = self.answers.pop(0)
        if isinstance(answer, LLMError):
            raise answer
        return StructuredResult(
            value=schema.model_validate(answer),
            model=model,
            eval_count=7,
            eval_duration_ns=1,
            cached=False,
        )
