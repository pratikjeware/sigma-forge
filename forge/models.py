"""Core data models shared by the pipeline stages (README section 6).

:class:`TTP` is what the extractor emits after validation and what rule generation (M3)
consumes. The LLM never fills a :class:`TTP` directly. Extraction runs in two steps (see
:mod:`forge.extract.extractor`): the model first lists :class:`RawBehaviour` items, then
maps each behaviour to ATT&CK candidates with :class:`RawMapping` items. Only mappings
that pass the ATT&CK validators, on behaviours whose evidence quote is in the report,
become TTPs.
"""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

ObservableType = Literal[
    "process", "command_line", "file_path", "registry", "network", "api_call", "cloud_event", "auth"
]
Platform = Literal["windows", "linux", "macos", "aws", "azure", "gcp", "okta", "m365"]

Text = Annotated[str, Field(max_length=2000)]
ShortText = Annotated[str, Field(max_length=300)]


class Observable(BaseModel):
    """A concrete artefact of a behaviour that could appear in logs.

    Attributes:
        type: What kind of artefact it is.
        value: The artefact as the report gives it (a command line, a path, an API call).
        context: Optional note on how it was used.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    type: ObservableType
    value: Text
    context: ShortText | None = None


class LogSource(BaseModel):
    """A Sigma ``logsource`` suggestion; any field may be absent.

    Example:
        >>> LogSource(product="windows", category="process_creation").product
        'windows'
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    product: ShortText | None = None
    service: ShortText | None = None
    category: ShortText | None = None


class RawBehaviour(BaseModel):
    """One attacker behaviour as the model reports it in the first extraction step.

    Attributes:
        behaviour: One sentence saying what the attacker did.
        evidence_quote: The supporting span, copied from the report.
        platform: Where it happened.
        suggested_logsource: Where it could be detected.
        observables: Concrete artefacts named in the report.
        technique_hint: The model's own guess at an ATT&CK ID, or an empty string.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    behaviour: ShortText
    evidence_quote: Text
    platform: Platform
    suggested_logsource: LogSource
    observables: Annotated[list[Observable], Field(max_length=10)]
    technique_hint: Annotated[str, Field(max_length=20)]


class BehaviourAnswer(BaseModel):
    """What the model returns for one chunk in the first step."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    behaviours: Annotated[list[RawBehaviour], Field(max_length=25)]


class RawMapping(BaseModel):
    """One technique the model chose for a behaviour in the second step.

    Attributes:
        technique_id: One of the behaviour's candidate IDs.
        tactic: The tactic this use of the technique serves.
        confidence: The model's confidence, expected in [0, 1].
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    technique_id: Annotated[str, Field(max_length=20)]
    tactic: Annotated[str, Field(max_length=40)]
    confidence: float


class MappingAnswer(BaseModel):
    """What the model returns for one behaviour in the second step (empty: no match)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    techniques: Annotated[list[RawMapping], Field(max_length=3)]


class TTP(BaseModel):
    """A validated, evidence-grounded technique observation.

    Attributes:
        technique_id: Current ATT&CK ID, e.g. ``T1059.001``.
        technique_name: Its name in the ATT&CK release used.
        tactic: Tactic short name, one of the technique's tactics.
        description: The behaviour in the report's words.
        platform: Where it happens.
        suggested_logsource: Where it could be detected.
        observables: Concrete artefacts.
        evidence_quote: A span copied from the report that grounds the extraction.
        confidence: The model's confidence, 0 to 1.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    technique_id: Annotated[str, Field(pattern=r"^T\d{4}(\.\d{3})?$")]
    technique_name: ShortText
    tactic: ShortText
    description: Text
    platform: Platform
    suggested_logsource: LogSource
    observables: list[Observable]
    evidence_quote: Text
    confidence: Annotated[float, Field(ge=0.0, le=1.0)]
