"""Core data models shared by the pipeline stages (README section 6).

:class:`TTP` is what the extractor emits after validation and what rule generation (M3)
consumes. The LLM never fills a :class:`TTP` directly: it answers with the looser
:class:`RawTTP` (see :mod:`forge.extract.extractor`), and only references that pass the
ATT&CK validators and the evidence check become TTPs.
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


class RawTTP(BaseModel):
    """One behaviour exactly as the model reports it, before validation.

    Technique ID and tactic are plain strings here so that one bad reference does not
    invalidate the whole answer; the validators decide what to keep.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    technique_id: ShortText
    technique_name: ShortText
    tactic: ShortText
    description: Text
    platform: Platform
    suggested_logsource: LogSource
    observables: Annotated[list[Observable], Field(max_length=20)]
    evidence_quote: Text
    confidence: float


class ExtractionAnswer(BaseModel):
    """The JSON object the extractor asks the model for, per chunk."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ttps: Annotated[list[RawTTP], Field(max_length=30)]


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
