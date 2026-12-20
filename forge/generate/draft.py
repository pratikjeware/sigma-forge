r"""The model's rule answer (:class:`RuleDraft`) and its conversion to Sigma YAML.

The model never writes YAML. It fills a JSON schema in which a detection is a list of
named selections, each an AND of field conditions, plus a condition string; field
modifiers come from a fixed list, so an invented modifier cannot even be expressed.
Code then builds the Sigma ``detection`` mapping, adds the log source the generator
chose and the metadata the model must not invent (``id``, ``date``, ``author``,
``status``), and serialises it with ``ruamel.yaml``. This removes indentation and
quoting errors and makes validation deterministic (README section 8, ADR 0016).

Example:
    >>> import datetime, uuid
    >>> draft = RuleDraft(
    ...     title="Whoami Privilege Discovery",
    ...     description="Detects whoami listing privileges.",
    ...     selections=[
    ...         Selection(
    ...             name="selection",
    ...             conditions=[
    ...                 FieldCondition(
    ...                     field="Image", modifiers=["endswith"], values=["\\whoami.exe"]
    ...                 ),
    ...                 FieldCondition(
    ...                     field="CommandLine", modifiers=["contains"], values=["/priv"]
    ...                 ),
    ...             ],
    ...         )
    ...     ],
    ...     condition="selection",
    ...     falsepositives=["Administrators"],
    ...     level="medium",
    ...     tags=["attack.discovery", "attack.t1033"],
    ... )
    >>> meta = RuleMetadata(
    ...     id=uuid.UUID(int=1, version=4), date=datetime.date(2026, 12, 20), author="Sigma Forge"
    ... )
    >>> print(render_rule(draft, {"product": "windows", "category": "process_creation"}, meta))
    title: Whoami Privilege Discovery
    id: 00000000-0000-4000-8000-000000000001
    status: experimental
    description: Detects whoami listing privileges.
    author: Sigma Forge
    date: 2026-12-20
    tags:
      - attack.discovery
      - attack.t1033
    logsource:
      product: windows
      category: process_creation
    detection:
      selection:
        Image|endswith: \whoami.exe
        CommandLine|contains: /priv
      condition: selection
    falsepositives:
      - Administrators
    level: medium
    <BLANKLINE>
"""

import datetime
import io
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Annotated, Final, Literal

from pydantic import BaseModel, ConfigDict, Field
from ruamel.yaml import YAML

from forge.errors import ForgeError

Modifier = Literal["contains", "startswith", "endswith", "all", "re", "cidr", "windash"]
"""Value modifiers the model may use (pySigma 2.4 names). Numeric comparisons are left
out until the event store compares numbers as numbers (backlog, M1)."""

Level = Literal["informational", "low", "medium", "high", "critical"]
STATUS: Final = "experimental"

ShortText = Annotated[str, Field(min_length=1, max_length=300)]


class DraftError(ForgeError):
    """A draft cannot be turned into a Sigma rule (duplicate names or keys)."""


class FieldCondition(BaseModel):
    """One ``field|modifiers: values`` entry; several values are alternatives (OR).

    Attributes:
        field: Field name from the allowed field list.
        modifiers: Value modifiers, in order (``all`` makes the values an AND).
        values: The values to match.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    field: Annotated[str, Field(min_length=1, max_length=200, pattern=r"^[^\s|]+$")]
    modifiers: Annotated[list[Modifier], Field(max_length=3)]
    values: Annotated[list[ShortText], Field(min_length=1, max_length=20)]


class Selection(BaseModel):
    """A named search: all of its field conditions must match (AND).

    Attributes:
        name: Identifier used in the condition, e.g. ``selection_img``.
        conditions: The field conditions.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,39}$")]
    conditions: Annotated[list[FieldCondition], Field(min_length=1, max_length=10)]


class RuleDraft(BaseModel):
    """What the model returns for one rule.

    Attributes:
        title: Short rule title.
        description: What the rule detects and why.
        selections: Named searches.
        condition: Sigma condition over the selection names, e.g. ``selection and not filter``.
        falsepositives: Known benign causes of matches.
        level: Severity.
        tags: ATT&CK tags, ``attack.<tactic>`` and ``attack.tNNNN[.NNN]``.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    title: Annotated[str, Field(min_length=1, max_length=120)]
    description: Annotated[str, Field(min_length=1, max_length=1000)]
    selections: Annotated[list[Selection], Field(min_length=1, max_length=8)]
    condition: Annotated[str, Field(min_length=1, max_length=300)]
    falsepositives: Annotated[list[ShortText], Field(max_length=5)]
    level: Level
    tags: Annotated[list[Annotated[str, Field(max_length=60)]], Field(max_length=8)]


@dataclass(frozen=True, slots=True)
class RuleMetadata:
    """Fields code fills in, never the model.

    Attributes:
        id: Rule UUID (version 4).
        date: Creation date.
        author: Rule author.
    """

    id: uuid.UUID
    date: datetime.date
    author: str


def detection_mapping(draft: RuleDraft) -> dict[str, object]:
    """Build the Sigma ``detection`` mapping from the draft's selections.

    Raises:
        DraftError: If two selections share a name, a selection is named
            ``condition``, or one selection repeats a ``field|modifiers`` key.
    """
    detection: dict[str, object] = {}
    for selection in draft.selections:
        if selection.name in detection or selection.name == "condition":
            msg = f"Selection name {selection.name!r} is used twice or reserved; rename it."
            raise DraftError(msg)
        items: dict[str, object] = {}
        for cond in selection.conditions:
            key = "|".join([cond.field, *cond.modifiers])
            if key in items:
                msg = (
                    f"Selection {selection.name!r} has `{key}` twice; merge the values into one "
                    "list or split the selection."
                )
                raise DraftError(msg)
            values = [_scalar(v, cond.modifiers) for v in cond.values]
            items[key] = values[0] if len(values) == 1 else values
        detection[selection.name] = items
    detection["condition"] = draft.condition
    return detection


def _scalar(value: str, modifiers: list[Modifier]) -> str | int:
    """Write plain integers (event IDs, logon types) as numbers, as Sigma expects."""
    if not modifiers and value.isdigit() and str(int(value)) == value:
        return int(value)
    return value


def rule_mapping(
    draft: RuleDraft, logsource: Mapping[str, str], meta: RuleMetadata
) -> dict[str, object]:
    """The whole rule as an ordered mapping, in SigmaHQ's key order."""
    return {
        "title": draft.title,
        "id": str(meta.id),
        "status": STATUS,
        "description": draft.description,
        "author": meta.author,
        "date": meta.date,
        "tags": list(draft.tags),
        "logsource": dict(logsource),
        "detection": detection_mapping(draft),
        "falsepositives": list(draft.falsepositives),
        "level": draft.level,
    }


def render_rule(draft: RuleDraft, logsource: Mapping[str, str], meta: RuleMetadata) -> str:
    """Serialise a draft as a Sigma rule.

    Raises:
        DraftError: If the detection cannot be built (see :func:`detection_mapping`).
    """
    # The round-trip dumper writes block style and keeps the mapping order given.
    yaml = YAML(typ="rt")
    yaml.indent(mapping=2, sequence=4, offset=2)
    yaml.width = 4096
    buffer = io.StringIO()
    yaml.dump(rule_mapping(draft, logsource, meta), buffer)
    return buffer.getvalue()
