"""Load field dictionaries and answer "may a rule for this log source use this field?".

A field dictionary (``field_dictionaries/<name>.yaml``) lists the field names that exist
in one Sigma log source, taken from vendor documentation, SigmaHQ's own field list, the
fields SigmaHQ rules use and the fields seen in the loaded datasets (ADR 0014). It is
the anti-hallucination core of rule generation: the generator prompt lists the allowed
fields and the field validator rejects any other.

A dictionary entry ending in ``.*`` allows every nested key below it, for JSON objects
whose keys depend on the API call (``requestParameters.*`` in CloudTrail). Matching is
case-sensitive, as Sigma field names are; a field that differs only in case gets a
suggestion with the right spelling.

Example:
    >>> d = FieldDictionary(
    ...     name="aws_cloudtrail",
    ...     logsource=DictionaryLogSource(product="aws", service="cloudtrail"),
    ...     description="AWS CloudTrail",
    ...     fields=("eventName", "requestParameters.*"),
    ... )
    >>> d.allows("eventName"), d.allows("requestParameters.userName"), d.allows("Image")
    (True, True, False)
"""

import difflib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Final

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from forge.errors import ForgeError
from forge.fields.events import EventCatalog
from forge.fields.sources import DictionarySource

WILDCARD_SUFFIX: Final = ".*"
EVENTS_DIR: Final = "events"
MAX_DICTIONARY_BYTES: Final = 1024 * 1024
_SUGGESTIONS: Final = 3

FieldName = Annotated[str, Field(min_length=1, max_length=200, pattern=r"^[^\s|]+$")]


class FieldDictionaryError(ForgeError):
    """A dictionary file is missing, malformed or duplicates another's log source."""


class DictionaryLogSource(BaseModel):
    """A Sigma log source as a dictionary names it: product plus category or service.

    Example:
        >>> DictionaryLogSource(product="windows", category="process_creation").label
        'windows/process_creation'
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    product: Annotated[str, Field(min_length=1, max_length=50)]
    category: Annotated[str, Field(min_length=1, max_length=50)] | None = None
    service: Annotated[str, Field(min_length=1, max_length=50)] | None = None

    @property
    def label(self) -> str:
        """``product/category`` or ``product/service``, for messages."""
        return "/".join(p for p in (self.product, self.category, self.service) if p)

    def as_sigma(self) -> dict[str, str]:
        """The ``logsource`` mapping to put in a rule (absent keys left out)."""
        return {
            key: value
            for key, value in (
                ("product", self.product),
                ("category", self.category),
                ("service", self.service),
            )
            if value is not None
        }


class FieldDictionary(BaseModel):
    """The fields of one log source.

    Attributes:
        name: File stem, e.g. ``aws_cloudtrail``.
        logsource: The log source the fields belong to.
        description: One line on what the log source records.
        sources: Provenance of the field list.
        fields: Allowed field names; ``prefix.*`` allows any nested key.
        known_values: Optional lists of known values per field (warnings only).
        events: The log source's event catalogue, from ``events/<name>.yaml`` (ADR 0029).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    logsource: DictionaryLogSource
    description: Annotated[str, Field(max_length=500)]
    sources: tuple[DictionarySource, ...] = ()
    fields: Annotated[tuple[FieldName, ...], Field(min_length=1)]
    known_values: Mapping[str, tuple[str, ...]] = Field(default_factory=dict)
    events: EventCatalog | None = None

    @field_validator("fields")
    @classmethod
    def _unique(cls, fields: tuple[str, ...]) -> tuple[str, ...]:
        duplicates = sorted({f for f in fields if fields.count(f) > 1})
        if duplicates:
            msg = f"duplicate fields: {', '.join(duplicates)}"
            raise ValueError(msg)
        return fields

    def allows(self, field: str) -> bool:
        """Whether ``field`` is a listed field or below a listed ``prefix.*``."""
        if field in self.fields:
            return True
        return any(
            entry.endswith(WILDCARD_SUFFIX) and field.startswith(entry[:-1])
            for entry in self.fields
        )

    def suggest(self, field: str) -> list[str]:
        """Up to three listed fields that look like ``field`` (case-only matches first)."""
        same_case = [f for f in self.fields if f.lower() == field.lower()]
        close = difflib.get_close_matches(field, self.fields, n=_SUGGESTIONS, cutoff=0.75)
        return list(dict.fromkeys([*same_case, *close]))[:_SUGGESTIONS]


@dataclass(frozen=True)
class FieldDictionaries:
    """All loaded dictionaries, looked up by log source."""

    dictionaries: tuple[FieldDictionary, ...]

    def for_logsource(self, logsource: Mapping[str, str | None]) -> FieldDictionary | None:
        """The dictionary whose log source equals ``logsource`` (other keys ignored).

        Product, category and service must all match (an absent key matches only an
        absent key), compared case-insensitively as Sigma log source values are.
        """
        wanted = _key(logsource)
        return next((d for d in self.dictionaries if _key(d.logsource.as_sigma()) == wanted), None)

    def by_name(self, name: str) -> FieldDictionary | None:
        """The dictionary with this file stem, if any."""
        return next((d for d in self.dictionaries if d.name == name), None)

    @property
    def labels(self) -> list[str]:
        """Labels of all supported log sources, for messages."""
        return [d.logsource.label for d in self.dictionaries]


def _key(logsource: Mapping[str, str | None]) -> tuple[str | None, ...]:
    return tuple(
        (str(logsource[k]).lower() if logsource.get(k) is not None else None)
        for k in ("product", "category", "service")
    )


def _read_mapping(path: Path) -> dict[str, object]:
    try:
        if path.stat().st_size > MAX_DICTIONARY_BYTES:
            msg = f"Field dictionary {path} is larger than {MAX_DICTIONARY_BYTES} bytes"
            raise FieldDictionaryError(msg)
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        msg = f"Cannot read field dictionary {path}: {exc}"
        raise FieldDictionaryError(msg) from exc
    if not isinstance(data, dict):
        msg = f"Field dictionary {path} must be a YAML mapping"
        raise FieldDictionaryError(msg)
    return data


def load_dictionary(path: Path) -> FieldDictionary:
    """Read and validate one dictionary file and its event catalogue, if it has one.

    Raises:
        FieldDictionaryError: If a file is missing, too large, not YAML or invalid.
    """
    data = {**_read_mapping(path), "name": path.stem}
    catalog = path.parent / EVENTS_DIR / path.name
    if catalog.exists():
        data["events"] = _read_mapping(catalog)
    try:
        return FieldDictionary.model_validate(data)
    except ValidationError as exc:
        msg = f"Invalid field dictionary {path}: {exc}"
        raise FieldDictionaryError(msg) from exc


def load_dictionaries(directory: Path) -> FieldDictionaries:
    """Load every ``*.yaml`` dictionary in ``directory``, sorted by name.

    Raises:
        FieldDictionaryError: If the directory holds no dictionary, a file is invalid,
            two files describe the same log source, or an event catalogue has no
            dictionary of the same name.
    """
    paths = sorted(directory.glob("*.yaml"))
    if not paths:
        msg = f"No field dictionaries (*.yaml) in {directory}; set FORGE_FIELD_DICTIONARIES_DIR."
        raise FieldDictionaryError(msg)
    names = {p.name for p in paths}
    orphans = [p for p in sorted((directory / EVENTS_DIR).glob("*.yaml")) if p.name not in names]
    if orphans:
        msg = f"Event catalogue {orphans[0]} has no field dictionary of the same name"
        raise FieldDictionaryError(msg)
    loaded = [load_dictionary(p) for p in paths]
    _reject_duplicates(loaded)
    return FieldDictionaries(tuple(loaded))


def _reject_duplicates(dictionaries: Iterable[FieldDictionary]) -> None:
    seen: dict[tuple[str | None, ...], str] = {}
    for d in dictionaries:
        key = _key(d.logsource.as_sigma())
        if key in seen:
            msg = f"Field dictionaries {seen[key]} and {d.name} both describe {d.logsource.label}"
            raise FieldDictionaryError(msg)
        seen[key] = d.name
