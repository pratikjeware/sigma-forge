"""Map a TTP's suggested log source to a supported field dictionary (ADR 0027).

The extractor lets the model suggest a log source in free text, and local models
rarely give an exact Sigma log source: in the first live ``forge run`` (CISA AA23-136A,
llama3.1:8b) none of 61 TTPs named a product, and categories came as ``process``,
``registry`` or ``security``. Generation needs one of the field dictionaries, so
:func:`resolve_dictionary` maps a suggestion to one in fixed, documented steps, and
says which step applied:

1. **exact**: the suggestion equals a dictionary's log source (as before);
2. **platform**: a missing product is taken from the TTP's platform (``windows``,
   ``aws``...), then matched exactly;
3. **alias**: the category or service is looked up in :data:`ALIASES` for that
   product (``process`` → ``process_creation``, ``registry`` → ``registry_set``,
   ``security`` → the ``security`` service...); when an alias names a log source
   that has no dictionary, the search stops there;
4. **only**: the product has exactly one dictionary (``aws`` → CloudTrail, ``okta`` →
   Okta), whatever category the model gave.

Anything else (Windows network or file events, for which there is no dictionary)
stays unmapped and the TTP is reported as not emitted. The mapping never changes the
TTP or the extraction benchmark; it only chooses where its rule is written.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from forge.fields.dictionary import FieldDictionaries, FieldDictionary
from forge.models import TTP

ALIASES: Final[dict[str, dict[str, dict[str, str]]]] = {
    "windows": {
        "process_creation": {"category": "process_creation"},
        "process": {"category": "process_creation"},
        "process_execution": {"category": "process_creation"},
        "command_line": {"category": "process_creation"},
        "commandline": {"category": "process_creation"},
        "execution": {"category": "process_creation"},
        "registry": {"category": "registry_set"},
        "registry_set": {"category": "registry_set"},
        "registry_event": {"category": "registry_set"},
        "registry_add": {"category": "registry_set"},
        "registry_modification": {"category": "registry_set"},
        "security": {"service": "security"},
        "authentication": {"service": "security"},
        "logon": {"service": "security"},
        "account_management": {"service": "security"},
    },
}
"""Loose category or service names models use, per product, and the log source each
means. Keys are lower case with spaces and dashes as underscores."""


class MatchKind(StrEnum):
    """Which step of :func:`resolve_dictionary` found the dictionary."""

    EXACT = "exact"
    PLATFORM = "platform"
    ALIAS = "alias"
    ONLY = "only"


@dataclass(frozen=True, slots=True)
class Resolved:
    """A dictionary chosen for a TTP.

    Attributes:
        dictionary: The field dictionary (and so the rule's log source).
        mapping: How it was found.
        suggested: The model's suggestion, for the report.
    """

    dictionary: FieldDictionary
    mapping: MatchKind
    suggested: dict[str, str]

    @property
    def note(self) -> str | None:
        """A sentence for the report when the log source was not an exact match."""
        if self.mapping is MatchKind.EXACT:
            return None
        return (
            f"The model suggested log source {self.suggested or '{}'}; mapped to "
            f"{self.dictionary.logsource.label} ({self.mapping} match, ADR 0027)."
        )


def _norm(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip().lower().replace("-", "_").replace(" ", "_")
    return cleaned or None


def resolve_dictionary(ttp: TTP, dictionaries: FieldDictionaries) -> Resolved | None:
    """The field dictionary for a TTP's suggested log source, or ``None``.

    Example:
        >>> from forge.fields.dictionary import DictionaryLogSource
        >>> from forge.models import LogSource
        >>> proc = FieldDictionary(
        ...     name="p",
        ...     logsource=DictionaryLogSource(product="windows", category="process_creation"),
        ...     description="d",
        ...     fields=("Image",),
        ... )
        >>> ttp = TTP(
        ...     technique_id="T1033",
        ...     technique_name="n",
        ...     tactic="discovery",
        ...     description="d",
        ...     platform="windows",
        ...     suggested_logsource=LogSource(category="process"),
        ...     observables=[],
        ...     evidence_quote="q",
        ...     confidence=1.0,
        ... )
        >>> found = resolve_dictionary(ttp, FieldDictionaries((proc,)))
        >>> found.dictionary.name, str(found.mapping)
        ('p', 'alias')
    """
    raw = ttp.suggested_logsource.model_dump()
    suggested = {k: str(v) for k, v in raw.items() if v is not None}
    exact = dictionaries.for_logsource(raw)
    if exact is not None:
        return Resolved(exact, MatchKind.EXACT, suggested)
    product = _norm(raw.get("product")) or ttp.platform
    category, service = _norm(raw.get("category")), _norm(raw.get("service"))
    with_product = {"product": product, "category": category, "service": service}
    found = dictionaries.for_logsource(with_product)
    if found is not None:
        return Resolved(found, MatchKind.PLATFORM, suggested)
    aliases = [a for n in (category, service) if (a := ALIASES.get(product, {}).get(n or ""))]
    for alias in aliases:
        found = dictionaries.for_logsource({"product": product, **alias})
        if found is not None:
            return Resolved(found, MatchKind.ALIAS, suggested)
    if aliases:
        # The suggestion names a known log source this project has no dictionary for;
        # falling back to another one would write a rule for the wrong telemetry.
        return None
    same_product = [d for d in dictionaries.dictionaries if d.logsource.product == product]
    if len(same_product) == 1:
        return Resolved(same_product[0], MatchKind.ONLY, suggested)
    return None
