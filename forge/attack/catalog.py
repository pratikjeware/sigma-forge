"""The ATT&CK Enterprise technique catalogue, read straight from the official STIX 2.1 bundle.

The bundle (``enterprise-attack-<version>.json`` from ``mitre-attack/attack-stix-data``)
is parsed with the standard library and pydantic instead of ``mitreattack-python``,
which would pull in pandas and dozens of other packages for the handful of fields used
here (ADR 0010).

Data model as of ATT&CK v19 (verified against ``enterprise-attack-19.2.json``):

* ``attack-pattern`` objects are techniques; the ``mitre-attack`` external reference
  carries the ID (``T1059.001``), ``kill_chain_phases`` the tactic short names,
  ``revoked`` / ``x_mitre_deprecated`` the lifecycle flags.
* Since v18, techniques no longer carry ``x_mitre_detection`` or
  ``x_mitre_data_sources``. Detection guidance lives in ``x-mitre-detection-strategy``
  objects (linked by ``detects`` relationships) whose ``x_mitre_analytic_refs`` point at
  ``x-mitre-analytic`` objects with a description and ``x_mitre_log_source_references``.
* ``revoked-by`` relationships point from a revoked technique to its replacement; chains
  exist (``T1073`` -> ``T1574.002`` -> ``T1574.001``).
* v19 renamed *Defense Evasion* (TA0005) to *Stealth* and moved part of it to the new
  *Defense Impairment* tactic (TA0112), so the legacy name ``defense-evasion`` is
  accepted as an alias of both.
"""

import re
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from pydantic import BaseModel, ConfigDict, ValidationError

from forge.errors import ForgeError

TECHNIQUE_ID: Final = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_CITATION: Final = re.compile(r"\(Citation:[^)]*\)")
_MAX_RESOLVE_HOPS: Final = 10
LEGACY_TACTIC_ALIASES: Final[Mapping[str, frozenset[str]]] = {
    "defense-evasion": frozenset({"stealth", "defense-impairment"}),
}


class AttackDataError(ForgeError):
    """The ATT&CK bundle is missing, oversized or not in the expected format."""


@dataclass(frozen=True, slots=True)
class Tactic:
    """One ATT&CK tactic.

    Attributes:
        id: ``TA`` identifier, e.g. ``TA0002``.
        shortname: The kill-chain phase name, e.g. ``execution``.
        name: Display name, e.g. ``Execution``.
    """

    id: str
    shortname: str
    name: str


@dataclass(frozen=True, slots=True)
class Technique:
    """One technique or sub-technique.

    Attributes:
        id: ATT&CK ID, e.g. ``T1059.001``.
        name: Display name.
        description: Description with ``(Citation: ...)`` markers removed.
        tactics: Tactic short names, in bundle order.
        platforms: Platforms the technique applies to.
        deprecated: Whether MITRE deprecated it (no replacement).
        revoked: Whether MITRE revoked it in favour of another technique.
        revoked_by: ID of the replacement when revoked.
        detection: Analytic descriptions from its detection strategies.
        log_sources: Log sources named by those analytics, e.g.
            ``WinEventLog:Security EventCode=4688``.
    """

    id: str
    name: str
    description: str
    tactics: tuple[str, ...]
    platforms: tuple[str, ...]
    deprecated: bool = False
    revoked: bool = False
    revoked_by: str | None = None
    detection: tuple[str, ...] = field(default_factory=tuple)
    log_sources: tuple[str, ...] = field(default_factory=tuple)

    @property
    def active(self) -> bool:
        """Neither deprecated nor revoked."""
        return not (self.deprecated or self.revoked)

    @property
    def parent_id(self) -> str:
        """The parent technique ID (the ID itself for a top-level technique)."""
        return parent_of(self.id)


def parent_of(technique_id: str) -> str:
    """Return the parent technique of an ID.

    Example:
        >>> parent_of("T1059.001"), parent_of("T1059")
        ('T1059', 'T1059')
    """
    return technique_id.split(".", 1)[0]


class _ExternalRef(BaseModel):
    model_config = ConfigDict(extra="ignore")
    source_name: str
    external_id: str | None = None


class _KillChainPhase(BaseModel):
    model_config = ConfigDict(extra="ignore")
    kill_chain_name: str
    phase_name: str


class _LogSourceRef(BaseModel):
    model_config = ConfigDict(extra="ignore")
    name: str
    channel: str = ""


class _StixObject(BaseModel):
    """The union of the fields read from any STIX object; everything else is ignored."""

    model_config = ConfigDict(extra="ignore")
    type: str
    id: str
    name: str = ""
    description: str = ""
    revoked: bool = False
    x_mitre_deprecated: bool = False
    external_references: list[_ExternalRef] = []
    kill_chain_phases: list[_KillChainPhase] = []
    x_mitre_platforms: list[str] = []
    x_mitre_shortname: str = ""
    x_mitre_version: str = ""
    x_mitre_analytic_refs: list[str] = []
    x_mitre_log_source_references: list[_LogSourceRef] = []
    relationship_type: str = ""
    source_ref: str = ""
    target_ref: str = ""

    def attack_id(self) -> str | None:
        for ref in self.external_references:
            if ref.source_name == "mitre-attack" and ref.external_id:
                return ref.external_id
        return None


class _Bundle(BaseModel):
    model_config = ConfigDict(extra="ignore")
    objects: list[_StixObject]


class AttackCatalog:
    """Lookup of techniques and tactics from one ATT&CK release.

    Example:
        >>> catalog = AttackCatalog(
        ...     version="test",
        ...     tactics=[Tactic("TA0002", "execution", "Execution")],
        ...     techniques=[Technique("T1059", "Command", "", ("execution",), ("Windows",))],
        ... )
        >>> catalog.resolve("T1059").name
        'Command'
    """

    def __init__(
        self, *, version: str, tactics: Iterable[Tactic], techniques: Iterable[Technique]
    ) -> None:
        """Create a catalogue from already-parsed objects.

        Args:
            version: The ATT&CK release, e.g. ``19.2``.
            tactics: All tactics.
            techniques: All techniques, including revoked and deprecated ones.
        """
        self.version = version
        self.tactics: dict[str, Tactic] = {t.shortname: t for t in tactics}
        self.techniques: dict[str, Technique] = {t.id: t for t in techniques}

    @classmethod
    def from_bundle(cls, path: Path, *, max_bytes: int) -> "AttackCatalog":
        """Parse an ``enterprise-attack-*.json`` STIX bundle.

        Args:
            path: The bundle file.
            max_bytes: Refuse files larger than this.

        Raises:
            AttackDataError: If the file is missing, too large or malformed.
        """
        try:
            size = path.stat().st_size
            if size > max_bytes:
                msg = f"ATT&CK bundle {path} is {size} bytes; the limit is {max_bytes}"
                raise AttackDataError(msg)
            bundle = _Bundle.model_validate_json(path.read_bytes())
        except OSError as exc:
            msg = f"Cannot read the ATT&CK bundle {path}: {exc}. Run `forge attack download`."
            raise AttackDataError(msg) from exc
        except ValidationError as exc:
            msg = f"{path} is not a STIX bundle ({exc.error_count()} validation errors)"
            raise AttackDataError(msg) from exc
        return _build(bundle.objects)

    def get(self, technique_id: str) -> Technique | None:
        """Return the technique with this exact ID, active or not."""
        return self.techniques.get(technique_id)

    def resolve(self, technique_id: str) -> Technique | None:
        """Return the technique, following ``revoked-by`` links to the current one.

        Returns ``None`` for unknown IDs. A deprecated technique is returned as it is
        (it has no replacement); check :attr:`Technique.active`.
        """
        current = self.techniques.get(technique_id)
        hops = 0
        while current is not None and current.revoked and current.revoked_by:
            hops += 1
            if hops > _MAX_RESOLVE_HOPS:
                msg = f"revoked-by chain from {technique_id} is longer than {_MAX_RESOLVE_HOPS}"
                raise AttackDataError(msg)
            current = self.techniques.get(current.revoked_by)
        return current

    def active(self) -> list[Technique]:
        """All active techniques, sorted by ID."""
        return sorted((t for t in self.techniques.values() if t.active), key=lambda t: t.id)

    def tactic_shortnames(self, name: str) -> frozenset[str]:
        """Map a tactic given as ID, short name or display name to short names.

        Legacy names map to every tactic that replaced them (``defense-evasion`` ->
        ``stealth`` and ``defense-impairment``). Unknown names map to the empty set.

        Example:
            >>> c = AttackCatalog(
            ...     version="t", tactics=[Tactic("TA0005", "stealth", "Stealth")], techniques=[]
            ... )
            >>> sorted(c.tactic_shortnames("Stealth")), sorted(c.tactic_shortnames("TA0005"))
            (['stealth'], ['stealth'])
        """
        key = re.sub(r"[\s_]+", "-", name.strip().lower())
        if key in LEGACY_TACTIC_ALIASES:
            return LEGACY_TACTIC_ALIASES[key]
        for tactic in self.tactics.values():
            if key in {tactic.shortname, tactic.id.lower(), _slug(tactic.name)}:
                return frozenset({tactic.shortname})
        return frozenset()


def _slug(name: str) -> str:
    return re.sub(r"[\s_]+", "-", name.strip().lower())


def _build(objects: list[_StixObject]) -> AttackCatalog:
    by_stix_id = {o.id: o for o in objects}
    revoked_by: dict[str, str] = {}
    strategies_for: dict[str, list[_StixObject]] = defaultdict(list)
    for rel in (o for o in objects if o.type == "relationship"):
        source, target = by_stix_id.get(rel.source_ref), by_stix_id.get(rel.target_ref)
        if source is None or target is None:
            continue
        if rel.relationship_type == "revoked-by" and source.type == "attack-pattern":
            target_id = target.attack_id()
            if target_id:
                revoked_by[source.id] = target_id
        elif rel.relationship_type == "detects" and source.type == "x-mitre-detection-strategy":
            strategies_for[target.id].append(source)
    version = next((o.x_mitre_version for o in objects if o.type == "x-mitre-collection"), "")
    if not version:
        msg = "The bundle has no x-mitre-collection object, so its ATT&CK version is unknown"
        raise AttackDataError(msg)
    tactics = [
        Tactic(id=tid, shortname=o.x_mitre_shortname, name=o.name)
        for o in objects
        if o.type == "x-mitre-tactic" and not o.x_mitre_deprecated and (tid := o.attack_id())
    ]
    techniques = [
        _technique(o, tid, revoked_by.get(o.id), strategies_for[o.id], by_stix_id)
        for o in objects
        if o.type == "attack-pattern" and (tid := o.attack_id()) and TECHNIQUE_ID.match(tid)
    ]
    return AttackCatalog(version=version, tactics=tactics, techniques=techniques)


def _technique(
    obj: _StixObject,
    technique_id: str,
    replacement: str | None,
    strategies: list[_StixObject],
    by_stix_id: Mapping[str, _StixObject],
) -> Technique:
    analytics = [
        by_stix_id[ref]
        for strategy in strategies
        for ref in strategy.x_mitre_analytic_refs
        if ref in by_stix_id
    ]
    log_sources = dict.fromkeys(
        f"{ls.name} {ls.channel}".strip()
        for analytic in analytics
        for ls in analytic.x_mitre_log_source_references
    )
    return Technique(
        id=technique_id,
        name=obj.name,
        description=_CITATION.sub("", obj.description).strip(),
        tactics=tuple(
            p.phase_name for p in obj.kill_chain_phases if p.kill_chain_name == "mitre-attack"
        ),
        platforms=tuple(obj.x_mitre_platforms),
        deprecated=obj.x_mitre_deprecated,
        revoked=obj.revoked,
        revoked_by=replacement,
        detection=tuple(dict.fromkeys(a.description for a in analytics if a.description)),
        log_sources=tuple(log_sources),
    )
