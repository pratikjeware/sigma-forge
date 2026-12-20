"""ATT&CK tag validator for generated rules.

pySigma's ``attacktag`` check (part of ``sigma check``) only asks whether a tag names
something in ATT&CK. This validator adds what a generated rule needs to be correct
(README goal 3, "ATT&CK tag correctness"), against the pinned catalogue:

* only ``attack.*`` tags are allowed, and each must be a technique or a tactic;
* a technique tag must be current: a revoked ID names its replacement, a deprecated
  one is rejected;
* a tactic tag must use the ATT&CK short name (``attack.privilege-escalation``, the
  form SigmaHQ uses since ATT&CK v18); old spellings get the right one;
* every tactic tag must be a tactic of at least one tagged technique;
* when the rule was generated for a TTP, its technique and tactic must be tagged.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from forge.attack.catalog import LEGACY_TACTIC_ALIASES, AttackCatalog, Technique
from forge.validate.findings import Finding, error, warning

_TECHNIQUE_TAG: Final = re.compile(r"^t\d{4}(\.\d{3})?$")


@dataclass(frozen=True, slots=True)
class ExpectedAttack:
    """The technique and tactic a generated rule must carry.

    Attributes:
        technique_id: E.g. ``T1059.001``.
        tactic: Tactic short name, e.g. ``execution``.
    """

    technique_id: str
    tactic: str

    @property
    def tags(self) -> tuple[str, str]:
        """The two required tags, e.g. ``("attack.execution", "attack.t1059.001")``."""
        return f"attack.{self.tactic}", f"attack.{self.technique_id.lower()}"


def check_tags(
    tags: Iterable[str], catalog: AttackCatalog, expected: ExpectedAttack | None = None
) -> list[Finding]:
    """Validate a rule's tags.

    Args:
        tags: The rule's tags as written (``attack.t1059.001``).
        catalog: The ATT&CK release to check against.
        expected: The TTP the rule was generated for, if any.

    Returns:
        Error findings (``tags.*``); a ``tags.no-technique`` warning when a rule not
        generated for a TTP carries no technique tag.
    """
    tag_list = [t.strip() for t in tags]
    findings: list[Finding] = []
    techniques: list[Technique] = []
    tactics: list[str] = []
    for tag in tag_list:
        namespace, _, name = tag.partition(".")
        if namespace != "attack":
            msg = (
                f"Tag {tag!r} is not allowed: use only ATT&CK tags (attack.<tactic>, attack.tNNNN)."
            )
            findings.append(error("tags.namespace", msg))
        elif _TECHNIQUE_TAG.match(name):
            found = _technique(catalog, tag, name)
            if isinstance(found, Finding):
                findings.append(found)
            else:
                techniques.append(found)
        elif name in catalog.tactics:
            tactics.append(name)
        else:
            findings.append(_bad_tactic(catalog, tag, name))
    findings.extend(_mismatched_tactics(tactics, techniques))
    findings.extend(_missing(tag_list, techniques, expected))
    return findings


def _technique(catalog: AttackCatalog, tag: str, name: str) -> Technique | Finding:
    original = catalog.get(name.upper())
    if original is None:
        return error("tags.unknown-technique", f"Tag {tag!r} names no ATT&CK technique.")
    current = catalog.resolve(original.id)
    if original.revoked and current is not None and current.active:
        msg = f"Tag {tag!r} names a revoked technique; use attack.{current.id.lower()} instead."
        return error("tags.revoked", msg)
    if current is None or not current.active:
        return error("tags.deprecated", f"Tag {tag!r} names a deprecated technique; remove it.")
    return current


def _bad_tactic(catalog: AttackCatalog, tag: str, name: str) -> Finding:
    key = re.sub(r"[\s_]+", "-", name.lower())
    if key in LEGACY_TACTIC_ALIASES:
        options = " or ".join(f"attack.{t}" for t in sorted(LEGACY_TACTIC_ALIASES[key]))
        msg = f"Tag {tag!r} names a tactic retired in ATT&CK {catalog.version}; use {options}."
        return error("tags.tactic-format", msg)
    shortnames = catalog.tactic_shortnames(name)
    if shortnames:
        msg = f"Tag {tag!r} misspells a tactic; use attack.{min(shortnames)}."
        return error("tags.tactic-format", msg)
    msg = f"Tag {tag!r} is neither an ATT&CK technique (attack.tNNNN) nor a tactic."
    return error("tags.unknown", msg)


def _mismatched_tactics(tactics: list[str], techniques: list[Technique]) -> list[Finding]:
    if not techniques:
        return []
    allowed = {t for technique in techniques for t in technique.tactics}
    return [
        error(
            "tags.tactic-mismatch",
            f"Tag attack.{tactic} is not a tactic of the tagged techniques "
            f"({', '.join(t.id for t in techniques)}); their tactics are "
            f"{', '.join(sorted(allowed))}.",
        )
        for tactic in tactics
        if tactic not in allowed
    ]


def _missing(
    tags: list[str], techniques: list[Technique], expected: ExpectedAttack | None
) -> list[Finding]:
    if expected is None:
        if techniques:
            return []
        return [warning("tags.no-technique", "The rule has no ATT&CK technique tag.")]
    tactic_tag, technique_tag = expected.tags
    findings = []
    if technique_tag not in tags:
        findings.append(error("tags.missing-technique", f"Add the technique tag {technique_tag}."))
    if tactic_tag not in tags:
        findings.append(error("tags.missing-tactic", f"Add the tactic tag {tactic_tag}."))
    return findings
