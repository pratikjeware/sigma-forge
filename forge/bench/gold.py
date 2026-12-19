"""The TTP extraction gold set: loading, snapshot fetching and evaluation-text preparation.

``bench/gold/ttps.yaml`` lists public reports whose authors published ATT&CK mappings.
Each report is fetched from a pinned, immutable Internet Archive snapshot and checked
against its SHA-256 before use, and the published technique IDs are the gold labels.

Because the reports contain their own answer key, :func:`prepare_eval_text` removes it
before extraction: the ATT&CK tables section is cut out and every technique or tactic
ID left in the text (``[T1059.001]`` citations, Sigma tags such as ``attack.t1059``)
is redacted. Boilerplate sections (resources, disclaimers, revision history) and IOC
listings are removed as well; they contain no behaviours and only cost model time.
"""

import hashlib
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Final, Literal

import httpx
import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from forge.attack.catalog import AttackCatalog, Technique
from forge.errors import ForgeError
from forge.ingest.fetch import fetch_report
from forge.ingest.load import read_bounded_file

MAX_GOLD_BYTES: Final = 1024 * 1024
PRE_COMPROMISE_TACTICS: Final = frozenset({"reconnaissance", "resource-development"})

_HEADING_PREFIX: Final = r"(?im)^(?=[^\n]{1,120}$)[#*_\s]*(?:appendix\s*[a-z]?\s*[:\-\u2013]\s*)?"
_HEADING_SUFFIX: Final = r"[*_\s:]*$"
_REMOVED_SECTIONS: Final = (
    r"mitre att&ck[^\n]*",
    r"indicators of compromise[^\n]*",
    r"iocs?",
    r"resources",
    r"reporting",
    r"disclaimer",
    r"acknowledg(?:e)?ments",
    r"version history",
    r"revisions",
    r"references",
    r"notes",
)
_KEPT_SECTIONS: Final = (
    r"summary",
    r"overview",
    r"technical details",
    r"threat overview",
    r"detection(?: methods)?",
    r"containment and remediation",
    r"incident response",
    r"mitigations",
    r"validate security controls",
    r"victim types",
    r"appendix[^\n]*",
)
_REMOVED: Final = re.compile(
    _HEADING_PREFIX + rf"(?:{'|'.join(_REMOVED_SECTIONS)})" + _HEADING_SUFFIX
)
_BOUNDARY: Final = re.compile(
    _HEADING_PREFIX + rf"(?:{'|'.join(_REMOVED_SECTIONS + _KEPT_SECTIONS)})" + _HEADING_SUFFIX
)
_ATTACK_ID: Final = re.compile(r"[\[(]?\b(?:T1\d{3}(?:\.\d{3})?|TA\d{4})\b[\])]?", re.IGNORECASE)


TechniqueId = Annotated[str, Field(pattern=r"^T\d{4}(\.\d{3})?$")]


class GoldError(ForgeError):
    """The gold set is malformed, or a report snapshot does not match its checksum."""


class GoldReport(BaseModel):
    """One report and its published technique IDs.

    Attributes:
        id: Short identifier (the advisory number).
        title: Report title.
        publisher: Who published it.
        url: The original URL.
        snapshot: A pinned, immutable copy (Internet Archive ``id_`` URL).
        sha256: Expected SHA-256 of the snapshot bytes.
        split: ``dev`` reports may be used for tuning; ``test`` reports may not.
        techniques: Technique IDs as the authors published them.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: Annotated[str, Field(pattern=r"^[a-z0-9-]{3,40}$")]
    title: Annotated[str, Field(min_length=1, max_length=300)]
    publisher: Annotated[str, Field(min_length=1, max_length=100)]
    url: Annotated[str, Field(pattern=r"^https://")]
    snapshot: Annotated[str, Field(pattern=r"^https://web\.archive\.org/web/\d{14}id_/https://")]
    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    split: Literal["dev", "test"]
    techniques: Annotated[
        list[Annotated[str, Field(pattern=r"^T\d{4}(\.\d{3})?$")]], Field(min_length=1)
    ]


class GoldSet(BaseModel):
    """The whole gold file."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    attack_version: str
    reports: Annotated[list[GoldReport], Field(min_length=1)]

    def select(self, only: Iterable[str] = (), split: str | None = None) -> list[GoldReport]:
        """Reports filtered by ID and/or split, in file order.

        Raises:
            GoldError: If an ID in ``only`` is not in the gold set.
        """
        wanted = set(only)
        unknown = wanted - {r.id for r in self.reports}
        if unknown:
            msg = f"Unknown gold report id(s): {', '.join(sorted(unknown))}"
            raise GoldError(msg)
        return [
            r
            for r in self.reports
            if (not wanted or r.id in wanted) and (split is None or r.split == split)
        ]


def load_gold(path: Path) -> GoldSet:
    """Read and validate a gold file.

    Raises:
        GoldError: If the file is unreadable, not YAML, or fails validation (including
            duplicate report IDs).
    """
    try:
        raw = yaml.safe_load(read_bounded_file(path, MAX_GOLD_BYTES))
        gold = GoldSet.model_validate(raw)
    except (ForgeError, yaml.YAMLError, ValidationError) as exc:
        msg = f"Invalid gold file {path}: {exc}"
        raise GoldError(msg) from exc
    ids = [r.id for r in gold.reports]
    if len(ids) != len(set(ids)):
        msg = f"Duplicate report ids in {path}"
        raise GoldError(msg)
    return gold


@dataclass(frozen=True, slots=True)
class GoldLabels:
    """A report's gold labels mapped onto the ATT&CK release in use.

    Attributes:
        techniques: Current IDs (revoked IDs replaced) of Enterprise techniques that
            are observable after compromise.
        excluded: Published IDs left out, with the reason.
    """

    techniques: frozenset[str]
    excluded: tuple[tuple[str, str], ...]


def gold_labels(report: GoldReport, catalog: AttackCatalog) -> GoldLabels:
    """Normalise a report's published IDs against ``catalog``.

    Revoked IDs become their replacements; IDs unknown to Enterprise ATT&CK (for example
    Mobile IDs such as ``T1451``), deprecated techniques, and techniques that only belong
    to the pre-compromise tactics (Reconnaissance, Resource Development: not visible in
    the victim's logs, and the extractor is told to skip them) are excluded.
    """
    kept: set[str] = set()
    excluded: list[tuple[str, str]] = []
    for published in sorted(set(report.techniques)):
        technique = catalog.resolve(published)
        reason = _exclusion_reason(technique)
        if technique is None or reason:
            excluded.append((published, reason or "unknown"))
        else:
            kept.add(technique.id)
    return GoldLabels(techniques=frozenset(kept), excluded=tuple(excluded))


def _exclusion_reason(technique: Technique | None) -> str:
    if technique is None:
        return "not an Enterprise ATT&CK technique"
    if not technique.active:
        return "deprecated"
    if set(technique.tactics) <= PRE_COMPROMISE_TACTICS:
        return "pre-compromise tactic only"
    return ""


def prepare_eval_text(text: str) -> str:
    r"""Remove the answer key, boilerplate and IOC listings, then redact ATT&CK IDs.

    Example:
        >>> doc = "# R\n\nActors ran whoami [T1033].\n\n## MITRE ATT&CK Techniques\n\n| T1033 |"
        >>> prepare_eval_text(doc)
        '# R\n\nActors ran whoami .'
    """
    kept: list[str] = []
    position = 0
    removing = False
    for heading in _BOUNDARY.finditer(text):
        if not removing:
            kept.append(text[position : heading.start()])
        position = heading.start()
        removing = bool(_REMOVED.fullmatch(heading.group()))
    if not removing:
        kept.append(text[position:])
    return _ATTACK_ID.sub("", "".join(kept)).strip()


def fetch_snapshot(
    report: GoldReport, cache_dir: Path, http: httpx.Client, *, max_bytes: int
) -> bytes:
    """Return a report's snapshot bytes, from ``cache_dir`` or the Internet Archive.

    Downloaded bytes are verified against ``report.sha256`` before they are cached
    (as ``<sha256>.bin``), and cached bytes are verified again when read.

    Raises:
        GoldError: If the bytes do not match the pinned checksum.
        IngestError: If the download fails.
    """
    cached = cache_dir / f"{report.sha256}.bin"
    if cached.is_file():
        data = read_bounded_file(cached, max_bytes)
    else:
        data = fetch_report(report.snapshot, http, max_bytes=max_bytes).data
    digest = hashlib.sha256(data).hexdigest()
    if digest != report.sha256:
        msg = (
            f"Snapshot of {report.id} has SHA-256 {digest}, expected {report.sha256}. "
            f"Delete {cached} if it is a stale cache entry; otherwise the snapshot changed."
        )
        raise GoldError(msg)
    if not cached.is_file():
        cache_dir.mkdir(parents=True, exist_ok=True)
        cached.write_bytes(data)
    return data
