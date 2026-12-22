"""Typed model of ``datasets/manifest.yaml``, the catalogue of labelled attack datasets.

Each entry says where one dataset file comes from (a pinned URL plus its SHA-256), which
Sigma log source it belongs to, which ATT&CK techniques it exercises, its licence, and a
``malicious_filter`` that labels the attack events inside the file. Everything a file
contains that the filter does not select is treated as benign background activity.

The filter is deliberately a tiny, explicit language (OR of ANDs over field tests) rather
than a Sigma rule: ground truth must not be produced by the engine it is used to test.

Example:
    >>> f = MaliciousFilter.model_validate(
    ...     {"any_of": [{"all_of": [{"field": "EventID", "op": "equals", "values": ["1"]}]}]}
    ... )
    >>> f.matches({"EventID": "1"}), f.matches({"EventID": "3"})
    (True, False)
"""

import re
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Final, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from forge.errors import ForgeError

ALLOWED_HOSTS: Final = frozenset({"media.githubusercontent.com", "raw.githubusercontent.com"})
"""Hosts a dataset URL may point at. Integrity comes from the SHA-256, this limits exposure."""

MAX_MANIFEST_BYTES: Final = 1024 * 1024

EXAMPLE_MANIFEST: Final = """\
version: 1
sources:
  splunk/attack_data:
    base_url: https://media.githubusercontent.com/media/splunk/attack_data
    commit: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
datasets:
  - id: example
    description: Example entry used in documentation and tests.
    source: splunk/attack_data
    path: datasets/x.log
    sha256: "0000000000000000000000000000000000000000000000000000000000000000"
    size_bytes: 10
    format: xml_wineventlog
    logsource: {product: windows, service: sysmon}
    technique_ids: [T1003.001]
    behaviour_terms: [createdump]
    license: Apache-2.0
    malicious_filter:
      any_of:
        - all_of:
            - {field: EventID, op: equals, values: ["1"]}
"""
"""A minimal valid manifest (used by doctests and as a template)."""

_TECHNIQUE: Final = r"^T\d{4}(\.\d{3})?$"
_SLUG: Final = r"^[a-z0-9][a-z0-9_]{0,79}$"


class ManifestError(ForgeError):
    """Raised when the manifest cannot be read or fails validation."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class DatasetFormat(StrEnum):
    """On-disk formats the loader can parse."""

    XML_WINEVENTLOG = "xml_wineventlog"
    """One Windows ``<Event>`` XML document per line (Splunk ``XmlWinEventLog``)."""
    JSON_LINES = "json_lines"
    """One JSON object per line."""
    JSON_RECORDS = "json_records"
    """A single JSON document ``{"Records": [...]}`` (CloudTrail's S3 delivery format)."""


class LogSource(_Strict):
    """The Sigma log source a dataset belongs to.

    Attributes:
        product: Sigma ``logsource.product``, for example ``windows`` or ``aws``.
        service: Sigma ``logsource.service``, for example ``sysmon`` or ``cloudtrail``.
    """

    product: Annotated[str, Field(pattern=r"^[a-z0-9_]{1,40}$")]
    service: Annotated[str, Field(pattern=r"^[a-z0-9_]{1,40}$")]

    @property
    def table(self) -> str:
        """Name of the SQLite table holding this log source's events.

        Example:
            >>> LogSource(product="aws", service="cloudtrail").table
            'aws_cloudtrail'
        """
        return f"{self.product}_{self.service}"


class Condition(_Strict):
    """One case-insensitive test of a flattened event field.

    Attributes:
        field: Flattened field name (nested keys joined with ``.``).
        op: How each value is compared with the field's text.
        values: The condition holds when any value matches.
    """

    field: Annotated[str, Field(min_length=1, max_length=200)]
    op: Literal["equals", "contains", "startswith", "endswith"]
    values: Annotated[list[Annotated[str, Field(min_length=1)]], Field(min_length=1)]

    def matches(self, event: dict[str, str]) -> bool:
        """Return whether the event's field satisfies this condition (absent is false)."""
        raw = event.get(self.field)
        if raw is None:
            return False
        text = raw.casefold()
        tests = {
            "equals": text.__eq__,
            "contains": text.__contains__,
            "startswith": text.startswith,
            "endswith": text.endswith,
        }
        test = tests[self.op]
        return any(test(value.casefold()) for value in self.values)


class Clause(_Strict):
    """A conjunction: every condition must hold."""

    all_of: Annotated[list[Condition], Field(min_length=1)]

    def matches(self, event: dict[str, str]) -> bool:
        """Return whether every condition holds for the event."""
        return all(condition.matches(event) for condition in self.all_of)


class MaliciousFilter(_Strict):
    """Ground-truth labeller: an event is malicious when any clause matches it."""

    any_of: Annotated[list[Clause], Field(min_length=1)]

    def matches(self, event: dict[str, str]) -> bool:
        """Return whether the event is labelled malicious."""
        return any(clause.matches(event) for clause in self.any_of)


class DatasetEntry(_Strict):
    """One downloadable, labelled dataset file.

    Attributes:
        id: Stable slug, also the downloaded file's stem and the ``_dataset`` column value.
        description: What was executed to produce the data.
        source: Upstream collection the file comes from (a key of ``Manifest.sources``).
        path: Path of the file inside that collection, at its pinned commit.
        sha256: Expected SHA-256 of the file, checked after every download.
        size_bytes: Expected size; downloads larger than this are aborted.
        format: How the loader parses the file.
        logsource: Sigma log source, which selects the SQLite table.
        technique_ids: ATT&CK techniques the attack events exercise.
        behaviour_terms: Words by which a report names what was run (program, API call,
            technique nickname). One of them in a TTP means it is about this activity.
        license: SPDX identifier of the data licence.
        malicious_filter: Labels the attack events; all others are benign.
        reference_rule: A SigmaHQ rule (path under ``rules/`` at the pinned SigmaHQ
            commit) known to detect this dataset's attack; ``forge datasets verify`` scores it.
    """

    id: Annotated[str, Field(pattern=_SLUG)]
    description: Annotated[str, Field(min_length=1, max_length=500)]
    source: Literal["splunk/attack_data"]
    path: Annotated[str, Field(pattern=r"^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$", max_length=300)]
    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    size_bytes: Annotated[int, Field(gt=0)]
    format: DatasetFormat
    logsource: LogSource
    technique_ids: Annotated[
        list[Annotated[str, Field(pattern=_TECHNIQUE)]], Field(min_length=1, max_length=20)
    ]
    behaviour_terms: Annotated[
        list[Annotated[str, Field(min_length=3, max_length=80)]],
        Field(min_length=1, max_length=20),
    ]
    license: Literal["Apache-2.0"]
    malicious_filter: MaliciousFilter
    reference_rule: Annotated[str, Field(pattern=r"^[a-z0-9_/-]+\.yml$")] | None = None

    @field_validator("path")
    @classmethod
    def _no_parent_segments(cls, path: str) -> str:
        if any(part in {".", ".."} for part in path.split("/")):
            msg = "must not contain '.' or '..' segments"
            raise ValueError(msg)
        return path

    def describes(self, text: str) -> bool:
        """Whether ``text`` names this dataset's activity (a whole-word, any-case match).

        Example:
            >>> entry = parse_manifest(EXAMPLE_MANIFEST).datasets[0]
            >>> entry.describes("Dumped LSASS with CreateDump.exe")
            True
            >>> entry.describes("Harvested credentials from LSASS memory")
            False
        """
        return any(
            re.search(rf"(?<!\w){re.escape(term)}(?!\w)", text, re.IGNORECASE)
            for term in self.behaviour_terms
        )

    @property
    def file_name(self) -> str:
        """Local file name: the id plus an extension matching the format."""
        suffix = ".log" if self.format is DatasetFormat.XML_WINEVENTLOG else ".json"
        return f"{self.id}{suffix}"


class Source(_Strict):
    """Where an upstream collection's files are served, pinned to one commit.

    Attributes:
        base_url: HTTPS prefix; a file's URL is ``{base_url}/{commit}/{path}``.
        commit: Full commit SHA every file is fetched at, so downloads are reproducible.
    """

    base_url: Annotated[str, Field(max_length=200)]
    commit: Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")]

    @field_validator("base_url")
    @classmethod
    def _https_on_allowed_host(cls, url: str) -> str:
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
            msg = f"must be an https URL on one of {sorted(ALLOWED_HOSTS)}"
            raise ValueError(msg)
        if parts.query or parts.fragment or parts.username or parts.port or url.endswith("/"):
            msg = "must not carry a query, fragment, credentials, port or trailing slash"
            raise ValueError(msg)
        return url


class Manifest(_Strict):
    """The whole catalogue.

    Attributes:
        version: Schema version of this file.
        sources: Upstream collections by name, each pinned to a commit.
        datasets: The dataset entries; ids are unique and every source is declared.
    """

    version: Literal[1]
    sources: dict[str, Source]
    datasets: Annotated[list[DatasetEntry], Field(min_length=1)]

    @model_validator(mode="after")
    def _consistent(self) -> "Manifest":
        seen: set[str] = set()
        for entry in self.datasets:
            if entry.id in seen:
                msg = f"duplicate dataset id {entry.id!r}"
                raise ValueError(msg)
            seen.add(entry.id)
            if entry.source not in self.sources:
                msg = f"dataset {entry.id!r} uses undeclared source {entry.source!r}"
                raise ValueError(msg)
        return self

    def url_for(self, entry: DatasetEntry) -> str:
        """Return the pinned download URL of an entry.

        Example:
            >>> m = parse_manifest(EXAMPLE_MANIFEST)
            >>> m.url_for(m.datasets[0]).endswith("/" + "a" * 40 + "/datasets/x.log")
            True
        """
        source = self.sources[entry.source]
        return f"{source.base_url}/{source.commit}/{entry.path}"

    def get(self, dataset_id: str) -> DatasetEntry:
        """Return the entry with this id.

        Raises:
            ManifestError: If no entry has that id.
        """
        for entry in self.datasets:
            if entry.id == dataset_id:
                return entry
        msg = f"Unknown dataset {dataset_id!r}; see datasets/manifest.yaml for valid ids."
        raise ManifestError(msg)


def parse_manifest(text: str) -> Manifest:
    """Validate manifest YAML text.

    Args:
        text: The YAML document.

    Returns:
        The validated manifest.

    Raises:
        ManifestError: If the YAML is malformed or any entry is invalid.
    """
    try:
        data = yaml.safe_load(text)
        return Manifest.model_validate(data)
    except yaml.YAMLError as exc:
        msg = f"Manifest is not valid YAML: {exc}"
        raise ManifestError(msg) from exc
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in exc.errors()
        )
        msg = f"Invalid manifest: {problems}"
        raise ManifestError(msg) from exc


def load_manifest(path: Path) -> Manifest:
    """Read and validate a manifest file (bounded to 1 MiB).

    Raises:
        ManifestError: If the file is missing, too large or invalid.
    """
    try:
        size = path.stat().st_size
        if size > MAX_MANIFEST_BYTES:
            msg = f"Manifest {path} is {size} bytes; the limit is {MAX_MANIFEST_BYTES}."
            raise ManifestError(msg)
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        msg = f"Cannot read manifest {path}: {exc}"
        raise ManifestError(msg) from exc
    return parse_manifest(text)
