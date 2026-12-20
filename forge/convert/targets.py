"""Convert a Sigma rule to Splunk SPL, Elastic Lucene, ES|QL and KQL (README M5).

Each target is a pySigma backend plus a processing pipeline chosen by the rule's log
source:

=========  ==============================  ===========================================
Target     Backend                          Pipeline
=========  ==============================  ===========================================
splunk     pySigma-backend-splunk           ``splunk_windows`` for Windows rules
lucene     pySigma-backend-elasticsearch    ``ecs_windows`` (ECS, Winlogbeat 7+) for Windows
esql       pySigma-backend-elasticsearch    ``ecs_windows`` for Windows
kql        pySigma-backend-kusto (sidecar)  ``microsoft_xdr`` / ``azure_monitor`` for Windows
=========  ==============================  ===========================================

The Splunk and Elastic backends have no pipeline for CloudTrail, Okta, Azure, GCP or
auditd, so those rules are converted with their Sigma field names unchanged, which are
the logs' own JSON field names (the conversion says so in its ``mapping``). The Kusto
backend cannot convert them at all; their KQL conversion is ``unsupported``. A rule
the backend rejects, or that uses a feature the target language lacks (field
references in SPL, keyword search in ES|QL), is ``failed`` with the backend's message;
nothing is dropped silently (ADR 0020).

Versions checked: pySigma 2.4.0, pySigma-backend-splunk 3.0.1,
pySigma-backend-elasticsearch 2.2.0, pySigma-backend-kusto 1.0.1 (sidecar, pySigma 1.5.1).
"""

from collections.abc import Callable, Iterable
from enum import StrEnum
from typing import Final

import yaml
from pydantic import BaseModel, ConfigDict
from sigma.backends.elasticsearch.elasticsearch_esql import ESQLBackend
from sigma.backends.elasticsearch.elasticsearch_lucene import LuceneBackend
from sigma.backends.splunk.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.conversion.base import Backend
from sigma.exceptions import SigmaError
from sigma.pipelines.elasticsearch.windows import ecs_windows
from sigma.pipelines.splunk.splunk import splunk_windows_pipeline
from sigma.processing.pipeline import ProcessingPipeline

from forge.convert.kusto import KqlRejectedError, KustoSidecar, kql_pipeline
from forge.errors import ForgeError

NATIVE_FIELDS: Final = "Sigma field names unchanged (the log's own field names)"


class Target(StrEnum):
    """Query languages a rule is converted to."""

    SPLUNK = "splunk"
    LUCENE = "lucene"
    ESQL = "esql"
    KQL = "kql"

    @property
    def label(self) -> str:
        """Human-readable name, for reports."""
        return _LABELS[self]


_LABELS: Final = {
    Target.SPLUNK: "Splunk SPL",
    Target.LUCENE: "Elastic Lucene",
    Target.ESQL: "Elastic ES|QL",
    Target.KQL: "Microsoft KQL",
}


class ConversionStatus(StrEnum):
    """How a conversion ended."""

    OK = "ok"
    UNSUPPORTED = "unsupported"
    FAILED = "failed"


class Conversion(BaseModel):
    """One rule converted to one target.

    Attributes:
        target: The query language.
        status: ``ok``, ``unsupported`` (no pipeline for the log source) or ``failed``.
        queries: The converted queries (empty unless ``ok``).
        pipeline: The processing pipeline used, if any.
        mapping: How fields were mapped, for the reviewer.
        message: Why the conversion is unsupported or failed.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    target: Target
    status: ConversionStatus
    queries: tuple[str, ...] = ()
    pipeline: str | None = None
    mapping: str = ""
    message: str | None = None


class ConversionError(ForgeError):
    """A rule cannot be converted at all (not one parseable Sigma rule)."""


_Spec = tuple[Callable[..., Backend], str, Callable[[], ProcessingPipeline]]
_PYSIGMA: Final[dict[Target, _Spec]] = {
    Target.SPLUNK: (SplunkBackend, "splunk_windows", splunk_windows_pipeline),
    Target.LUCENE: (LuceneBackend, "ecs_windows", ecs_windows),
    Target.ESQL: (ESQLBackend, "ecs_windows", ecs_windows),
}
_WINDOWS_MAPPING: Final = {
    "splunk_windows": "Windows Event Log source conditions added (pySigma splunk_windows)",
    "ecs_windows": "Elastic Common Schema fields, Winlogbeat 7+ (pySigma ecs_windows)",
    "microsoft_xdr": "Microsoft Defender XDR advanced hunting tables (microsoft_xdr)",
    "azure_monitor": "Microsoft Sentinel SecurityEvent table (azure_monitor)",
}


def rule_logsource(rule_yaml: str) -> dict[str, str]:
    r"""The ``logsource`` of one Sigma rule, as plain strings.

    Raises:
        ConversionError: If the text is not one rule with a ``logsource`` mapping.

    Example:
        >>> rule_logsource("title: t\nlogsource: {product: windows, service: security}\n")
        {'product': 'windows', 'service': 'security'}
    """
    try:
        rule = yaml.safe_load(rule_yaml)
    except yaml.YAMLError as exc:
        msg = f"The rule is not valid YAML: {exc}"
        raise ConversionError(msg) from exc
    logsource = rule.get("logsource") if isinstance(rule, dict) else None
    if not isinstance(logsource, dict):
        msg = "The rule has no logsource mapping"
        raise ConversionError(msg)
    return {str(k): str(v) for k, v in logsource.items() if v is not None}


class RuleConverter:
    """Converts rules to the requested targets."""

    def __init__(self, targets: Iterable[Target], kusto: KustoSidecar | None = None) -> None:
        """Create a converter.

        Args:
            targets: The targets every rule is converted to, in report order.
            kusto: The KQL sidecar; required when ``targets`` includes KQL.

        Raises:
            ConversionError: If KQL is requested without a sidecar.
        """
        self.targets = tuple(dict.fromkeys(targets))
        if Target.KQL in self.targets and kusto is None:
            msg = "KQL conversion needs the Kusto sidecar (KustoSidecar.locate)"
            raise ConversionError(msg)
        self._kusto = kusto

    def convert(self, rule_yaml: str) -> tuple[Conversion, ...]:
        """Convert one rule to every target.

        Raises:
            ConversionError: If the rule has no log source.
            KustoToolchainError: If the KQL sidecar itself fails.
        """
        logsource = rule_logsource(rule_yaml)
        return tuple(self._one(target, rule_yaml, logsource) for target in self.targets)

    def _one(self, target: Target, rule_yaml: str, logsource: dict[str, str]) -> Conversion:
        if target is Target.KQL:
            return self._kql(rule_yaml, logsource)
        backend, windows_pipeline, pipeline = _PYSIGMA[target]
        windows = logsource.get("product") == "windows"
        name = windows_pipeline if windows else None
        mapping = _WINDOWS_MAPPING[windows_pipeline] if windows else NATIVE_FIELDS
        try:
            converter = backend(pipeline()) if windows else backend()
            queries = converter.convert(SigmaCollection.from_yaml(rule_yaml))
        except (SigmaError, NotImplementedError) as exc:
            # pySigma backends raise NotImplementedError for language features they
            # lack (keyword search in ES|QL, field references in SPL): a per-target
            # outcome for the reviewer, not a crash.
            return Conversion(
                target=target, status=ConversionStatus.FAILED, pipeline=name, message=str(exc)
            )
        return Conversion(
            target=target,
            status=ConversionStatus.OK,
            queries=tuple(str(q) for q in queries),
            pipeline=name,
            mapping=mapping,
        )

    def _kql(self, rule_yaml: str, logsource: dict[str, str]) -> Conversion:
        pipeline = kql_pipeline(logsource)
        if pipeline is None or self._kusto is None:
            label = "/".join(logsource.values())
            return Conversion(
                target=Target.KQL,
                status=ConversionStatus.UNSUPPORTED,
                message=f"pySigma-backend-kusto has no pipeline for log source {label}",
            )
        try:
            queries = self._kusto.convert(rule_yaml, pipeline)
        except KqlRejectedError as exc:
            return Conversion(
                target=Target.KQL,
                status=ConversionStatus.FAILED,
                pipeline=pipeline,
                message=str(exc),
            )
        return Conversion(
            target=Target.KQL,
            status=ConversionStatus.OK,
            queries=tuple(queries),
            pipeline=pipeline,
            mapping=_WINDOWS_MAPPING[pipeline],
        )
