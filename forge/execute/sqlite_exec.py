"""Run Sigma rules against the event store with the pySigma SQLite backend.

A rule is compiled in three steps, all inside pySigma:

1. ``sysmon_pipeline()`` (pySigma-pipeline-sysmon) turns generic Windows categories such
   as ``process_creation`` into the Sysmon log source plus an ``EventID`` condition, so a
   SigmaHQ rule written for ``category: process_creation`` runs on Sysmon event ID 1.
2. :func:`table_pipeline` routes each ``product``/``service`` log source to its SQLite
   table (``windows_sysmon``, ``aws_cloudtrail``, ...), the same names the loader uses.
3. The SQLite backend emits SQL in its ``zircolite`` structured format, which also lists
   the fields the query reads and any SQL functions (``REGEXP``) it needs.

Sigma field names are used as column names unchanged: the loader flattens events into
exactly the names SigmaHQ rules use, so no field-renaming step is needed for the
supported log sources. Columns a rule reads but no loaded event has are added as
all-NULL columns, so "field absent" behaves as Sigma defines it rather than as an SQL
error.

Versions checked: pySigma 2.4.0, pySigma-backend-sqlite 2.3.0, pySigma-pipeline-sysmon 3.0.0.
"""

import json
import sqlite3
from dataclasses import dataclass

import yaml
from sigma.backends.sqlite.runtime import register_sqlite_functions
from sigma.backends.sqlite.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError
from sigma.pipelines.sysmon.sysmon import sysmon_pipeline
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import SetStateTransformation

from forge.datasets.manifest import LogSource
from forge.errors import ForgeError
from forge.execute.loader import EventStore, quote_identifier

SUPPORTED_LOGSOURCES: tuple[LogSource, ...] = (
    LogSource(product="windows", service="sysmon"),
    LogSource(product="windows", service="security"),
    LogSource(product="aws", service="cloudtrail"),
    LogSource(product="azure", service="auditlogs"),
    LogSource(product="azure", service="signinlogs"),
    LogSource(product="okta", service="okta"),
)
"""Log sources the executor can route to a table (and the loader can fill)."""

_UNROUTED = "logs"  # The backend's default table: seeing it means no routing rule applied.


class ExecutorError(ForgeError):
    """Raised when a rule cannot be compiled or executed."""


@dataclass(frozen=True)
class CompiledRule:
    """A Sigma rule converted to SQL for the event store.

    Attributes:
        title: The rule's title.
        table: Table the query reads.
        sql: The ``SELECT`` statement emitted by the backend.
        required_fields: Columns the query reads.
    """

    title: str
    table: str
    sql: str
    required_fields: tuple[str, ...]


@dataclass(frozen=True)
class RuleMatches:
    """Rows a rule matched.

    Attributes:
        rule: The compiled rule.
        row_ids: ``_row`` ids of the matching events.
    """

    rule: CompiledRule
    row_ids: frozenset[int]


def table_pipeline() -> ProcessingPipeline:
    """Build the pipeline that routes each supported log source to its table.

    Returns:
        A pipeline setting the backend's ``table`` state per log source.

    Example:
        >>> len(table_pipeline().items) == len(SUPPORTED_LOGSOURCES)
        True
    """
    return ProcessingPipeline(
        name="Sigma Forge log source to table routing",
        # After sysmon_pipeline (priority 5), which rewrites categories to service: sysmon.
        priority=20,
        items=[
            ProcessingItem(
                identifier=f"forge_table_{source.table}",
                transformation=SetStateTransformation("table", source.table),
                rule_conditions=[
                    LogsourceCondition(product=source.product, service=source.service)
                ],
            )
            for source in SUPPORTED_LOGSOURCES
        ],
    )


def compile_rule(rule_yaml: str) -> CompiledRule:
    """Convert one Sigma rule to SQL for the event store.

    Args:
        rule_yaml: Exactly one Sigma detection rule as YAML.

    Returns:
        The compiled rule.

    Raises:
        ExecutorError: If the YAML is not a single valid rule, uses an unsupported log
            source or feature (for example keyword search), or is a correlation rule.
    """
    backend = sqliteBackend(sysmon_pipeline() + table_pipeline(), event_id_field="_row")
    try:
        output = backend.convert(SigmaCollection.from_yaml(rule_yaml), output_format="zircolite")
    except (SigmaError, yaml.YAMLError) as exc:
        msg = f"pySigma cannot convert the rule for SQLite: {exc}"
        raise ExecutorError(msg) from exc
    entries = json.loads(output)
    if len(entries) != 1 or entries[0].get("result_type") != "event":
        msg = f"Expected one event (non-correlation) rule, got {len(entries)} entries"
        raise ExecutorError(msg)
    entry = entries[0]
    if entry["source_table"] == _UNROUTED or len(entry["rule"]) != 1:
        msg = (
            f"Rule {entry['title']!r} has log source {entry.get('logsource')}, which has no "
            f"table; supported: {', '.join(s.table for s in SUPPORTED_LOGSOURCES)}"
        )
        raise ExecutorError(msg)
    return CompiledRule(
        title=str(entry["title"]),
        table=str(entry["source_table"]),
        sql=str(entry["rule"][0]),
        required_fields=tuple(str(f) for f in entry["required_fields"]),
    )


def logsource_table(logsource: dict[str, str]) -> str | None:
    """The table rules with this log source run on, or ``None`` if none is routed.

    Uses the same pipelines as :func:`compile_rule`, on a one-condition probe rule,
    so the answer can never disagree with where a real rule of the log source runs.

    Example:
        >>> logsource_table({"product": "windows", "category": "process_creation"})
        'windows_sysmon'
        >>> logsource_table({"product": "gcp", "service": "gcp.audit"}) is None
        True
    """
    probe = yaml.safe_dump(
        {
            "title": "Sigma Forge log source probe",
            "logsource": logsource,
            "detection": {"selection": {"probe": "probe"}, "condition": "selection"},
        }
    )
    try:
        return compile_rule(probe).table
    except ExecutorError:
        return None


class SigmaExecutor:
    """Runs compiled rules on an :class:`~forge.execute.loader.EventStore`."""

    def __init__(self, store: EventStore) -> None:
        """Bind to a store and install the SQL functions the backend may emit (REGEXP).

        Args:
            store: The event store to query.
        """
        self._store = store
        register_sqlite_functions(store.connection)

    def run(self, rule_yaml: str, *, dataset_ids: list[str] | None = None) -> RuleMatches:
        """Compile a rule and return the rows it matches.

        Args:
            rule_yaml: One Sigma rule as YAML.
            dataset_ids: Restrict matching to these datasets (default: all loaded rows).

        Returns:
            The compiled rule and the matching ``_row`` ids. A rule whose table holds no
            events matches nothing.

        Raises:
            ExecutorError: If the rule cannot be compiled or its query fails.
        """
        rule = compile_rule(rule_yaml)
        if not self._store.columns(rule.table):
            return RuleMatches(rule, frozenset())
        try:
            self._store.ensure_columns(rule.table, rule.required_fields)
            # The SELECT is pySigma-generated; dataset ids are bound. See issue #9.
            sql = f"SELECT _row FROM ({rule.sql})"  # nosec B608
            params: list[str] = []
            if dataset_ids is not None:
                sql += f" WHERE _dataset IN ({', '.join('?' * len(dataset_ids))})"
                params = list(dataset_ids)
            rows = self._store.connection.execute(sql, params).fetchall()
        except (sqlite3.Error, ForgeError) as exc:
            msg = f"Rule {rule.title!r} failed on table {quote_identifier(rule.table)}: {exc}"
            raise ExecutorError(msg) from exc
        return RuleMatches(rule, frozenset(int(row[0]) for row in rows))
