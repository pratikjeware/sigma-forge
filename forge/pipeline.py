"""From one extracted TTP to an emittable, scored and converted rule (``forge run``, M5).

For each TTP the stages of M3 and M4 run as in the benchmarks, then M5's:

1. the TTP's suggested log source must map to a field dictionary
   (:func:`~forge.fields.resolve.resolve_dictionary`: exact, the platform as product,
   an alias such as ``process`` → ``process_creation``, or the product's only
   dictionary; ADR 0027), else it is not emitted;
2. the labelled dataset for the TTP is the first manifest entry whose techniques include
   the TTP's technique (exact ID), whose table is the one the log source's rules run on
   and whose activity the TTP names (:func:`find_dataset`, ADR 0030); without one
   the rule is generated with static repair only;
3. the generator drafts, validates and repairs the rule; with a dataset it also tests it
   on the **dev** split and repairs it dynamically (M4);
4. after the loop, the final rule is scored on the **held-out** split, converted to every
   target and given test events from the event store.

Unlike the benchmarks, ``forge run`` shows the model every similar SigmaHQ rule as an
example, including the dataset's reference rule: the goal here is the best rule, not
an unbiased measurement, so the held-out score of a run is not a benchmark number.
"""

from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Protocol

import yaml

from forge.convert.targets import RuleConverter
from forge.datasets.manifest import Manifest
from forge.execute.loader import EventStore
from forge.execute.split import Split
from forge.execute.sqlite_exec import logsource_table
from forge.fields.dictionary import FieldDictionaries, FieldDictionary
from forge.fields.resolve import resolve_dictionary
from forge.generate.dynamic import RuleTester
from forge.generate.generator import AttemptKind, GenerationResult
from forge.models import TTP
from forge.output.record import NotEmitted, RuleRecord
from forge.output.samples import sample_tests
from forge.score import SplitScorers
from forge.validate.findings import Finding


class Generator(Protocol):
    """What the pipeline needs from :class:`~forge.generate.generator.RuleGenerator`."""

    def generate(
        self,
        ttp: TTP,
        dictionary: FieldDictionary,
        exclude_ids: Collection[str] = (),
        tester: RuleTester | None = None,
    ) -> GenerationResult:
        """Draft, validate and repair one rule."""
        ...


def find_dataset(
    manifest: Manifest, loaded: Mapping[str, str], ttp: TTP, table: str | None
) -> str | None:
    """The first loaded dataset in ``table`` that records the TTP's behaviour, if any.

    The technique must match exactly (sub-technique included) and the TTP must name the
    dataset's activity: one technique covers many behaviours, and a rule tested, and
    repaired, on another one would be judged wrongly and pulled away from its report
    (ADR 0030).

    Args:
        manifest: The dataset catalogue.
        loaded: ``{dataset id: table}`` of the event store.
        ttp: The TTP the rule is for.
        table: The table the rule's log source runs on.
    """
    if table is None:
        return None
    text = "\n".join([ttp.description, ttp.evidence_quote, *(o.value for o in ttp.observables)])
    return next(
        (
            entry.id
            for entry in manifest.datasets
            if ttp.technique_id in entry.technique_ids
            and loaded.get(entry.id) == table
            and entry.describes(text)
        ),
        None,
    )


@dataclass(frozen=True, slots=True)
class TTPOutcome:
    """What happened to one TTP.

    Attributes:
        ttp: The TTP.
        result: The generator's attempts (``None`` if generation never started).
        record: The emittable rule, if one passed validation.
        not_emitted: Why there is no rule, otherwise.
    """

    ttp: TTP
    result: GenerationResult | None
    record: RuleRecord | None
    not_emitted: NotEmitted | None


def _failure(result: GenerationResult) -> str:
    final = result.final
    if final.failure is not None:
        return f"no usable model answer ({final.failure})"
    errors = [f"{f.code}: {f.message}" for f in final.findings if f.blocking]
    return f"failed static validation after {result.repairs} repair(s): " + "; ".join(errors)


def _warnings(findings: tuple[Finding, ...]) -> tuple[str, ...]:
    return tuple(f"{f.code}: {f.message}" for f in findings if not f.blocking)


class DetectionPipeline:
    """Turns TTPs into rule records; one instance per ``forge run``."""

    def __init__(
        self,
        generator: Generator,
        dictionaries: FieldDictionaries,
        manifest: Manifest,
        store: EventStore,
        converter: RuleConverter,
    ) -> None:
        """Bind the stages.

        Args:
            generator: The rule generator.
            dictionaries: Field dictionaries (one per supported log source).
            manifest: The labelled dataset catalogue.
            store: The event store with the datasets loaded.
            converter: Converts final rules to the requested targets.
        """
        self._generator = generator
        self._dictionaries = dictionaries
        self._manifest = manifest
        self._store = store
        self._scorers = SplitScorers(store)
        self._converter = converter

    def run(self, ttp: TTP) -> TTPOutcome:
        """Generate, score, convert and sample tests for one TTP."""
        resolved = resolve_dictionary(ttp, self._dictionaries)
        if resolved is None:
            shown = ttp.suggested_logsource.model_dump(exclude_none=True)
            reason = f"no field dictionary for log source {shown}"
            return TTPOutcome(ttp, None, None, NotEmitted(**_ids(ttp), reason=reason))
        dictionary = resolved.dictionary
        table = logsource_table(dictionary.logsource.as_sigma())
        dataset = find_dataset(self._manifest, self._store.loaded(), ttp, table)
        dev = None
        if dataset is not None:
            dev = self._scorers.scorer(dataset, Split.DEV, dictionary.allows)
        result = self._generator.generate(ttp, dictionary, (), dev)
        rule = result.rule_yaml
        if rule is None:
            return TTPOutcome(ttp, result, None, NotEmitted(**_ids(ttp), reason=_failure(result)))
        held_out = None
        if dataset is not None:
            # The held-out scorer exists only after the repair loop has finished.
            scorer = self._scorers.scorer(dataset, Split.HELD_OUT, dictionary.allows)
            held_out = scorer.test(rule).score
        tests = sample_tests(self._store, rule, table, dataset)
        meta = yaml.safe_load(rule)
        final = result.final
        record = RuleRecord(
            rule_id=str(meta["id"]),
            title=str(meta["title"]),
            rule_yaml=rule,
            ttp=ttp,
            logsource=dictionary.logsource.label,
            logsource_note=resolved.note,
            dataset_id=dataset,
            dev=final.test.score if final.test is not None else None,
            held_out=held_out,
            attempts=len(result.answers),
            static_repairs=sum(a.kind is AttemptKind.STATIC for a in result.attempts),
            dynamic_repairs=result.dynamic_repairs,
            pruned=final.kind is AttemptKind.PRUNED,
            warnings=_warnings(final.findings),
            conversions=self._converter.convert(rule),
            positive=tests.positive,
            negative=tests.negative,
            tests_note=tests.note,
        )
        return TTPOutcome(ttp, result, record, None)


def _ids(ttp: TTP) -> dict[str, str]:
    return {"technique_id": ttp.technique_id, "tactic": ttp.tactic}
