"""Run the extractor over the gold set and score it (``forge bench extraction``).

For each report: fetch the pinned snapshot, convert it to text, prepare the evaluation
text (answer key removed, IDs redacted), chunk, extract, then compare the extracted
technique IDs with the gold labels at technique (parent) level and exact level. The
result is a JSON-serialisable record committed under ``bench/results/`` so the numbers
in the docs can be checked and regenerated with ``--cached``.
"""

from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict

from forge.attack.catalog import AttackCatalog
from forge.bench.gold import GoldReport, gold_labels, prepare_eval_text
from forge.bench.metrics import Counts, compare, macro_f1, micro, parents
from forge.extract.extractor import ExtractionResult
from forge.ingest.chunk import Chunk, chunk_text
from forge.ingest.convert import ReportText


class Scores(BaseModel):
    """Precision, recall and F1 with the counts behind them."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tp: int
    fp: int
    fn: int
    precision: float
    recall: float
    f1: float

    @classmethod
    def of(cls, counts: Counts) -> "Scores":
        """Build from :class:`~forge.bench.metrics.Counts`, rounding to 4 decimals."""
        return cls(
            tp=counts.tp,
            fp=counts.fp,
            fn=counts.fn,
            precision=round(counts.precision, 4),
            recall=round(counts.recall, 4),
            f1=round(counts.f1, 4),
        )

    def counts(self) -> Counts:
        """The raw counts."""
        return Counts(self.tp, self.fp, self.fn)


class ReportScore(BaseModel):
    """Evaluation of one report."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    split: str
    chunks: int
    gold: list[str]
    predicted: list[str]
    excluded_gold: list[tuple[str, str]]
    technique: Scores
    exact: Scores
    rejections: dict[str, int]
    behaviours: int
    from_hint: int
    tactics_corrected: int
    failed_calls: int


class Summary(BaseModel):
    """Micro- and macro-averaged scores over a set of reports."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    reports: int
    technique_micro: Scores
    technique_macro_f1: float
    exact_micro: Scores
    exact_macro_f1: float


class BenchResult(BaseModel):
    """The full record written to ``bench/results/``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    model: str
    embed_model: str
    attack_version: str
    candidates_k: int
    min_confidence: float
    chunk_tokens: int
    chunk_overlap_tokens: int
    temperature: float
    seed: int
    num_ctx: int
    think: bool | None
    overall: Summary
    by_split: dict[str, Summary]
    reports: list[ReportScore]


@dataclass(frozen=True, slots=True)
class BenchConfig:
    """Settings recorded with the result.

    Attributes:
        model: Chat model.
        embed_model: Embedding model.
        candidates_k: Candidates per behaviour.
        min_confidence: Confidence threshold for technique picks.
        chunk_tokens: Chunk size.
        chunk_overlap_tokens: Chunk overlap.
        temperature: Sampling temperature.
        seed: Sampling seed.
        num_ctx: Context window requested from the model.
        think: The reasoning flag sent to the model, or ``None`` for its default.
    """

    model: str
    embed_model: str
    candidates_k: int
    chunk_tokens: int
    chunk_overlap_tokens: int
    temperature: float
    seed: int
    num_ctx: int
    think: bool | None = None
    min_confidence: float = 0.0


def evaluation_chunks(report: ReportText, config: BenchConfig) -> list[Chunk]:
    """Prepare and chunk a gold report's text for extraction."""
    return chunk_text(
        prepare_eval_text(report.text),
        max_tokens=config.chunk_tokens,
        overlap_tokens=config.chunk_overlap_tokens,
    )


def score_report(
    report: GoldReport, result: ExtractionResult, catalog: AttackCatalog
) -> ReportScore:
    """Compare one report's extraction with its gold labels."""
    labels = gold_labels(report, catalog)
    predicted = result.technique_ids
    return ReportScore(
        id=report.id,
        split=report.split,
        chunks=result.chunks,
        gold=sorted(labels.techniques),
        predicted=sorted(predicted),
        excluded_gold=list(labels.excluded),
        technique=Scores.of(compare(parents(predicted), parents(labels.techniques))),
        exact=Scores.of(compare(predicted, labels.techniques)),
        rejections=dict(sorted(Counter(r.reason for r in result.rejected).items())),
        behaviours=result.behaviours,
        from_hint=sum(1 for e in result.ttps if e.from_hint),
        tactics_corrected=result.tactics_corrected,
        failed_calls=result.failed_calls,
    )


def summarise(scores: Sequence[ReportScore]) -> Summary:
    """Average per-report scores."""
    technique = [s.technique.counts() for s in scores]
    exact = [s.exact.counts() for s in scores]
    return Summary(
        reports=len(scores),
        technique_micro=Scores.of(micro(technique)),
        technique_macro_f1=round(macro_f1(technique), 4),
        exact_micro=Scores.of(micro(exact)),
        exact_macro_f1=round(macro_f1(exact), 4),
    )


def score_reports(
    reports: Sequence[GoldReport],
    load_text: Callable[[GoldReport], ReportText],
    extract: Callable[[Sequence[Chunk]], ExtractionResult],
    catalog: AttackCatalog,
    config: BenchConfig,
) -> Iterator[ReportScore]:
    """Extract from and score each report, yielding scores as they are ready.

    Args:
        reports: Gold reports to evaluate.
        load_text: Fetches and converts a report (injected so tests need no network).
        extract: The extractor (``TTPExtractor.extract``).
        catalog: ATT&CK release for gold normalisation.
        config: Chunking settings.

    Yields:
        One score per report, in input order.
    """
    for report in reports:
        result = extract(evaluation_chunks(load_text(report), config))
        yield score_report(report, result, catalog)


def bench_result(
    scores: Sequence[ReportScore], attack_version: str, config: BenchConfig
) -> BenchResult:
    """Assemble per-report scores and their averages, overall and per split."""
    splits = sorted({s.split for s in scores})
    return BenchResult(
        model=config.model,
        embed_model=config.embed_model,
        attack_version=attack_version,
        candidates_k=config.candidates_k,
        min_confidence=config.min_confidence,
        chunk_tokens=config.chunk_tokens,
        chunk_overlap_tokens=config.chunk_overlap_tokens,
        temperature=config.temperature,
        seed=config.seed,
        num_ctx=config.num_ctx,
        think=config.think,
        overall=summarise(scores),
        by_split={sp: summarise([s for s in scores if s.split == sp]) for sp in splits},
        reports=list(scores),
    )
