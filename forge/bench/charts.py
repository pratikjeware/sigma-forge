"""Charts of the Sigma-Bench summary (M6), written as SVG next to the results.

Two figures, both drawn only from :class:`~forge.bench.report.SigmaBenchSummary`:

* ``m6-f1-by-stage.svg``: mean held-out F1 per context variant and repair stage, one
  panel per model (the RAG and repair ablations side by side);
* ``m6-static-validity.svg``: the field-hallucination rate of first drafts and the
  final static pass rate per context variant, one bar per model.

Output is reproducible: the SVG carries no date, element IDs come from a fixed salt,
text stays text (no font outlines) and the categorical colours follow a fixed order
validated for colour-vision deficiency (three slots, the most any chart here uses).
"""

from collections.abc import Sequence
from io import StringIO
from typing import Final

import matplotlib as mpl
from matplotlib.axes import Axes
from matplotlib.figure import Figure
from matplotlib.typing import RcKeyType

from forge.bench.detection import STAGES
from forge.bench.report import CellRow, SigmaBenchSummary
from forge.errors import ForgeError

F1_CHART: Final = "m6-f1-by-stage.svg"
VALIDITY_CHART: Final = "m6-static-validity.svg"
# Categorical slots 1-3 of the dataviz reference palette (validated all-pairs for CVD).
SERIES: Final = ("#257de0", "#f47230", "#00b894")
TEXT: Final = "#191919"
MUTED: Final = "#666666"
GRID: Final = "#e5e5e5"
STAGE_LABELS: Final = {
    "single_shot": "Single-shot",
    "static": "Static repair",
    "final": "Static + dynamic repair",
}
_STYLE: Final[dict[RcKeyType, str | int]] = {
    "svg.hashsalt": "sigma-forge",
    "svg.fonttype": "none",
    "font.family": "DejaVu Sans",
    "font.size": 9,
    "axes.edgecolor": MUTED,
    "axes.labelcolor": TEXT,
    "xtick.color": MUTED,
    "ytick.color": MUTED,
    "text.color": TEXT,
}


class ChartError(ForgeError):
    """The summary has more series than the palette can tell apart."""


def _style(ax: Axes, title: str, ylabel: str) -> None:
    ax.set_title(title, loc="left", fontsize=10, color=TEXT)
    ax.set_ylabel(ylabel)
    ax.set_ylim(0, 1.05)
    ax.yaxis.grid(visible=True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)


def _bars(ax: Axes, groups: Sequence[str], series: Sequence[tuple[str, Sequence[float]]]) -> None:
    """Grouped bars: one group per x label, one bar per series, values on top."""
    if len(series) > len(SERIES):
        msg = f"{len(series)} series; the charts tell at most {len(SERIES)} apart"
        raise ChartError(msg)
    width = 0.8 / max(len(series), 1)
    for i, (label, values) in enumerate(series):
        xs = [g + (i - (len(series) - 1) / 2) * width for g in range(len(groups))]
        bars = ax.bar(
            xs, values, width, label=label, color=SERIES[i], edgecolor="white", linewidth=2
        )
        ax.bar_label(bars, fmt="%.2f", fontsize=7, color=MUTED, padding=2)
    ax.set_xticks(range(len(groups)), list(groups))


def _svg(fig: Figure) -> str:
    # A bare Figure (no pyplot) needs no GUI backend and is never kept in a global registry.
    out = StringIO()
    fig.savefig(out, format="svg", metadata={"Date": None})
    return out.getvalue()


def _cell(summary: SigmaBenchSummary, model: str, variant: str) -> CellRow:
    return next(c for c in summary.cells if c.model == model and c.variant == variant)


def f1_chart(summary: SigmaBenchSummary) -> str:
    """Mean held-out F1 by variant and repair stage, one panel per model, as SVG."""
    variants = [v.id for v in summary.variants]
    with mpl.rc_context(_STYLE):
        fig = Figure(figsize=(3.6 * len(summary.models), 3.4))
        axes = fig.subplots(1, len(summary.models), squeeze=False)
        for ax, model in zip(axes[0], summary.models, strict=True):
            series = [
                (STAGE_LABELS[s], [_cell(summary, model, v).mean_f1[s] for v in variants])
                for s in STAGES
            ]
            _bars(ax, variants, series)
            _style(ax, model, "Mean held-out F1")
        handles, labels = axes[0][0].get_legend_handles_labels()
        fig.legend(handles, labels, loc="lower center", ncols=len(STAGES), frameon=False)
        fig.tight_layout(rect=(0, 0.08, 1, 1))
        return _svg(fig)


def validity_chart(summary: SigmaBenchSummary) -> str:
    """Field-hallucination rate and final static pass rate by variant and model, as SVG."""
    variants = [v.id for v in summary.variants]
    panels = (
        ("First drafts using an unknown field", "Share of tasks", "hallucination"),
        ("Final rules passing static validation", "Share of tasks", "pass"),
    )
    with mpl.rc_context(_STYLE):
        fig = Figure(figsize=(9, 3.4))
        axes = fig.subplots(1, 2, squeeze=False)
        for ax, (title, ylabel, metric) in zip(axes[0], panels, strict=True):
            series = [
                (
                    model,
                    [
                        _cell(summary, model, v).field_hallucination_rate
                        if metric == "hallucination"
                        else _cell(summary, model, v).static_pass_rate["final"]
                        for v in variants
                    ],
                )
                for model in summary.models
            ]
            _bars(ax, variants, series)
            _style(ax, title, ylabel)
        handles, labels = axes[0][0].get_legend_handles_labels()
        fig.legend(handles, labels, loc="lower center", ncols=len(summary.models), frameon=False)
        fig.tight_layout(rect=(0, 0.08, 1, 1))
        return _svg(fig)


def render_charts(summary: SigmaBenchSummary) -> dict[str, str]:
    """Every chart, keyed by file name.

    Raises:
        ChartError: If there are more models or stages than distinguishable colours.
    """
    return {F1_CHART: f1_chart(summary), VALIDITY_CHART: validity_chart(summary)}
