"""Convert one Sigma rule to KQL with pySigma-backend-kusto (runs in toolchains/kusto).

This script runs inside the isolated pySigma 1.x environment of ``toolchains/kusto``
(ADR 0020), never inside Sigma Forge's own environment. Sigma Forge starts it as a
subprocess with a fixed argument list:

    toolchains/kusto/.venv/bin/python toolchains/kusto/kql_convert.py PIPELINE

The rule's YAML is read from stdin (at most 1 MiB). The answer is one JSON object on
stdout: ``{"queries": [...]}`` on success (exit 0) or ``{"error": "..."}`` when pySigma
rejects the rule or the pipeline cannot map it (exit 1), including the ``ValueError`` and
``NotImplementedError`` the Kusto backend raises for some rules. Any other failure is a crash
with a traceback on stderr (exit 2 or higher), which Sigma Forge reports as such.

Versions checked: pySigma 1.5.1, pySigma-backend-kusto 1.0.1 (toolchains/kusto/uv.lock).
"""

import json
import sys
from collections.abc import Callable
from typing import Final

from sigma.backends.kusto import KustoBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError
from sigma.pipelines.azuremonitor import azure_monitor_pipeline
from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline
from sigma.pipelines.sentinelasim import sentinel_asim_pipeline
from sigma.processing.pipeline import ProcessingPipeline

MAX_RULE_BYTES: Final = 1024 * 1024
PIPELINES: Final[dict[str, Callable[[], ProcessingPipeline]]] = {
    "microsoft_xdr": microsoft_xdr_pipeline,
    "azure_monitor": azure_monitor_pipeline,
    "sentinel_asim": sentinel_asim_pipeline,
}


def convert(rule_yaml: str, pipeline: str) -> list[str]:
    """Convert ``rule_yaml`` with the named pipeline and the Kusto backend.

    Raises:
        SigmaError: If the rule is invalid or the pipeline cannot map it.
        ValueError: If the event-ID table mapping meets a non-integer EventID.
        NotImplementedError: If the backend does not support a rule feature.
    """
    backend = KustoBackend(PIPELINES[pipeline]())
    return [str(query) for query in backend.convert(SigmaCollection.from_yaml(rule_yaml))]


def _answer(payload: dict[str, object], code: int) -> int:
    sys.stdout.write(json.dumps(payload) + "\n")
    return code


def main(argv: list[str]) -> int:
    """Read the rule from stdin, convert it and print the JSON answer."""
    if len(argv) != 1 or argv[0] not in PIPELINES:
        return _answer({"error": f"usage: kql_convert.py {{{','.join(PIPELINES)}}}"}, 1)
    rule_yaml = sys.stdin.read(MAX_RULE_BYTES + 1)
    if len(rule_yaml) > MAX_RULE_BYTES:
        return _answer({"error": f"rule is larger than {MAX_RULE_BYTES} bytes"}, 1)
    try:
        queries = convert(rule_yaml, argv[0])
    except (SigmaError, NotImplementedError, ValueError) as exc:
        # pySigma-backend-kusto 1.0.1 also rejects rules with plain exceptions: its
        # event-ID table mapping calls int() on the EventID value, so a wildcard such as
        # "*4660*" raises ValueError, and unsupported features raise NotImplementedError.
        # Each one means this rule has no KQL, not that the toolchain is broken.
        return _answer({"error": f"{type(exc).__name__}: {exc}"}, 1)
    return _answer({"queries": queries}, 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
