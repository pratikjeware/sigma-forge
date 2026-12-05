"""Self-check of the Sigma toolchain (pySigma and the Splunk backend).

M0's acceptance requires that Sigma-to-SIEM conversion works. ``forge doctor`` calls
:func:`check_splunk_conversion` on a small built-in rule so a broken install is caught
before any LLM work starts. The rule is authored for this project (not copied from
SigmaHQ) and uses the generic ``process_creation`` logsource.

API verified against pySigma 2.x / pySigma-backend-splunk 3.x source:
``SigmaCollection.from_yaml`` and ``Backend.convert(collection) -> list[str]``.
"""

from typing import Final

# Imported from its defining module: the package __init__ re-exports it without __all__,
# which mypy --strict treats as private.
from sigma.backends.splunk.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError

from forge.errors import ForgeError

CANARY_RULE: Final = """\
title: Sigma Forge Toolchain Canary
id: 5f0c6a52-1b1e-4f43-9d55-2f2b7a1e0c11
status: test
description: Built-in rule used by `forge doctor` to confirm Sigma conversion works.
author: Sigma Forge contributors
date: 2026-12-05
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\\\powershell.exe'
        CommandLine|contains: ' -enc '
    condition: selection
level: low
"""


class ToolchainError(ForgeError):
    """Raised when the Sigma toolchain cannot parse or convert a rule."""


def convert_to_splunk(rule_yaml: str) -> list[str]:
    """Convert Sigma rule YAML to Splunk SPL queries using pySigma.

    Args:
        rule_yaml: One or more Sigma rules as YAML text.

    Returns:
        One SPL query per rule.

    Raises:
        ToolchainError: If the YAML is not a valid Sigma rule or conversion fails.

    Example:
        >>> convert_to_splunk(CANARY_RULE)[0].startswith("Image=")
        True
    """
    try:
        collection = SigmaCollection.from_yaml(rule_yaml)
        queries = SplunkBackend().convert(collection)
    except SigmaError as exc:
        msg = f"pySigma could not convert the rule: {exc}"
        raise ToolchainError(msg) from exc
    if not isinstance(queries, list) or not all(isinstance(q, str) for q in queries):
        msg = f"Splunk backend returned unexpected output type {type(queries).__name__}"
        raise ToolchainError(msg)
    return queries


def check_splunk_conversion() -> str:
    """Convert the built-in canary rule and return the resulting SPL query.

    Raises:
        ToolchainError: If conversion fails or yields no query.
    """
    queries = convert_to_splunk(CANARY_RULE)
    if len(queries) != 1:
        msg = f"Expected one SPL query from the canary rule, got {len(queries)}"
        raise ToolchainError(msg)
    return queries[0]
