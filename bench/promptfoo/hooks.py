"""promptfoo entry points for the Sigma Forge prompt suite.

promptfoo imports this file by path (``file://hooks.py:<function>``); the logic lives in
:mod:`forge.bench.prompt_suite`, which is typed and unit tested. Run the suite with
``scripts/prompt_suite.sh`` so promptfoo uses the project's Python environment.
"""

from forge.bench.prompt_suite import call_api, get_assert, prompt

__all__ = ["call_api", "get_assert", "prompt"]
