"""Sigma Forge: an evaluated LLM pipeline from threat intel to tested Sigma detections.

The package is organised by pipeline stage (see ``docs/architecture.md``). Milestone M0
ships the foundations: typed configuration, structured logging, an Ollama client with
JSON-schema structured output and response caching, a Sigma toolchain self-check and the
``forge`` CLI. Milestone M1 adds labelled attack datasets (``forge.datasets``) and a
SQLite-backed Sigma execution engine (``forge.execute``).
"""

from importlib.metadata import version

__all__ = ["__version__"]

__version__: str = version("sigma-forge")
