"""Base exception hierarchy for Sigma Forge.

Every module defines its own exception types deriving from :class:`ForgeError`, so the
CLI can catch one base class, print an actionable message and exit non-zero, while
library callers can still catch narrowly.
"""


class ForgeError(Exception):
    """Base class for all errors raised deliberately by Sigma Forge."""
