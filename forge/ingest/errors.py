"""Exceptions raised while fetching and converting threat reports."""

from forge.errors import ForgeError


class IngestError(ForgeError):
    """A report could not be fetched, read or converted to text."""
