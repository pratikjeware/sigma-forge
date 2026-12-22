"""Provenance records shared by field dictionaries and event catalogues."""

import datetime
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field


class DictionarySource(BaseModel):
    """Where a dictionary's entries come from.

    Attributes:
        title: What the source is.
        url: A link (or repository path) to it.
        checked: The date it was read.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    title: Annotated[str, Field(max_length=300)]
    url: Annotated[str, Field(max_length=500)]
    checked: datetime.date
