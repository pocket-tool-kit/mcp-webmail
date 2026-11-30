"""Search conditions shared by the UI, saved folders and MCP."""
from typing import Literal

import re2
from pydantic import Field

from .config import StrictModel

FieldName = Literal["all", "subject", "body"]
MatchMode = Literal["literal", "wildcard", "regex"]
COLUMNS = {"all": ("subject", "sender", "body_text"), "subject": ("subject",), "body": ("body_text",)}


class SearchFolder(StrictModel):
    name: str = Field(min_length=1, max_length=100)
    query: str = Field(min_length=1, max_length=500)
    field: FieldName = "all"
    mode: MatchMode = "literal"
    account_id: str | None = None
    folder: str | None = None


def compile_pattern(query, mode):
    if mode == "wildcard":
        # Match a substring. Both wildcards also match line breaks.
        query = "".join(".*" if c == "*" else "." if c == "?" else re2.escape(c) for c in query)
    options = re2.Options()
    options.case_sensitive = False
    options.dot_nl = mode == "wildcard"
    options.log_errors = False
    try:
        return re2.compile(query, options=options)
    except re2.error:
        raise ValueError("正規表現が無効か、RE2で対応していない構文です。") from None
