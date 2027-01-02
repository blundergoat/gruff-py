"""Read Python comments for checks that act on suppression directives.

The scanner uses the source already read for analysis.
Only real comments can affect a finding or trigger a request for a reason.
"""

import io
import re
import tokenize
from dataclasses import dataclass
from functools import lru_cache

_TOOL_COMMENT = re.compile(r"(?:mypy|pyright|pylint|ruff|flake8|fmt|isort|type|ty|pragma|gruff)\s*:|(?:noqa|nosec|noinspection)\b", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class SourceComment:
    """Carry a Python comment and its line number to rules that inspect directives.

    The original token keeps its `#` for exact syntax checks.
    The stripped text is available to rules that read the comment's meaning.

    Attributes:
        line: One-based source line for the comment.
        raw: Raw comment text including the leading ``#``.
        body: Comment text with the leading marker stripped.
    """

    line: int
    raw: str
    body: str


@lru_cache(maxsize=1)
def source_tokens(source: str) -> tuple[tuple[tokenize.TokenInfo, ...], bool]:
    """Tokenize a file once for the rules that read its comments or count its code lines.

    Rules run file by file, so remembering only the latest file is enough.

    Args:
        source: Python source text.

    Returns:
        The tokens read before any failure, and whether the whole text was tokenized.
    """
    tokens: list[tokenize.TokenInfo] = []
    try:
        for token in tokenize.generate_tokens(io.StringIO(source).readline):
            tokens.append(token)
    except (tokenize.TokenError, SyntaxError):
        return tuple(tokens), False
    return tuple(tokens), True


@lru_cache(maxsize=1)
def scan_comments(source: str) -> tuple[SourceComment, ...]:
    """Return comment tokens to rules that match or explain suppression directives.
    Use the scan's existing source so decisions are tied to the same text the rules inspected.

    Args:
        source: Python source from the analysis unit. Empty source produces no comment tokens.

    Returns:
        Comment tokens with line numbers and stripped bodies. Strings containing # are ignored.
        If tokenization fails, the tuple contains only the comments read before the failure, possibly none.
    """
    comments: list[SourceComment] = []
    for token in source_tokens(source)[0]:
        if token.type == tokenize.COMMENT:
            raw = token.string
            comments.append(SourceComment(line=token.start[0], raw=raw, body=raw.removeprefix("#").strip()))
    return tuple(comments)


def is_tool_comment(body: str) -> bool:
    """Tell an instruction to a linter, type checker or formatter from a comment written for people.

    Args:
        body: Comment text without its leading ``#``.

    Returns:
        True for text such as ``noqa: F401`` or ``type: ignore``, which explains nothing to a reader.
    """
    return _TOOL_COMMENT.match(body.lstrip(": ")) is not None
