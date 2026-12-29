"""Docstring parsing wrapper for the documentation pillar.

Defined by ADR-005. Rules in this pillar consume :func:`parse_docstring` and
:class:`ParsedDocstring` from here; the third-party ``docstring_parser`` library
is imported only by this module so the dependency has exactly one swap point.
"""

import ast
import inspect
import re
from contextlib import suppress
from dataclasses import dataclass
from enum import StrEnum

import docstring_parser as _dp


class DocstringStyle(StrEnum):
    GOOGLE = "google"
    NUMPY = "numpy"
    SPHINX = "sphinx"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class DocstringField:
    """One field entry inside a parsed docstring.

    For ``@param`` style entries, *name* is the parameter name and *type_hint*
    is the documented type if any. For ``@return`` / ``Returns:`` entries,
    *name* is ``None`` and *type_hint* / *description* carry the documented
    return shape. For ``@raises`` / ``Raises:`` entries, *name* is the
    exception class name and *type_hint* is ``None``.

    Attributes:
        name: Parameter or exception name, or None for return entries.
        type_hint: Documented type string, if present.
        description: Documented field description, if present.
    """

    name: str | None
    type_hint: str | None
    description: str | None


@dataclass(frozen=True, slots=True)
class ParsedDocstring:
    """Normalised view over a docstring across all supported styles.

    Attributes:
        summary: Short description, if present.
        description: Long description, if present.
        params: Documented parameter fields.
        returns: Documented return field, if present.
        raises: Documented exception fields.
        style: Parser-detected docstring style.
    """

    summary: str | None
    description: str | None
    params: tuple[DocstringField, ...]
    returns: DocstringField | None
    raises: tuple[DocstringField, ...]
    style: DocstringStyle


# In the library's own order, because the first style wins a tie.
_STYLE_MAP: dict[_dp.DocstringStyle, DocstringStyle] = {
    _dp.DocstringStyle.REST: DocstringStyle.SPHINX,
    _dp.DocstringStyle.GOOGLE: DocstringStyle.GOOGLE,
    _dp.DocstringStyle.NUMPYDOC: DocstringStyle.NUMPY,
    _dp.DocstringStyle.EPYDOC: DocstringStyle.SPHINX,
}

# ReST's parser splits inline types on whitespace. Its separate :type field retains the original spelling.
# The type is matched word by word, so a long run of spaces cannot slow the search down.
_TYPED_SPHINX_PARAM = re.compile(r"^:param[ \t]+([^: \t\n]+(?:[ \t]+[^: \t\n]+)*?)[ \t]+((?:\\?\*){0,2}[^\W\d]\w*):", re.MULTILINE)


def _plain_param_name(name: str) -> str:
    """Strip the docstring markup around a parameter name so it can match the signature.

    Args:
        name: Name as docstring_parser reads it, such as ``class\\_``, ``* compiler``, ``as_uuid=True`` or ``payload(dict)``.

    Returns:
        The name without its list bullet, backslash escapes, default value, type or backticks.
        Empty for prose the parser took for an entry, such as ``See https``, because it is not a Python name.
    """
    bare = re.sub(r"^[*+\-\u2022]\s+", "", name.strip()).replace("\\", "")
    bare = re.split(r"[=(]", bare, maxsplit=1)[0].strip().strip("`")
    return bare if bare.lstrip("*").isidentifier() else ""


def _parse_any_style(text: str) -> _dp.Docstring | None:
    """Parse with each style and keep the result that found the most parameters, results and exceptions.

    docstring_parser's own choice counts every field, so a prose line that opens with ``:class:`` can win over an ``Args:`` section.

    Args:
        text: Docstring text to parse.

    Returns:
        The best parse, the first one on a tie, or None when every style rejects the text.
    """
    parses: list[_dp.Docstring] = []
    for style in _STYLE_MAP:
        with suppress(_dp.ParseError):
            parses.append(_dp.parse(text, style=style))
    return max(parses, key=lambda raw: (len(raw.params) + len(raw.raises) + len(raw.many_returns), len(raw.meta)), default=None)


def parse_docstring(text: str) -> ParsedDocstring | None:
    """Parse docstring text with style auto-detection.

    Return the summary, description, detected style and normalized parameter, return and raises fields.
    Empty or whitespace-only text and parser _dp.ParseError failures return None so field-mismatch rules can skip this docstring.

    Args:
        text: Raw docstring text to parse.

    Returns:
        Parsed docstring fields and style, or None when the text is blank or the parser raises ParseError.
    """
    if not text or not text.strip():
        return None
    raw = _parse_any_style(text)
    if raw is None:
        return None

    if not raw.meta and ":param" in text:
        expanded, count = _TYPED_SPHINX_PARAM.subn(r":type \2: \1\n:param \2:", inspect.cleandoc(text))
        if count:
            # Keep the original parse if another ReST field is malformed.
            with suppress(_dp.ParseError):
                raw = _dp.parse(expanded, style=_dp.DocstringStyle.REST)

    style = _STYLE_MAP.get(raw.style, DocstringStyle.UNKNOWN) if raw.style else DocstringStyle.UNKNOWN

    parameters: list[DocstringField] = []
    for param in raw.params:
        # One entry can describe several parameters, as in ``x, y: Offsets``.
        names = [_plain_param_name(name) for name in param.arg_name.split(",")]
        if raw.style is _dp.DocstringStyle.REST:
            names = [name.lstrip("*") for name in names]
        if all(names):
            parameters.extend(DocstringField(name, param.type_name, param.description) for name in names)
    returns: DocstringField | None = None
    if raw.returns is not None:
        returns = DocstringField(
            name=None,
            type_hint=raw.returns.type_name,
            description=raw.returns.description,
        )
    raises = tuple(DocstringField(name=r.type_name, type_hint=None, description=r.description) for r in raw.raises)

    return ParsedDocstring(
        summary=raw.short_description,
        description=raw.long_description,
        params=tuple(parameters),
        returns=returns,
        raises=raises,
        style=style,
    )


_DocstringHostNode = ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef


def extract_docstring(node: _DocstringHostNode) -> str | None:
    """Return the raw docstring text for a supported AST node.

    Wrap ast.get_docstring so docs rules import one helper module rather than mixing stdlib and parser calls.

    Args:
        node: Module, class, function, or async function node to inspect.

    Returns:
        Raw docstring text, or None when the node has no docstring.
    """
    return ast.get_docstring(node, clean=False)
