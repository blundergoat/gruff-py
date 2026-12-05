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


_STYLE_MAP: dict[_dp.DocstringStyle, DocstringStyle] = {
    _dp.DocstringStyle.GOOGLE: DocstringStyle.GOOGLE,
    _dp.DocstringStyle.NUMPYDOC: DocstringStyle.NUMPY,
    _dp.DocstringStyle.REST: DocstringStyle.SPHINX,
    _dp.DocstringStyle.EPYDOC: DocstringStyle.SPHINX,
}

# ReST's parser splits inline types on whitespace. Its separate :type field retains the original spelling.
_TYPED_SPHINX_PARAM = re.compile(r"^:param[ \t]+([^:\n]+?)[ \t]+((?:\\?\*){0,2}[^\W\d]\w*):", re.MULTILINE)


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
    try:
        raw = _dp.parse(text)
    except _dp.ParseError:
        return None

    if not raw.meta and ":param " in text:
        expanded, count = _TYPED_SPHINX_PARAM.subn(r":type \2: \1\n:param \2:", inspect.cleandoc(text))
        if count:
            # Keep the original parse if another ReST field is malformed.
            with suppress(_dp.ParseError):
                raw = _dp.parse(expanded, style=_dp.DocstringStyle.REST)

    style = _STYLE_MAP.get(raw.style, DocstringStyle.UNKNOWN) if raw.style else DocstringStyle.UNKNOWN

    parameters: list[DocstringField] = []
    for param in raw.params:
        names = [param.arg_name]
        if style is DocstringStyle.NUMPY and "," in param.arg_name:
            group = [name.strip() for name in param.arg_name.split(",")]
            if all(name.isidentifier() for name in group):
                names = group
        elif raw.style is _dp.DocstringStyle.REST:
            names = [param.arg_name.replace(r"\*", "*").lstrip("*")]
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
