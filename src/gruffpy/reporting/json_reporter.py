"""Serializes an :class:`AnalysisReport` into canonical v3 JSON text.

Owns the byte-for-byte JSON projection of an analysis run - 4-space indent,
ASCII-escaped non-ASCII, and unescaped forward slashes - so this port emits
documents identical to gruff-php and the other siblings. The rendering contract
and its float-coercion rules live on :class:`JsonReporter` below.
"""

import json
import math
from collections.abc import Callable
from json.encoder import encode_basestring_ascii as _quote
from typing import Any

from gruffpy.analysis.report import AnalysisReport


class JsonReporter:
    """Renders an AnalysisReport to JSON.

    Matches gruff-php's `json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)`
    output: 4-space indent, ASCII-escaped non-ASCII, slashes NOT escaped.
    """

    def render(self, report: AnalysisReport) -> str:
        """Serialize the report's gruff.analysis.v3 projection as JSON.

        Use four-space indentation, ASCII escaping and unescaped slashes; emit finite integral floats as integers for PHP compatibility.

        Args:
            report: Report whose canonical analysis projection is serialized.

        Returns:
            Pretty-printed JSON document with a trailing newline.
        """
        return render_indented(report.to_dict()) + "\n"

    def render_summary(self, report: AnalysisReport) -> str:
        """Render the exact findings-free gruff.summary.v3 projection.

        Args:
            report: Report whose canonical summary projection is serialized without findings.

        Returns:
            Pretty-printed summary projection with a trailing newline.
        """
        return render_indented(report.to_summary_dict()) + "\n"


def _php_json_value(value: Any) -> Any:
    """Turn every finite integral float in a report projection into an int, matching gruff-php's JSON output.

    json.dumps then writes such values without a trailing .0, the way gruff-php does. Dicts and lists are rebuilt rather than mutated, and dict keys
    are kept as they are. Tuples come back as lists. Non-finite floats, floats with a fractional part, and all other scalars pass through unchanged.

    Args:
        value: A projection from AnalysisReport.to_dict or AnalysisReport.to_summary_dict, or any value nested inside one, seen during the recursive
            walk.

    Returns:
        A structure of the same shape in which dicts and lists are new containers, tuples become lists, and integral finite floats become ints; every
        other leaf value is the input object itself.
    """
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        return int(value)
    if isinstance(value, dict):
        return {key: _php_json_value(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_php_json_value(item) for item in value]
    return value


def render_indented(value: Any) -> str:
    """Write a payload as ``json.dumps(..., indent=4)`` would, with whole floats as integers.

    Python writes indented JSON with an encoder that passes every token through one generator per nesting level. Appending to one list
    gives the same text in less time.

    Args:
        value: Payload of dictionaries with text keys, lists, tuples and JSON scalars.

    Returns:
        The JSON text, without a final newline.
    """
    parts: list[str] = []
    _append_json(value, "\n", parts.append)
    return "".join(parts)


def _append_json(value: Any, line_break: str, add: Callable[[str], None]) -> None:
    """Append one value's JSON text.

    Args:
        value: Value to write.
        line_break: Newline plus the indentation of the line that holds the value.
        add: Receives each piece of text.

    Returns:
        None. Writes the value through the callback.

    Raises:
        TypeError: A report key is not text.
    """
    if value.__class__ is str:
        add(_quote(value))
    elif isinstance(value, dict):
        if not value:
            add("{}")
            return
        inner = line_break + "    "
        separator = "{" + inner
        for key, item in value.items():
            if key.__class__ is not str:
                raise TypeError("report keys must be text")
            item_class = item.__class__
            if item_class is str:
                add(f"{separator}{_quote(key)}: {_quote(item)}")
            elif item is None:
                add(f"{separator}{_quote(key)}: null")
            elif item_class is int:
                add(f"{separator}{_quote(key)}: {item}")
            else:
                add(f"{separator}{_quote(key)}: ")
                _append_json(item, inner, add)
            separator = "," + inner
        add(line_break + "}")
    elif isinstance(value, list | tuple):
        if not value:
            add("[]")
            return
        inner = line_break + "    "
        separator = "[" + inner
        for item in value:
            add(separator)
            _append_json(item, inner, add)
            separator = "," + inner
        add(line_break + "]")
    else:
        add(json.dumps(_php_json_value(value)))
