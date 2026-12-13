"""Tests for how the Python parser turns each discovered file into an analysis unit before any rule runs.

- Parse diagnostics for files that cannot be read, hold a NUL byte, or nest too deeply to parse or walk.
- The no-tree fallback for Python files over the deep-scan budget.
- Byte-order-mark stripping for Python and text files.
"""

import ast
from pathlib import Path
from typing import Any

import pytest

from gruffpy.config.analysis_config import DeepScanBudget
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.python_parser import MAX_SYNTAX_TREE_DEPTH, PythonFileParser
from gruffpy.source.source_file import SourceFile


def test_ast_value_error_is_reported_as_parse_diagnostic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Report a ``ValueError`` from ``ast.parse`` as one parse diagnostic carrying its message, leaving no tree.

    Args:
        tmp_path: Holds the one-line module handed to the parser.
        monkeypatch: Replaces ``ast.parse`` with a stub that raises the malformed-node ValueError.

    Returns:
        None. Checks that the parser reports the stub's exact message once and produces no syntax tree.
    """
    source_path = tmp_path / "broken.py"
    source_path.write_text("value = 1\n", encoding="utf-8")

    def raise_value_error(*_args: Any, **_kwargs: Any) -> ast.AST:
        """Raise a fixed ValueError to exercise the parser's diagnostic path.

        Args:
            _args: Positional parser inputs accepted and ignored by the stub.
            _kwargs: Keyword parser inputs accepted and ignored by the stub.

        Returns:
            Never returns.

        Raises:
            ValueError: Always, with the fixed malformed-Constant message.
        """
        raise ValueError("field 'value' is required for Constant")

    monkeypatch.setattr(ast, "parse", raise_value_error)

    unit = PythonFileParser().parse(SourceFile(absolute_path=str(source_path), display_path="broken.py"))

    assert unit.tree is None
    assert len(unit.diagnostics) == 1
    assert unit.diagnostics[0].message == "field 'value' is required for Constant"


def test_nul_source_is_fatal_even_over_the_budget(tmp_path: Path) -> None:
    """Report a NUL byte as a fatal parse error even when the file is over the deep-scan budget that would otherwise skip its tree.

    Args:
        tmp_path: Directory holding the two-line Python fixture.

    Returns:
        None after checking the parse diagnostic and its source line.
    """
    source_path = tmp_path / "broken.py"
    source_path.write_bytes(b"value = 1\n# raw: \x00\n")
    unit = PythonFileParser().parse(
        SourceFile(absolute_path=str(source_path), display_path="broken.py"),
        DeepScanBudget(enabled=True, max_lines=1, max_bytes=1, override="cli"),
    )
    assert unit.tree is None
    assert [(note.type, note.line, note.non_fatal) for note in unit.diagnostics] == [("parse-error", 2, False)]


def _bounded_python_unit(tmp_path: Path) -> AnalysisUnit:
    """Exercise the parser fallback for Python source that exceeds a one-line CLI budget.

    Args:
        tmp_path: Directory the oversized source is written into.

    Returns:
        An analysis unit with no AST and a nonfatal bounded-deep-scan diagnostic.
    """
    source_path = tmp_path / "large.py"
    source_path.write_text("value = 1\nvalue = 2\n", encoding="utf-8")
    return PythonFileParser().parse(
        SourceFile(absolute_path=str(source_path), display_path="large.py"),
        DeepScanBudget(enabled=True, max_lines=1, max_bytes=10_000, override="cli"),
    )


def test_python_source_over_either_bound_degrades_before_ast(
    tmp_path: Path,
) -> None:
    """Leave no tree for a source over the line bound, without counting a parse error, and mark the unit as bounded.

    Args:
        tmp_path: Receives the two-line module parsed under a one-line budget.

    Returns:
        None. Checks that parsing marks the unit as bounded and leaves no tree or parse error.
    """
    unit = _bounded_python_unit(tmp_path)

    assert unit.tree is None
    assert unit.has_parse_errors() is False
    assert unit.is_deep_scan_bounded() is True


def test_bounded_python_source_reports_a_nonfatal_budget_diagnostic(
    tmp_path: Path,
) -> None:
    """Describe a bounded source with a non-fatal ``bounded-deep-scan`` diagnostic naming its size, the CLI limits and the analysis that ran.

    Args:
        tmp_path: Receives the oversized module for this parse.

    Returns:
        None. Checks the diagnostic type, nonfatal status, and exact message.
    """
    unit = _bounded_python_unit(tmp_path)

    assert unit.diagnostics[0].type == "bounded-deep-scan"
    assert unit.diagnostics[0].non_fatal is True
    assert (
        unit.diagnostics[0].message == "path=large.py; lines=2; bytes=20; maxLines=1; maxBytes=10000; override=cli. "
        "Text-level rules (size, sensitive-data, config) still ran; masking, block parsing, "
        "AST walking, and other deep script analysis were skipped."
    )


@pytest.mark.parametrize("separator", [b"\n", b"\r\n", b"\r"], ids=["lf", "crlf", "cr"])
def test_line_budget_counts_physical_lines_without_a_phantom_last_line(tmp_path: Path, separator: bytes) -> None:
    """Treat a two-line module at the exact budget as parseable under each newline convention.

    Args:
        tmp_path: Receives the Python module at the line limit.
        separator: Newline bytes used throughout the module, including after its last line.

    Returns:
        None. Checks for a real Python tree and an empty diagnostic list.
    """
    source_path = tmp_path / "module.py"
    source_path.write_bytes(separator.join((b"first = 1", b"second = 2", b"")))

    unit = PythonFileParser().parse(
        SourceFile(absolute_path=str(source_path), display_path="module.py"),
        DeepScanBudget(enabled=True, max_lines=2, max_bytes=10_000, override="cli"),
    )

    assert isinstance(unit.tree, ast.Module)
    assert unit.diagnostics == ()


def test_non_python_text_never_enters_deep_scan_guard(tmp_path: Path) -> None:
    """Return no tree and no diagnostic for a text file, even under a one-line, one-byte deep-scan budget.

    Args:
        tmp_path: Receives the two-line ``.env`` file parsed as text.

    Returns:
        None. Checks that parsing the text file leaves the tree absent and diagnostics empty under the configured budget.
    """
    source_path = tmp_path / ".env"
    source_path.write_text("A=1\nB=2\n", encoding="utf-8")

    unit = PythonFileParser().parse(
        SourceFile(absolute_path=str(source_path), display_path=".env", type="text"),
        DeepScanBudget(enabled=True, max_lines=1, max_bytes=1, override="config"),
    )

    assert unit.tree is None
    assert unit.diagnostics == ()


def test_read_error_omits_absolute_host_path(tmp_path: Path) -> None:
    """Keep host filesystem paths out of read-error diagnostics emitted for missing or unreadable files.

    Args:
        tmp_path: Temporary project directory holding the absent file path.

    Returns:
        None. Asserts the parse diagnostic describes the OS failure without exposing the absolute path.
    """
    missing_path = tmp_path / "gone.py"
    unit = PythonFileParser().parse(
        SourceFile(absolute_path=str(missing_path), display_path="gone.py", type="python"),
    )

    assert unit.tree is None
    assert len(unit.diagnostics) == 1
    assert unit.diagnostics[0].message.startswith("read error: ")
    assert str(tmp_path) not in unit.diagnostics[0].message


def test_python_file_with_byte_order_mark_parses_without_the_mark(tmp_path: Path) -> None:
    """Parse a Python module saved with a leading byte-order mark, as CPython runs it, and drop the mark from the source.

    Args:
        tmp_path: Receives the module written with a UTF-8 byte-order mark.

    Returns:
        None. Checks for a real Python tree, no diagnostics, and source text without the mark.
    """
    source_path = tmp_path / "module.py"
    source_path.write_bytes(b"\xef\xbb\xbfvalue = 1\n")

    unit = PythonFileParser().parse(SourceFile(absolute_path=str(source_path), display_path="module.py"))

    assert isinstance(unit.tree, ast.Module)
    assert unit.diagnostics == ()
    assert unit.source == "value = 1\n"


def test_text_file_with_byte_order_mark_loses_the_mark(tmp_path: Path) -> None:
    """Drop a leading byte-order mark from a text-only file, so text rules see its first line as written.

    Args:
        tmp_path: Receives the YAML file written with a UTF-8 byte-order mark.

    Returns:
        None. Checks that the text file has no tree, no diagnostics, and source text without the mark.
    """
    source_path = tmp_path / "config.yaml"
    source_path.write_bytes(b"\xef\xbb\xbfkey: value\n")

    unit = PythonFileParser().parse(
        SourceFile(absolute_path=str(source_path), display_path="config.yaml", type="text"),
    )

    assert unit.tree is None
    assert unit.diagnostics == ()
    assert unit.source == "key: value\n"


def _parse_chain(tmp_path: Path, terms: int) -> AnalysisUnit:
    """Parse ``x = 1 + 1 + ...``, whose tree is ``terms + 2`` levels deep: Module, Assign, one BinOp per extra term, a Constant.

    Args:
        tmp_path: Directory the chained module is written into.
        terms: Number of ``1`` literals joined by ``+``.

    Returns:
        The analysis unit the parser builds for the chained module.
    """
    source_path = tmp_path / "chain.py"
    source_path.write_text("x = " + " + ".join(["1"] * terms) + "\n", encoding="utf-8")
    return PythonFileParser().parse(SourceFile(absolute_path=str(source_path), display_path="chain.py"))


def test_syntax_tree_past_the_depth_limit_is_a_parse_error(tmp_path: Path) -> None:
    """Report a tree one level deeper than the rules can walk as a parse error and hand the rules no tree.

    Args:
        tmp_path: Receives the chained module one level past the limit.

    Returns:
        None. Checks for no tree and one parse-error diagnostic naming the limit.
    """
    unit = _parse_chain(tmp_path, MAX_SYNTAX_TREE_DEPTH - 1)

    assert unit.tree is None
    assert [diagnostic.type for diagnostic in unit.diagnostics] == ["parse-error"]
    assert unit.diagnostics[0].message == f"syntax tree nests more than {MAX_SYNTAX_TREE_DEPTH} levels deep, so gruff-py does not walk it"


@pytest.mark.parametrize("terms", [300, MAX_SYNTAX_TREE_DEPTH - 2], ids=["300-terms", "at-the-limit"])
def test_long_chain_within_the_depth_limit_still_parses(tmp_path: Path, terms: int) -> None:
    """Keep parsing a 300-term chain, which gruff-py analysed before the limit existed, and a chain exactly at the limit.

    Args:
        tmp_path: Receives the chained module.
        terms: Chain length; the deepest case makes a tree exactly ``MAX_SYNTAX_TREE_DEPTH`` levels deep.

    Returns:
        None. Checks for a real Python tree and no diagnostics.
    """
    unit = _parse_chain(tmp_path, terms)

    assert isinstance(unit.tree, ast.Module)
    assert unit.diagnostics == ()


@pytest.mark.parametrize("error", [RecursionError, MemoryError])
def test_parser_giving_up_on_deep_nesting_is_a_parse_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: type[Exception]) -> None:
    """Report the RecursionError or MemoryError that ``ast.parse`` raises on very deep nesting as a parse error.

    Args:
        tmp_path: Holds the one-line module handed to the parser.
        monkeypatch: Replaces ``ast.parse`` with a stub that raises ``error``.
        error: The exception CPython 3.11 or 3.12 raises when its parser gives up.

    Returns:
        None. Checks for no tree and one parse-error diagnostic.
    """
    source_path = tmp_path / "deep.py"
    source_path.write_text("value = 1\n", encoding="utf-8")

    def give_up(*_args: Any, **_kwargs: Any) -> ast.AST:
        """Raise the parametrized parser failure.

        Args:
            _args: Positional parser inputs accepted and ignored by the stub.
            _kwargs: Keyword parser inputs accepted and ignored by the stub.

        Returns:
            Never returns.

        Raises:
            Exception: Always, the parametrized RecursionError or MemoryError.
        """
        raise error()

    monkeypatch.setattr(ast, "parse", give_up)

    unit = PythonFileParser().parse(SourceFile(absolute_path=str(source_path), display_path="deep.py"))

    assert unit.tree is None
    assert [diagnostic.type for diagnostic in unit.diagnostics] == ["parse-error"]
    assert unit.diagnostics[0].message == "source nests too deeply for Python's parser"
