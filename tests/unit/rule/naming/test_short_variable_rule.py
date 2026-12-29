import ast

import pytest

from gruffpy.config.analysis_config import AnalysisConfig
from gruffpy.config.rule_settings import RuleSettings
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.rule.context import RuleContext
from gruffpy.rule.naming.short_variable_rule import ShortVariableRule
from gruffpy.source.source_file import SourceFile


def _unit(source: str, display_path: str = "x.py") -> AnalysisUnit:
    """Parse source, link every non-root AST node to its parent and wrap it as an analysis unit at display_path.

    Args:
        source: Python source to parse.
        display_path: Project-relative path of the unit; defaults to x.py.

    Returns:
        A unit at display_path whose AST nodes carry parent links.
    """
    tree = ast.parse(source)
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            child.parent = parent  # type: ignore[attr-defined]  # The fixture adds parent metadata outside the standard AST fields.
    return AnalysisUnit(
        file=SourceFile(absolute_path=f"/{display_path}", display_path=display_path, type="python"),
        source=source,
        tree=tree,
    )


def _ctx(options: dict | None = None) -> RuleContext:
    """Build a rule context with the short variable rule enabled.

    Args:
        options: Overrides for accepted short names. With None or an empty mapping, the rule uses its built-in accepted names.

    Returns:
        A context whose config enables the short variable rule with those options.
    """
    rule = ShortVariableRule()
    return RuleContext(
        project_root="/",
        config=AnalysisConfig(rules={rule.definition().id: RuleSettings(enabled=True, options=options or {})}),
    )


def test_q_variable_fires():
    """Report one finding for source whose only statement assigns q.

    Returns:
        None after checking that the assignment to q produces one finding.
    """
    src = "q = 1\n"
    findings = ShortVariableRule().analyse(_unit(src), _ctx())
    assert len(findings) == 1


def test_short_variable_in_test_file_is_skipped():
    """Report nothing for a one-letter variable in a test file.

    Returns:
        None after checking that the one-letter assignment in tests/test_example.py produces no findings.
    """
    src = "def test_example():\n    d = {}\n    assert d == {}\n"
    findings = ShortVariableRule().analyse(_unit(src, display_path="tests/test_example.py"), _ctx())
    assert findings == []


def test_i_does_not_fire():
    """Report nothing for i.

    Returns:
        None after checking that assigning to i produces no findings.
    """
    src = "i = 0\n"
    findings = ShortVariableRule().analyse(_unit(src), _ctx())
    assert findings == []


def test_x_does_not_fire():
    """Report nothing for x.

    Returns:
        None after checking that assigning to x produces no findings.
    """
    src = "x = 1\n"
    findings = ShortVariableRule().analyse(_unit(src), _ctx())
    assert findings == []


def test_underscore_does_not_fire():
    """Report nothing for _.

    Returns:
        None after checking that assigning to the underscore name produces no findings.
    """
    src = "_ = compute()\n"
    findings = ShortVariableRule().analyse(_unit(src), _ctx())
    assert findings == []


def test_two_char_does_not_fire():
    """Report nothing for the two-letter name qq.

    Returns:
        None after checking that assigning to qq produces no findings.
    """
    src = "qq = 1\n"
    findings = ShortVariableRule().analyse(_unit(src), _ctx())
    assert findings == []


def test_tuple_assignment_each_checked():
    """Report each of a, b and q from one tuple assignment.

    Returns:
        None after checking the exact set of reported names from the tuple assignment.
    """
    src = "a, b, q = 1, 2, 3\n"
    findings = ShortVariableRule().analyse(_unit(src), _ctx())
    names = {f.metadata["identifier"] for f in findings}
    assert names == {"a", "b", "q"}


def test_configurable_accepted_list():
    """Report only r when the acceptedShortNames option accepts q.

    Returns:
        None after checking that accepting q leaves r as the only reported name.
    """
    src = "q = 1\nr = 2\n"
    findings = ShortVariableRule().analyse(_unit(src), _ctx(options={"acceptedShortNames": ["q"]}))
    names = {f.metadata["identifier"] for f in findings}
    assert names == {"r"}


def test_ann_assign_fires():
    """Report one finding for source whose only statement is an annotated assignment to q.

    Returns:
        None after checking that the annotated assignment to q produces one finding.
    """
    src = "q: int = 1\n"
    findings = ShortVariableRule().analyse(_unit(src), _ctx())
    assert len(findings) == 1


def test_function_param_does_not_fire():
    """Report nothing for a one-letter parameter.

    Returns:
        None after checking that the one-letter parameter produces no findings.
    """
    # Parameters are out of scope for this rule.
    src = "def f(q): return q\n"
    findings = ShortVariableRule().analyse(_unit(src), _ctx())
    assert findings == []


@pytest.mark.parametrize(
    "display_path, exempt",
    [
        ("test/helpers.py", True),
        ("pkg/test/helpers.py", True),
        ("pkg\\Test\\helpers.py", True),
        ("testing/helpers.py", True),
        ("pkg/test_helpers.py", True),
        ("pkg/latest/helpers.py", False),
    ],
    ids=["root-test-dir", "nested-test-dir", "windows-mixed-case-test-dir", "testing-dir", "test-prefixed-file", "production-dir"],
)
def test_conventional_test_files_are_exempt(display_path: str, exempt: bool) -> None:
    """Exempt every file that the documentation rules also treat as a test, but not production code.

    Args:
        display_path: Path of the analysed file; the cases vary its directory and file name.
        exempt: Whether that path should suppress every finding.

    Returns:
        None after checking whether the path yields an empty findings list as expected.
    """
    findings = ShortVariableRule().analyse(_unit("q = 1\n", display_path), _ctx())
    assert (not findings) is exempt


@pytest.mark.parametrize(
    "source, exempt",
    [
        ('from typing import TypeVar\nT = TypeVar("T")\n', True),
        ('import typing\nK = typing.TypeVar("K")\n', True),
        ('import typing as t\nT = t.TypeVar("T")\n', True),
        ('if TYPE_CHECKING:\n    import typing_extensions as te\n    P = te.ParamSpec("P")\n', True),
        ('from typing import ParamSpec\nP = ParamSpec("P")\n', True),
        ('import typing_extensions\nP = typing_extensions.ParamSpec("P")\n', True),
        ('from typing import TypeVarTuple\nS = TypeVarTuple("S")\n', True),
        ('import typing\nS = typing.TypeVarTuple("S")\n', True),
        ('from typing import Any, TypeVar\nT: Any = TypeVar("T")\n', True),
        ('import custom_mod\nT = custom_mod.TypeVar("T")\n', False),
        ('T = other("T")\n', False),
    ],
    ids=[
        "bare-typevar",
        "typing-qualified-typevar",
        "typing-under-another-name",
        "typing-extensions-for-type-checkers",
        "bare-paramspec",
        "typing-extensions-paramspec",
        "bare-typevartuple",
        "typing-qualified-typevartuple",
        "annotated-typevar",
        "unrelated-module-typevar",
        "ordinary-single-char-call",
    ],
)
def test_typing_parameter_bindings_are_exempt(source: str, exempt: bool) -> None:
    """Exempt PEP 484 TypeVar, ParamSpec and TypeVarTuple bindings while still flagging unrelated single-character assignments.

    Args:
        source: Module source holding one single-character assignment or annotated assignment.
        exempt: Whether the rule should produce no findings for that source.

    Returns:
        None. Asserts that findings are absent exactly when exempt is true.
    """
    findings = ShortVariableRule().analyse(_unit(source), _ctx())
    assert (not findings) is exempt


def test_repeated_assignment_is_reported_once_per_scope() -> None:
    """Report a short name once in each function, because one rename fixes every assignment there.

    Returns:
        None after checking the reported lines for two functions that both assign q.
    """
    src = "def f():\n    q = 1\n    q = 2\ndef g():\n    q = 3\n"
    findings = ShortVariableRule().analyse(_unit(src), _ctx())
    assert [finding.line for finding in findings] == [2, 5]


def test_colour_parts_are_plain_only_when_unpacked_together() -> None:
    """Accept `r, g, b` in one assignment and later in that function, but report the same letters on their own.

    Returns:
        None after checking the reported names of each function.
    """
    src = "def f(colour):\n    r, g, b, a = colour\n    r = r / a\ndef g(pair):\n    r, g = pair\n    b = 1\n"
    findings = ShortVariableRule().analyse(_unit(src), _ctx())
    assert [(finding.symbol, finding.line) for finding in findings] == [("r", 5), ("g", 5), ("b", 6)]
