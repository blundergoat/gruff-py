import ast

import pytest

from gruffpy.config.analysis_config import AnalysisConfig
from gruffpy.config.rule_settings import RuleSettings
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.rule.context import RuleContext
from gruffpy.rule.waste.empty_function_rule import EmptyFunctionRule
from gruffpy.source.source_file import SourceFile


def _unit(source: str, display_path: str = "x.py") -> AnalysisUnit:
    """Parse source, link every non-root AST node to its parent and wrap the result as an analysis unit.

    Args:
        source: Python module source to parse.
        display_path: Path the unit displays; its absolute path is the same path under /.

    Returns:
        An analysis unit whose non-root tree nodes carry parent links.
        Attaching links can overwrite parents on shared AST operator and context nodes, including nodes in previously parsed trees.
    """
    tree = ast.parse(source)
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            child.parent = parent  # type: ignore[attr-defined]  # The rule uses this extra AST attribute to find enclosing nodes.
    return AnalysisUnit(
        file=SourceFile(absolute_path=f"/{display_path}", display_path=display_path, type="python"),
        source=source,
        tree=tree,
    )


def _ctx_for(rule_id: str, scan_scope: str = "full-project", *, has_unparsed_files: bool = False) -> RuleContext:
    """Build a context whose config holds only the given rule's settings, with that rule enabled.

    Args:
        rule_id: Identifier of the rule to enable.
        scan_scope: Whether the scan covered the whole project or only part of it.
        has_unparsed_files: Whether a scanned file could not be parsed.

    Returns:
        A context rooted at / with that one-rule config.
    """
    return RuleContext(
        project_root="/",
        config=AnalysisConfig(rules={rule_id: RuleSettings(enabled=True)}),
        scan_scope=scan_scope,
        has_unparsed_files=has_unparsed_files,
    )


def test_empty_function_pass_fires():
    """Report one finding, naming f, for a function whose body is only pass.

    Returns:
        None. Asserts that a pass-only function produces one finding naming f.
    """
    src = "def f():\n    pass\n"
    findings = EmptyFunctionRule().analyse_project([_unit(src)], _ctx_for("waste.empty-function"))
    assert len(findings) == 1
    assert findings[0].symbol == "f"


def test_empty_function_ellipsis_fires():
    """Report one finding for a function whose body is only an ellipsis.

    Returns:
        None. Asserts that an ellipsis-only function produces one finding.
    """
    src = "def f():\n    ...\n"
    findings = EmptyFunctionRule().analyse_project([_unit(src)], _ctx_for("waste.empty-function"))
    assert len(findings) == 1


def test_abstract_method_does_not_fire():
    """Report nothing for an @abstractmethod whose body is an ellipsis.

    Returns:
        None. Asserts that an abstract method with an ellipsis body produces no findings.
    """
    src = "from abc import ABC, abstractmethod\nclass A(ABC):\n    @abstractmethod\n    def m(self): ...\n"
    findings = EmptyFunctionRule().analyse_project([_unit(src)], _ctx_for("waste.empty-function"))
    assert findings == []


def test_overload_stub_does_not_fire():
    """Report nothing for an @overload stub followed by its implementation.

    Returns:
        None. Asserts that an overload stub followed by its implementation produces no findings.
    """
    src = "from typing import overload\n@overload\ndef f(x: int) -> int: ...\ndef f(x): return x\n"
    findings = EmptyFunctionRule().analyse_project([_unit(src)], _ctx_for("waste.empty-function"))
    assert findings == []


def test_protocol_method_stub_does_not_fire():
    """Report nothing for a Protocol method whose body is an ellipsis.

    Returns:
        None. Asserts that a Protocol method with an ellipsis body produces no findings.
    """
    src = "from typing import Protocol\nclass P(Protocol):\n    def m(self):\n        ...\n"
    findings = EmptyFunctionRule().analyse_project([_unit(src)], _ctx_for("waste.empty-function"))
    assert findings == []


def test_pytest_fixture_does_not_fire():
    """Report nothing for a pytest.fixture function whose body is an ellipsis.

    Returns:
        None. Asserts that a pytest fixture with an ellipsis body produces no findings.
    """
    src = "import pytest\n@pytest.fixture\ndef setup():\n    ...\n"
    findings = EmptyFunctionRule().analyse_project([_unit(src)], _ctx_for("waste.empty-function"))
    assert findings == []


def test_function_with_body_does_not_fire():
    """Report nothing for a function that returns a value.

    Returns:
        None. Asserts that a function returning a value produces no findings.
    """
    src = "def f():\n    return 1\n"
    findings = EmptyFunctionRule().analyse_project([_unit(src)], _ctx_for("waste.empty-function"))
    assert findings == []


def test_function_with_docstring_and_pass_fires():
    """Report one finding for a function whose body is a docstring and pass.

    Returns:
        None. Asserts that a function containing only a docstring and pass produces one finding.
    """
    # Docstring + pass should still count as empty (the docstring is just a comment for the purposes of this rule).
    src = '''def f():
    """A function."""
    pass
'''
    findings = EmptyFunctionRule().analyse_project([_unit(src)], _ctx_for("waste.empty-function"))
    assert len(findings) == 1


def test_test_double_empty_method_does_not_fire():
    """Report nothing for the empty close method of a FakeTerminal class in a file under tests/.

    Returns:
        None. Asserts that the empty FakeTerminal.close method produces no findings under tests/.
    """
    src = "class FakeTerminal:\n    def close(self):\n        pass\n"
    findings = EmptyFunctionRule().analyse_project(
        [_unit(src, "tests/unit/test_terminal.py")],
        _ctx_for("waste.empty-function"),
    )
    assert findings == []


def test_production_test_double_name_still_fires():
    """Report one finding for the empty close method of a FakeTerminal class in a file under src/.

    Returns:
        None. Asserts that the fixture with an empty FakeTerminal.close method under src/ produces one finding.
    """
    src = "class FakeTerminal:\n    def close(self):\n        pass\n"
    findings = EmptyFunctionRule().analyse_project(
        [_unit(src, "src/gruffpy/terminal.py")],
        _ctx_for("waste.empty-function"),
    )
    assert len(findings) == 1


@pytest.mark.parametrize(
    "source, exempt",
    [
        (
            'from pluggy import HookspecMarker\nhookspec = HookspecMarker("pytest")\n'
            'def pytest_exception_interact(node):\n    """Plugin hook specification."""\n',
            True,
        ),
        ('def pytest_exception_interact(node):\n    """Plugin hook specification."""\n', False),
        (
            'from elsewhere import HookspecMarker\nhookspec = HookspecMarker("pytest")\n'
            'def pytest_exception_interact(node):\n    """Plugin hook specification."""\n',
            False,
        ),
        ('from pluggy import HookspecMarker\nhookspec = HookspecMarker("pytest")\ndef ordinary(node):\n    """Unimplemented function."""\n', False),
        ("from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    def instance_dict(instance): ...\n", True),
        ('import typing\nif typing.TYPE_CHECKING:\n    async def instance_dict(instance):\n        """Typing declaration."""\n        ...\n', True),
        ("if TYPE_CHECKING:\n    pass\nelse:\n    def instance_dict(instance): ...\n", False),
        ("if TYPE_CHECKING:\n    def instance_dict(instance): pass\n", False),
        ("if DEBUG:\n    def instance_dict(instance): ...\n", False),
    ],
    ids=[
        "pluggy-hookspec",
        "hook-name-without-marker",
        "non-pluggy-marker",
        "pluggy-marker-ordinary-function",
        "type-checking-stub",
        "typing-attribute-async-stub",
        "type-checking-else-branch",
        "type-checking-pass-body",
        "unrelated-guard",
    ],
)
def test_source_proven_declarations(source: str, exempt: bool) -> None:
    """Report nothing for a pluggy hook specification or an ellipsis stub under TYPE_CHECKING, and findings for each near miss.

    Args:
        source: Module source with one empty function: a hook specification, a type-checking stub or a near miss of either.
        exempt: Whether the rule should report nothing.

    Returns:
        None. Asserts that findings are absent exactly when exempt is true.
    """
    findings = EmptyFunctionRule().analyse_project([_unit(source)], _ctx_for("waste.empty-function"))
    assert (not findings) is exempt


def test_nested_inner_test_double_class_exempts_its_method():
    """Report nothing for the empty method of a FakeClient class nested in a plain class, in a test file.

    Returns:
        None. Asserts that an empty method on a nested FakeClient in a test file produces no findings.
    """
    src = "class Suite:\n    class FakeClient:\n        def close(self):\n            pass\n"
    findings = EmptyFunctionRule().analyse_project(
        [_unit(src, "tests/unit/test_terminal.py")],
        _ctx_for("waste.empty-function"),
    )
    assert findings == []


def test_only_collected_tests_are_unfinished_in_a_test_file() -> None:
    """Report an empty test even when it carries a comment, but not helpers or tests that another test builds as input.

    Returns:
        None. Asserts that only the empty top-level test is reported.
    """
    src = (
        "def test_total():\n    # Adds two rows.\n    pass\n"
        "def _on_close():\n    pass\n"
        "def test_runner_collects_methods():\n    class Suite:\n        def test_input(self):\n            pass\n    assert collect(Suite)\n"
    )
    findings = EmptyFunctionRule().analyse_project([_unit(src, "tests/test_totals.py")], _ctx_for("waste.empty-function"))
    assert [finding.symbol for finding in findings] == ["test_total"]


@pytest.mark.parametrize(
    ("comment", "explained"),
    [
        ("# Oracle has no RELEASE SAVEPOINT.", True),
        ("# not needed", True),
        ("## Closed by the pool", True),
        ("# TODO: release the savepoint", False),
        ("# noqa: ARG001", False),
        ("# self.connection.release(name)", False),
        ("# total = " + " + ".join(["amount"] * 9_000), True),
        ("# Implement this method", False),
        ("# Add your logic here", False),
        ("# To be completed", False),
        ("# TODO: release it\n    # The pool needs a name first.", False),
        ("# Subclasses implement this.", True),
        ("# There is nothing to be done here.", True),
        ("# It is too complicated to implement a sensible limit.", True),
    ],
    ids=[
        "reason",
        "words-that-parse-as-code",
        "doubled-hash",
        "unfinished",
        "tool-comment",
        "disabled-code",
        "too-long-to-parse",
        "asks-for-the-code",
        "asks-to-add-code",
        "promises-code",
        "unfinished-beside-a-second-comment",
        "left-to-subclasses",
        "nothing-to-do",
        "says-why-not",
    ],
)
def test_comment_can_explain_an_empty_body(comment: str, explained: bool) -> None:
    """Accept a written reason for an empty body, but not a tool comment, disabled code or a note that work remains.

    Args:
        comment: Comment placed inside an empty production function.
        explained: Whether the comment is a reason.

    Returns:
        None. Asserts that the function is reported exactly when the comment gives no reason.
    """
    src = f"def release(name):\n    {comment}\n    pass\n"
    findings = EmptyFunctionRule().analyse_project([_unit(src)], _ctx_for("waste.empty-function"))
    assert (not findings) is explained


def test_comment_after_the_docstring_belongs_to_the_function() -> None:
    """Accept a reason written after the docstring, but not a comment that introduces the next function.

    Returns:
        None. Asserts that only the function without a reason of its own is reported.
    """
    # The form feed is not a line break, so it must not shift the comments away from their functions.
    src = (
        '\x0c\ndef release():\n    """Release."""\n    # The pool closes it.\n'
        'def flush():\n    """Flush."""\n# Helpers for the pool.\ndef count():\n    return 1\n'
    )
    findings = EmptyFunctionRule().analyse_project([_unit(src)], _ctx_for("waste.empty-function"))
    assert [finding.symbol for finding in findings] == ["flush"]


def test_method_that_a_subclass_implements_is_a_hook() -> None:
    """Keep a base class's empty hook quiet when a subclass in another file gives it a body.

    Returns:
        None. Asserts that only the method no subclass implements is reported.
    """
    base = "class Backend:\n    def open(self):\n        pass\n    def close(self):\n        pass\n"
    subclass = "class SmtpBackend(mail.Backend):\n    def open(self):\n        self.connect()\n"
    unrelated = "class File:\n    def close(self):\n        self.handle.close()\n"
    units = [_unit(base, "mail.py"), _unit(subclass, "smtp.py"), _unit(unrelated, "files.py")]
    findings = EmptyFunctionRule().analyse_project(units, _ctx_for("waste.empty-function"))
    assert [finding.symbol for finding in findings] == ["Backend.close"]


def test_partial_scan_leaves_methods_to_the_full_scan() -> None:
    """Keep methods quiet when a subclass may be in a file that was left out, but still report functions and empty tests.

    Returns:
        None. Asserts what a partial scan reports, and that a file that does not parse hides nothing.
    """
    units = [
        _unit("class Backend:\n    def close(self):\n        pass\ndef flush():\n    pass\n", "mail.py"),
        _unit("class TestMail:\n    def test_close(self):\n        pass\n", "tests/test_mail.py"),
    ]
    rule = "waste.empty-function"
    partial = EmptyFunctionRule().analyse_project(units, _ctx_for(rule, "partial-scope"))
    unparsed = EmptyFunctionRule().analyse_project(units, _ctx_for(rule, "partial-scope", has_unparsed_files=True))
    assert {finding.symbol for finding in partial} == {"flush", "TestMail.test_close"}
    assert {finding.symbol for finding in unparsed} == {"Backend.close", "flush", "TestMail.test_close"}


@pytest.mark.parametrize(
    "source, display_path, expected_count",
    [
        (
            "import unittest\nclass WrapLabelsTest(unittest.TestCase):\n    class _Tracer:\n        def end_span(self, span):\n            pass\n",
            "tests/test_eval_labels.py",
            0,
        ),
        (
            "class TestRunner:\n    class _Client:\n        def close(self):\n            pass\n",
            "tests/test_runner.py",
            0,
        ),
        (
            "class OrderTestCase(CustomBase):\n    class _Gateway:\n        def charge(self):\n            pass\n",
            "tests/test_orders.py",
            0,
        ),
        (
            "def test_closes_client():\n    class _Client:\n        def close(self):\n            pass\n",
            "tests/test_runner.py",
            0,
        ),
        (
            'def _no_after_php_response(session):\n    """Flows without local capture state do nothing."""\n',
            "src/tools/flow_hooks.py",
            1,
        ),
    ],
    ids=[
        "nested-class-in-unittest-case",
        "nested-class-in-test-prefixed-class",
        "nested-class-in-testcase-named-class",
        "nested-class-in-test-function",
        "production-lone-docstring-still-warns",
    ],
)
def test_nested_test_doubles_exempt_while_production_lone_docstring_warns(
    source: str,
    display_path: str,
    expected_count: int,
) -> None:
    """Exempt empty methods on classes nested inside test classes or functions while keeping production lone-docstring warnings.

    Args:
        source: Module source exercising nested test helpers or a production lone-docstring function.
        display_path: Display path determining whether the file is treated as a test path.
        expected_count: Expected number of waste.empty-function findings.

    Returns:
        None. Asserts exact finding count and warning severity when a finding is expected.
    """
    findings = EmptyFunctionRule().analyse_project(
        [_unit(source, display_path)],
        _ctx_for("waste.empty-function"),
    )
    assert len(findings) == expected_count
    if expected_count:
        assert findings[0].severity.value == "warning"


@pytest.mark.parametrize(
    ("source", "explained"),
    [
        ('def set_title(title):\n    """No-op on macOS, where it crashes."""\n', True),
        ('def show(layout):\n    """Does not do anything in this reporter."""\n    pass\n', True),
        ('def prune(cache):\n    """Do nothing for now. TODO: drop old entries."""\n', False),
        ('def ignore_user(user):\n    """Ignore a user."""\n    pass\n', False),
        ("def _noop_log(message): ...\n", True),
        ("def DO_NOTHING(collector, field): pass\n", True),
        ("def noop():\n    # TODO: send the event\n    pass\n", False),
        ('def release(name):\n    """TODO: implement release."""\n    # Closed by the pool\n    pass\n', False),
        ("def release(\n    name,  # Savepoint name to release\n):\n    pass\n", False),
        ("def release(\n    name,\n):\n    # Closed by the pool\n    pass\n", True),
        ("def release(pool,\n            name):  # Closed by the pool\n    pass\n", True),
        ("def release(pool,\n            name): pass  # Closed by the pool\n", True),
        ("def release(pool,\n            name  # Savepoint name to release\n            ):\n    pass\n", False),
        ("def build_dummy(name): pass\n", False),
        ('class Prompt:\n    def ask(self):\n        """Hook to display something before the prompt."""\n', True),
        ('class Endpoint:\n    def on_close(self):\n        """Override to handle a disconnecting websocket."""\n', True),
        ('class Repository:\n    def install(self):\n        """Install the commit hook."""\n', False),
        ('class Shape:\n    def area(self):\n        """Subclasses must implement this."""\n', False),
        ('def apply(settings):\n    """Override this value with the settings."""\n', False),
        ("class NullPool(Pool):\n    def dispose(self): pass\n", True),
        ("class NullableField(Field):\n    def validate(self, value): pass\n", False),
        ("class NullBooleanField(Field):\n    def validate(self, value): pass\n", False),
        ("class NoSQLStore(Store):\n    def save(self, item): pass\n", False),
        ("class Timer:\n    def __exit__(self, *error): pass\n", True),
        ("class CachedStore(Store):\n    def save(self, item): pass\n", False),
        ("class Names(NodeVisitor):\n    def visit_Name(self, node): self.names.add(node.id)\n    def visit_Lambda(self, node): pass\n", True),
        ("class Names(NodeVisitor):\n    def visit_Name(self, node): pass\n", False),
    ],
    ids=[
        "docstring-says-no-op",
        "docstring-says-it-does-not-do-anything",
        "docstring-admits-unfinished-work",
        "docstring-describes-work",
        "no-op-name",
        "do-nothing-name",
        "no-op-name-with-a-todo",
        "unfinished-docstring-beside-a-reason",
        "parameter-comment-is-no-reason",
        "reason-below-the-parameters",
        "reason-beside-the-last-parameter",
        "reason-after-a-body-beside-the-last-parameter",
        "comment-on-the-last-parameter-is-no-reason",
        "name-promises-a-dummy",
        "hook-docstring",
        "override-docstring",
        "docstring-about-another-hook",
        "should-be-abstract",
        "function-cannot-be-overridden",
        "null-object",
        "nullable-is-not-null",
        "null-field-is-a-field",
        "no-prefix-is-not-null",
        "with-block-needs-the-method",
        "unexplained-override",
        "visitor-skips-a-node",
        "visitor-nobody-has-written",
    ],
)
def test_docstring_or_name_can_explain_an_empty_body(source: str, explained: bool) -> None:
    """Accept a docstring or name that says a body does nothing, but not one that promises work or admits that work remains.

    Args:
        source: Module source with one empty function or method.
        explained: Whether its docstring or name is a reason.

    Returns:
        None. Asserts that the function is reported exactly when neither gives a reason.
    """
    findings = EmptyFunctionRule().analyse_project([_unit(source)], _ctx_for("waste.empty-function"))
    assert (not findings) is explained
