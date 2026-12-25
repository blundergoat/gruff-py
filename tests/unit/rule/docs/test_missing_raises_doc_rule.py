"""Check when a documented function needs a Raises section.

The rule follows explicit raises through local handlers and treats uncertain exception matches as possible failures for the caller.
The tests also check which functions the rule covers and how it shares the result of a body scan.
"""

import ast

import pytest

from gruffpy.rule.docs import _helpers
from gruffpy.rule.docs._helpers import has_raise_in_body
from gruffpy.rule.docs.missing_raises_doc_rule import MissingRaisesDocRule
from tests.unit.rule.docs._helpers import default_ctx, every_callable_ctx, make_unit


def test_documented_raises_emits_nothing():
    """Report nothing when a ``Raises`` section documents the raise.

    Returns:
        None. Checks that documenting the ValueError in the Raises section prevents a finding.
    """
    src = 'def f(x):\n    """Do.\n\n    Raises:\n        ValueError: when x is negative.\n    """\n    if x < 0:\n        raise ValueError\n'
    assert MissingRaisesDocRule().analyse(make_unit(src), default_ctx()) == []


def test_raises_without_section_emits():
    """Report a raising function without a ``Raises`` section once, with a message asking for one.

    Returns:
        None. Checks that the single finding asks for a Raises section and omits the phrase raises but has no.
    """
    src = 'def f(x):\n    """Do."""\n    if x < 0:\n        raise ValueError\n    return x\n'
    findings = MissingRaisesDocRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert "needs a Raises section" in findings[0].message
    assert "raises but has no" not in findings[0].message


def test_no_raise_in_body_skipped():
    """Report nothing for a function that never raises.

    Returns:
        None. Checks that the rule produces no finding when the function body contains no raise statement.
    """
    src = 'def f(x):\n    """Do."""\n    return x\n'
    assert MissingRaisesDocRule().analyse(make_unit(src), default_ctx()) == []


def test_nested_function_raise_does_not_trigger_outer():
    """Report nothing for an outer function whose only raise is in a nested function.

    Returns:
        None. Checks that a raise confined to the nested function yields no finding for the outer function.
    """
    src = 'def f(x):\n    """Do."""\n    def inner():\n        raise ValueError\n    return inner\n'
    assert MissingRaisesDocRule().analyse(make_unit(src), default_ctx()) == []


@pytest.mark.parametrize(
    "clause",
    ["except ValueError", "except (LookupError, ValueError)", "except Exception", "except", "except* ValueError"],
)
def test_local_handler_covers_explicit_raise(clause: str) -> None:
    """Keep handled exceptions out of the caller's documentation requirements.

    Args:
        clause: Local handler that covers a ValueError.

    Returns:
        None. An otherwise complete docstring needs no additional section.
    """
    source = f'def total():\n    """Compute the total."""\n    try:\n        raise ValueError("empty")\n    {clause}:\n        pass\n'
    assert MissingRaisesDocRule().analyse(make_unit(source), default_ctx()) == []


@pytest.mark.parametrize(
    ("statement", "shadow"),
    [
        ("pass", False),
        ("Error: type[Exception]", False),
        ("values = [Error for Error in ()]", False),
        ("Error = KeyError", True),
        ("Error: type[Exception] = KeyError", True),
    ],
)
def test_class_body_exception_uses_its_own_binding(statement: str, shadow: bool) -> None:
    """Compare the class-body raise with the handler outside that class.

    Args:
        statement: Class body statement before the raise.
        shadow: Whether the class rebinds the outer exception name.

    Returns:
        None. Only a distinct binding leaves the raise uncovered.
    """
    source = f'''Error = ValueError
def total():
    """Compute the total."""
    try:
        class Inner:
            {statement}
            raise Error()
    except Error:
        pass
'''
    findings = MissingRaisesDocRule().analyse(make_unit(source), default_ctx())
    assert [finding.symbol for finding in findings] == (["total"] if shadow else [])


@pytest.mark.parametrize("handler", ["asyncio.InvalidStateError", "concurrent.futures.InvalidStateError"])
def test_qualified_exception_names_must_match(handler: str) -> None:
    """Two libraries can use the same exception name for different failures.

    Args:
        handler: Exception type caught when the future has no result yet.

    Returns:
        None. Only a handler for the exact qualified name makes the warning unnecessary.
    """
    source = f'''import asyncio
import concurrent.futures

def read():
    """Read the result."""
    try:
        raise asyncio.InvalidStateError()
    except {handler}:
        pass
'''
    findings = MissingRaisesDocRule().analyse(make_unit(source), default_ctx())
    assert [finding.symbol for finding in findings] == ([] if handler == "asyncio.InvalidStateError" else ["read"])


@pytest.mark.parametrize(
    "body",
    [
        "try:\n        raise ValueError\n    except KeyError:\n        return 0",
        "try:\n        raise ValueError\n    except ValueError:\n        raise",
        "try:\n        raise ValueError\n    finally:\n        release()",
        "try:\n        return 0\n    except ValueError:\n        return 1\n    finally:\n        raise ValueError",
        "try:\n        load()\n    except ValueError:\n        return 1\n    else:\n        raise ValueError",
        "try:\n        raise KeyboardInterrupt\n    except Exception:\n        return 0",
        "try:\n        raise error_factory()\n    except LookupError:\n        return 0",
        "class FailedOrder:\n        raise ValueError",
    ],
)
def test_escaping_raise_still_requires_documentation(body: str) -> None:
    """Preserve the warning when a handler is too narrow or the failure occurs outside its protected block.

    Args:
        body: Function body with a potentially escaping exception.

    Returns:
        None. The caller still needs a documented failure mode.
    """
    source = f'def total():\n    """Compute the total."""\n    {body}\n'
    findings = MissingRaisesDocRule().analyse(make_unit(source), default_ctx())
    assert [finding.symbol for finding in findings] == ["total"]


@pytest.mark.parametrize(
    ("preamble", "parameters", "raised", "caught"),
    [
        ("class TimeoutError(Exception): pass", "", "TimeoutError", "OSError"),
        ("from custom import ValueError", "", "ValueError", "Exception"),
        ("", "Exception=KeyError", "ValueError", "Exception"),
        ("BaseException = KeyError", "", "ValueError", "BaseException"),
    ],
)
def test_shadowed_exception_names_do_not_prove_inheritance(preamble: str, parameters: str, raised: str, caught: str) -> None:
    """Require a Raises section when a parameter or module binding makes a built-in exception match uncertain.

    Args:
        preamble: Module bindings visible in the function.
        parameters: Function parameters that may shadow an exception type.
        raised: Name of the raised exception.
        caught: Name used in the handler.

    Returns:
        None. Each function still needs to document a possible escaping exception.
    """
    source = f'''{preamble}
def total({parameters}):
    """Compute the total."""
    try:
        raise {raised}()
    except {caught}:
        pass
'''
    findings = MissingRaisesDocRule().analyse(make_unit(source), default_ctx())
    assert [finding.symbol for finding in findings] == ["total"]


def test_function_without_docstring_skipped():
    """Report nothing for a raising function without a docstring.

    Returns:
        None. Checks that the rule skips the function with a raise statement and no docstring.
    """
    src = "def f():\n    raise ValueError\n"
    assert MissingRaisesDocRule().analyse(make_unit(src), default_ctx()) == []


def test_private_function_reported_only_with_every_callable():
    """Report a raising private function only when ``everyCallable`` is on, which is its default.

    Returns:
        None. Checks that _f is reported with default settings and with the option on, and skipped with it off.
    """
    src = 'def _f(x):\n    """Do."""\n    if x < 0:\n        raise ValueError\n    return x\n'
    assert MissingRaisesDocRule().analyse(make_unit(src), every_callable_ctx(MissingRaisesDocRule.ID, enabled=False)) == []
    assert [f.symbol for f in MissingRaisesDocRule().analyse(make_unit(src), default_ctx())] == ["_f"]
    findings = MissingRaisesDocRule().analyse(make_unit(src), every_callable_ctx(MissingRaisesDocRule.ID))
    assert [f.symbol for f in findings] == ["_f"]


def _wrap_in_unary_ops(node: ast.expr, depth: int) -> ast.expr:
    """Return ``node`` wrapped in ``depth`` nested ``not`` operators.

    Args:
        node: Expression to wrap.
        depth: Number of ``not`` operators to apply.

    Returns:
        The outermost ``not`` expression, or node itself when depth is zero or negative.
    """
    for _ in range(depth):
        node = ast.UnaryOp(op=ast.Not(), operand=node)
    return node


def test_deep_expression_tree_does_not_overflow_raise_search():
    """Search a body of 2,000 nested ``not`` operators without error and find no raise.

    Returns:
        None. Checks that the raise search finishes and returns False for the deeply nested expression.
    """
    module = ast.parse("def f():\n    pass\n")
    fn = module.body[0]
    assert isinstance(fn, ast.FunctionDef)

    fn.body = [ast.Expr(value=_wrap_in_unary_ops(ast.Constant(value=0), depth=2000))]

    assert has_raise_in_body(fn) is False


def test_raise_search_walks_each_function_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """Answer a repeated question about one function from the first walk, and walk a second function separately.

    Args:
        monkeypatch: Counts the body walks the raise search performs.

    Returns:
        None after the assertions pass.
    """
    module = ast.parse("def raises():\n    raise ValueError\n\ndef quiet():\n    return 1\n")
    raising, quiet = module.body
    assert isinstance(raising, ast.FunctionDef)
    assert isinstance(quiet, ast.FunctionDef)
    walked: list[str] = []
    original = _helpers._own_scope_raises

    def counting_walk(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        """Record the function's name, then search its body as the helper would.

        Args:
            fn: Function whose body is searched.

        Returns:
            The real search's answer.
        """
        walked.append(fn.name)
        return original(fn)

    monkeypatch.setattr(_helpers, "_own_scope_raises", counting_walk)

    answers = [has_raise_in_body(raising), has_raise_in_body(raising), has_raise_in_body(quiet), has_raise_in_body(quiet)]

    assert answers == [True, True, False, False]
    assert walked == ["raises", "quiet"]


@pytest.mark.parametrize(
    ("docstring", "documented"),
    [
        ("Parse a port. Raise ValueError if it is negative, or :exc:`TypeError` for text.", True),
        ("Parse a port. ``ValueError`` or ``TypeError`` is raised for bad input.", True),
        ("Parse a port. Raise ValueError if it is negative.", False),
        ("Parse a port.\n\n    >>> parse(-1)\n    Traceback (most recent call last):\n    ValueError: negative\n    TypeError: text", False),
        ("Parse a port.\n\n        raise ValueError(port)\n        raise TypeError(port)", False),
    ],
    ids=["raise-sentence", "is-raised-sentence", "names-only-one", "doctest-output", "sample-code"],
)
def test_prose_that_names_every_exception_documents_them(docstring: str, documented: bool) -> None:
    """Accept sentences that tie every raised class to ``raise``, but not a partial list or code output.

    Args:
        docstring: Docstring of a function that raises ValueError and TypeError.
        documented: Whether it tells the caller about both.

    Returns:
        None. Checks that the function is reported exactly when a raise is undocumented.
    """
    source = (
        f'def parse(port):\n    """{docstring}"""\n    if isinstance(port, str):\n        raise TypeError(port)\n'
        "    if port < 0:\n        raise ValueError(port)\n"
    )
    assert (MissingRaisesDocRule().analyse(make_unit(source), default_ctx()) == []) is documented


def test_method_left_to_subclasses_needs_no_raises_entry():
    """Skip a method whose whole body raises ``NotImplementedError``, because callers use the subclass method that replaces it.

    Returns:
        None. Checks that a plain function, another exception and a method with other work are still reported.
    """
    src = (
        'class Storage:\n    """Store files."""\n\n'
        '    def delete(self, name):\n        """Delete a file."""\n        raise NotImplementedError("subclasses must provide delete()")\n\n'
        '    def open(self, name):\n        """Open a file."""\n        raise PermissionError(name)\n\n'
        '    def save(self, name):\n        """Save a file."""\n        if self.closed:\n            raise NotImplementedError\n\n\n'
        'def create(name):\n    """Create a file."""\n    raise NotImplementedError(name)\n'
    )
    assert sorted(f.symbol or "" for f in MissingRaisesDocRule().analyse(make_unit(src), default_ctx())) == ["Storage.open", "Storage.save", "create"]
