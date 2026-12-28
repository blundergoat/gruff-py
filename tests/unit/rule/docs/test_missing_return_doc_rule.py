"""Tests for the ``docs.missing-return-doc`` rule, which reports callables whose docstring never describes their result.

- Default options also check private and None-returning callables.
- Turning ``everyCallable`` off limits the rule to public functions with a return annotation.
- Which docstring prose counts as a result description.
- Expressions too deep for ``ast.unparse`` still get a finding instead of crashing the rule.
"""

import pytest

from gruffpy.rule.docs.missing_return_doc_rule import MissingReturnDocRule
from tests.unit.rule.docs._helpers import default_ctx, every_callable_ctx, make_unit


def test_documented_returns_emits_nothing():
    """Report nothing when a ``Returns`` section documents the annotated return.

    Returns:
        None. Checks that documenting the int result in a Returns section satisfies the rule.
    """
    src = 'def f() -> int:\n    """Get a thing.\n\n    Returns:\n        int: the thing.\n    """\n    return 1\n'
    assert MissingReturnDocRule().analyse(make_unit(src), default_ctx()) == []


def test_test_return_gap_survives_adding_the_first_docstring():
    """Keep the same return finding until the test documents its result.

    Returns:
        None. Compares the rule, symbol and message before and after adding only a summary, then checks a documented result clears it.
    """
    rule = MissingReturnDocRule()
    declaration = "def test_monthly_total(ledger):\n"
    assertion = "    assert ledger.total() == sum(ledger.entries)\n"
    summary = '    """The monthly total equals the sum of the ledger entries."""\n'
    result = '    """Check the monthly total.\n\n    Returns:\n        None. Checks the ledger entries.\n    """\n'
    path = "tests/test_ledger.py"
    messages = set()
    for doc in ("", '    """ """\n', summary):
        [finding] = rule.analyse(make_unit(declaration + doc + assertion, path), default_ctx())
        assert finding.rule_id == rule.ID
        assert finding.symbol == "test_monthly_total"
        messages.add(finding.message)
    assert len(messages) == 1
    assert rule.analyse(make_unit(declaration + result + assertion, path), default_ctx()) == []


@pytest.mark.parametrize(
    ("source", "reported"),
    [
        ("def test_total():\n    assert total() == 3\n", False),
        ('def test_total():\n    """ """\n    assert total() == 3\n', False),
        ("def test_total(_ledger):\n    assert total() == 3\n", False),
        ("def test_total(ledger):\n    assert ledger.total() == 3\n", True),
        ("def test_total():\n    if total() != 3:\n        raise AssertionError\n", True),
        ('def test_total():\n    """The total is three."""\n    assert total() == 3\n', True),
    ],
    ids=["nothing-else-to-describe", "blank-docstring", "private-parameter", "parameter", "exception", "documented"],
)
def test_undocumented_test_reports_its_return_only_when_its_docstring_needs_more(source: str, reported: bool) -> None:
    """Leave an undocumented test to the docstring rule, unless its parameters or exceptions would add a finding of their own.

    Args:
        source: Test declaration.
        reported: Whether the return rule reports it.

    Returns:
        None. Checks whether the return rule reports the test.
    """
    assert bool(MissingReturnDocRule().analyse(make_unit(source, "tests/test_ledger.py"), default_ctx())) is reported


def test_undocumented_test_scope_and_public_only_option():
    """Check the return requirement on a test method while leaving helpers and opted-out tests alone.

    Returns:
        None. Compares test and production paths and the public-only setting on the same definitions.
    """
    source = """class TestLedger:
    async def test_total(self, ledger):
        def test_nested(ledger): pass
        assert self.total == 3

class Ledger:
    def test_total(self, ledger): pass

def helper(ledger): pass
"""
    rule = MissingReturnDocRule()
    tests = make_unit(source, "tests/test_ledger.py")
    assert [f.symbol for f in rule.analyse(tests, default_ctx())] == ["TestLedger.test_total"]
    assert rule.analyse(tests, every_callable_ctx(rule.ID, enabled=False)) == []
    assert rule.analyse(make_unit(source, "app/ledger.py"), default_ctx()) == []
    assert rule.analyse(make_unit(source, "tests/conftest.py"), default_ctx()) == []
    collected = make_unit(source, "tests/test_conftest.py")
    assert [f.symbol for f in rule.analyse(collected, default_ctx())] == ["TestLedger.test_total"]


def test_non_none_return_without_section_emits():
    """Report an ``int``-annotated function without a result description once, saying none was recognized.

    Returns:
        None. Checks that the single finding names f and describes an unrecognized result description without requiring a Returns section.
    """
    src = 'def f() -> int:\n    """Get a thing."""\n    return 1\n'
    findings = MissingReturnDocRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].symbol == "f"
    assert "no result description was recognized" in findings[0].message
    assert "Returns section" not in findings[0].message


def test_import_lookup_advice_covers_the_empty_string_fallback() -> None:
    """A result type alone cannot tell callers how to recognize an unresolved import.

    Returns:
        None. Checks the advice on the omitted result and accepts the original fallback description.
    """
    source = '''def _imported_call(node, imports) -> str:
    """Identify a call through an unambiguous module import.

    Args:
        node: Context manager or decorator expression.
        imports: Local names mapped to imported paths.
{}    """
    ...
'''
    rule = MissingReturnDocRule()
    [finding] = rule.analyse(make_unit(source.format("")), default_ctx())
    assert "empty" in finding.remediation and "when" in finding.remediation
    entry = "\n    Returns:\n        The qualified call target, or an empty string for an unknown binding.\n"
    assert rule.analyse(make_unit(source.format(entry)), default_ctx()) == []


def test_private_none_return_requires_documentation_by_default():
    """Require a return description for a private None-returning callable by default.

    Returns:
        None after checking that default options report ``_record`` and that turning ``everyCallable`` off reports nothing.
    """
    src = 'def _record() -> None:\n    """Record the event."""\n    print(1)\n'
    rule = MissingReturnDocRule()
    [finding] = rule.analyse(make_unit(src), default_ctx())
    assert finding.symbol == "_record"
    assert "returns None" in finding.remediation
    assert "what it does" in finding.remediation
    assert rule.analyse(make_unit(src), every_callable_ctx(rule.ID, enabled=False)) == []


def test_none_annotation_does_not_promise_that_an_exit_returns() -> None:
    """An unconditional sys.exit can be annotated None without ever completing normally.

    Returns:
        None. Checks that the repair allows the actual exit and accepts an explanation of it.
    """
    source = 'import sys\n\ndef abort() -> None:\n    """Abort the operation.{}"""\n    sys.exit(1)\n'
    rule = MissingReturnDocRule()
    [finding] = rule.analyse(make_unit(source.format("")), default_ctx())
    assert "completes normally" in finding.remediation
    assert "never returns" in finding.remediation
    explanation = "\n\n    Returns:\n        Never returns normally. Exits with status 1.\n    "
    assert rule.analyse(make_unit(source.format(explanation)), default_ctx()) == []


def test_no_annotation_skipped_in_public_only_mode():
    """Report nothing for an unannotated function with everyCallable off.

    Returns:
        None after checking that turning ``everyCallable`` off skips the unannotated function.
    """
    src = 'def f():\n    """Get a thing."""\n    return 1\n'
    assert MissingReturnDocRule().analyse(make_unit(src), every_callable_ctx(MissingReturnDocRule.ID, enabled=False)) == []


def test_private_function_skipped_in_public_only_mode():
    """Report nothing for an annotated private function with everyCallable off.

    Returns:
        None after checking that the public-only option skips the private function.
    """
    src = 'def _f() -> int:\n    """X."""\n    return 1\n'
    assert MissingReturnDocRule().analyse(make_unit(src), every_callable_ctx(MissingReturnDocRule.ID, enabled=False)) == []


def test_private_function_reported_with_every_callable():
    """Report an annotated private function when ``everyCallable`` is set.

    Returns:
        None. Checks that the enabled option produces one finding naming _f, whose int result has no description.
    """
    src = 'def _f() -> int:\n    """X."""\n    return 1\n'
    findings = MissingReturnDocRule().analyse(make_unit(src), every_callable_ctx(MissingReturnDocRule.ID))
    assert [f.symbol for f in findings] == ["_f"]


def test_unannotated_value_return_reported_only_with_every_callable():
    """Report an unannotated function and coroutine that return values only when ``everyCallable`` is set.

    The None-returning function also reports under everyCallable. The generator documents its yields and stays quiet.

    Returns:
        None after comparing findings with everyCallable off and on.
    """
    src = (
        'def plain(x):\n    """Double."""\n    return x * 2\n\n'
        'async def fetch(x):\n    """Fetch."""\n    return x\n\n'
        'def silent(x):\n    """Log."""\n    print(x)\n    return None\n\n'
        'def gen(x):\n    """Count.\n\n    Yields:\n        int: each value.\n    """\n    yield x\n'
    )
    assert MissingReturnDocRule().analyse(make_unit(src), every_callable_ctx(MissingReturnDocRule.ID, enabled=False)) == []
    findings = MissingReturnDocRule().analyse(make_unit(src), every_callable_ctx(MissingReturnDocRule.ID))
    assert sorted(f.symbol for f in findings) == ["fetch", "plain", "silent"]


@pytest.mark.parametrize(
    ("name", "docstring"),
    (
        ("score_case", "Score one case's raw response against its answer sheet; returns the per-case card."),
        ("to_native_string", "Given a string object, regardless of type, returns a representation of that string in the native string type."),
        ("get_value_or_default", "The first one to not be a DefaultPlaceholder will be returned."),
    ),
)
def test_explicit_result_prose_needs_no_returns_section(name, docstring):
    """Accept a summary that describes the returned value in prose instead of a ``Returns`` section.

    Args:
        name: Function name for the case.
        docstring: Summary that states the result; the cases vary its wording.

    Returns:
        None. Checks that the rule accepts the supplied result wording and emits no finding.
    """
    source = f'def {name}() -> object:\n    """{docstring}"""\n    return value\n'
    assert MissingReturnDocRule().analyse(make_unit(source), default_ctx()) == []


@pytest.mark.parametrize(
    ("name", "annotation", "docstring"),
    (
        ("LineMatcher_fixture", "type[LineMatcher]", "A reference to the LineMatcher class."),
        ("public_key", "DHPublicKey", "The DHPublicKey associated with this private key."),
    ),
)
def test_nominal_result_prose_names_the_annotated_class(name, annotation, docstring):
    """Accept a summary that names the class in the return annotation.

    Args:
        name: Function name for the case.
        annotation: Return annotation naming a class.
        docstring: Summary that names that class.

    Returns:
        None. Checks that the rule accepts the prose reference to the annotated class.
    """
    source = f'def {name}() -> {annotation}:\n    """{docstring}"""\n    return value\n'
    assert MissingReturnDocRule().analyse(make_unit(source), default_ctx()) == []


def test_property_value_description_needs_no_returns_section():
    """Accept a property docstring that describes its value instead of a ``Returns`` section.

    Returns:
        None. Checks that the rule accepts the description of the netloc property's value.
    """
    source = '''
class URL:
    @property
    def netloc(self) -> bytes:
        """Either <host> or <host>:<port> as bytes.
        Always normalized to lowercase, and IDNA encoded.
        """
        return self._uri_reference.authority
'''
    assert MissingReturnDocRule().analyse(make_unit(source), default_ctx()) == []


def test_cached_property_summaries_require_a_functools_import():
    """Returns no value. Check both import forms and retain the finding for an unrelated decorator."""
    source = '''
import functools as ft
from functools import cached_property as cached
from other import cached_property

class Table:
    @ft.cached_property
    def rows(self) -> int:
        """Number of rows."""
        return len(self.data)

    @cached
    def columns(self) -> int:
        """Number of columns."""
        return len(self.columns_data)

    @cached_property
    def other(self) -> int:
        """Other count."""
        return len(self.data)
'''
    findings = MissingReturnDocRule().analyse(make_unit(source), default_ctx())
    assert [f.symbol for f in findings] == ["Table.other"]


@pytest.mark.parametrize("describe_fallback", (True, False), ids=("both-streams-described", "fallback-undocumented"))
def test_stream_prose_accounts_for_each_returned_value(describe_fallback):
    """Report the function only when its prose omits the fallback stream it can return.

    Args:
        describe_fallback: Whether the docstring also names the fallback stream.

    Returns:
        None. Checks that the rule reports the function only in the case whose prose omits sys.stderr.
    """
    fallback = ", otherwise use sys.stderr" if describe_fallback else ""
    source = f'''
@LocalProxy
def wsgi_errors_stream() -> t.TextIO:
    """Find the most appropriate error stream for the application.
    If a request is active, log to wsgi.errors{fallback}.
    """
    if request:
        return request.environ["wsgi.errors"]
    return sys.stderr
'''
    findings = MissingReturnDocRule().analyse(make_unit(source), default_ctx())
    assert bool(findings) is not describe_fallback


def test_action_prose_without_a_result_description_still_emits():
    """Report a function whose summary describes only its loading action, not its result.

    Returns:
        None. Checks that the rule reports load_ssh_private_key when the docstring describes only its loading action.
    """
    source = '''
def load_ssh_private_key(data) -> SSHPrivateKeyTypes:
    """Load private key from OpenSSH custom encoding."""
    return loaded_key
'''
    findings = MissingReturnDocRule().analyse(make_unit(source), default_ctx())
    assert [f.symbol for f in findings] == ["load_ssh_private_key"]


@pytest.mark.parametrize("key", ("", "id"), ids=("empty-key", "substring-only"))
def test_return_key_must_be_a_nonempty_reference_in_the_prose(key):
    """Report the function when the key selecting its returned value is empty or appears in the prose only inside another word.

    Args:
        key: Key selecting the returned settings value; one case is empty and one occurs only inside a word.

    Returns:
        None. Checks that lookup is reported for either an empty key or a key that appears only inside a word.
    """
    source = f'''
def lookup() -> object:
    """Validate the configured lookup."""
    return settings[{key!r}]
'''
    findings = MissingReturnDocRule().analyse(make_unit(source), default_ctx())
    assert [f.symbol for f in findings] == ["lookup"]


# 190 nested dict literals: Python still parses them, but ast.unparse runs out of recursion on them.
_DEEP_DICT = "{1: " * 190 + "1" + "}" * 190


@pytest.mark.parametrize(
    "src",
    [
        f'def f() -> {_DEEP_DICT}:\n    """The value."""\n    return 1\n',
        f'def f() -> int:\n    """Get a thing."""\n    return a[{_DEEP_DICT}].b\n',
    ],
    ids=["annotation", "returned-attribute"],
)
def test_expression_too_deep_to_unparse_still_needs_a_result_description(src):
    """Report the missing result description when the annotation or returned value nests too deeply for ``ast.unparse``.

    Args:
        src: Function whose return annotation or returned attribute holds 190 nested dicts.

    Returns:
        None. Checks that the rule reports f once instead of raising RecursionError.
    """
    findings = MissingReturnDocRule().analyse(make_unit(src), default_ctx())
    assert [f.symbol for f in findings] == ["f"]


def test_quoted_none_annotation_requests_the_same_remediation():
    """Report the same missing None description for either annotation form.

    Returns:
        None. Checks that quoted and unquoted None annotations receive the same message and remediation.
    """
    source = 'def record() -> None:\n    """Record the event."""\n    print(1)\n'
    rule = MissingReturnDocRule()
    direct = rule.analyse(make_unit(source), default_ctx())
    quoted = rule.analyse(make_unit(source.replace("-> None", '-> "None"')), default_ctx())
    assert len(direct) == 1 and direct[0].message == quoted[0].message
    assert direct[0].remediation == quoted[0].remediation


@pytest.mark.parametrize(
    "shadow",
    [
        "match value:\n    case cached: pass",
        "match value:\n    case [*cached]: pass",
        "match value:\n    case {**cached}: pass",
        "if enabled:\n    from plugins import *",
    ],
)
def test_shadowed_cached_property_is_not_a_trusted_decorator(shadow):
    """Keep the missing-return finding when pattern captures or a wildcard import can replace the alias.

    Args:
        shadow: Source fragment that can rebind the imported decorator.

    Returns:
        None. Checks that the decorated method still receives the finding.
    """
    source = f'''from functools import cached_property as cached
{shadow}

class Table:
    @cached
    def rows(self) -> int:
        """Number of rows."""
        return len(self.data)
'''
    assert [f.symbol for f in MissingReturnDocRule().analyse(make_unit(source), default_ctx())] == ["Table.rows"]


def test_constructors_and_destructors_have_no_result_to_describe():
    """Skip the methods whose result Python fixes, but keep asking for a result on other special methods.

    Returns:
        None. Checks that only ``__enter__`` is reported.
    """
    names = ("__init__", "__new__", "__del__", "__enter__")
    source = "class Pool:\n" + "".join(f'    def {name}(self):\n        """Prepare the pool."""\n        self.open = True\n' for name in names)
    findings = MissingReturnDocRule().analyse(make_unit(source), default_ctx())
    assert [finding.symbol for finding in findings] == ["Pool.__enter__"]


@pytest.mark.parametrize(
    ("docstring", "described"),
    [
        ("Returns ``True`` for 2xx status codes.", True),
        ("Compare two bounds. Return -1, 0 or 1.", True),
        ("Look up the name.\n\n    Return: the qualified name.", True),
        ("Look up the name.\n\n    :return:", False),
        ("Read the list from the server\n\n    Returns [] on any error.", True),
        ("Stop when ``is_null()`` returns ``True``.", False),
        ("read_all() returns [].", False),
        ("Register a path.\n\n    ```\n    def read():\n        return [1]\n    ```", False),
    ],
    ids=["markup-first", "sign-first", "singular-field", "empty-field", "brackets-first", "another-callable", "another-call", "sample-code"],
)
def test_result_that_opens_with_markup_or_an_unparsed_field(docstring: str, described: bool) -> None:
    """Accept a written result whatever markup it opens with, but not sample code, an empty field or another callable's result.

    Args:
        docstring: Docstring of an annotated function.
        described: Whether it describes the function's own result.

    Returns:
        None. Checks that the function is reported exactly when its result is undescribed.
    """
    source = f'def read() -> int:\n    """{docstring}"""\n    return 1\n'
    assert (MissingReturnDocRule().analyse(make_unit(source), default_ctx()) == []) is described


def test_function_that_never_returns_is_asked_to_say_so():
    """Ask a function that can only end by raising to say so, instead of claiming that it returns a value or None.

    Returns:
        None. Checks an annotated function, an unannotated one with and without another way out, and a method that subclasses replace.
    """
    source = 'def abort(code: int) -> NoReturn:\n    """{}"""\n    raise HTTPException(code)\n'
    [finding] = MissingReturnDocRule().analyse(make_unit(source.format("Raise an HTTPException.")), default_ctx())
    assert finding.message == "Function 'abort' never returns but its docstring does not say so."
    assert MissingReturnDocRule().analyse(make_unit(source.format("Raise an HTTPException. Never returns.")), default_ctx()) == []
    refuse = 'def refuse(name):\n    """Refuse to delete."""\n{}    raise PermissionError(name)\n'
    [always] = MissingReturnDocRule().analyse(make_unit(refuse.format("")), default_ctx())
    [sometimes] = MissingReturnDocRule().analyse(make_unit(refuse.format("    if not name:\n        return\n")), default_ctx())
    assert "never returns" in always.message
    assert "exception" in always.remediation and "never returns" in always.remediation
    assert "returns None" in sometimes.message
    storage = 'class Storage:\n    """Store files."""\n\n    def delete(self):\n        """Delete a file."""\n        raise NotImplementedError\n'
    [replaced] = MissingReturnDocRule().analyse(make_unit(storage), default_ctx())
    assert "leaves its result to subclasses" in replaced.message
    assert "subclass" in replaced.remediation
    assert "never returns" not in replaced.remediation
