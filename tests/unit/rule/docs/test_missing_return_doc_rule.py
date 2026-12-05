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


def test_undocumented_test_scope_and_public_only_option():
    """Check the return requirement on a test method while leaving helpers and opted-out tests alone.

    Returns:
        None. Compares test and production paths and the public-only setting on the same definitions.
    """
    source = """class TestLedger:
    async def test_total(self):
        def test_nested(): pass
        assert self.total == 3

class Ledger:
    def test_total(self): pass

def helper(): pass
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


def test_private_none_return_requires_documentation_by_default():
    """Require a return description for a private None-returning callable by default.

    Returns:
        None after checking that default options report ``_record`` and that turning ``everyCallable`` off reports nothing.
    """
    src = 'def _record() -> None:\n    """Record the event."""\n    print(1)\n'
    rule = MissingReturnDocRule()
    assert [finding.symbol for finding in rule.analyse(make_unit(src), default_ctx())] == ["_record"]
    assert rule.analyse(make_unit(src), every_callable_ctx(rule.ID, enabled=False)) == []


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
