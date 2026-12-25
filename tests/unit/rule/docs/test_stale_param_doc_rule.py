import pytest

from gruffpy.rule.docs.stale_param_doc_rule import StaleParamDocRule
from tests.unit.rule.docs._helpers import default_ctx, make_unit


def test_matching_param_emits_nothing():
    """Report nothing when every documented parameter is in the signature.

    Returns:
        None. Checks that the documented x matches the signature and produces no stale-parameter finding.
    """
    src = 'def f(x):\n    """Doc.\n\n    Args:\n        x: a value.\n    """\n    return x\n'
    assert StaleParamDocRule().analyse(make_unit(src), default_ctx()) == []


def test_stale_param_emits():
    """Report a documented parameter missing from the signature once, naming ``old_param``.

    Returns:
        None. Checks that exactly one finding identifies old_param as the stale parameter.
    """
    src = 'def f(x):\n    """Doc.\n\n    Args:\n        x: a value.\n        old_param: a leftover.\n    """\n    return x\n'
    findings = StaleParamDocRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].metadata["parameter"] == "old_param"


def test_no_docstring_skipped():
    """Report nothing for a function without a docstring.

    Returns:
        None. Checks that the stale-parameter rule produces no finding for the function without a docstring.
    """
    src = "def f(x):\n    return x\n"
    assert StaleParamDocRule().analyse(make_unit(src), default_ctx()) == []


def test_renamed_param_emits():
    """Report the old name once when a documented parameter was renamed in the signature.

    Returns:
        None. Checks that the single finding records old_name as the stale name.
    """
    src = 'def f(new_name):\n    """Doc.\n\n    Args:\n        old_name: a value.\n    """\n    return new_name\n'
    findings = StaleParamDocRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].metadata["parameter"] == "old_name"


def test_varargs_documented_with_star_does_not_fire():
    """Report nothing for a ``*keys`` entry that documents a varargs parameter.

    Returns:
        None. Checks that the documented varargs entry is matched and produces no stale-parameter finding.
    """
    # The parser preserves the leading asterisk, and signature_param_names returns the bare name.
    # Removing the asterisk lets the rule match the valid entry to the signature.
    src = (
        "def f(container, *keys):\n"
        '    """Read a metric.\n\n'
        "    Args:\n"
        "        container: object.\n"
        "        *keys: candidate keys.\n"
        '    """\n'
        "    return container\n"
    )
    assert StaleParamDocRule().analyse(make_unit(src), default_ctx()) == []


def test_kwargs_documented_with_double_star_does_not_fire():
    """Report nothing for a ``**opts`` entry that documents a keyword-arguments parameter.

    Returns:
        None. Checks that the double-starred opts entry matches the keyword arguments parameter without a finding.
    """
    src = 'def f(**opts):\n    """Configure.\n\n    Args:\n        **opts: keyword options.\n    """\n    return opts\n'
    assert StaleParamDocRule().analyse(make_unit(src), default_ctx()) == []


@pytest.mark.parametrize("owner", ["", "class Registry:\n  "])
@pytest.mark.parametrize("parameter", ["cls", "self"])
def test_first_argument_can_be_documented(parameter: str, owner: str) -> None:
    """Accept an entry for ``self`` or ``cls``, because the signature holds that name.

    Args:
        parameter: First argument of the function.
        owner: Class line in front of a method, or nothing for a module function.

    Returns:
        None. Checks the declared name against its own documentation.
    """
    source = f'{owner}def register({parameter}):\n    """Register a handler.\n\n    :param {parameter}: Handler to register.\n    """\n'
    assert StaleParamDocRule().analyse(make_unit(source), default_ctx()) == []


@pytest.mark.parametrize(
    "body", ['return options.pop("erase", False)', "return stream.write(**options)", 'return write(options.pop("erase"), **options)']
)
def test_documented_keyword_option_is_allowed(body: str) -> None:
    """Allow keys read directly and keys passed to a callee with an unknown signature.

    Args:
        body: Statement that receives the options.

    Returns:
        None. Checks that the rule leaves the option documented.
    """
    source = f'''def write(clear): pass

def rewrite(**options):
    """Update the line.

    :param erase: Clear the previous line.
    """
    {body}
'''
    assert StaleParamDocRule().analyse(make_unit(source), default_ctx()) == []


@pytest.mark.parametrize(
    ("binding", "parameter", "callee"),
    [
        ("write = print", "", "write"),
        ("from builtins import print as write", "", "write"),
        ("", "cls, ", "cls"),
    ],
)
def test_wrapper_leaves_options_alone_when_the_callee_is_ambiguous(binding: str, parameter: str, callee: str) -> None:
    """A replacement callable can accept keywords that the original function did not declare.

    Args:
        binding: Module statement that replaces the function, or empty for a parameter that shadows it.
        parameter: Wrapper parameter that supplies the callable, if any.
        callee: Name used for both the original function and the forwarded call.

    Returns:
        None. The rule cannot conclude that the end option is obsolete.
    """
    source = f'''def {callee}(amount): pass
{binding}

def show({parameter}**options):
    """Write a value.

    :param end: Line ending.
    """
    return {callee}(**options)
'''
    assert StaleParamDocRule().analyse(make_unit(source), default_ctx()) == []


def test_wrapper_checks_keywords_against_closed_signature() -> None:
    """Keep the amount option but report the obsolete name from the same wrapper.

    Returns:
        None. Checks which entry the user is asked to correct and the confidence of that finding.
    """
    source = '''def invoice(*, amount):
    return amount

def charge(**options):
    """Return the invoice charge.

    :param amount: Charge in cents.
    :param total: Previous name for the charge.
    """
    return invoice(**options)
'''
    findings = StaleParamDocRule().analyse(make_unit(source), default_ctx())
    assert [item.metadata["parameter"] for item in findings] == ["total"]
    assert findings[0].confidence.value == "medium"


@pytest.mark.parametrize(("decorator", "count"), [("@property", 0), ("@functools.cached_property", 0), ("@traced", 1)])
def test_property_can_document_the_callable_it_returns(decorator: str, count: int) -> None:
    """Accept parameter entries on a property, which takes no arguments of its own.

    Args:
        decorator: Decorator on the documented method.
        count: Findings expected for the entry.

    Returns:
        None. Checks that another decorator still reports the entry.
    """
    source = f'''class Graph:
    {decorator}
    def edges(self):
        """Return a view of the edges, used as ``G.edges(data=True)``.

        :param data: Whether to include the edge attributes.
        """
        return EdgeView(self)
'''
    assert len(StaleParamDocRule().analyse(make_unit(source), default_ctx())) == count
