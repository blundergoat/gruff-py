from textwrap import indent

import pytest

from gruffpy.rule.docs.missing_param_doc_rule import MissingParamDocRule
from tests.unit.rule.docs._helpers import default_ctx, every_callable_ctx, make_unit


def test_all_params_documented_emits_nothing():
    """Report nothing when Args documents every parameter.

    Returns:
        None. Asserts that documenting both parameters leaves the findings list empty.
    """
    src = 'def add(x, y):\n    """Sum two values.\n\n    Args:\n        x: first.\n        y: second.\n    """\n    return x + y\n'
    assert MissingParamDocRule().analyse(make_unit(src), default_ctx()) == []


def test_missing_params_reported_once_naming_each():
    """Report one finding whose metadata and message name both undocumented parameters, y and z.

    Returns:
        None. Asserts that there is one finding and checks its parameter metadata and exact message.
    """
    src = 'def add(x, y, z):\n    """Sum.\n\n    Args:\n        x: first.\n    """\n    return x + y + z\n'
    findings = MissingParamDocRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].metadata["parameters"] == ["y", "z"]
    assert findings[0].message == "Function 'add' needs docstring entries describing parameters 'y' and 'z'."


def test_missing_import_map_needs_the_key_and_value_roles() -> None:
    """Preserve the local-name to import-path direction when repairing a missing mapping entry.

    Returns:
        None. Checks that only imports is missing and that the completed entry clears the finding.
    """
    source = '''def _imported_call(node, imports):
    """Identify a call through an unambiguous module import.

    Args:
        node: Context manager or decorator expression.
{}
    Returns:
        The qualified call target, or an empty string for an unknown binding.
    """
    ...
'''
    rule = MissingParamDocRule()
    [finding] = rule.analyse(make_unit(source.format("")), default_ctx())
    assert finding.metadata["parameters"] == ["imports"]
    assert "keys" in finding.remediation and "values" in finding.remediation
    entry = "        imports: Local names mapped to imported paths.\n"
    assert rule.analyse(make_unit(source.format(entry)), default_ctx()) == []


def test_no_param_section_emits_single_consolidated_finding():
    """Report one finding naming all three parameters when the docstring has no parameter section.

    Returns:
        None. Asserts that one finding covers x, y, and z in its metadata and exact message.
    """
    src = 'def add(x, y, z):\n    """Sum three values."""\n    return x + y + z\n'
    findings = MissingParamDocRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].metadata["parameters"] == ["x", "y", "z"]
    assert findings[0].message == "Function 'add' needs docstring entries describing parameters 'x', 'y' and 'z'."


def test_private_function_skipped():
    """Report nothing for a private function's undocumented parameter with everyCallable off.

    Returns:
        None. Asserts that the rule produces no findings for the private function with everyCallable disabled.
    """
    src = 'def _f(x):\n    """Does X."""\n    return x\n'
    assert MissingParamDocRule().analyse(make_unit(src), every_callable_ctx(MissingParamDocRule.ID, enabled=False)) == []


def test_default_options_check_private_functions():
    """Report a private function's undocumented parameter at default options, as everyCallable is on by default.

    Returns:
        None. Asserts that the default run reports _f as its sole finding symbol.
    """
    src = 'def _f(x):\n    """Does X."""\n    return x\n'
    assert [f.symbol for f in MissingParamDocRule().analyse(make_unit(src), default_ctx())] == ["_f"]


def test_underscore_params_skipped():
    """Report nothing for an undocumented underscore-prefixed parameter.

    Returns:
        None. Asserts that leaving _ignored undocumented produces no findings.
    """
    src = 'def f(x, _ignored):\n    """Doc.\n\n    Args:\n        x: a value.\n    """\n    return x\n'
    assert MissingParamDocRule().analyse(make_unit(src), default_ctx()) == []


def test_function_without_docstring_skipped():
    """Report nothing for a function without a docstring.

    Returns:
        None. Checks that the missing-parameter rule skips the function without a docstring.
    """
    src = "def f(x, y):\n    return x\n"
    assert MissingParamDocRule().analyse(make_unit(src), default_ctx()) == []


def test_method_self_excluded():
    """Report nothing for a method whose docstring documents every parameter except ``self``.

    Returns:
        None. Checks that documenting x is enough for the method to produce no finding.
    """
    src = 'class C:\n    def m(self, x):\n        """Doc.\n\n        Args:\n            x: a value.\n        """\n        return x\n'
    assert MissingParamDocRule().analyse(make_unit(src), default_ctx()) == []


def test_private_function_reported_with_every_callable():
    """Report the private function with an undocumented parameter when ``everyCallable`` is set.

    Returns:
        None. Checks that the single finding names _f.
    """
    src = 'def _f(x):\n    """Does X."""\n    return x\n'
    findings = MissingParamDocRule().analyse(make_unit(src), every_callable_ctx(MissingParamDocRule.ID))
    assert [f.symbol for f in findings] == ["_f"]


def test_entry_without_description_counts_only_without_every_callable():
    """Accept a description-less Google or Sphinx entry with ``everyCallable`` off, but report it when the option is on.

    Returns:
        None. Checks both docstring styles for no findings with the option off and a finding naming only x with it on.
    """
    google = 'def f(x, y):\n    """Doc.\n\n    Args:\n        x:\n        y: the second value.\n    """\n    return x\n'
    sphinx = 'def f(x, y):\n    """Doc.\n\n    :param x:\n    :param y: the second value.\n    """\n    return x\n'
    for src in (google, sphinx):
        assert MissingParamDocRule().analyse(make_unit(src), every_callable_ctx(MissingParamDocRule.ID, enabled=False)) == []
        findings = MissingParamDocRule().analyse(make_unit(src), every_callable_ctx(MissingParamDocRule.ID))
        assert [f.metadata["parameters"] for f in findings] == [["x"]]


def test_parameters_documented_in_the_signature_or_a_list_count():
    """Accept ``Annotated[..., Doc("text")]``, a bulleted entry and a name with indented text, but not a bare annotation or sample code.

    Returns:
        None. Checks that only the undescribed parameters are named.
    """
    source = '''def send(
    url: Annotated[str, Doc("Where to send it.")],
    method: Annotated[str, Query()],
    sender: object,
    weak: bool,
    name: str,
    **extra: Annotated[object, Doc("Sent as form fields.")],
):
    """Send a request.

    * sender: who sends it.

    weak
        Whether to keep only a weak reference.

    ```
    class Item:
        name: str
    ```
    """
'''
    [finding] = MissingParamDocRule().analyse(make_unit(source), default_ctx())
    assert finding.metadata["parameters"] == ["method", "name"]


@pytest.mark.parametrize(
    ("signature", "comment"),
    [
        ("*args, **kwargs", "Args:\n    *args: Passed to the callback.\n    **kwargs: Passed to the callback."),
        ("real, imag", "Keyword arguments:\nreal -- the real part (default 0.0)\nimag -- the imaginary part (default 0.0)"),
        ("state", "Parameters:\n    state - the initial state. Changed in-place."),
        ("strict", ":param bool strict - if True, return the number of errors.\n\n:return number of errors."),
        ("text, version", "Args:\n    text: Text to split.\n    a line without its colon\n    version (str): Unicode version."),
        ("commit, branch", "`commit` / `branch`: captured once per run."),
    ],
    ids=["variadic", "PEP 257", "dash", "field with a dash", "beside a malformed line", "marked-up names"],
)
def test_entries_the_parsing_library_drops_still_count(signature: str, comment: str) -> None:
    """Accept a described parameter whichever of the common forms its entry takes.

    Args:
        signature: Parameters of the documented function.
        comment: Docstring body after the summary.

    Returns:
        None. Checks that nothing is reported.
    """
    source = f'def f({signature}):\n    """Summary.\n\n{indent(comment, "    ")}\n    """\n'
    assert MissingParamDocRule().analyse(make_unit(source), default_ctx()) == []


@pytest.mark.parametrize(
    "comment",
    [
        "Subtract, giving\nx - y",
        "Parameters\n----------\nx : int\ny : int",
        "Route it::\n\n    x('<y:x>', serve, {})\n    y('<x:y>', serve, {})",
        "Args:\n    x:\n    y:",
        "Returns:\n    x: first half of the result.\n    y: second half of the result.",
        "Examples:\n    x: str = 'the first word'\n    y: str = 'the second word'",
        "Returns\n-------\nx\n    First half of the result.\ny\n    Second half of the result.",
    ],
    ids=["arithmetic", "NumPy types only", "sample call", "no descriptions", "parts of the result", "sample code", "NumPy result"],
)
def test_text_that_only_resembles_an_entry_does_not_count(comment: str) -> None:
    """Keep asking for both parameters when the docstring names them without describing them.

    Args:
        comment: Docstring body after the summary.

    Returns:
        None. Checks the names in the single finding.
    """
    source = f'def f(x, y):\n    """Summary.\n\n{indent(comment, "    ")}\n    """\n'
    [finding] = MissingParamDocRule().analyse(make_unit(source), default_ctx())
    assert finding.metadata["parameters"] == ["x", "y"]
