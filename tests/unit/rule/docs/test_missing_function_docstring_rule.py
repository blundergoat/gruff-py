from gruffpy.rule.docs.missing_function_docstring_rule import MissingFunctionDocstringRule
from tests.unit.rule.docs._helpers import default_ctx, every_callable_ctx, make_unit


def test_local_recovery_changes_only_the_raises_advice() -> None:
    """Keep the missing docstring warning when the function handles the failure.

    Returns:
        None. A rethrow restores the request for a Raises section.
    """
    source = "def total():\n    try:\n        raise ValueError\n    except ValueError:\n        return 0\n"
    rule = MissingFunctionDocstringRule()
    recovered = rule.analyse(make_unit(source), default_ctx())
    rethrown = rule.analyse(make_unit(source.replace("return 0", "raise")), default_ctx())
    assert len(recovered) == len(rethrown) == 1
    assert "Raises" not in recovered[0].message
    assert "Raises" in rethrown[0].message


def test_function_with_docstring_skipped():
    """Report nothing for a public function with a docstring.

    Returns:
        None. Checks that the rule emits no finding for the documented function.
    """
    src = 'def f():\n    """It does a thing."""\n    return 1\n'
    assert MissingFunctionDocstringRule().analyse(make_unit(src), default_ctx()) == []


def test_function_without_docstring_emits():
    """Report an undocumented public function once, asking for an intent description and a Returns section.

    Returns:
        None. Asserts the count, symbol, and exact message of the finding for f.
    """
    src = "def f():\n    return 1\n"
    findings = MissingFunctionDocstringRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].symbol == "f"
    assert findings[0].message == "Function 'f' needs a docstring with a brief intent description and a Returns section."


def test_pytest_function_without_docstring_in_test_file_skipped():
    """Report nothing for an undocumented test function in a test file with everyCallable off.

    Returns:
        None. Asserts that the test function fixture produces no docstring findings.
    """
    src = "def test_service_returns_value():\n    assert service() == 1\n"
    findings = MissingFunctionDocstringRule().analyse(
        make_unit(src, "tests/test_service.py"), every_callable_ctx(MissingFunctionDocstringRule.ID, enabled=False)
    )
    assert findings == []


def test_pytest_method_without_docstring_in_test_file_skipped():
    """Report nothing for an undocumented test method in a test file with everyCallable off.

    Returns:
        None. Asserts that the test method fixture produces no docstring findings.
    """
    src = "class TestService:\n    def test_returns_value(self):\n        assert service() == 1\n"
    findings = MissingFunctionDocstringRule().analyse(
        make_unit(src, "tests/test_service.py"), every_callable_ctx(MissingFunctionDocstringRule.ID, enabled=False)
    )
    assert findings == []


def test_test_named_function_without_docstring_in_production_file_emits():
    """Report an undocumented test_-named function once when it sits in a production file.

    Returns:
        None. Asserts that the only finding names test_service_returns_value.
    """
    src = "def test_service_returns_value():\n    return service()\n"
    findings = MissingFunctionDocstringRule().analyse(make_unit(src, "src/service_helpers.py"), default_ctx())
    assert len(findings) == 1
    assert findings[0].symbol == "test_service_returns_value"


def test_private_function_skipped():
    """Report nothing for an undocumented private function with everyCallable off.

    Returns:
        None. Asserts that the rule produces no findings for _helper with that option disabled.
    """
    src = "def _helper():\n    return 1\n"
    assert MissingFunctionDocstringRule().analyse(make_unit(src), every_callable_ctx(MissingFunctionDocstringRule.ID, enabled=False)) == []


def test_default_options_check_private_functions():
    """Report an undocumented private function at default options, as everyCallable is on by default.

    Returns:
        None. Asserts that the default run reports _helper as its sole finding symbol.
    """
    src = "def _helper():\n    return 1\n"
    assert [f.symbol for f in MissingFunctionDocstringRule().analyse(make_unit(src), default_ctx())] == ["_helper"]


def test_constructor_parameters_can_be_described_on_class_or_method():
    """Returns no value. Only the parameter missing from both descriptions receives a finding."""
    src = '''
class Client:
    """Connect to a service.

    Args:
        host: Host address.
    """

    def __init__(self, host, port, timeout):
        """Build a connection.

        Args:
            port: Network port.
        """
        pass
'''
    findings = MissingFunctionDocstringRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1 and findings[0].symbol == "Client.__init__"
    assert "'timeout'" in findings[0].message
    assert "'host'" not in findings[0].message and "'port'" not in findings[0].message


def test_constructor_parameters_can_be_described_in_the_signature():
    """Accept ``Doc("text")`` on any kind of constructor parameter, but not a bare annotation, a blank text or another marker.

    Returns:
        None. Checks that only the undescribed parameters are named.
    """
    source = '''class Client:
    """Connect to a service."""

    def __init__(
        self,
        host: Annotated[str, Doc("Host address.")],
        port: Annotated[int, Doc(" ")],
        user: Annotated[str, Query()],
        path: str,
        *hooks: Annotated[object, Doc("Called after each reply.")],
        timeout: typing.Annotated[int, Gt(0), annotated_doc.Doc("Seconds to wait.")] = 5,
        **extra: Annotated[object, Doc("Stored on the client.")],
    ):
        self.host = host
'''
    [finding] = MissingFunctionDocstringRule().analyse(make_unit(source), default_ctx())
    assert finding.message == "Describe 'port', 'user' and 'path' in the docstring for 'Client.__init__' or its class."


def test_parameterless_constructor_and_other_dunders_stay_exempt():
    """Keep a parameterless constructor and an ordinary dunder outside the documentation check.

    Returns:
        None. Asserts that the constructor fixture produces no docstring findings.
    """
    src = "class C:\n    def __init__(self): pass\n    def __eq__(self, other): return self is other\n"
    assert MissingFunctionDocstringRule().analyse(make_unit(src), default_ctx()) == []


def test_abstract_method_skipped():
    """Report nothing for an undocumented abstract method.

    Returns:
        None. Checks that the rule emits no finding for the abstract method.
    """
    src = "from abc import abstractmethod\n\nclass C:\n    @abstractmethod\n    def m(self): ...\n"
    assert MissingFunctionDocstringRule().analyse(make_unit(src), default_ctx()) == []


def test_overload_stub_skipped():
    """Report nothing for undocumented @overload stubs beside a documented implementation.

    Returns:
        None. Asserts that the overload fixture produces no docstring findings.
    """
    src = (
        "from typing import overload\n\n"
        "@overload\n"
        "def f(x: int) -> int: ...\n"
        "@overload\n"
        "def f(x: str) -> str: ...\n"
        "def f(x):\n"
        '    """Real impl."""\n'
        "    return x\n"
    )
    assert MissingFunctionDocstringRule().analyse(make_unit(src), default_ctx()) == []


def test_property_getter_without_docstring_emits():
    """Report an undocumented property getter once, as C.name.

    Returns:
        None. Asserts that the only finding names C.name.
    """
    src = "class C:\n    @property\n    def name(self):\n        return 'x'\n"
    findings = MissingFunctionDocstringRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].symbol == "C.name"


def test_property_setter_skipped():
    """Report nothing for an undocumented setter of a documented property.

    Returns:
        None. Checks that the rule emits no finding for the setter.
    """
    src = (
        "class C:\n"
        "    @property\n"
        "    def name(self):\n"
        '        """The name."""\n'
        "        return 'x'\n"
        "    @name.setter\n"
        "    def name(self, value):\n"
        "        self._name = value\n"
    )
    assert MissingFunctionDocstringRule().analyse(make_unit(src), default_ctx()) == []


def test_nested_single_callsite_regex_callback_skipped():
    """Report nothing for an undocumented nested callback passed once to re.sub.

    Returns:
        None. Checks that the rule emits no findings for the single-reference callback.
    """
    src = (
        "import re\n"
        "def format_codes(text):\n"
        '    """Format codes."""\n'
        "    def replace(match):\n"
        "        return match.group(0)\n"
        "    return re.sub(r'X', replace, text)\n"
    )
    assert MissingFunctionDocstringRule().analyse(make_unit(src), default_ctx()) == []


def test_nested_event_generator_passed_once_skipped():
    """Report nothing when a single call to an undocumented nested async generator supplies the response body.

    Returns:
        None. Asserts that the streaming response fixture produces no docstring findings.
    """
    src = (
        "async def stream_endpoint():\n"
        '    """SSE endpoint."""\n'
        "    async def event_generator():\n"
        "        yield 1\n"
        "    return StreamingResponse(event_generator(), media_type='text/event-stream')\n"
    )
    assert MissingFunctionDocstringRule().analyse(make_unit(src), default_ctx()) == []


def test_nested_function_called_twice_still_emits():
    """Report one finding for outer.helper when it has two call sites in the enclosing function.

    Returns:
        None. Checks the finding count and qualified symbol.
    """
    src = 'def outer(xs):\n    """Outer."""\n    def helper(x):\n        return x + 1\n    return [helper(x) + helper(y) for x, y in xs]\n'
    findings = MissingFunctionDocstringRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].symbol == "outer.helper"


def test_message_asks_only_for_what_the_function_has():
    """Ask each undocumented function for exactly what its docstring must cover, skipping an underscore parameter.

    Returns:
        None. Checks the exact diagnostics, and that a public-only scan does not ask act for its None.
    """
    src = (
        "def act():\n    print(1)\n\n"
        "def convert(value, unit, _cache=None):\n    if value < 0:\n        raise ValueError\n    return value\n\n"
        "def walk(root):\n    yield root\n\n"
        "def stop() -> NoReturn:\n    raise SystemExit\n\n"
        "class Storage:\n    def size(self):\n        raise NotImplementedError\n"
    )
    messages = {f.symbol: f.message for f in MissingFunctionDocstringRule().analyse(make_unit(src), default_ctx())}
    assert messages == {
        "act": "Function 'act' needs a docstring with a brief intent description and a statement that it returns None.",
        "convert": (
            "Function 'convert' needs a docstring with a brief intent description, "
            "entries for parameters 'value' and 'unit', a Returns section and a Raises section."
        ),
        "walk": "Function 'walk' needs a docstring with a brief intent description, an entry for parameter 'root' and a Yields section.",
        "stop": "Function 'stop' needs a docstring with a brief intent description, a statement that it never returns and a Raises section.",
        "Storage.size": "Function 'Storage.size' needs a docstring with a brief intent description and a Returns section.",
    }
    public_only = every_callable_ctx(MissingFunctionDocstringRule.ID, enabled=False)
    [act] = MissingFunctionDocstringRule().analyse(make_unit("def act():\n    print(1)\n"), public_only)
    assert act.message == "Function 'act' needs a docstring with a brief intent description."


def test_private_and_test_functions_reported_with_every_callable():
    """Report an undocumented private function at warning and a test function in a test file at advisory when everyCallable is set.

    Returns:
        None. Asserts the combined finding symbols and severities for _f and test_service.
    """
    ctx = every_callable_ctx(MissingFunctionDocstringRule.ID)
    private = MissingFunctionDocstringRule().analyse(make_unit("def _f():\n    return 1\n"), ctx)
    test = MissingFunctionDocstringRule().analyse(make_unit("def test_service():\n    assert service() == 1\n", "tests/test_service.py"), ctx)
    assert [(f.symbol, f.severity.value) for f in private + test] == [("_f", "warning"), ("test_service", "advisory")]


def test_test_method_reports_advisory_while_production_test_prefixed_function_warns():
    """Demote test_* methods in test files to advisory while keeping test_*-named production functions at warning.

    Returns:
        None. Asserts advisory severity for TestService.test_returns_value and warning for src/service_helpers.py::test_service.
    """
    test_src = 'class TestService:\n    """Suite."""\n    def test_returns_value(self):\n        assert True\n'
    prod_src = "def test_service():\n    return 1\n"
    test_findings = MissingFunctionDocstringRule().analyse(make_unit(test_src, "tests/test_service.py"), default_ctx())
    prod_findings = MissingFunctionDocstringRule().analyse(make_unit(prod_src, "src/service_helpers.py"), default_ctx())
    assert [(f.symbol, f.severity.value) for f in test_findings] == [("TestService.test_returns_value", "advisory")]
    assert [(f.symbol, f.severity.value) for f in prod_findings] == [("test_service", "warning")]


def test_blank_docstring_counts_as_missing():
    """Report a docstring with no text, which would otherwise silence every documentation rule for the function.

    Returns:
        None. Checks that both empty forms are reported.
    """
    src = 'def load():\n    """ """\n\n\ndef save():\n    """"""\n'
    assert [f.symbol for f in MissingFunctionDocstringRule().analyse(make_unit(src), default_ctx())] == ["load", "save"]


def test_type_checking_stub_needs_no_docstring():
    """Skip declarations that only a type checker reads, but not real code in the same block.

    Returns:
        None. Checks that a method with a body and a stub outside the block are still reported.
    """
    src = (
        'from typing import TYPE_CHECKING\n\n\nclass Row:\n    """One result row."""\n\n'
        "    if TYPE_CHECKING:\n\n"
        "        def __init__(self, key: str): ...\n\n"
        "        def keys(self) -> list[str]: ...\n\n"
        "        def values(self) -> list[str]:\n            return list(self)\n\n"
        "    def total(self): ...\n"
    )
    findings = MissingFunctionDocstringRule().analyse(make_unit(src), default_ctx())
    assert sorted(finding.symbol or "" for finding in findings) == ["Row.total", "Row.values"]
