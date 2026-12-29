from gruffpy.rule.test_quality.discarded_check_rule import DiscardedCheckRule
from tests.unit.rule.test_quality._helpers import default_ctx, make_unit


def test_discarded_comparison_preserves_asserted_and_exception_controls():
    """Check the physical diagnostic lines for the corpus assertion and quiet neighbours.

    Returns:
        None. Fails if an ignored comparison is missed or a consumed comparison is reported.
    """
    source = """async def test_response(resp):
    await resp.read() == b""
    assert await resp.read() == b""
    if resp.status == 304:
        resp.text is None
    with raises(TypeError):
        resp == invalid
    def helper():
        resp == invalid
    return resp.text == "expected"
"""
    rule = DiscardedCheckRule()
    assert [(f.line, f.symbol) for f in rule.analyse(make_unit(source), default_ctx())] == [(2, "test_response"), (5, "test_response")]
    assert rule.analyse(make_unit(source, "src/helpers.py"), default_ctx()) == []
    assert not rule.definition().default_enabled


def test_patch_context_keeps_discarded_comparisons_but_respects_raises():
    """Check a retry under a real mock import with nested and mixed exception contexts.

    Returns:
        None. Fails if the retry goes unchecked or an expected exception gets a warning.
    """
    source = """from unittest import mock
import pytest

async def test_retry(client):
    with mock.patch("client.resolve"):
        with pytest.raises(TypeError):
            await client.read() == invalid
        await client.read() == b"ab"
    with mock.patch("client.resolve"), pytest.raises(TypeError):
        await client.read() == invalid
    with custom.patch("client.resolve"):
        await client.read() == invalid
"""
    findings = DiscardedCheckRule().analyse(make_unit(source), default_ctx())
    assert [(f.line, f.symbol) for f in findings] == [(8, "test_retry")]


def test_pytest_opt_out_and_expected_exception_keep_ordinary_failures_visible():
    """Distinguish excluded helpers and exception checks from tests marked with a known bug.

    Returns:
        None. Fails if an opt-out reports or a general xfail hides a comparison.
    """
    source = """import pytest

class TestHelper:
    __test__ = False
    def test_helper(self):
        item is None

def test_ignored():
    item == 2
test_ignored.__test__ = False

@pytest.mark.xfail(raises=TypeError, strict=True)
def test_unsupported_comparison():
    item == invalid

@pytest.mark.xfail(reason="known defect")
def test_response():
    result == expected

class TestHelperWithConstructor:
    def __init__(self, result):
        self.result = result
    def test_helper(self):
        self.result == expected
"""
    rule = DiscardedCheckRule()
    assert [(f.symbol, f.line) for f in rule.analyse(make_unit(source), default_ctx())] == [("test_response", 18)]
    assert rule.analyse(make_unit("__test__ = False\n" + source), default_ctx()) == []
