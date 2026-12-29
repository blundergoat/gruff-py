import pytest

from gruffpy.rule.test_quality.trivial_assertion_rule import TrivialAssertionRule
from tests.unit.rule.test_quality._helpers import default_ctx, make_unit


def test_assert_true_emits():
    """Report one finding for a test whose only statement is assert True.

    Returns:
        None. Checks that asserting True alone produces one finding.
    """
    src = "def test_foo():\n    assert True\n"
    findings = TrivialAssertionRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_assert_1_emits():
    """Report one finding for a test whose only statement is assert 1.

    Returns:
        None. Checks that asserting the literal 1 produces one finding.
    """
    src = "def test_foo():\n    assert 1\n"
    findings = TrivialAssertionRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_assert_not_false_emits():
    """Report one finding for a test whose only statement is assert not False.

    Returns:
        None. Checks that asserting the negation of False produces one finding.
    """
    src = "def test_foo():\n    assert not False\n"
    findings = TrivialAssertionRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_assert_compare_constants_emits():
    """Report one finding for a test whose only statement is assert 1 == 1.

    Returns:
        None. Checks that the equality assertion between two literal ones produces one finding.
    """
    src = "def test_foo():\n    assert 1 == 1\n"
    findings = TrivialAssertionRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_assert_actual_computation_skipped():
    """Report nothing for an assertion on a computed value.

    Returns:
        None. Checks that asserting on the result of a function call produces no finding.
    """
    src = "def test_foo():\n    x = compute()\n    assert x == 42\n"
    assert TrivialAssertionRule().analyse(make_unit(src), default_ctx()) == []


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("try:\n        open_session()\n    except ChannelException:\n        pass\n    else:\n        assert False", 0),
        ("try:\n        open_session()\n        assert False\n    except ChannelException:\n        pass", 0),
        ("try:\n        open_session()\n        assert False\n    except Exception:\n        pass", 1),
        ("if mode == 'plain':\n        run_plain()\n    else:\n        assert 0", 0),
        ("if mode == 'plain':\n        assert True", 1),
        ("if True:\n        assert False", 1),
        ("assert False", 1),
    ],
    ids=[
        "missing-exception-else",
        "missing-exception-body",
        "swallowed-failure",
        "unsupported-mode",
        "true-tautology",
        "constant-guard",
        "unconditional",
    ],
)
def test_failure_sentinels_and_tautology_controls(body: str, expected: int) -> None:
    """Check that the rule accepts specific missing-exception guards and flags the broad-handler and constant-assertion controls.

    Args:
        body: Failure guard or constant assertion control.
        expected: Number of trivial-assertion findings.

    Returns:
        None. Asserts the expected number of trivial-assertion findings for each supplied body.
    """
    source = f"def test_guard():\n    {body}\n"
    assert len(TrivialAssertionRule().analyse(make_unit(source), default_ctx())) == expected


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        pytest.param("for item in find_all():\n        assert False", 0, id="loop-that-must-stay-empty"),
        pytest.param("for line in read():\n        if 'ready' in line:\n            return\n    assert False, 'not started'", 0, id="after-a-return"),
        pytest.param("try:\n        load()\n    except ImportError:\n        assert False, 'wrong error'", 0, id="wrong-exception"),
        pytest.param("try:\n        load()\n    except Exception:\n        note = 1\n    else:\n        assert False", 0, id="else-is-not-guarded"),
        pytest.param(
            "try:\n        load()\n        assert False\n    except Exception as error:\n        assert 'no' in str(error)", 0, id="checked"
        ),
        pytest.param("try:\n        load()\n        assert False\n    except Exception:\n        raise", 0, id="raised-again"),
        pytest.param("try:\n        load()\n        assert False\n    except Exception as error:\n        print(error)", 1, id="only-printed"),
        pytest.param("try:\n        if load():\n            assert False\n    except:\n        pass", 1, id="branch-inside-a-swallowing-try"),
        pytest.param("try:\n        assert False\n    except AssertionError:\n        seen = 1\n    assert seen", 0, id="raised-on-purpose"),
        pytest.param(
            "try:\n        if False:\n            pass\n        else:\n            assert False\n    except AssertionError:\n        seen = 1",
            0,
            id="raised-on-purpose-below-a-constant-branch",
        ),
        pytest.param("try:\n        assert False\n    except AssertionError:\n        pass", 1, id="raised-for-nothing"),
        pytest.param("try:\n        assert False\n    except AssertionError:\n        ...", 1, id="raised-for-an-ellipsis"),
        pytest.param(
            "try:\n        assert False\n    except AssertionError:\n        pass\n    except Exception:\n        seen = 1",
            1,
            id="first-handler-decides",
        ),
        pytest.param("try:\n        load()\n        assert False\n    except AssertionError:\n        seen = 1", 1, id="hides-a-missing-error"),
        pytest.param("try:\n        assert True\n    except AssertionError:\n        seen = 1", 1, id="never-raised"),
        pytest.param("with open_session():\n        assert not True", 1, id="with-always-runs"),
        pytest.param("while pending():\n        assert 1 == 1", 1, id="tautology-in-a-loop"),
        pytest.param("assert (count() == 3, 'wrong count')", 1, id="tuple-is-always-true"),
        pytest.param("assert ()", 0, id="empty-tuple"),
        pytest.param("assert not (*warnings, *errors)", 0, id="tuple-of-lists-that-can-be-empty"),
        pytest.param("assert (*warnings, 'done')", 1, id="tuple-with-one-fixed-value"),
    ],
)
def test_only_an_assertion_that_says_nothing_is_reported(body: str, expected: int) -> None:
    """Check that a line which fails when the test goes wrong is accepted, unless its failure is swallowed or it always runs.

    Args:
        body: Statements of one test function.
        expected: Number of trivial-assertion findings.

    Returns:
        None. Asserts the expected number of trivial-assertion findings for each supplied body.
    """
    source = f"def test_guard():\n    {body}\n"
    assert len(TrivialAssertionRule().analyse(make_unit(source), default_ctx())) == expected


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        pytest.param("self.assertTrue(True)", 1, id="true"),
        pytest.param("self.assertTrue(1, 'message')", 1, id="one"),
        pytest.param("self.assertFalse(False)", 1, id="false"),
        pytest.param("self.assertEqual(1, 1)", 1, id="equal-literals"),
        pytest.param("self.assertNotEqual('a', 'b')", 1, id="different-literals"),
        pytest.param("self.assertFalse(True)", 1, id="always-fails"),
        pytest.param("if broken():\n            self.assertTrue(False, 'must not happen')", 0, id="failure-in-a-branch"),
        pytest.param("self.assertTrue(ready())", 0, id="real-value"),
        pytest.param("self.assertEqual(total(), 1)", 0, id="real-comparison"),
        pytest.param("self.assertEqual(1)", 0, id="missing-argument"),
        pytest.param("mock.assertTrue(True)", 0, id="other-object"),
    ],
)
def test_unittest_calls_count_like_assert_statements(line: str, expected: int) -> None:
    """Check that literal-only unittest calls are reported like the assert statements they stand for.

    Args:
        line: Statement inside a unittest test method.
        expected: Number of trivial-assertion findings.

    Returns:
        None. Asserts the expected number of trivial-assertion findings for each supplied statement.
    """
    source = f"import unittest\n\n\nclass TestThing(unittest.TestCase):\n    def test_it(self):\n        {line}\n"
    assert len(TrivialAssertionRule().analyse(make_unit(source), default_ctx())) == expected
