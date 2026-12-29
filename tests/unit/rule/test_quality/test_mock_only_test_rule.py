"""Tests for the rule that reports tests which only ever call mocks."""

import pytest

from gruffpy.rule.test_quality.mock_only_test_rule import MockOnlyTestRule
from tests.unit.rule.test_quality._helpers import default_ctx, make_unit


@pytest.mark.parametrize(
    ("source", "reported"),
    [
        pytest.param(
            "def test_it():\n    service = Mock()\n    service.run()\n    service.run.assert_called_once()\n",
            1,
            id="only-the-mock",
        ),
        pytest.param(
            "def test_it():\n    service = Mock()\n    deliver(service)\n    service.run.assert_called_once()\n",
            0,
            id="calls-real-code",
        ),
        pytest.param(
            "def test_it():\n"
            "    with mock.patch('app.load') as load:\n"
            "        assert_commit_blocked(['--verbose'])\n"
            "        load.assert_called_once()\n",
            0,
            id="project-assert-helper",
        ),
        pytest.param(
            "class TestIt(TestCase):\n"
            "    def test_it(self):\n"
            "        service = Mock()\n"
            "        service.run()\n"
            "        self.assertTrue(service.run.called)\n",
            1,
            id="test-case-assertion-is-not-real-code",
        ),
    ],
)
def test_reports_only_tests_that_never_leave_their_mocks(source, reported):
    """Report a test that calls nothing but its mock, and accept one that reaches real code itself or through a project helper.

    Args:
        source: Code to scan; the cases cover a mock-only test, a direct call, a project assert helper and a mocked patch around it.
        reported: Number of findings expected.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    assert len(MockOnlyTestRule().analyse(make_unit(source), default_ctx())) == reported


def test_conftest_fixture_is_not_a_test():
    """Report nothing for a fixture in conftest.py that only sets up a mock.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    source = "@pytest.fixture\ndef fake_terminal():\n    with patch('sys.stdout') as stdout:\n        yield stdout\n"
    assert MockOnlyTestRule().analyse(make_unit(source, "test/conftest.py"), default_ctx()) == []
