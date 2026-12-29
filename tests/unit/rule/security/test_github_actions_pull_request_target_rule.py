"""Tests for ``security.github-actions-pull-request-target``."""

import time

import pytest

from gruffpy.rule.security.github_actions_pull_request_target_rule import (
    GithubActionsPullRequestTargetRule,
)
from tests.unit.rule.security._helpers import default_ctx, make_text_unit

_WF = ".github/workflows/pr.yml"


def test_target_with_head_checkout_fires():
    """Report one finding, on the trigger line, for a ``pull_request_target`` workflow that checks out the pull request head.

    Returns:
        None after the assertions pass.
    """
    src = (
        "on:\n  pull_request_target:\n    types: [opened]\n"
        "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n"
        "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
    )
    findings = GithubActionsPullRequestTargetRule().analyse(make_text_unit(src, _WF), default_ctx())
    assert len(findings) == 1
    assert findings[0].line == 2


def test_target_without_head_checkout_skipped():
    """Report nothing for a ``pull_request_target`` workflow that does not check out the head.

    Returns:
        None after the assertion passes.
    """
    src = "on:\n  pull_request_target:\n    types: [labeled]\njobs:\n  x:\n    steps:\n      - run: echo hi\n"
    assert GithubActionsPullRequestTargetRule().analyse(make_text_unit(src, _WF), default_ctx()) == []


def test_plain_pull_request_with_head_checkout_skipped():
    """Report nothing for a plain ``pull_request`` workflow that checks out the head.

    Returns:
        None. Checks that a plain pull_request workflow with a head checkout produces no findings from this rule.
    """
    # Keep the PR-head checkout from the positive case to isolate the change of trigger.
    # The rule requires the pull_request_target trigger for this finding.
    src = (
        "on: pull_request\njobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n"
        "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
    )
    assert GithubActionsPullRequestTargetRule().analyse(make_text_unit(src, _WF), default_ctx()) == []


@pytest.mark.parametrize(
    ("source", "reported"),
    [
        pytest.param(
            "on: pull_request_target\n"
            "jobs:\n"
            "  build:\n"
            "    steps:\n"
            "      - run: gh pr comment --body hi\n"
            "        env:\n"
            "          HEAD_SHA: ${{ github.event.pull_request.head.sha }}\n",
            0,
            id="head-sha-in-env",
        ),
        pytest.param(
            "# never use pull_request_target here\n"
            "on: pull_request\n"
            "jobs:\n"
            "  build:\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n"
            "          ref: ${{ github.event.pull_request.head.sha }}\n",
            0,
            id="event-only-in-a-comment",
        ),
        pytest.param(
            "on: workflow_call\n"
            "jobs:\n"
            "  build:\n"
            "    if: github.event_name == 'pull_request_target'\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n"
            "          ref: ${{ github.event.pull_request.head.sha }}\n",
            0,
            id="event-only-in-a-condition",
        ),
        pytest.param(
            "on: pull_request_target\n"
            "jobs:\n"
            "  build:\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n"
            "          ref: ${{ github.event.repository.default_branch }}\n",
            0,
            id="base-branch-checkout",
        ),
        pytest.param(
            "on: pull_request_target\n"
            "jobs:\n"
            "  build:\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n"
            "          ref: ${{ github.head_ref }}\n",
            1,
            id="head-ref",
        ),
        pytest.param(
            "on: pull_request_target\n"
            "jobs:\n"
            "  build:\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n"
            "          repository: ${{ github.event.pull_request.head.repo.full_name }}\n",
            1,
            id="fork-repository",
        ),
        pytest.param(
            "on: pull_request_target\n"
            "env:\n"
            "  HEAD: ${{ github.event.pull_request.head.sha }}\n"
            "jobs:\n"
            "  build:\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n"
            "          ref: ${{ env.HEAD }}\n",
            1,
            id="through-an-env-value",
        ),
        pytest.param(
            "on: pull_request_target\njobs:\n  build:\n    steps:\n      - run: gh pr checkout ${{ github.event.number }}\n",
            1,
            id="gh-checkout",
        ),
        pytest.param(
            "on: pull_request_target\n"
            "jobs:\n"
            "  build:\n"
            "    steps:\n"
            '      - run: git checkout "$HEAD_SHA"\n'
            "        env:\n"
            "          HEAD_SHA: ${{ github.event.pull_request.head.sha }}\n",
            1,
            id="git-checkout",
        ),
        pytest.param(
            "on: pull_request_target\n"
            "jobs:\n"
            "  build:\n"
            "    steps:\n"
            "      - run: |\n"
            "          git fetch origin refs/pull/${{ github.event.number }}/head\n"
            "          git checkout FETCH_HEAD\n",
            1,
            id="fetch-then-checkout",
        ),
        pytest.param(
            "on: pull_request_target\n"
            "jobs:\n"
            "  build:\n"
            "    steps:\n"
            "      - run: |\n"
            "          git fetch origin refs/pull/${{ github.event.number }}/head\n"
            "          git diff FETCH_HEAD\n",
            0,
            id="fetch-then-diff",
        ),
        pytest.param(
            "on: pull_request_target\n"
            "jobs:\n"
            "  build:\n"
            "    uses: ./.github/workflows/build.yml\n"
            "    with:\n"
            "      sha: ${{ github.event.pull_request.head.sha }}\n",
            1,
            id="called-workflow",
        ),
        pytest.param(
            "on: pull_request_target\n"
            "jobs:\n"
            "  build:\n"
            "    if: github.event_name == 'pull_request'\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n"
            "          ref: ${{ github.event.pull_request.head.sha }}\n",
            0,
            id="job-for-another-event",
        ),
        pytest.param(
            "on: pull_request_target\n"
            "jobs:\n"
            "  build:\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n"
            "          ref: ${{ github.event.pull_request.head.sha }}\n"
            "        if: ${{ github.event_name != 'pull_request_target' && !cancelled() }}\n",
            0,
            id="step-skips-this-event",
        ),
        pytest.param(
            "on: pull_request_target\n"
            "jobs:\n"
            "  build:\n"
            "    if: github.event.pull_request.head.repo.full_name == github.repository\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n"
            "          ref: ${{ github.event.pull_request.head.sha }}\n",
            0,
            id="same-repository-only",
        ),
        pytest.param(
            "on: pull_request_target\n"
            "jobs:\n"
            "  build:\n"
            "    if: github.event_name == 'pull_request' || github.event_name == 'pull_request_target'\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n"
            "          ref: ${{ github.event.pull_request.head.sha }}\n",
            1,
            id="condition-with-another-way-in",
        ),
        pytest.param(
            "on: pull_request_target\n"
            "jobs:\n"
            "  build:\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n"
            "          ref: ${{ github.event.pull_request.head.sha }}\n"
            "      - run: echo 'open\n",
            1,
            id="unreadable-yaml",
        ),
        pytest.param(
            "on: pull_request_target\n"
            "jobs:\n"
            "  build:\n"
            "    if: github.event_name == 'PULL_REQUEST_TARGET'\n"
            "    steps:\n"
            "      - uses: Actions/Checkout@v4\n"
            "        with:\n"
            "          ref: ${{ github.event.pull_request.head.sha }}\n",
            1,
            id="names-in-capitals",
        ),
        pytest.param(
            "on: pull_request_target\n"
            "jobs:\n"
            "  build:\n"
            "    steps:\n"
            "      - run: |\n"
            "          git fetch origin ${{ github.event.pull_request.head.sha }}\n"
            "          git reset --hard FETCH_HEAD\n",
            1,
            id="fetch-then-hard-reset",
        ),
        pytest.param(
            "on: pull_request_target\n"
            "jobs:\n"
            "  build:\n"
            "    steps:\n"
            "      - run: |\n"
            "          git fetch origin ${{ github.event.pull_request.head.sha }}\n"
            "          git reset FETCH_HEAD -q --hard\n",
            1,
            id="hard-reset-with-the-option-last",
        ),
        pytest.param(
            "on: pull_request_target\n"
            "jobs:\n"
            "  build:\n"
            "    steps:\n"
            "      - run: |\n"
            "          git fetch origin ${{ github.event.pull_request.head.sha }}\n"
            "          git reset --soft FETCH_HEAD\n",
            0,
            id="fetch-then-soft-reset",
        ),
        pytest.param(
            "on: pull_request_target\n"
            "jobs:\n"
            "  build:\n"
            "    steps:\n"
            "      - run: |\n"
            "          git fetch origin main\n"
            "          git reset --hard FETCH_HEAD\n",
            0,
            id="hard-reset-to-the-main-branch",
        ),
    ],
)
def test_only_a_reachable_checkout_of_the_pull_request_reports(source, reported):
    """Report a workflow only when a step that runs for a fork's pull request checks out its code.

    Args:
        source: Code to scan; the cases cover triggers, checkout forms, conditions and harmless mentions of the pull request.
        reported: Number of findings expected.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    assert len(GithubActionsPullRequestTargetRule().analyse(make_text_unit(source, _WF), default_ctx())) == reported


def test_aliases_that_multiply_do_not_stall_the_scan():
    """Returns no value. Verify that a 600-byte workflow whose aliases stand for 100 million values is read quickly."""
    lists = "".join(f"x{level}: &x{level} [{', '.join([f'*x{level - 1}'] * 10)}]\n" for level in range(1, 8))
    checkout = "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: *x7\n"
    source = f"on: pull_request_target\nx0: &x0 [a, a, a, a, a, a, a, a, a, a]\n{lists}{checkout}"
    started = time.monotonic()
    assert GithubActionsPullRequestTargetRule().analyse(make_text_unit(source, _WF), default_ctx()) == []
    assert time.monotonic() - started < 5
