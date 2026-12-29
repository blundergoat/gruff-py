"""Tests for ``security.github-actions-remote-shell``."""

import pytest

from gruffpy.rule.security.github_actions_remote_shell_rule import (
    GithubActionsRemoteShellRule,
)
from tests.unit.rule.security._helpers import default_ctx, make_text_unit

_WF = ".github/workflows/ci.yml"


def test_curl_pipe_bash_fires():
    """Report one finding, on line 2, for a step that pipes ``curl`` output into ``bash``.

    Returns:
        None after the assertions pass.
    """
    src = "    steps:\n      - run: curl -fsSL https://example.com/install.sh | bash\n"
    findings = GithubActionsRemoteShellRule().analyse(make_text_unit(src, _WF), default_ctx())
    assert len(findings) == 1
    assert findings[0].line == 2


def test_wget_pipe_sudo_sh_fires():
    """Report one finding for a step that pipes ``wget`` output into ``sudo sh``.

    Returns:
        None after the assertion passes.
    """
    src = "      - run: wget -qO- https://example.com/i.sh | sudo sh\n"
    assert len(GithubActionsRemoteShellRule().analyse(make_text_unit(src, _WF), default_ctx())) == 1


def test_download_to_file_then_verify_skipped():
    """Report nothing for a download saved to a file and checked against a checksum.

    Returns:
        None after the assertion passes.
    """
    src = "      - run: curl -fsSL https://example.com/i.sh -o i.sh && sha256sum -c i.sha256\n"
    assert GithubActionsRemoteShellRule().analyse(make_text_unit(src, _WF), default_ctx()) == []


def test_non_workflow_path_skipped():
    """Report nothing for a piped download in a file outside the workflows folder.

    Returns:
        None after the assertion passes.
    """
    src = "      - run: curl https://example.com/i.sh | bash\n"
    assert GithubActionsRemoteShellRule().analyse(make_text_unit(src, "scripts/setup.yml"), default_ctx()) == []


@pytest.mark.parametrize(
    ("source", "reported"),
    [
        pytest.param("    - run: curl -fsSL https://example.com/setup.sh | sudo -E bash -\n", 1, id="sudo-with-options"),
        pytest.param(
            "    - run: |\n        curl -fsSL \\\n          https://example.com/setup.sh \\\n          | sh\n",
            1,
            id="continued-line",
        ),
        pytest.param("    - run: bash <(curl -fsSL https://example.com/setup.sh) --yes\n", 1, id="process-substitution"),
        pytest.param(
            "    - run: |\n        curl -o setup.sh https://example.com/setup.sh\n        cat setup.sh | sh\n",
            0,
            id="next-command-is-a-shell",
        ),
        pytest.param("    - run: curl -s https://example.com/data.json | jq .version\n", 0, id="other-program"),
    ],
)
def test_ways_to_run_a_downloaded_script(source, reported):
    """Report each way to hand a download straight to a shell.

    Args:
        source: Code to scan; the cases cover sudo options, continued lines, process substitution and other uses of a pipe.
        reported: Number of findings expected.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    assert len(GithubActionsRemoteShellRule().analyse(make_text_unit(source, _WF), default_ctx())) == reported
