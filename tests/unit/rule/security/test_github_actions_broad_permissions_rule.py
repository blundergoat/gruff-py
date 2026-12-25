"""Tests for ``security.github-actions-broad-permissions``."""

import pytest

from gruffpy.rule.security.github_actions_broad_permissions_rule import (
    GithubActionsBroadPermissionsRule,
)
from tests.unit.rule.security._helpers import default_ctx, make_text_unit

_WF = ".github/workflows/ci.yml"


def test_write_all_fires():
    """Report one finding, on line 2, for ``permissions: write-all`` in a workflow.

    Returns:
        None after the assertions pass.
    """
    src = "name: ci\npermissions: write-all\njobs: {}\n"
    findings = GithubActionsBroadPermissionsRule().analyse(make_text_unit(src, _WF), default_ctx())
    assert len(findings) == 1
    assert findings[0].line == 2


def test_scoped_permissions_skipped():
    """Report nothing for scoped workflow permissions.

    Returns:
        None after the assertion passes.
    """
    src = "permissions:\n  contents: read\n  pull-requests: write\n"
    assert GithubActionsBroadPermissionsRule().analyse(make_text_unit(src, _WF), default_ctx()) == []


def test_non_workflow_path_skipped():
    """Report nothing for ``write-all`` in a file outside the workflows folder.

    Returns:
        None after the assertion passes.
    """
    src = "permissions: write-all\n"
    assert GithubActionsBroadPermissionsRule().analyse(make_text_unit(src, "k8s/role.yaml"), default_ctx()) == []


@pytest.mark.parametrize(
    ("source", "reported"),
    [
        pytest.param('permissions: "write-all"\n', 1, id="double-quotes"),
        pytest.param("permissions: 'write-all'\n", 1, id="single-quotes"),
        pytest.param("permissions: read-all\n", 0, id="read-all"),
    ],
)
def test_quoted_permission_value(source, reported):
    """Report write-all however the value is quoted.

    Args:
        source: Code to scan; the cases cover both quote styles and a narrower value.
        reported: Number of findings expected.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    assert len(GithubActionsBroadPermissionsRule().analyse(make_text_unit(source, _WF), default_ctx())) == reported
