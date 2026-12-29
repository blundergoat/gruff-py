"""Tests for ``security.github-actions-unpinned-action``."""

import os
import threading
from pathlib import Path

import pytest

from gruffpy.config.analysis_config import AnalysisConfig
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.rule.context import RuleContext
from gruffpy.rule.registry import RuleRegistry
from gruffpy.rule.security._github_actions_helper import repository_owner
from gruffpy.rule.security.github_actions_unpinned_action_rule import (
    GithubActionsUnpinnedActionRule,
)
from gruffpy.source.source_file import SourceFile

_WORKFLOW_PATH = ".github/workflows/ci.yml"


def _unit(source: str, display_path: str = _WORKFLOW_PATH) -> AnalysisUnit:
    """Build a text-typed workflow ``AnalysisUnit`` (``tree=None``).

    Args:
        source: Workflow content stored in the unit for text-rule analysis.
        display_path: Project-relative path of the unit; defaults to ``.github/workflows/ci.yml``.

    Returns:
        A text unit with no parsed tree, at display_path.
    """
    file = SourceFile(absolute_path=f"/{display_path}", display_path=display_path, type="text")
    return AnalysisUnit(file=file, source=source, tree=None)


def _ctx() -> RuleContext:
    """Build a default ``RuleContext`` seeded from the built-in registry.

    Returns:
        A context whose config holds the registry's default settings for every rule.
    """
    config = AnalysisConfig.from_registry(RuleRegistry.defaults())
    return RuleContext(project_root="/tmp/no-such-root", config=config)


def test_tag_pinned_third_party_action_fires():
    """Report one finding naming the action and its ``release/v1`` ref for a third-party ``uses`` line.

    Returns:
        None after the assertions pass.
    """
    src = "jobs:\n  build:\n    steps:\n      - uses: pypa/gh-action-pypi-publish@release/v1\n"
    findings = GithubActionsUnpinnedActionRule().analyse(_unit(src), _ctx())
    assert len(findings) == 1
    assert findings[0].metadata["action"] == "pypa/gh-action-pypi-publish"
    assert findings[0].metadata["ref"] == "release/v1"


def test_branch_pinned_action_fires():
    """Report one finding for an action referenced as some-org/deploy@main.

    Returns:
        None. Checks that the action referenced by the main branch yields one finding.
    """
    src = "      - uses: some-org/deploy@main\n"
    assert len(GithubActionsUnpinnedActionRule().analyse(_unit(src), _ctx())) == 1


def test_sha_pinned_action_skipped():
    """Report nothing for an action pinned to a 40-character commit hash.

    Returns:
        None after the assertion passes.
    """
    sha = "a1b2c3d4e5f6" + "0" * 28  # 40-char hex
    src = f"      - uses: some-org/deploy@{sha}\n"
    assert GithubActionsUnpinnedActionRule().analyse(_unit(src), _ctx()) == []


def test_first_party_actions_org_skipped():
    """Report nothing for an action from the ``actions`` organisation.

    Returns:
        None after the assertion passes.
    """
    src = "      - uses: actions/checkout@v4\n"
    assert GithubActionsUnpinnedActionRule().analyse(_unit(src), _ctx()) == []


@pytest.mark.parametrize(
    ("pyproject", "third_party"),
    [
        ('[project.urls]\n"Source Code" = "https://github.com/acme/tool"\n', ["acme-tools/setup"]),
        ('[project.urls]\nHomepage = "https://github.com/acme/tool.git"\n', ["acme-tools/setup"]),
        ('[project.urls]\nChangelog = "https://github.com/acme/tool/releases"\n', ["Acme/shared", "acme-tools/setup"]),
        ('[project.urls]\nSource = "https://gitlab.com/acme/tool"\n', ["Acme/shared", "acme-tools/setup"]),
        ('project = "tool"\n', ["Acme/shared", "acme-tools/setup"]),
        ("[project\n", ["Acme/shared", "acme-tools/setup"]),
        ("project = " + "[" * 100_000, ["Acme/shared", "acme-tools/setup"]),
    ],
    ids=["source-code", "homepage", "other-label", "other-host", "no-project-table", "invalid-toml", "deep-toml"],
)
def test_actions_of_the_projects_own_owner_skipped(tmp_path: Path, pyproject: str, third_party: list[str]):
    """Treat actions of the GitHub owner that ``pyproject.toml`` names as first-party, in any letter case.

    The project lies in a folder of the scan root, as when a developer scans several projects at once.

    Args:
        tmp_path: Scan root that holds the project's folder.
        pyproject: Content of that file.
        third_party: Actions that must still be reported.

    Returns:
        None after the assertion passes.
    """
    (tmp_path / "tool").mkdir()
    (tmp_path / "tool/pyproject.toml").write_text(pyproject, encoding="utf-8")
    context = RuleContext(project_root=str(tmp_path), config=AnalysisConfig.from_registry(RuleRegistry.defaults()))
    src = "      - uses: Acme/shared@main\n      - uses: acme-tools/setup@main\n"
    findings = GithubActionsUnpinnedActionRule().analyse(_unit(src, f"tool/{_WORKFLOW_PATH}"), context)
    assert [finding.metadata["action"] for finding in findings] == third_party


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="this system has no named pipes")
def test_manifest_that_is_a_pipe_does_not_block_the_scan(tmp_path: Path):
    """Leave a pipe alone, because reading it waits for a writer that may never come.

    Git can store a link to a pipe or a device under this name, so a pull request could otherwise stop the scan.

    Args:
        tmp_path: Scan root whose ``pyproject.toml`` is a pipe.

    Returns:
        None after the assertion passes.
    """
    os.mkfifo(tmp_path / "pyproject.toml")
    # A thread that may be left behind keeps a blocked read out of the test run.
    reader = threading.Thread(target=repository_owner, args=(str(tmp_path), _WORKFLOW_PATH), daemon=True)
    reader.start()
    reader.join(timeout=5)
    assert not reader.is_alive()


def test_local_action_skipped():
    """Report nothing for a local action path.

    Returns:
        None after the assertion passes.
    """
    src = "      - uses: ./.github/actions/setup\n"
    assert GithubActionsUnpinnedActionRule().analyse(_unit(src), _ctx()) == []


def test_docker_reference_skipped():
    """Report nothing for a ``docker://`` reference.

    Returns:
        None after the assertion passes.
    """
    src = "      - uses: docker://ghcr.io/org/image:1.2.3\n"
    assert GithubActionsUnpinnedActionRule().analyse(_unit(src), _ctx()) == []


def test_reusable_workflow_unpinned_fires():
    """Expect one finding for the reusable workflow and check that its metadata records v2 as the ref.

    Returns:
        None. Checks that the reusable workflow yields one finding with v2 recorded as the ref.
    """
    src = "    uses: org/repo/.github/workflows/release.yml@v2\n"
    findings = GithubActionsUnpinnedActionRule().analyse(_unit(src), _ctx())
    assert len(findings) == 1
    assert findings[0].metadata["ref"] == "v2"


def test_non_workflow_path_skipped():
    """Report nothing for the same ``uses`` line in a file outside the workflows folder.

    Returns:
        None after the assertion passes.
    """
    # Identical content outside .github/workflows/ must not be scanned.
    src = "      - uses: some-org/deploy@main\n"
    assert GithubActionsUnpinnedActionRule().analyse(_unit(src, "config/other.yml"), _ctx()) == []


def test_fires_via_registry_text_seam():
    """Report the unpinned-action rule through the default registry for workflow text.

    Returns:
        None after the assertion passes.
    """
    # Proves the SourceTextRule dispatch routes workflow text to the rule.
    src = "      - uses: some-org/deploy@main\n"
    findings = RuleRegistry.defaults().analyse([_unit(src)], _ctx())
    assert "security.github-actions-unpinned-action" in {f.rule_id for f in findings}


@pytest.mark.parametrize(
    ("source", "reported"),
    [
        pytest.param("      - uses: some-org/tool@ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12\n", 0, id="sha-1"),
        pytest.param("      - uses: some-org/tool@ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12\n", 0, id="sha-256"),
        pytest.param("      - uses: some-org/tool@ab12ab1\n", 1, id="short"),
    ],
)
def test_full_length_commit_ids_count_as_pinned(source, reported):
    """Accept a full commit id of either length git uses, and report a shortened one.

    Args:
        source: Code to scan; the cases cover SHA-1, SHA-256 and shortened commit ids.
        reported: Number of findings expected.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    assert len(GithubActionsUnpinnedActionRule().analyse(_unit(source), _ctx())) == reported
