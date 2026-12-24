"""Check how the runner selects files, handles piped patches and evaluates reviewed findings.

A project-wide scan can still skip rules, which limits what the runner can mark as resolved.
The tests also cover invalid and empty patches and the reuse of declaration spans for baseline identities and matching.
"""

import ast
import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from gruffpy.analysis import runner
from gruffpy.analysis.changed_region import CHANGED_REGION_DIAGNOSTIC_TYPE, ChangedRegionSet
from gruffpy.analysis.run_diagnostic import RunDiagnostic
from gruffpy.analysis.runner import _resolve_changed_regions, _scan_scope
from gruffpy.cli import main
from gruffpy.finding.baseline_identity import DeclarationSpan


@pytest.mark.parametrize(
    ("paths", "expected"),
    [
        ((), "full-project"),
        ((".",), "full-project"),
        (("./",), "full-project"),
        (("src/..",), "full-project"),
        ((".", "src"), "full-project"),
        (("src", "."), "full-project"),
        (("src",), "partial-scope"),
        (("src", "tests"), "partial-scope"),
    ],
    ids=[
        "empty",
        "just-dot",
        "dot-slash",
        "dot-dot-roundtrip",
        "dot-then-subdir",
        "subdir-then-dot",
        "single-subdir",
        "two-subdirs",
    ],
)
def test_scan_scope_treats_project_root_paths_as_full_project(tmp_path: Path, paths: tuple[str, ...], expected: str) -> None:
    """Classify a scan as full-project when its operands are empty or include the project root, and as partial scope otherwise.

    Args:
        tmp_path: Project root the operands are resolved against.
        paths: Scan operands; the cases cover no operand, spellings of the root, the root beside a folder, and folders alone.
        expected: Scope the case must produce.

    Returns:
        None after the assertion passes.
    """
    assert _scan_scope(paths, tmp_path) == expected


def test_scan_scope_treats_absolute_project_root_as_full_project(tmp_path: Path) -> None:
    """Treat the project root's absolute path as full-project and an absolute subfolder path as partial scope.

    Args:
        tmp_path: Project root, passed by its absolute path and then with a src suffix.

    Returns:
        None after the assertions pass.
    """
    assert _scan_scope((str(tmp_path),), tmp_path) == "full-project"
    assert _scan_scope((str(tmp_path / "src"),), tmp_path) == "partial-scope"


def test_execution_selectors_leave_unchecked_reviews_unresolved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Separate partial rule coverage from display filtering during baseline evaluation.

    Args:
        tmp_path: Project containing both documentation and security findings.
        monkeypatch: Runs the CLI in the temporary project.

    Returns:
        None. A narrowed run still matches active reviews and a full run detects genuinely removed findings.
    """
    monkeypatch.chdir(tmp_path)
    source = tmp_path / "app.py"
    code = "import contextlib\n\nwith contextlib.suppress(Exception):\n    cleanup()\n"
    source.write_text(code + "\ndef total(x):\n    return x + 1\n")
    runner = CliRunner()
    scan = ["analyse", ".", "--format=json", "--fail-on=none", "--no-config"]
    generated = runner.invoke(main, [*scan, "--generate-baseline=review.json"])
    assert generated.exit_code == 0, generated.output
    scan.append("--baseline=review.json")
    for selector in ("--profile=security", "--include-rule=security.wide-exception-suppression", "--exclude-pillar=documentation"):
        result = runner.invoke(main, [*scan, selector])
        assert result.exit_code == 0, result.output
        baseline = json.loads(result.stdout)["baseline"]
        assert baseline["staleEvaluation"] == "partial-scope"
        assert baseline["stale"] == []
        assert baseline["suppressedFindings"] > 0

    # Removing total resolves its documentation finding. A display filter still lets the documentation rules run.
    source.write_text(code)
    full = runner.invoke(main, [*scan, "--show-rule=security.wide-exception-suppression"])
    assert full.exit_code == 0, full.output
    baseline = json.loads(full.stdout)["baseline"]
    assert baseline["staleEvaluation"] == "full-project"
    assert any(row["ruleId"].startswith("docs.") for row in baseline["stale"])


_RENAME_ONLY_PATCH = "diff --git a/old.py b/sample.py\nsimilarity index 100%\nrename from old.py\nrename to sample.py\n"


def _resolve_stdin_patch(project_root: Path, patch: str, diagnostics: list[RunDiagnostic]) -> ChangedRegionSet:
    """Resolve changed regions for ``--diff -`` with the given text on stdin.

    Args:
        project_root: Project root the run resolves against.
        patch: Text read from stdin.
        diagnostics: Receives any changed-region diagnostic.

    Returns:
        The changed-region set the run would filter with.
    """
    return _resolve_changed_regions(
        project_root=project_root,
        paths=("sample.py",),
        source_paths=("sample.py",),
        changed_ranges=None,
        since="",
        diff_mode="-",
        diff_patch=patch,
        diagnostics=diagnostics,
    )


def test_stdin_text_that_is_not_a_patch_is_refused(tmp_path: Path) -> None:
    """Refuse stdin text that holds no patch, such as an upstream command's error message, with one changed-region diagnostic.

    Args:
        tmp_path: Project root for the run.

    Returns:
        None after the assertions pass.
    """
    diagnostics: list[RunDiagnostic] = []
    changed = _resolve_stdin_patch(tmp_path, "upstream patch unavailable\n", diagnostics)
    assert [diagnostic.type for diagnostic in diagnostics] == [CHANGED_REGION_DIAGNOSTIC_TYPE]
    assert changed.source == ""


@pytest.mark.parametrize("patch", ["", _RENAME_ONLY_PATCH], ids=["empty", "rename-only"])
def test_empty_and_rename_only_stdin_patches_stay_valid(tmp_path: Path, patch: str) -> None:
    """Accept an empty patch, which a clean git diff prints, and a rename-only patch, which carries no hunk.

    Args:
        tmp_path: Project root for the run.
        patch: Valid stdin patch text.

    Returns:
        None after the assertions pass.
    """
    diagnostics: list[RunDiagnostic] = []
    changed = _resolve_stdin_patch(tmp_path, patch, diagnostics)
    assert diagnostics == []
    assert changed.source == "stdin"


def test_each_parsed_file_has_its_declarations_collected_once_per_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Collect each file's declaration spans once in a scan, although baseline identities and baseline matching both rank findings by them.

    Args:
        tmp_path: Project root holding two small modules.
        monkeypatch: Counts the runner's declaration-span calls and runs the scan from the project root.

    Returns:
        None after the assertions pass.
    """
    (tmp_path / "first.py").write_text("def first():\n    return 1\n", encoding="utf-8")
    (tmp_path / "second.py").write_text("class Second:\n    def method(self):\n        return 2\n", encoding="utf-8")
    collected: list[ast.AST | None] = []
    original = runner.declaration_spans

    def counting_spans(tree: ast.AST | None) -> tuple[DeclarationSpan, ...]:
        """Record the tree, then collect its spans as the runner would.

        Args:
            tree: Parsed module, or None for a file without one.

        Returns:
            The spans the real function collects.
        """
        collected.append(tree)
        return original(tree)

    monkeypatch.setattr(runner, "declaration_spans", counting_spans)
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(main, ["analyse", ".", "--format", "json", "--fail-on", "none", "--no-config", "--no-baseline"])

    assert result.exit_code == 0, result.output
    assert len(collected) == 2
    assert len({id(tree) for tree in collected}) == 2
