"""Protect how changed regions are read from patches, explicit line ranges and git, and how findings are filtered to them.

A user reaches this code when a run covers only changed code, for example ``hook --diff -`` with a piped patch, or a staged git diff.
These tests pin which patch lines count as changed, when a file is covered whole, and when a staged diff is refused.
"""

import ast
import shutil
import subprocess
from pathlib import Path

import pytest

from gruffpy.analysis.changed_region import (
    _SYMBOL_SCOPE_ANCHOR_ONLY_RULE_IDS,
    ChangedRegionSet,
    LineRange,
    changed_regions_from_git,
    changed_regions_from_stdin,
    filter_findings_for_changed_regions,
    parse_explicit_ranges,
    parse_unified_diff,
    validate_stdin_patch,
)
from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.source.source_file import SourceFile

_FILE_LEVEL_ANCHOR_ONLY_RULE_IDS = (
    "docs.missing-module-docstring",
    "docs.todo-density",
    "naming.test-naming-consistency",
    "size.file-length",
    "test-quality.naming-consistency",
)

_CLASS_LEVEL_ANCHOR_ONLY_RULE_IDS = (
    "docs.dataclass-attributes",
    "size.attribute-count",
    "size.average-function-length",
    "size.class-length",
    "size.public-method-count",
)


def test_anchor_only_fixtures_cover_every_source_rule_id() -> None:
    """Cover exactly the source's anchor-only rule set with this module's file-level and class-level rule lists.

    Returns:
        None. Checks that the fixture lists and the source anchor-only rule set contain exactly the same rule IDs.
    """
    # Guards against drift: adding a rule to the source set without covering it
    # here (or vice versa) fails loudly instead of leaving the new rule untested.
    covered = set(_FILE_LEVEL_ANCHOR_ONLY_RULE_IDS) | set(_CLASS_LEVEL_ANCHOR_ONLY_RULE_IDS)
    assert covered == set(_SYMBOL_SCOPE_ANCHOR_ONLY_RULE_IDS)


def test_symbol_scope_keeps_signature_finding_when_body_changed() -> None:
    """Keep a function's signature-line finding under symbol scope when only its body changed.

    Returns:
        None. Checks that symbol-scope filtering keeps the signature finding and records zero suppressions.
    """
    unit = _unit("def changed():\n    return eval('x')\n")
    finding = _finding("sample.py", line=1, symbol="changed")
    changed = parse_explicit_ranges(("sample.py",), "2-2")

    result = filter_findings_for_changed_regions([finding], [unit], changed, "symbol")

    assert result.findings == [finding]
    assert result.suppressed_count == 0


@pytest.mark.parametrize("rule_id", _FILE_LEVEL_ANCHOR_ONLY_RULE_IDS)
def test_symbol_scope_excludes_file_level_findings_when_edit_misses_anchor(
    rule_id: str,
) -> None:
    """Suppress a file-level finding under symbol scope when the edit misses its line-1 anchor.

    Args:
        rule_id: File-level rule; the cases cover every one in this module's file-level list.

    Returns:
        None. Checks that symbol scope suppresses the file-level finding when the edit misses its anchor.
    """
    unit = _unit("def changed():\n    return 1\n")
    finding = _finding("sample.py", rule_id=rule_id, line=1, end_line=10, symbol=None)
    changed = parse_explicit_ranges(("sample.py",), "2-2")

    result = filter_findings_for_changed_regions([finding], [unit], changed, "symbol")

    assert result.findings == []
    assert result.suppressed_count == 1


@pytest.mark.parametrize("rule_id", _CLASS_LEVEL_ANCHOR_ONLY_RULE_IDS)
def test_symbol_scope_excludes_class_level_findings_when_edit_misses_anchor(
    rule_id: str,
) -> None:
    """Suppress a class-level finding under symbol scope when the edit misses its class line.

    Args:
        rule_id: Class-level rule; the cases cover every one in this module's class-level list.

    Returns:
        None. Checks that symbol scope suppresses the class-level finding when the edit misses the class line.
    """
    unit = _unit("class Big:\n    value = 1\n    other = 2\n")
    finding = _finding("sample.py", rule_id=rule_id, line=1, end_line=3, symbol="Big")
    changed = parse_explicit_ranges(("sample.py",), "2-2")

    result = filter_findings_for_changed_regions([finding], [unit], changed, "symbol")

    assert result.findings == []
    assert result.suppressed_count == 1


def test_symbol_scope_keeps_decorated_class_aggregate_when_class_header_changed() -> None:
    """Keep a decorated class's length finding under symbol scope when the edit touches its class line below the decorator.

    Returns:
        None. Checks that editing the decorated class's header retains its length finding under symbol scope.
    """
    unit = _unit("@decorator\nclass Big:\n    value = 1\n")
    finding = _finding("sample.py", rule_id="size.class-length", line=1, end_line=3, symbol="Big")
    changed = parse_explicit_ranges(("sample.py",), "2-2")

    result = filter_findings_for_changed_regions([finding], [unit], changed, "symbol")

    assert result.findings == [finding]
    assert result.suppressed_count == 0


def test_symbol_scope_keeps_file_level_finding_when_anchor_changed() -> None:
    """Keep a file-level finding under symbol scope when the edit touches line 1.

    Returns:
        None. Checks that symbol scope keeps the file-level finding when line 1 changes.
    """
    unit = _unit("x = 1\n")
    finding = _finding("sample.py", rule_id="size.file-length", line=1, end_line=10, symbol=None)
    changed = parse_explicit_ranges(("sample.py",), "1-1")

    result = filter_findings_for_changed_regions([finding], [unit], changed, "symbol")

    assert result.findings == [finding]
    assert result.suppressed_count == 0


def test_full_scan_keeps_file_level_finding() -> None:
    """Keep a file-level finding, suppressing nothing, when the changed-region set has no source.

    Returns:
        None. Checks that a full scan keeps the file-level finding with zero suppressions.
    """
    unit = _unit("x = 1\n")
    finding = _finding("sample.py", rule_id="size.file-length", line=1, end_line=10, symbol=None)
    changed = ChangedRegionSet(source="")

    result = filter_findings_for_changed_regions([finding], [unit], changed, "symbol")

    assert result.findings == [finding]
    assert result.suppressed_count == 0


def test_symbol_scope_keeps_line_level_finding_on_changed_line() -> None:
    """Keep a line-level finding on the changed line under symbol scope.

    Returns:
        None. Checks that symbol scope keeps the line-level finding on the edited line.
    """
    unit = _unit("x = 1\ny = eval('x')\n")
    finding = _finding("sample.py", rule_id="security.dangerous-function-call", line=2, symbol=None)
    changed = parse_explicit_ranges(("sample.py",), "2-2")

    result = filter_findings_for_changed_regions([finding], [unit], changed, "symbol")

    assert result.findings == [finding]
    assert result.suppressed_count == 0


def test_hunk_scope_still_keeps_file_level_span_when_edit_intersects_it() -> None:
    """Keep a file-level finding under hunk scope when the edit falls inside its line span.

    Returns:
        None. Checks that hunk scope keeps the file-level finding when the edit overlaps its reported span.
    """
    unit = _unit("x = 1\n")
    finding = _finding("sample.py", rule_id="size.file-length", line=1, end_line=10, symbol=None)
    changed = parse_explicit_ranges(("sample.py",), "5-5")

    result = filter_findings_for_changed_regions([finding], [unit], changed, "hunk")

    assert result.findings == [finding]
    assert result.suppressed_count == 0


def test_hunk_scope_excludes_signature_finding_when_only_body_changed() -> None:
    """Suppress a function's signature-line finding under hunk scope when only its body changed.

    Returns:
        None. Checks that hunk scope suppresses the signature-line finding after a body-only edit.
    """
    unit = _unit("def changed():\n    return eval('x')\n")
    finding = _finding("sample.py", line=1, symbol="changed")
    changed = parse_explicit_ranges(("sample.py",), "2-2")

    result = filter_findings_for_changed_regions([finding], [unit], changed, "hunk")

    assert result.findings == []
    assert result.suppressed_count == 1


def test_symbol_scope_excludes_sibling_function_findings() -> None:
    """Suppress a sibling function's finding under symbol scope while keeping the changed function's finding.

    Returns:
        None. Checks that symbol scope keeps the edited function's finding and suppresses the sibling's.
    """
    unit = _unit("def old_bad():\n    return 1\n\n\ndef changed():\n    return eval('x')\n")
    old_finding = _finding("sample.py", line=1, symbol="old_bad")
    changed_finding = _finding("sample.py", line=5, symbol="changed")
    changed = parse_explicit_ranges(("sample.py",), "6-6")

    result = filter_findings_for_changed_regions(
        [old_finding, changed_finding],
        [unit],
        changed,
        "symbol",
    )

    assert result.findings == [changed_finding]
    assert result.suppressed_count == 1


def test_new_file_diff_marks_whole_file_in_scope() -> None:
    """Keep a finding on a line that a new-file diff adds, under symbol scope.

    Returns:
        None. Checks that symbol scope retains the finding on a line added by the new-file diff.
    """
    unit = _unit("def old_bad():\n    return 1\n")
    finding = _finding("sample.py", line=1, symbol="old_bad")
    changed = parse_unified_diff(
        "stdin",
        "diff --git a/sample.py b/sample.py\nnew file mode 100644\n--- /dev/null\n+++ b/sample.py\n@@ -0,0 +1,2 @@\n+def old_bad():\n+    return 1\n",
    )

    result = filter_findings_for_changed_regions([finding], [unit], changed, "symbol")

    assert result.findings == [finding]
    assert result.suppressed_count == 0


def test_symbol_scope_keeps_findings_for_deletion_only_hunk() -> None:
    """Keep a function's finding under symbol scope when the diff only deletes a line from it.

    Returns:
        None. Checks that symbol scope keeps the function's finding after a deletion-only hunk.
    """
    unit = _unit("def changed():\n    return eval('x')\n")
    finding = _finding("sample.py", line=1, symbol="changed")
    changed = parse_unified_diff(
        "stdin",
        "diff --git a/sample.py b/sample.py\n--- a/sample.py\n+++ b/sample.py\n@@ -2 +1,0 @@\n-    x = 1\n",
    )

    result = filter_findings_for_changed_regions([finding], [unit], changed, "symbol")

    assert result.findings == [finding]
    assert result.suppressed_count == 0


def test_metadata_only_changes_select_surviving_files_without_inventing_lines() -> None:
    """Check which files survive metadata-only changes, including empty file additions and deletions.

    Returns:
        None. Mode changes have no changed lines. Renames, copies and empty additions select whole files, and deletions select nothing.
    """
    patch = (
        "diff --git a/run b/tool.py b/run b/tool.py\nold mode 100644\nnew mode 100755\n"
        'diff --git a/old.txt "b/a/caf\\303\\251.py"\nsimilarity index 100%\nrename from old.txt\nrename to "a/caf\\303\\251.py"\n'
        "diff --git a/old.txt b/b/copied.py\nsimilarity index 100%\ncopy from old.txt\ncopy to b/copied.py\n"
        "diff --git a/new.py b/new.py\nnew file mode 100644\nindex 0000000..e69de29\n"
        "diff --git a/gone.py b/gone.py\ndeleted file mode 100644\nindex e69de29..0000000\n"
        "diff --git a/empty.py b/empty.py\ndeleted file mode 100644\nindex 473a0f4..0000000\n"
    )
    validate_stdin_patch(patch)
    changed = parse_unified_diff("stdin", patch)
    assert changed.ranges_by_file == {"run b/tool.py": (), "a/café.py": (), "b/copied.py": (), "new.py": ()}
    assert changed.whole_files == frozenset({"new.py", "a/café.py", "b/copied.py"})


@pytest.mark.parametrize("marker", ["Binary files a/app.py and b/app.py differ\n", "GIT binary patch\nliteral 12\nKcmZQzU|?Wi00961\n\n"])
def test_binary_change_selects_the_whole_file(marker: str) -> None:
    """Select a file in full when Git prints its change without text hunks, as it does for source holding a NUL byte.

    Args:
        marker: The lines Git prints in place of hunks for a binary change.

    Returns:
        None. Checks that the file is changed and covered in full.
    """
    patch = "diff --git a/app.py b/app.py\nindex c8f94f6..2cf75e2 100644\n" + marker
    validate_stdin_patch(patch)
    changed = parse_unified_diff("stdin", patch)
    assert changed.changed_files == ("app.py",)
    assert changed.whole_files == frozenset({"app.py"})


@pytest.mark.parametrize("path", ["a/mod.py", "b/mod.py"])
def test_plain_header_directory(path: str) -> None:
    """Keep a literal directory shared by both sides of a plain patch.

    Args:
        path: Relative file in a directory named a or b.

    Returns:
        None. Checks the full file name.
    """
    changed = parse_unified_diff("stdin", f"--- {path}\n+++ {path}\n@@ -1 +1 @@\n-old\n+new\n")
    assert changed.changed_files == (path,)


def test_quoted_diff_path_is_decoded_without_the_b_prefix() -> None:
    """Decode a C-quoted, octal-escaped diff path to its UTF-8 name without the b/ prefix.

    Returns:
        None. Checks that the changed-file key is café.py.
    """
    # Decode the octal bytes and strip b/ so the diff key matches the project-relative path used to look up findings.
    changed = parse_unified_diff(
        "stdin",
        'diff --git "a/caf\\303\\251.py" "b/caf\\303\\251.py"\n--- "a/caf\\303\\251.py"\n+++ "b/caf\\303\\251.py"\n@@ -1 +1 @@\n-x = 1\n+x = 2\n',
    )

    assert changed.changed_files == ("café.py",)


# Each pair holds the hunk git diff printed for one change to a ten-line sample.py, with three and with zero context lines.
_GIT_HEADER = "diff --git a/sample.py b/sample.py\nindex f9a208d..faee68b 100644\n--- a/sample.py\n+++ b/sample.py\n"
_CONTEXT_PATCHES = {
    "modify-three-context": _GIT_HEADER + "@@ -2,7 +2,7 @@ x1 = 1\n x2 = 2\n x3 = 3\n x4 = 4\n-x5 = 5\n+x5 = 50\n x6 = 6\n x7 = 7\n x8 = 8\n",
    "modify-zero-context": _GIT_HEADER + "@@ -5 +5 @@ x4 = 4\n-x5 = 5\n+x5 = 50\n",
    "delete-three-context": _GIT_HEADER + "@@ -2,7 +2,6 @@ x1 = 1\n x2 = 2\n x3 = 3\n x4 = 4\n-x5 = 5\n x6 = 6\n x7 = 7\n x8 = 8\n",
    "delete-zero-context": _GIT_HEADER + "@@ -5 +4,0 @@ x4 = 4\n-x5 = 5\n",
    "delete-dash-three-context": _GIT_HEADER + "@@ -2,7 +2,6 @@ x1 = 1\n x2 = 2\n x3 = 3\n x4 = 4\n--- x\n x6 = 6\n x7 = 7\n x8 = 8\n",
    "delete-dash-zero-context": _GIT_HEADER + "@@ -5 +4,0 @@ x4 = 4\n--- x\n",
}


@pytest.mark.parametrize(
    ("patch_name", "expected"),
    [
        ("modify-three-context", (LineRange(5, 5),)),
        ("modify-zero-context", (LineRange(5, 5),)),
        ("delete-three-context", (LineRange(4, 4),)),
        ("delete-zero-context", (LineRange(4, 4),)),
        ("delete-dash-three-context", (LineRange(4, 4),)),
        ("delete-dash-zero-context", (LineRange(4, 4),)),
    ],
)
def test_patch_context_lines_never_count_as_changed(patch_name: str, expected: tuple[LineRange, ...]) -> None:
    """Record only the added line, or a deletion's anchor line, whatever number of context lines the patch carries.

    A deleted line reading "-- x" appears in the patch as "--- x" and must stay hunk body, not become a file header.

    Args:
        patch_name: Key into the git-generated patches for the same change at three and zero context lines.
        expected: Changed ranges for sample.py, identical for both widths of the same change.

    Returns:
        None. Checks the parsed ranges for sample.py.
    """
    changed = parse_unified_diff("stdin", _CONTEXT_PATCHES[patch_name])

    assert changed.ranges_by_file == {"sample.py": expected}


@pytest.mark.parametrize(
    ("hunk", "expected"),
    [
        ("@@ -1,3 +1,4 @@\n a = 1\n \x0c\n b = 2\n+d = 4\n", (LineRange(4, 4),)),
        ("@@ -1,1 +1,3 @@\n a = 1\n+s = 'p q'\n+t = 2\n", (LineRange(2, 3),)),
    ],
)
def test_patch_lines_split_only_at_line_feeds(hunk: str, expected: tuple[LineRange, ...]) -> None:
    """Keep a form feed or Unicode line separator inside its source line, so the hunk's added lines keep their numbers.

    Args:
        hunk: Hunk text whose body holds a form-feed context line or a U+2028 inside an added line.
        expected: Changed ranges for sample.py.

    Returns:
        None. Checks the parsed ranges for sample.py.
    """
    changed = parse_unified_diff("stdin", "diff --git a/sample.py b/sample.py\n--- a/sample.py\n+++ b/sample.py\n" + hunk)

    assert changed.ranges_by_file == {"sample.py": expected}


def test_added_file_is_covered_whole_without_line_ranges() -> None:
    """Cover a file the patch adds in full, recording no line ranges for its added lines.

    Returns:
        None. Checks that sample.py is a whole file with an empty range list.
    """
    changed = parse_unified_diff(
        "stdin",
        "diff --git a/sample.py b/sample.py\nnew file mode 100644\n--- /dev/null\n+++ b/sample.py\n@@ -0,0 +1,2 @@\n+def old_bad():\n+    return 1\n",
    )

    assert changed.whole_files == frozenset({"sample.py"})
    assert changed.ranges_by_file == {"sample.py": ()}


def test_added_line_that_looks_like_a_file_header_stays_in_its_file() -> None:
    """Keep a later hunk in its file when an added line reading "++ x" appears in the patch as "+++ x".

    Returns:
        None. Checks that sample.py is the only changed file and keeps both added lines.
    """
    # git diff --unified=0 for adding "++ x" after line 2 and changing line 8.
    changed = parse_unified_diff(
        "stdin",
        _GIT_HEADER + "@@ -2,0 +3 @@ x2 = 2\n+++ x\n@@ -8 +9 @@ x7 = 7\n-x8 = 8\n+x8 = 80\n",
    )

    assert changed.changed_files == ("sample.py",)
    assert changed.ranges_by_file == {"sample.py": (LineRange(3, 3), LineRange(9, 9))}


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not on the path")
def test_staged_mode_refuses_a_staged_file_with_unstaged_edits(tmp_path: Path) -> None:
    """Refuse a staged diff by name when the staged file was edited again without staging.

    Args:
        tmp_path: Git repository with sample.py staged and then edited on disk.

    Returns:
        None. Checks that the refusal names sample.py.
    """
    _repository_with_staged_sample(tmp_path)
    (tmp_path / "sample.py").write_text("# unstaged\nVALUE = 2\n")

    with pytest.raises(ValueError, match="because sample.py also has unstaged edits"):
        changed_regions_from_git(tmp_path, "staged", ())


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not on the path")
def test_staged_mode_allows_an_unstaged_edit_in_another_file(tmp_path: Path) -> None:
    """Keep the staged ranges when only a file outside the staged set has unstaged edits.

    Args:
        tmp_path: Git repository with sample.py staged and other.py edited on disk.

    Returns:
        None. Checks that the staged diff covers only sample.py's changed line.
    """
    _repository_with_staged_sample(tmp_path)
    (tmp_path / "other.py").write_text("# unstaged\nOTHER = 1\n")

    changed = changed_regions_from_git(tmp_path, "staged", ())

    assert changed.ranges_by_file == {"sample.py": (LineRange(1, 1),)}


def _repository_with_staged_sample(root: Path) -> None:
    """Commit sample.py and other.py in a new repository at root, then stage a one-line change to sample.py.

    Args:
        root: Empty directory that becomes the repository.

    Returns:
        None. Leaves sample.py staged with VALUE = 2 and other.py unchanged.
    """
    (root / "sample.py").write_text("VALUE = 1\n")
    (root / "other.py").write_text("OTHER = 1\n")
    identity = ["-c", "user.email=test@example.com", "-c", "user.name=Gruff Test"]
    for args in (["init", "-q"], ["add", "."], [*identity, "commit", "-qm", "initial", "--no-gpg-sign"]):
        subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)
    (root / "sample.py").write_text("VALUE = 2\n")
    subprocess.run(["git", "add", "sample.py"], cwd=root, check=True, capture_output=True)


def _unit(source: str) -> AnalysisUnit:
    """Parse source into an analysis unit for sample.py, linking every non-root AST node to its parent.

    Args:
        source: Python source to parse.

    Returns:
        The unit, whose non-root tree nodes carry a parent attribute.
    """
    tree = ast.parse(source)
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            child.parent = parent
    return AnalysisUnit(
        file=SourceFile(absolute_path="/tmp/sample.py", display_path="sample.py"),
        source=source,
        tree=tree,
    )


def _finding(
    file_path: str,
    *,
    line: int,
    symbol: str | None,
    rule_id: str = "docs.missing-function-docstring",
    end_line: int | None = None,
) -> Finding:
    """Build a warning-level documentation finding with a fixed message.

    Args:
        file_path: Display path used when matching the finding to changed files.
        line: Reported start line used for changed-range matching.
        symbol: Name used to match declarations. None leaves anchor-only findings on the start line and lets other findings match by location.
        rule_id: Rule identifier used to select anchor-only or declaration-aware filtering.
        end_line: Last reported line. None limits direct and anchor-only matches to the start line. Other findings can still match by declaration.

    Returns:
        A warning-level documentation finding with the supplied location and rule identifier.
    """
    return Finding(
        rule_id=rule_id,
        message="Function needs a brief intent description in its docstring.",
        file_path=file_path,
        line=line,
        severity=Severity.WARNING,
        pillar=Pillar.DOCUMENTATION,
        tier=RuleTier.V01,
        confidence=Confidence.HIGH,
        end_line=end_line,
        symbol=symbol,
    )


@pytest.mark.parametrize("body", ["", "-one\n", "@@ -4 +4 @@\n-a\n+b\n", "-one\n+two\n+three\n", "-one\n+two\n@@ -4 +4 @@\n"])
def test_stdin_rejects_hunks_with_incorrect_line_counts(body: str) -> None:
    """Reject a short, interrupted or overfull hunk, including one after a valid first hunk.

    Args:
        body: Patch text following a header that promises one old line and one new line.

    Returns:
        None. Expects a hunk diagnostic.
    """
    with pytest.raises(ValueError, match="unified diff hunk"):
        validate_stdin_patch("--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n" + body)


def test_stdin_accepts_complete_hunks_and_no_newline_markers() -> None:
    """Check both hunk counters when a Git no-newline marker separates the old and new lines.

    Returns:
        None. The marker must consume zero source lines.
    """
    validate_stdin_patch("--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n\\ No newline at end of file\n+b\n\\ No newline at end of file\n")


def test_stdin_accepts_suppressed_blank_context_and_format_patch_footer() -> None:
    """Check a Git patch with an empty context line and an email footer.

    Returns:
        None. Removing the context line must make the hunk incomplete.
    """
    header = "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n"
    patch = header + "-old\n+new\n\n"
    validate_stdin_patch(patch + "-- \n2.39.5\n")
    assert parse_unified_diff("stdin", patch).ranges_by_file == {"app.py": (LineRange(1, 1),)}
    with pytest.raises(ValueError, match="incomplete unified diff hunk"):
        validate_stdin_patch(patch[:-1])


@pytest.mark.parametrize(
    "tail",
    [
        "--- a/other.py\n",
        "--- a/other.py\n+++ b/other.py\n",
        "diff --git a/other.py b/other.py\nindex 123..456 100644\n",
        "diff --git a/other.py b/other.py\nnew mode 100755\n",
        "diff --git a/other.py b/other.py\nold mode \nnew mode 100755\n",
        "diff --git a/other.py b/other.py\nold mode 100644\nnew mode \n",
        "diff --git a/other.py b/other.py\nold mode 100644\n--- a/other.py\n+++ b/other.py\n@@ -1 +1 @@\n-a\n+b\n",
        "diff --git a/other.py b/new.py\nrename to new.py\n",
        "diff --git a/other.py b/new.py\ncopy from other.py\nrename to new.py\n",
        "diff --git a/other.py b/other.py\nnew file mode 100644\n",
        "diff --git a/other.py b/other.py\ndeleted file mode 100644\n",
        "diff --git a/other.py b/other.py\nnew file mode 100644\nindex e69de29..0000000\n",
        "diff --git a/other.py b/other.py\ndeleted file mode 100644\nindex 1234567..1234567\n",
        # Even an empty blob needs a complete ID for the absent side of the deletion.
        "diff --git a/other.py b/other.py\ndeleted file mode 100644\nindex 473a0f4..0",
        "diff --git a/other.py b/other.py\nnew file mode 100644\nindex 1234567..1234567\nindex 0000000..e69de29\n",
        "diff --git a/other.py b/other.py\nnew file mode 100644\nindex 0000000..12ab345\n",
        "diff --git a/other.py b/other.py\ndeleted file mode 100644\nindex 12ab345..0000000\n",
        "diff --git a/other.py b/other.py\nindex 123..456 100644\nGIT binary patch\n",
        "diff --git a/other.py b/other.py\nGIT binary patch\nliteral 12\n",
        "diff --git a/other.py b/other.py\nGIT binary patch\nliteral 12\nKcmZQzU|?Wi00961\n",
        "--- a/other.py\n+++ b/other.py\ndiff --git a/third.py b/third.py\nold mode 100644\nnew mode 100755\n",
    ],
)
def test_stdin_rejects_unfinished_file_after_a_complete_change(tail: str) -> None:
    """A prior valid hunk cannot satisfy the following file's unfinished headers.

    Args:
        tail: Incomplete file section appended to a valid patch.

    Returns:
        None. Expects a diagnostic for the unfinished file.
    """
    with pytest.raises(ValueError, match="incomplete unified diff file"):
        validate_stdin_patch("--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-old\n+new\n" + tail)


def test_nonempty_hunk_requires_positive_starts() -> None:
    """Check each side of a replacement before selecting any files.

    Returns:
        None. Both zero starts must raise an invalid hunk error.
    """
    for header in ("@@ -0 +1 @@", "@@ -1 +0 @@"):
        with pytest.raises(ValueError, match="valid hunk header"):
            validate_stdin_patch(f"--- a/app.py\n+++ b/app.py\n{header}\n-old\n+new\n")


@pytest.mark.parametrize(
    ("old_prefix", "new_prefix"),
    [("i", "w"), ("c", "i"), ("c", "w"), ("b", "a"), ("w", "i"), ("i", "c"), ("w", "c"), ("w", "o"), ("2", "1")],
)
def test_stdin_refuses_a_patch_with_mnemonic_or_reversed_prefixes(old_prefix: str, new_prefix: str) -> None:
    """Refuse a piped patch written under diff.mnemonicPrefix, whose paths would match no project file and pass as clean.

    ``git diff -R`` swaps the two letters, or the usual ``a/`` and ``b/``, so both orders are covered.

    Args:
        old_prefix: Letter Git wrote before the old path.
        new_prefix: Letter Git wrote before the new path.

    Returns:
        None. Expects a diagnostic that names the prefixes to pipe instead.
    """
    patch = f"diff --git {old_prefix}/app.py {new_prefix}/app.py\n--- {old_prefix}/app.py\n+++ {new_prefix}/app.py\n@@ -1 +1 @@\n-old\n+new\n"
    with pytest.raises(ValueError, match="--src-prefix=a/ --dst-prefix=b/"):
        validate_stdin_patch(patch)


@pytest.mark.parametrize("kind", ["rename", "copy"])
@pytest.mark.parametrize(
    ("old", "new"),
    [("old.py", "new.py"), ("app.py", "app.py"), ("my app.py", "my app.py"), ("old.py", "new file.py"), ("old file.py", "new file.py")],
)
def test_prefixless_move_between_mnemonic_directories(kind: str, old: str, new: str) -> None:
    """Require both metadata paths to match the header, including spaces in either filename.

    Args:
        kind: Git move metadata to check.
        old: Original filename under i/.
        new: Destination filename under w/.

    Returns:
        None. Only the matching pair selects the destination, in either direction.
    """
    for source, target in (("i", "w"), ("w", "i"), ("b", "a")):
        patch = f"diff --git {source}/{old} {target}/{new}\nsimilarity index 100%\n{kind} from {source}/{old}\n{kind} to {target}/{new}\n"
        validate_stdin_patch(patch)
        assert parse_unified_diff("stdin", patch).whole_files == {f"{target}/{new}"}
        with pytest.raises(ValueError, match="--src-prefix=a/"):
            validate_stdin_patch(patch.replace(f"to {target}/{new}", f"to {new}"))


def test_prefixless_edit_in_a_folder_that_looks_like_two_prefixes() -> None:
    """Accept an edit below ``b/my a/``, because ``--no-prefix`` repeats one path on both sides of the header.

    Returns:
        None. The edited file is selected under its full name.
    """
    path = "b/my a/app.py"
    patch = f"diff --git {path} {path}\n--- {path}\n+++ {path}\n@@ -1 +1 @@\n-old\n+new\n"
    validate_stdin_patch(patch)
    assert set(parse_unified_diff("stdin", patch).ranges_by_file) == {path}


@pytest.mark.parametrize("change", ["rename", "chmod", "delete"])
def test_staged_metadata_change_refuses_overlapping_worktree_edit(tmp_path: Path, change: str) -> None:
    """Reject unstaged content edits even when the staged change supplied no text hunks.

    Args:
        tmp_path: Temporary repository containing the staged and working copies.
        change: Git operation used to stage the metadata change.

    Returns:
        None. Expects the staged comparison to identify the conflicting file.
    """
    _repository_with_staged_sample(tmp_path)
    target = tmp_path / "other.py"
    # A staged rename or mode change has no edited hunk but can still overlap an unstaged content edit.
    if change == "rename":
        subprocess.run(["git", "mv", "other.py", "renamed.py"], cwd=tmp_path, check=True)
        target = tmp_path / "renamed.py"
    elif change == "delete":
        subprocess.run(["git", "rm", "other.py"], cwd=tmp_path, check=True)
    else:
        target.chmod(0o755)
        subprocess.run(["git", "add", "other.py"], cwd=tmp_path, check=True)
    target.write_text("OTHER = 2\n")
    with pytest.raises(ValueError, match="also has unstaged edits"):
        changed_regions_from_git(tmp_path, "staged", ())


def test_staged_directory_replacing_a_file_is_not_an_unstaged_edit(tmp_path: Path) -> None:
    """Accept a fully staged change that replaces a tracked file with a directory of the same name.

    Args:
        tmp_path: Temporary repository where other.py becomes a package directory.

    Returns:
        None. Checks that the staged comparison selects the new file inside the directory.
    """
    _repository_with_staged_sample(tmp_path)
    subprocess.run(["git", "rm", "-q", "other.py"], cwd=tmp_path, check=True)
    (tmp_path / "other.py").mkdir()
    (tmp_path / "other.py" / "__init__.py").write_text("OTHER = 2\n")
    subprocess.run(["git", "add", "other.py"], cwd=tmp_path, check=True)
    changed = changed_regions_from_git(tmp_path, "staged", ())
    assert "other.py/__init__.py" in changed.changed_files


@pytest.mark.parametrize("mode", ["working-tree", "staged", "unstaged", "HEAD"])
def test_git_diff_modes_ignore_mnemonic_prefixes_and_text_converters(tmp_path: Path, mode: str) -> None:
    """Locate the edited line even when Git displays only the unchanged part of the file.

    Args:
        tmp_path: Temporary repository with mnemonic prefixes and a text converter.
        mode: Git comparison whose patch is parsed.

    Returns:
        None. Checks that the changed file is keyed by its project path, without a prefix.
    """
    _repository_with_staged_sample(tmp_path)
    subprocess.run(["git", "config", "diff.mnemonicPrefix", "true"], cwd=tmp_path, check=True)
    (tmp_path / ".git/info").mkdir(exist_ok=True)
    (tmp_path / ".git/info/attributes").write_text("sample.py diff=short\n")
    subprocess.run(["git", "config", "diff.short.textconv", "head -c 5"], cwd=tmp_path, check=True)
    # The helper leaves the edit staged. Only the unstaged comparison needs a second edit.
    if mode == "unstaged":
        (tmp_path / "sample.py").write_text("VALUE = 3\n")
    changed = changed_regions_from_git(tmp_path, mode, ("sample.py",))
    assert changed.changed_files == ("sample.py",)
    assert changed.ranges_by_file == {"sample.py": (LineRange(1, 1),)}


def test_nested_stdin_patches_resolve_relative_no_relative_blobs_and_ties(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Resolve nested Git stdin patches by blob match and surviving destinations, with ties going to repository root.

    Args:
        tmp_path: Temporary Git repository containing a nested package and colliding paths.
        monkeypatch: Pytest fixture used to switch working directory for relative project_root verification.

    Returns:
        None. Verifies --relative, --no-relative, pure rename-only, collision tie, distinct blob match, and mixed-root tie.
    """
    pkg = tmp_path / "pkg"
    (pkg / "src").mkdir(parents=True)
    (tmp_path / "src").mkdir()
    (pkg / "edited.py").write_text("VALUE = 1\n")
    (pkg / "rename_old.py").write_text("def renamed_helper():\n    return 1\n")
    (tmp_path / "src" / "twin.py").write_text("VALUE = 1\n")
    (pkg / "src" / "twin.py").write_text("VALUE = 1\n")
    (tmp_path / "src" / "distinct.py").write_text("CLEAN = 1\n")
    (pkg / "src" / "distinct.py").write_text("VALUE = 1\n")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "-c", "user.name=Tests", "-c", "user.email=tests@example.invalid", "commit", "-qm", "base"],
        cwd=tmp_path,
        check=True,
    )

    edited_after = "VALUE = 1\ndef edited():\n    return 2\n"
    (pkg / "edited.py").write_text(edited_after)
    rel_patch = subprocess.run(
        ["git", "diff", "--relative", "--unified=0", "--", "edited.py"], cwd=pkg, check=True, capture_output=True, text=True
    ).stdout
    repo_patch = subprocess.run(
        ["git", "diff", "--no-relative", "--unified=0", "--", "edited.py"], cwd=pkg, check=True, capture_output=True, text=True
    ).stdout
    assert changed_regions_from_stdin(pkg, rel_patch).changed_files == ("edited.py",)
    assert changed_regions_from_stdin(pkg, repo_patch).changed_files == ("edited.py",)

    # Pure rename-only selects destination whole-file under both --relative and --no-relative.
    subprocess.run(["git", "mv", "pkg/rename_old.py", "pkg/rename_new.py"], cwd=tmp_path, check=True)
    rel_rename = subprocess.run(["git", "diff", "--cached", "-M100%", "--relative"], cwd=pkg, check=True, capture_output=True, text=True).stdout
    repo_rename = subprocess.run(["git", "diff", "--cached", "-M100%", "--no-relative"], cwd=pkg, check=True, capture_output=True, text=True).stdout
    assert changed_regions_from_stdin(pkg, rel_rename).whole_files == frozenset({"rename_new.py"})
    assert changed_regions_from_stdin(pkg, repo_rename).whole_files == frozenset({"rename_new.py"})
    subprocess.run(["git", "reset", "--hard", "-q", "HEAD"], cwd=tmp_path, check=True)

    # Collision tie resolves to repo root (empty inside pkg).
    (tmp_path / "src" / "twin.py").write_text(edited_after)
    (pkg / "src" / "twin.py").write_text(edited_after)
    tie_patch = subprocess.run(
        ["git", "diff", "--relative", "--unified=0", "--", "src/twin.py"], cwd=pkg, check=True, capture_output=True, text=True
    ).stdout
    assert changed_regions_from_stdin(pkg, tie_patch).changed_files == ()

    # Mixed-root tie (1 blob match at root vs 1 in pkg, even with 2 paths in pkg) resolves straight to repo root (empty inside pkg).
    (pkg / "src" / "twin.py").write_text("VALUE = 1\n")
    (pkg / "edited.py").write_text(edited_after)
    mixed_patch = (
        subprocess.run(
            ["git", "diff", "--no-relative", "--unified=0", "--", "src/twin.py"], cwd=tmp_path, check=True, capture_output=True, text=True
        ).stdout
        + subprocess.run(["git", "diff", "--relative", "--unified=0", "--", "edited.py"], cwd=pkg, check=True, capture_output=True, text=True).stdout
    )
    assert changed_regions_from_stdin(pkg, mixed_patch).changed_files == ()

    # Distinct blob match in pkg resolves to pkg/src/distinct.py.
    (pkg / "src" / "distinct.py").write_text(edited_after)
    distinct_patch = subprocess.run(
        ["git", "diff", "--relative", "--unified=0", "--", "src/distinct.py"], cwd=pkg, check=True, capture_output=True, text=True
    ).stdout
    assert changed_regions_from_stdin(pkg, distinct_patch).changed_files == ("src/distinct.py",)

    # Relative project_root resolves disk blob matches accurately instead of hashing relative to repo_root.
    monkeypatch.chdir(pkg)
    assert changed_regions_from_stdin(Path("."), distinct_patch).changed_files == ("src/distinct.py",)

    # Step 3 counts surviving destinations only: a deleted path colliding at repo_root must not force a tie.
    (tmp_path / "gone.py").write_text("X = 1\n")
    (pkg / "kept.py").write_text("X = 2\n")
    rename_and_delete = (
        "diff --git a/old_kept.py b/kept.py\n"
        "similarity index 100%\n"
        "rename from old_kept.py\n"
        "rename to kept.py\n"
        "diff --git a/gone.py b/gone.py\n"
        "deleted file mode 100644\n"
        "--- a/gone.py\n"
        "+++ /dev/null\n"
        "@@ -1 +0,0 @@\n"
        "-X = 1\n"
    )
    assert changed_regions_from_stdin(pkg, rename_and_delete).whole_files == frozenset({"kept.py"})

    # Hyphen-prefixed Git refs are rejected before invoking git diff.
    with pytest.raises(ValueError, match="cannot start with"):
        changed_regions_from_git(tmp_path, "--ext-diff", ())


def test_stdin_relative_patch_from_parent_of_selected_package(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Resolve both Git path formats when the scan selects a package below the launch directory.

    Args:
        tmp_path: Repository with work/pkg/ and an unrelated file at work/other.py.
        monkeypatch: Runs the scan from work/, one level above the selected package.

    Returns:
        None. Both patches keep the edited line and the whole new file in pkg/ while excluding other.py.
    """
    launch = tmp_path / "work"
    pkg = launch / "pkg"
    pkg.mkdir(parents=True)
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    (pkg / "app.py").write_text("value = 1\n")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    (pkg / "app.py").write_text("value = 2\n")
    (pkg / "added.py").write_text("new = 1\n")
    (launch / "other.py").write_text("other = 1\n")
    monkeypatch.chdir(launch)
    subprocess.run(["git", "add", "-N", "."], check=True)
    for option in ("--relative", "--no-relative"):
        patch = subprocess.run(["git", "diff", option], check=True, capture_output=True).stdout
        changed = changed_regions_from_stdin(pkg, patch)
        assert changed.changed_files == ("added.py", "app.py")
        assert changed.ranges_by_file["app.py"] == (LineRange(1, 1),)
        assert changed.whole_files == {"added.py"}


@pytest.mark.parametrize("evidence", ["crlf", "stored-crlf", "sha256-index", "missing", "unset", "unspecified"])
def test_stdin_blob_evidence_breaks_filename_tie(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, evidence: str) -> None:
    """Identify the changed file by content when both candidate directories contain app.py.

    Args:
        tmp_path: Repository with duplicate filenames.
        monkeypatch: Enters the nested package.
        evidence: Which of the normalized file, staged SHA-256 blob or raw file matches the patch.

    Returns:
        None. The nested file wins over a same-named file at the repository root.
    """
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    options = ["--object-format=sha256"] if evidence == "sha256-index" else []
    init = subprocess.run(["git", "init", "-q", *options], cwd=tmp_path, capture_output=True)
    if options and init.returncode:
        pytest.skip("This Git does not support SHA-256 repositories")
    assert init.returncode == 0, init.stderr
    if evidence == "stored-crlf":
        subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=tmp_path, check=True)
    else:
        (tmp_path / ".gitattributes").write_text("*.py text eol=lf\n")
    (tmp_path / "app.py").write_bytes(b"root = 1\n")
    target = pkg / "app.py"
    target.write_bytes(b"value = 1\r\n" if evidence == "stored-crlf" else b"value = 1\n")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    monkeypatch.chdir(pkg)
    if evidence == "stored-crlf":
        subprocess.run(["git", "config", "core.autocrlf", "true"], check=True)
    target.write_bytes(b"value = 2\r\n" if evidence in {"crlf", "stored-crlf"} else b"value = 2\n")
    patch = subprocess.run(["git", "diff", "--relative"], check=True, capture_output=True).stdout
    if evidence == "sha256-index":
        subprocess.run(["git", "add", "app.py"], check=True)
        # Leave the patch contents only in the index so a disk match cannot hide a missed SHA-256 lookup.
        target.write_bytes(b"value = 3\n")
    elif evidence in {"missing", "unset", "unspecified"}:
        # The required driver is missing. Even when its name looks like an attribute state, raw bytes must still break the tie.
        (pkg / ".gitattributes").write_text(f"app.py filter={evidence}\n")
        subprocess.run(["git", "config", f"filter.{evidence}.required", "true"], check=True)
    assert changed_regions_from_stdin(pkg, patch).changed_files == ("app.py",)


def test_stdin_symlink_target_cannot_vote_for_a_regular_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A link's Git blob contains its target name, which can also be the text of a regular file.

    Args:
        tmp_path: Repository with identical Python files under both candidate roots.
        monkeypatch: Runs the scan from the nested package.

    Returns:
        None. The tie between the Python files must still favor the repository root.
    """
    pkg = tmp_path / "pkg"
    twin = pkg / "pkg"
    twin.mkdir(parents=True)
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    (pkg / "app.py").write_text("value = 0\n")
    link = pkg / "link"
    link.symlink_to("old")
    subprocess.run(["git", "add", "app.py", "link"], cwd=pkg, check=True)
    link.unlink()
    link.symlink_to("target")
    (twin / "link").write_text("target")
    for folder in (pkg, twin):
        (folder / "app.py").write_text("value = 1\n")
    monkeypatch.chdir(pkg)
    patch = subprocess.run(
        ["git", "diff", "--src-prefix=a/", "--dst-prefix=b/", "--no-relative"], cwd=pkg, check=True, capture_output=True, text=True
    ).stdout
    assert "120000" in patch
    assert "app.py" in changed_regions_from_stdin(pkg, patch).changed_files

    # Once both files change again, only destination counts can break the tie.
    for folder in (pkg, twin):
        (folder / "app.py").write_text("value = 2\n")
    assert "app.py" in changed_regions_from_stdin(pkg, patch).changed_files


def test_stdin_ignores_files_below_a_linked_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep a symlinked parent from supplying launch-directory evidence.

    Args:
        tmp_path: Repository with a nested path linked to a sibling directory.
        monkeypatch: Runs the scan in the nested package.

    Returns:
        None. A rename into the link cannot select files inside the package.
    """
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    (tmp_path / "app.py").write_text("value = 1\n")
    (pkg / "link").symlink_to(tmp_path, target_is_directory=True)
    monkeypatch.chdir(pkg)
    patch = "diff --git a/old.py b/link/app.py\nsimilarity index 100%\nrename from old.py\nrename to link/app.py\n"
    assert changed_regions_from_stdin(pkg, patch).changed_files == ()


def test_stdin_subdir_relative_patch_resolves_against_launch_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Resolve ``git diff --relative`` from an unmarked subdirectory inside a marked project root.

    Args:
        tmp_path: Temporary Git repository holding a ``pyproject.toml`` root and ``src/`` subdirectory.
        monkeypatch: Pytest fixture shifting the working directory into ``src/``.

    Returns:
        None. Asserts that the relative diff path maps to ``src/app.py`` under ``project_root``.
    """
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo"\n')
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "app.py").write_text("VALUE = 1\n")
    for args in (
        ["git", "init", "-q"],
        ["git", "config", "user.email", "test@example.com"],
        ["git", "config", "user.name", "Test User"],
        ["git", "add", "."],
        ["git", "commit", "-q", "-m", "initial"],
    ):
        subprocess.run(args, cwd=tmp_path, check=True)
    (src_dir / "app.py").write_text("VALUE = 2\n")

    rel_patch = subprocess.run(
        ["git", "diff", "--relative", "--unified=0"],
        cwd=src_dir,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    monkeypatch.chdir(src_dir)
    changed = changed_regions_from_stdin(tmp_path, rel_patch)
    assert changed.changed_files == ("src/app.py",)


@pytest.mark.parametrize(
    "patch",
    [
        "diff --git a/old.py b/new.py\nsimilarity index 81%\nrename from old.py\nrename to new.py\nindex 1111111..2222222 100644\n",
        "diff --git a/old.py b/new.py\nsimilarity index 74%\nrename from old.py\nrename to new.py\n",
        "diff --git a/../outside.py b/../outside.py\n--- a/../outside.py\n+++ b/../outside.py\n@@ -1 +1 @@\n-a\n+b\n",
        "diff --git a/my file.py b/../escape.py\n--- a/my file.py\n+++ b/../escape.py\n@@ -1 +1 @@\n-a\n+b\n",
        "--- ../outside.py\n+++ ../outside.py\n@@ -1 +1 @@\n-a\n+b\n",
        "--- /etc/passwd\n+++ /etc/passwd\n@@ -1 +1 @@\n-a\n+b\n",
        "--- a.py\n+++ a.py\n@@ -1 +1 @@\n-a\n+b\nrename from a.py\nrename to ../escape.py\n",
        "diff --git a/a.py b/a.py\nGIT binary patch\nliteral 3\nKcmZQzVg>*J\n\n",
        "diff --git a/a.py b/a.py\nGIT binary patch\nliteral 0\nHcmV?d00001\n\nliteral 0\nHcmV?d00001\n\nliteral 0\nHcmV?d00001\n\n",
        "GIT binary patch\nliteral 0\nHcmV?d00001\n\n",
        "diff --git a/a.py b/a.py\nBinary files a/a.py\n",
        "diff --git a/a.py b/a.py\nold mode 100644\nnew mode invalid\n",
        "diff --git a/a.py b/a.py\nnew file mode 100649\nindex 0000000..e69de29\n",
    ],
)
def test_stdin_refuses_truncated_edited_rename_and_escaping_paths(patch: str) -> None:
    """Fail closed on truncated edited-rename sections and header paths that escape the project root.

    Args:
        patch: Malformed or escaping stdin unified diff.

    Returns:
        None. Expects ``ValueError`` from ``validate_stdin_patch``.
    """
    with pytest.raises(ValueError):
        validate_stdin_patch(patch)


def test_deleted_file_patch_does_not_select_existing_old_path() -> None:
    """Ensure saved text and binary deletion patches select no surviving destination path and spaced dot paths stay accepted.

    Returns:
        None. Asserts deletion patches yield no changed files and ``a/my . file.py`` passes validation.
    """
    deletion_patch = "diff --git a/old.py b/old.py\ndeleted file mode 100644\n--- a/old.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-VALUE = 1\n"
    changed = parse_unified_diff("stdin", deletion_patch)
    assert changed.changed_files == ()
    assert changed.whole_files == frozenset()

    binary_deletion = (
        "diff --git a/blob.bin b/blob.bin\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/blob.bin and /dev/null differ\n"
    )
    validate_stdin_patch(binary_deletion)
    binary_changed = parse_unified_diff("stdin", binary_deletion)
    assert binary_changed.changed_files == ()
    assert binary_changed.whole_files == frozenset()

    spaced_dot_patch = "diff --git a/my . file.py b/my . file.py\n--- a/my . file.py\n+++ b/my . file.py\n@@ -1 +1 @@\n-a = 1\n+a = 2\n"
    validate_stdin_patch(spaced_dot_patch)
    assert parse_unified_diff("stdin", spaced_dot_patch).changed_files == ("my . file.py",)

    format_patch = (
        "From 1234 Mon Sep 17 00:00:00 2001\nSubject: [PATCH] mode\n\nnew mode keeps permissions.\nrename from the old layout\nrename to app.py\n\n"
        "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a = 1\n+a = 2\n"
    )
    validate_stdin_patch(format_patch)
    assert parse_unified_diff("stdin", format_patch).changed_files == ("app.py",)
