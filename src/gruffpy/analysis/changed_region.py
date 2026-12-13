"""Parse changed regions and keep only the findings that fall on changed code.

Reached when a run is scoped to changed code, such as with ``--diff working-tree``, ``--changed-ranges`` or a patch piped to ``--diff -``.
Git diff output, piped patch text or explicit ranges become per-file line ranges; a Git diff or patch also narrows discovery to changed files.
After rules run, findings outside those ranges are dropped, and symbol scope keeps findings for each edited declaration.
"""

from __future__ import annotations

import ast
import re
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from gruffpy.finding.finding import Finding
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.node_index import walk_nodes
from gruffpy.source.source_file import SourceFile


@dataclass(frozen=True, slots=True)
class LineRange:
    """Inclusive one-based line range from a changed hunk."""

    start: int
    end: int

    def has_overlap(self, start: int, end: int) -> bool:
        """Return whether this range intersects ``start``-``end``.

        Args:
            start: First one-based line in the compared range.
            end: Last one-based line in the compared range.

        Returns:
            True when the ranges share at least one line.
        """
        return self.start <= end and start <= self.end


@dataclass(frozen=True, slots=True)
class ChangedRegionSet:
    """Resolved changed files, changed line ranges, and whole-file scopes.

    Attributes:
        source: Human-readable source for the changed-region data.
        ranges_by_file: Changed hunks keyed by project-relative display path.
        whole_files: Paths treated as entirely changed, such as untracked files.
    """

    source: str
    ranges_by_file: dict[str, tuple[LineRange, ...]] = field(default_factory=dict)
    whole_files: frozenset[str] = frozenset()

    @property
    def active(self) -> bool:
        """Return whether changed-region filtering was requested.

        Returns:
            True for a nonempty source label, even when no files changed. An empty source label disables filtering.
        """
        return self.source != ""

    @property
    def changed_files(self) -> tuple[str, ...]:
        """Return deterministic changed file paths.

        Returns:
            Sorted, unique display paths tracked by the set, including whole-file paths and diff entries without hunks.
        """
        return tuple(sorted(set(self.ranges_by_file) | set(self.whole_files)))

    def is_file_changed(self, file_path: str) -> bool:
        """Return whether ``file_path`` is part of the changed scope.

        Args:
            file_path: Project-relative display path to test.

        Returns:
            True for a whole-file change or an entry in the range map, including an entry with no changed hunks.
        """
        key = _normalise_path(file_path)
        return key in self.whole_files or key in self.ranges_by_file

    def has_changed_range(self, file_path: str, start: int, end: int) -> bool:
        """Check whether the requested range overlaps a changed hunk or belongs to a file marked wholly changed.

        Args:
            file_path: Project-relative display path to test.
            start: First one-based line in the compared range.
            end: Last one-based line in the compared range.

        Returns:
            True when the file is whole-file changed or a hunk overlaps the range.
        """
        key = _normalise_path(file_path)
        if key in self.whole_files:
            return True
        return any(line_range.has_overlap(start, end) for line_range in self.ranges_by_file.get(key, ()))


@dataclass(frozen=True, slots=True)
class ChangedRegionFilterResult:
    """Finding filter result and out-of-scope count."""

    findings: list[Finding]
    suppressed_count: int


@dataclass(frozen=True, slots=True)
class _DeclarationRange:
    """Smallest symbol-like AST range used for symbol-scope filtering."""

    start: int
    end: int
    symbol: str | None


@dataclass(slots=True)
class _PatchState:
    """Current file header and hunk-body state while reading a unified diff."""

    current_path: str | None = None
    old_path: str | None = None
    new_file: bool = False
    git_header: bool = False
    # Hunk-body state, set by a hunk header and cleared when the hunk ends.
    # new_line is the next new-side line number, or None outside a hunk; the remaining counts track lines left on each side.
    # hunk_path is the file that records added lines; None when that file is covered whole or the hunk adds nothing.
    new_line: int | None = None
    hunk_path: str | None = None
    old_remaining: int = 0
    new_remaining: int = 0
    # Within one run of + and - lines between context lines: whether it deleted a line and whether it added one.
    run_deleted: bool = False
    run_added: bool = False


_HUNK_RE = re.compile(r"@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

# File-level, class-level, and aggregate rules still report full spans during normal and hunk scans.
# Under symbol scope, attribute them to their anchor line so inherited debt does not resurface on every body edit.
_SYMBOL_SCOPE_ANCHOR_ONLY_RULE_IDS = frozenset(
    {
        "docs.dataclass-attributes",
        "docs.missing-module-docstring",
        "docs.todo-density",
        "naming.test-naming-consistency",
        "size.attribute-count",
        "size.average-function-length",
        "size.class-length",
        "size.file-length",
        "size.public-method-count",
        "test-quality.naming-consistency",
    }
)


#: Shared diagnostic type emitted when ``--changed-ranges``, ``--diff``, or ``--since`` fails to resolve.
#: Every port publishes this type so CI and hook consumers recognise scoped-run failures uniformly (FAMILY-CONTRACT.md section 6).
CHANGED_REGION_DIAGNOSTIC_TYPE = "changed-region"


def parse_explicit_ranges(source_paths: tuple[str, ...], raw_ranges: str) -> ChangedRegionSet:
    """Build a changed-region set from 1-3,8 style ranges.

    Args:
        source_paths: Display paths the explicit ranges apply to; an empty tuple selects no files.
        raw_ranges: Comma-separated one-based line ranges.

    Returns:
        Changed-region set covering the supplied paths and ranges.

    Raises:
        ValueError: When a range is invalid or the input contains no line or range.
    """
    ranges = _parse_range_list(raw_ranges)
    return ChangedRegionSet(
        source="explicit",
        ranges_by_file={_normalise_path(path): ranges for path in source_paths},
    )


def parse_unified_diff(source: str, patch: str | bytes) -> ChangedRegionSet:
    """Parse unified diff text into new-side changed ranges.

    Args:
        source: Label recorded on the result; an empty label makes changed-region filtering inactive.
        patch: Diff content whose headers and hunks select changed files; empty content produces an empty changed-file set.

    Returns:
        Changed regions keyed by the new-side path when available, with an old-side fallback for hunks.
        Only added lines count as changed; a change that only deletes lines is anchored on the new-side line before it.
        Added files get whole-file coverage when a new-side file header supplies or retains a known path.
        A file Git shows as binary gets whole-file coverage too, because its change has no line numbers.
    """
    text = patch.decode("utf-8", errors="replace") if isinstance(patch, bytes) else patch
    ranges_by_file: dict[str, list[LineRange]] = {}
    whole_files: set[str] = set()
    changed_files: set[str] = set()
    state = _PatchState()

    for line in _patch_lines(text):
        # Inside a hunk, a deleted line such as "--- x" is body text, not a file header.
        if _did_consume_hunk_line(line, state, ranges_by_file):
            continue
        if _did_consume_file_header(line, state, changed_files, whole_files):
            continue
        _consume_hunk_header(line, state, changed_files, whole_files, ranges_by_file)
    _close_hunk(state, ranges_by_file)

    collapsed = {path: tuple(_merge_ranges(ranges)) for path, ranges in ranges_by_file.items()}
    for file_path in changed_files:
        collapsed.setdefault(file_path, ())
    return ChangedRegionSet(
        source=source,
        ranges_by_file=collapsed,
        whole_files=frozenset(whole_files),
    )


# Git header lines that change a file without a text hunk: an added or deleted file, a mode change, a rename, a copy or a binary file.
_GIT_METADATA_PREFIXES = ("new file mode ", "deleted file mode ", "new mode ", "rename to ", "copy to ", "Binary files ")
# A Git header whose two sides name one file under different one-letter prefixes, and the pairs diff.mnemonicPrefix writes:
# commit, index, work tree and object, plus 1 and 2 for --no-index.
_ONE_FILE_GIT_HEADER = re.compile(r'diff --git ("?)(\w)/(.+)\1 \1(\w)/\3\1')
_MNEMONIC_PREFIX_PAIRS = frozenset({("c", "i"), ("i", "w"), ("c", "w"), ("o", "w"), ("1", "2")})


def changed_regions_from_stdin(project_root: Path, patch: str | bytes) -> ChangedRegionSet:
    """Validate a piped patch and keep only changes inside the selected project.

    Args:
        project_root: Package being scanned, which may be below the Git repository root.
        patch: Git diff with repository-relative paths, or a plain unified patch with project-relative paths. Empty selects no files.

    Returns:
        Changed lines and whole-file changes keyed by path relative to the project.

    Raises:
        ValueError: The supplied patch has incomplete headers or hunks.
    """
    text = patch.decode("utf-8", errors="replace") if isinstance(patch, bytes) else patch
    validate_stdin_patch(text)
    changed = parse_unified_diff("stdin", text)
    # Plain unified patches already use project-relative paths. An empty change set needs no Git lookup.
    if not changed.changed_files or re.search(r"^diff --git ", text, re.MULTILINE) is None:
        return changed
    try:
        prefix = _git(project_root, ["rev-parse", "--show-prefix"]).rstrip("\r\n")
    except ValueError:
        # A saved patch can be checked outside a Git checkout, where its paths start at the scan directory.
        return changed
    # At the repository root there is no prefix to strip.
    if not prefix:
        return changed
    return ChangedRegionSet(
        source=changed.source,
        ranges_by_file={path.removeprefix(prefix): ranges for path, ranges in changed.ranges_by_file.items() if path.startswith(prefix)},
        whole_files=frozenset(path.removeprefix(prefix) for path in changed.whole_files if path.startswith(prefix)),
    )


def validate_stdin_patch(patch: str | bytes) -> None:
    """Refuse non-empty stdin text that records no change, so a piped error message cannot pass as a clean patch.

    A hunk under a ``---``/``+++`` pair naming both paths is a change, and so is Git metadata such as ``rename to`` after ``diff --git``.
    An empty patch is valid too, because a clean ``git diff`` prints nothing.

    Args:
        patch: Patch text read from stdin.

    Returns:
        None when the text is empty or records at least one change.

    Raises:
        ValueError: When non-empty input records no change, a hunk body disagrees with its declared line counts,
            or a Git header uses the path prefixes that diff.mnemonicPrefix writes.
    """
    text = patch.decode("utf-8", errors="replace") if isinstance(patch, bytes) else patch
    # Piping a clean git diff to the hook selects no changes.
    if not text.strip():
        return
    has_git_header = False
    has_file_pair = False
    # A section needs either a metadata change or a complete file-header pair followed by a hunk.
    expected_patch_part = ""
    has_change = False
    # Check each file section after the reader accounts for its hunk body.
    for line in _stdin_patch_headers(text):
        # The old path must be followed immediately by its new path before the hook can locate a finding.
        if expected_patch_part == "new header" and not line.startswith("+++ "):
            raise ValueError("incomplete unified diff file headers on stdin")
        # A hunk supplies line ranges only after the patch has identified its file.
        if line.startswith("@@"):
            # A hunk without a file pair has no path to report.
            if not has_file_pair:
                raise ValueError("stdin did not contain a unified diff with a valid hunk header")
            has_change = True
            expected_patch_part = ""
        elif line.startswith("diff --git "):
            # Starting the next file cannot complete the previous file’s unfinished header.
            if expected_patch_part:
                raise ValueError("incomplete unified diff file section on stdin")
            # Paths under i/ or w/ match no project file, so the patch would select nothing and pass as clean.
            header = _ONE_FILE_GIT_HEADER.fullmatch(line)
            if header is not None and (header.group(2), header.group(4)) in _MNEMONIC_PREFIX_PAIRS:
                raise ValueError(
                    "stdin patch uses Git's mnemonic path prefixes (diff.mnemonicPrefix); "
                    "pipe the output of git diff --src-prefix=a/ --dst-prefix=b/ instead"
                )
            has_git_header, has_file_pair = True, False
            expected_patch_part = "Git section"
        elif line.startswith("--- "):
            # A second old path would leave the preceding file without a hunk. An empty path cannot identify a file.
            _check_stdin_file_path(line, out_of_order=expected_patch_part == "hunk")
            has_file_pair = False
            expected_patch_part = "new header"
        elif line.startswith("+++ "):
            # A new path needs a matching old-path header, even when a file was added or deleted.
            _check_stdin_file_path(line, out_of_order=expected_patch_part != "new header")
            has_file_pair = True
            expected_patch_part = "hunk"
        elif has_git_header and not has_file_pair and (line.startswith(_GIT_METADATA_PREFIXES) or line == "GIT binary patch"):
            has_change = True
            expected_patch_part = ""
        elif has_file_pair and line != "-- " and line.startswith((" ", "-", "+")):
            raise ValueError("unified diff hunk exceeds its declared line count")
    # A trailing file header is incomplete even when an earlier file was valid.
    if expected_patch_part:
        raise ValueError("incomplete unified diff file section on stdin")
    # Reject pasted prose or Git errors so the hook cannot report a clean diff by accident.
    if not has_change:
        raise ValueError("stdin did not contain a unified diff; pipe the output of git diff, or nothing when there is no change")


def _check_stdin_file_path(line: str, *, out_of_order: bool) -> None:
    """Require a path in each old and new header before accepting its file section.

    Args:
        line: Old or new file header from the patch.
        out_of_order: Whether the previous header left this path without its matching half.

    Returns:
        None when the header has a path and occurs in the expected order.

    Raises:
        ValueError: The path is blank or the file headers do not form a pair.
    """
    if out_of_order or not line[4:].strip():
        raise ValueError("incomplete unified diff file headers on stdin")


def _stdin_patch_headers(text: str) -> Iterator[str]:
    """Yield the records outside hunk bodies, checking each hunk's declared length along the way.

    Args:
        text: Decoded patch from stdin. Empty input yields no records.

    Yields:
        Lines the file-section validator checks for paired paths, hunk headers and Git metadata.

    Raises:
        ValueError: A hunk header is malformed or its body disagrees with the declared line counts.
    """
    old_lines_remaining = new_lines_remaining = 0
    for line in _patch_lines(text):
        # Git prints this marker beside a source line. It consumes no line on either side.
        if line == r"\ No newline at end of file":
            continue
        # Until the hunk is complete, even lines starting with --- or +++ are file content.
        if old_lines_remaining or new_lines_remaining:
            # diff.suppressBlankEmpty omits the leading space from an empty context line.
            prefix = line[:1] or " "
            # A new header or unexpected text here means the piped hunk ended early.
            if prefix not in {" ", "+", "-"}:
                raise ValueError("incomplete unified diff hunk on stdin")
            old_lines_remaining -= prefix != "+"
            new_lines_remaining -= prefix != "-"
            # Both sides must fit the counts Git declared, even if the other side still has lines left.
            if old_lines_remaining < 0 or new_lines_remaining < 0:
                raise ValueError("unified diff hunk exceeds its declared line count")
            continue
        # Let the file-section validator check the path before reading the hunk that belongs to it.
        yield line
        if line.startswith("@@"):
            header = _HUNK_RE.match(line)
            if header is None:
                raise ValueError("stdin did not contain a unified diff with a valid hunk header")
            old_lines_remaining = int(header.group(1) or 1)
            new_lines_remaining = int(header.group(3) or 1)
    # A truncated final hunk could hide lines the caller expected to check.
    if old_lines_remaining or new_lines_remaining:
        raise ValueError("incomplete unified diff hunk on stdin")


def _patch_lines(text: str) -> list[str]:
    """Split patch text at line feeds only, as Git writes it.

    A form feed or Unicode line separator inside a source line stays in that line, so the hunk's line count still matches its header.

    Args:
        text: Decoded patch text.

    Returns:
        The patch lines without their line feeds or a trailing carriage return; empty text gives no lines.
    """
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    return [line.removesuffix("\r") for line in lines]


def _did_consume_file_header(
    line: str,
    state: _PatchState,
    changed_files: set[str],
    whole_files: set[str],
) -> bool:
    """Apply file-header metadata before the patch parser considers a line as a hunk.

    Args:
        line: Current line of the unified diff, without its newline.
        state: Current file paths and new-file flag, updated in place.
        changed_files: Paths encountered in the patch, extended by new-side headers.
        whole_files: New files and files Git shows as binary, which are checked in full; extended in place.

    Returns:
        True for a recognized file-header line, so the caller skips hunk parsing.
    """
    if line.startswith("diff --git "):
        _consume_diff_git_header(line, state)
        return True
    # A mode-only change or an empty added file has no text hunk. Discovery still needs to visit the selected path.
    if line.startswith(("new file mode ", "new mode ")):
        state.new_file = line.startswith("new file mode ")
        if state.current_path is not None:
            changed_files.add(state.current_path)
            # An empty new file has no hunk to mark it as wholly new.
            if state.new_file:
                whole_files.add(state.current_path)
        return True
    # Git prints no hunks for a file it treats as binary, such as source holding a NUL byte or a path marked -diff.
    # The whole file counts as changed, because no line numbers say which part did.
    if line.startswith("Binary files ") or line == "GIT binary patch":
        if state.current_path is not None:
            changed_files.add(state.current_path)
            whole_files.add(state.current_path)
        return True
    # A pure rename or copy can bring a file into Python analysis without changing any lines, for example notes.txt to app.py.
    if line.startswith(("rename to ", "copy to ")):
        state.current_path = _normalise_path(_unquote_diff_path(line.split(" to ", 1)[1]))
        changed_files.add(state.current_path)
        return True
    if line.startswith("--- "):
        _consume_old_file_header(line, state)
        return True
    if line.startswith("+++ "):
        _consume_new_file_header(line, state, changed_files, whole_files)
        return True
    return False


def _consume_diff_git_header(line: str, state: _PatchState) -> None:
    """Read an unchanged filename from a Git header so a mode change can select it without a text hunk.

    Args:
        line: Git diff header whose path fields may initialize both sides of the file.
        state: Current file metadata to reset and populate in place.

    Returns:
        None. Renames and copies take their destination from their own metadata or text headers.
    """
    # Git repeats the same name for mode-only changes, including its quoting. Spaces and even " b/" can be part of that name.
    same_path = re.fullmatch(r'diff --git ("?)a/(.+)\1 (\1b/\2\1)', line)
    state.current_path = _strip_diff_prefix(same_path.group(3)) if same_path else None
    state.old_path = state.current_path
    state.new_file = False
    state.git_header = True


def _consume_old_file_header(line: str, state: _PatchState) -> None:
    """Record the old-side path and recognize an added file from its absent old side.

    Args:
        line: Old-file header, including the leading three minus signs and space.
        state: Current file metadata whose old path and new-file flag are updated.

    Returns:
        None. Updates state with the old path and marks the file as added when that path is absent.
    """
    state.current_path = None
    state.old_path = _diff_header_path(line[4:])
    state.new_file = state.old_path is None


def _consume_new_file_header(
    line: str,
    state: _PatchState,
    changed_files: set[str],
    whole_files: set[str],
) -> None:
    """Register the new-side path and mark newly added files for whole-file analysis.

    Args:
        line: New-file header, including the leading three plus signs and space.
        state: Metadata updated with the new-side path, retaining the Git header path when this side is absent.
        changed_files: Paths known to be changed, extended when a path is available.
        whole_files: New-file paths requiring full analysis, extended in place.

    Returns:
        None. Updates the current path and both applicable sets in place. If neither header supplies a path, neither set gains an entry.
    """
    parsed = _diff_header_path(line[4:])
    # A plain addition or deletion has only one path. Its leading directory is literal unless Git supplied a section header.
    paired = state.old_path is not None and parsed is not None
    if (state.git_header or paired) and (state.old_path is None or state.old_path.startswith("a/")) and (parsed is None or parsed.startswith("b/")):
        state.old_path = state.old_path[2:] if state.old_path else None
        parsed = parsed[2:] if parsed else None
    state.git_header = False
    state.current_path = parsed or state.old_path
    if state.current_path is None:
        return
    changed_files.add(state.current_path)
    if state.new_file:
        whole_files.add(state.current_path)


def _consume_hunk_header(
    line: str,
    state: _PatchState,
    changed_files: set[str],
    whole_files: set[str],
    ranges_by_file: dict[str, list[LineRange]],
) -> None:
    """Open a hunk so its body lines are read, anchoring deletion-only hunks for symbol filtering.

    Args:
        line: Candidate unified-diff hunk header; unrelated lines are ignored.
        state: Current file metadata used to associate the hunk with a path, and the hunk-body state to open.
        changed_files: Paths known to be changed, extended when a hunk has a path.
        whole_files: Paths already covered in full and therefore needing no hunk ranges.
        ranges_by_file: Inclusive changed ranges to extend for the resolved file path.

    Returns:
        None. Registers hunks with a known path in changed_files and opens the hunk body.
        Only a deletion-only hunk records a range here; the hunk body records the added lines of every other hunk.
    """
    match = _HUNK_RE.match(line)
    if match is None:
        return
    path = state.current_path or state.old_path
    if path is None:
        return
    changed_files.add(path)
    start = int(match.group(2))
    count = int(match.group(3) or "1")
    state.new_line = start
    state.old_remaining = int(match.group(1) or "1")
    state.new_remaining = count
    state.run_deleted = state.run_added = False
    state.hunk_path = path if count > 0 and path not in whole_files else None
    if count == 0 and path not in whole_files:
        # Anchor deletion-only hunks to one line so symbol scope can still surface findings for the edited declaration.
        anchor = max(start, 1)
        ranges_by_file.setdefault(path, []).append(LineRange(anchor, anchor))


def _did_consume_hunk_line(line: str, state: _PatchState, ranges_by_file: dict[str, list[LineRange]]) -> bool:
    """Read one line of an open hunk body, recording added lines so context lines never count as changed.

    Args:
        line: Current line of the unified diff, without its newline.
        state: Hunk-body state advanced in place; with no open hunk the line is left for header parsing.
        ranges_by_file: Inclusive changed ranges, extended with each added line and with the anchor of a run that only deletes.

    Returns:
        True when the line belonged to the open hunk; False when no hunk is open or the line ends it, so the caller reads it as a header.
    """
    if state.new_line is None:
        return False
    marker = line[:1]
    # Any other first character, such as a "diff --git" or "@@" line, ends the hunk even when its header promised more lines.
    if marker not in (" ", "", "+", "-", "\\"):
        _close_hunk(state, ranges_by_file)
        return False
    if marker == "\\":
        # "\ No newline at end of file" describes the line before it and counts toward neither side.
        return True
    if marker == "+":
        if state.hunk_path is not None:
            ranges_by_file.setdefault(state.hunk_path, []).append(LineRange(state.new_line, state.new_line))
        state.run_added = True
        state.new_line += 1
        state.new_remaining -= 1
    elif marker == "-":
        state.run_deleted = True
        state.old_remaining -= 1
    else:
        # A context line ends the run of changes. An empty line is a context line whose leading space was stripped, which git apply accepts.
        _end_change_run(state, ranges_by_file)
        state.new_line += 1
        state.old_remaining -= 1
        state.new_remaining -= 1
    if state.old_remaining <= 0 and state.new_remaining <= 0:
        _close_hunk(state, ranges_by_file)
    return True


def _end_change_run(state: _PatchState, ranges_by_file: dict[str, list[LineRange]]) -> None:
    """Anchor a run of changes that only deleted lines, then start a new run.

    A zero-context patch reports such a run as a deletion-only hunk anchored on the new-side line before it.
    Anchoring the same line here gives a patch with context lines the same symbol-scope findings.

    Args:
        state: Hunk-body state whose run flags are read and reset in place.
        ranges_by_file: Inclusive changed ranges, extended with the anchor line when the run only deleted.

    Returns:
        None. Adds at most one anchor line for the hunk's file and clears both run flags.
    """
    if state.run_deleted and not state.run_added and state.hunk_path is not None and state.new_line is not None:
        anchor = max(state.new_line - 1, 1)
        ranges_by_file.setdefault(state.hunk_path, []).append(LineRange(anchor, anchor))
    state.run_deleted = state.run_added = False


def _close_hunk(state: _PatchState, ranges_by_file: dict[str, list[LineRange]]) -> None:
    """Finish the open hunk, anchoring a final run that only deleted lines.

    Args:
        state: Hunk-body state reset in place; closing when no hunk is open changes nothing.
        ranges_by_file: Inclusive changed ranges, extended by the final run's anchor when it only deleted.

    Returns:
        None. Leaves no hunk open, so the next line is read as a header.
    """
    _end_change_run(state, ranges_by_file)
    state.new_line = None
    state.hunk_path = None
    state.old_remaining = 0
    state.new_remaining = 0


# Options for every Git diff this module parses. The explicit prefixes keep the a/ and b/ path form the parser strips,
# whatever diff.mnemonicPrefix or diff.noprefix says in the user's Git configuration.
_GIT_PATCH_OPTIONS = ("--relative", "--unified=0", "--no-ext-diff", "--find-renames", "--src-prefix=a/", "--dst-prefix=b/")


def changed_regions_from_git(
    project_root: Path,
    mode: str,
    paths: tuple[str, ...],
) -> ChangedRegionSet:
    """Resolve changed regions by invoking Git for the requested mode/ref.

    Args:
        project_root: Repository root used as Git's working directory.
        mode: working-tree compares with HEAD, staged checks the index, unstaged compares with the index, and a base ref selects a merge-base diff.
        paths: Pathspecs that limit Git's selection. An empty tuple leaves the repository unrestricted.

    Returns:
        Changed regions from the selected Git diff. In working-tree mode, non-ignored untracked files also get whole-file coverage.

    Raises:
        ValueError: Git could not produce the diff or, in working-tree mode, list untracked files.
            Also raised in staged mode when a staged file has unstaged edits.
    """
    if mode == "working-tree":
        changed = parse_unified_diff(
            "working-tree",
            _git(
                project_root,
                ["diff", *_GIT_PATCH_OPTIONS, "HEAD", "--", *paths],
            ),
        )
        untracked = _git_lines(
            project_root,
            ["ls-files", "--others", "--exclude-standard", "--", *paths],
        )
        return _with_whole_files(changed, untracked)
    if mode == "staged":
        staged = parse_unified_diff(
            "staged",
            _git(
                project_root,
                ["diff", "--cached", *_GIT_PATCH_OPTIONS, "--", *paths],
            ),
        )
        _refuse_unstaged_edits(project_root, paths)
        return staged
    if mode == "unstaged":
        return parse_unified_diff(
            "unstaged",
            _git(
                project_root,
                ["diff", *_GIT_PATCH_OPTIONS, "--", *paths],
            ),
        )
    return parse_unified_diff(
        mode,
        _git(
            project_root,
            ["diff", "--merge-base", *_GIT_PATCH_OPTIONS, mode, "--", *paths],
        ),
    )


def _refuse_unstaged_edits(project_root: Path, paths: tuple[str, ...]) -> None:
    """Refuse a staged diff when any staged file also differs between the index and the working tree.

    Analysis reads files from disk, so a staged file with later unstaged edits would be checked on lines the staged ranges do not describe.
    An unstaged edit to a file that is not staged blocks nothing.

    Args:
        project_root: Repository directory passed to git -C.
        paths: Requested pathspecs limiting both Git file lists.

    Returns:
        None. Returns normally when no staged file has unstaged edits.

    Raises:
        ValueError: Git cannot list unstaged files, or a staged file also has unstaged edits; the message names each one.
    """
    name_args = ["--relative", "--name-only", "--no-renames", "-z", "--", *paths]
    staged = set(_git(project_root, ["diff", "--cached", *name_args]).split("\0"))
    unstaged = set(_git(project_root, ["diff", *name_args]).split("\0"))
    deleted = _git(project_root, ["diff", "--cached", "--diff-filter=D", *name_args]).split("\0")
    # After git rm, a replacement at the same path is untracked and missing from the unstaged diff. A dangling symlink is also a replacement.
    # A directory at that path is not one: its files are staged or unstaged under their own paths.
    unstaged.update(path for path in deleted if path and ((project_root / path).is_file() or (project_root / path).is_symlink()))
    diverged = sorted((staged & unstaged) - {""})
    # The staged patch describes the index, but the analyser reads the working tree. Name the files whose contents disagree.
    if diverged:
        raise ValueError(
            "staged diff cannot be checked against working-tree files because "
            f"{', '.join(diverged)} also has unstaged edits; stage or stash unstaged changes, or use --diff working-tree"
        )


def filter_sources_for_changed_regions(
    files: tuple[SourceFile, ...],
    changed: ChangedRegionSet,
) -> tuple[SourceFile, ...]:
    """Keep only discovered files present in the resolved changed file set.

    Args:
        files: Discovered source files before diff scoping.
        changed: Scope used to select files; inactive data returns all input files unchanged.

    Returns:
        Source files that should be parsed and analysed.
    """
    if not changed.active:
        return files
    return tuple(file for file in files if changed.is_file_changed(file.display_path))


def filter_findings_for_changed_regions(
    findings: list[Finding],
    units: list[AnalysisUnit],
    changed: ChangedRegionSet,
    scope: str,
) -> ChangedRegionFilterResult:
    """Filter findings to changed hunks or enclosing declarations.

    Args:
        findings: Findings produced by normal analysis.
        units: Analysis units used to recover enclosing declarations. A unit without a tree supplies no declaration ranges.
        changed: Scope used to retain findings; inactive data keeps every finding with zero suppressions.
        scope: symbol can widen scope to a changed declaration. hunk checks the finding's reported location only.
            Both modes include whole-file changes and check file membership for findings without a line.

    Returns:
        Retained findings and out-of-scope suppression count.
    """
    if not changed.active:
        return ChangedRegionFilterResult(findings=findings, suppressed_count=0)
    if scope == "hunk":
        return _filter_hunk_findings(findings, changed)

    declarations_by_file = {unit.file.display_path: _declaration_ranges(unit) for unit in units if unit.tree is not None}
    kept: list[Finding] = []
    suppressed = 0
    for finding in findings:
        if _is_finding_in_symbol_scope(
            finding,
            changed,
            declarations_by_file.get(finding.file_path, ()),
        ):
            kept.append(finding)
        else:
            suppressed += 1
    return ChangedRegionFilterResult(findings=kept, suppressed_count=suppressed)


def _filter_hunk_findings(
    findings: list[Finding],
    changed: ChangedRegionSet,
) -> ChangedRegionFilterResult:
    """Keep findings whose reported spans overlap changed hunks or whose files are marked wholly changed. Count findings outside the scope.

    A finding without a line is kept whenever its file is in the changed scope.

    Args:
        findings: Findings produced by normal analysis, in report order.
        changed: Resolved changed-region data; whole-file scopes keep every finding in those files.

    Returns:
        Retained findings in their original order and the number of findings dropped as out of scope.
    """
    kept: list[Finding] = []
    suppressed = 0
    for finding in findings:
        # A finding on a changed line is kept; every other one is counted as hidden by the changed-region filter.
        if is_finding_location_changed(finding, changed):
            kept.append(finding)
        else:
            suppressed += 1
    return ChangedRegionFilterResult(findings=kept, suppressed_count=suppressed)


def _is_finding_in_symbol_scope(
    finding: Finding,
    changed: ChangedRegionSet,
    declarations: tuple[_DeclarationRange, ...],
) -> bool:
    """Keep a finding in symbol scope when its own location changed or its enclosing declaration overlaps a changed hunk.

    Designated file-level, class-level and aggregate rules use only their anchor so body edits do not resurface inherited debt.
    Line-less findings use file membership. For other rules, a finding outside changed lines needs an overlapping declaration.

    Args:
        finding: Finding to test against the changed scope.
        changed: Changed hunks and whole-file scopes used to decide whether the finding remains in scope.
        declarations: Declaration ranges for the finding's file, smallest first; empty when the file was not parsed or has no declarations, so no
            enclosing or named declaration can widen the test beyond the finding's own lines.

    Returns:
        True when the finding should be reported under symbol scope, False when it should be counted as suppressed.
    """
    if finding.rule_id in _SYMBOL_SCOPE_ANCHOR_ONLY_RULE_IDS:
        return _is_finding_anchor_changed(finding, changed, declarations)
    # A finding on a changed line is in scope whatever declaration owns it.
    if is_finding_location_changed(finding, changed):
        return True
    if finding.line is None:
        return changed.is_file_changed(finding.file_path)
    declaration = _enclosing_declaration(finding, declarations)
    return declaration is not None and changed.has_changed_range(finding.file_path, declaration.start, declaration.end)


def _is_finding_anchor_changed(
    finding: Finding,
    changed: ChangedRegionSet,
    declarations: tuple[_DeclarationRange, ...],
) -> bool:
    """Test whether the anchor of a file-level or aggregate finding was changed, ignoring edits elsewhere in its reported span.

    The anchor ends at a matching declaration start inside the reported span; without a symbol, end line or match, it is the finding line alone.

    Args:
        finding: Finding from a rule whose span describes a whole file, class or aggregate.
        changed: Changed hunks and whole-file scopes to compare with the finding's anchor.
        declarations: Declaration ranges for the finding's file, smallest first, used to locate the named declaration's start line.

    Returns:
        True when a changed hunk overlaps the anchor lines or the file is whole-file changed; for a finding without a line, True when its file is
        changed at all.
    """
    if finding.line is None:
        return changed.is_file_changed(finding.file_path)
    anchor_end = _declaration_anchor_line(finding, declarations) or finding.line
    anchor_start = min(finding.line, anchor_end)
    anchor_end = max(finding.line, anchor_end)
    return changed.has_changed_range(finding.file_path, anchor_start, anchor_end)


def _declaration_anchor_line(
    finding: Finding,
    declarations: tuple[_DeclarationRange, ...],
) -> int | None:
    """Find the start line of the declaration a finding names, provided that declaration begins inside the finding's reported span.

    Args:
        finding: Finding whose symbol and line span select the declaration.
        declarations: Declaration ranges for the finding's file, smallest first, so the smallest matching declaration wins.

    Returns:
        The matching declaration's start line, or None when a symbol or span endpoint is missing or no named declaration starts inside the span.
        Without a declaration anchor, the caller tests the finding's own line if present, or checks whether its file is in the changed scope.
    """
    if finding.symbol is None or finding.end_line is None or finding.line is None:
        return None
    for declaration in declarations:
        if _symbol_matches(finding.symbol, declaration.symbol) and finding.line <= declaration.start <= finding.end_line:
            return declaration.start
    return None


def is_finding_location_changed(finding: Finding, changed: ChangedRegionSet) -> bool:
    """Test whether a changed hunk overlaps the lines a finding reports.

    A missing end line, or one before the start line, narrows the test to the finding's first line.

    Args:
        finding: Finding whose reported line span is compared with the changed hunks.
        changed: Changed hunks and whole-file scopes compared with the finding's reported location.

    Returns:
        True when the reported span overlaps a hunk or the file is whole-file changed; for a finding without a line, True when its file is changed at
        all.
    """
    if finding.line is None:
        return changed.is_file_changed(finding.file_path)
    end_line = finding.end_line if finding.end_line is not None and finding.end_line >= finding.line else finding.line
    return changed.has_changed_range(finding.file_path, finding.line, end_line)


def _declaration_ranges(unit: AnalysisUnit) -> tuple[_DeclarationRange, ...]:
    """Collect the line ranges and qualified names of every function, async function and class in a parsed unit for symbol-scope matching.

    The unit must have a parsed tree; the caller skips units that failed to parse.

    Args:
        unit: Parsed analysis unit whose syntax tree supplies the declarations.

    Returns:
        Declaration ranges ordered by span length, shortest first, then by start line, so the first range containing a line is the innermost
        declaration.
    """
    assert unit.tree is not None
    declarations: list[_DeclarationRange] = []
    for node in walk_nodes(unit.tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            end = getattr(node, "end_lineno", None) or node.lineno
            declarations.append(_DeclarationRange(node.lineno, end, _qualified_name(node)))
    return tuple(
        sorted(
            declarations,
            key=lambda declaration: (declaration.end - declaration.start, declaration.start),
        )
    )


def _qualified_name(node: ast.AST) -> str | None:
    """Build a declaration's dotted name from the enclosing class and function names reached through the parser's parent links.

    Args:
        node: Declaration node whose name and enclosing declarations form the result.

    Returns:
        The dotted name such as Outer.method, or None when the node has no string name.
    """
    name = getattr(node, "name", None)
    if not isinstance(name, str):
        return None
    parents = []
    current = getattr(node, "parent", None)
    while current is not None:
        parent_name = getattr(current, "name", None)
        if isinstance(parent_name, str) and isinstance(current, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            parents.append(parent_name)
        current = getattr(current, "parent", None)
    return ".".join([*reversed(parents), name])


def _enclosing_declaration(
    finding: Finding,
    declarations: tuple[_DeclarationRange, ...],
) -> _DeclarationRange | None:
    """Pick the innermost declaration containing a finding's line, preferring one whose name matches the finding's symbol.

    When no containing declaration matches the symbol, the innermost containing declaration of any name is used instead.

    Args:
        finding: Finding whose line and symbol select the declaration.
        declarations: Declaration ranges for the finding's file, smallest first, so the first hit is the innermost one.

    Returns:
        The selected declaration range, or None when the finding has no line or no declaration contains it.
    """
    if finding.line is None:
        return None
    for declaration in declarations:
        if declaration.start <= finding.line <= declaration.end and _symbol_matches(finding.symbol, declaration.symbol):
            return declaration
    for declaration in declarations:
        if declaration.start <= finding.line <= declaration.end:
            return declaration
    return None


def _symbol_matches(finding_symbol: str | None, declaration_symbol: str | None) -> bool:
    """Accept unqualified declaration names while allowing location-only matching.

    Args:
        finding_symbol: Reported symbol, which may include an enclosing class name.
        declaration_symbol: Parsed declaration name used to refine the location match.

    Returns:
        True for equal names, a dotted suffix match, or either missing name.
    """
    if finding_symbol is None or declaration_symbol is None:
        return True
    return finding_symbol == declaration_symbol or finding_symbol.endswith(f".{declaration_symbol}")


def _parse_range_list(raw_ranges: str) -> tuple[LineRange, ...]:
    """Parse the comma-separated --changed-ranges value into sorted, merged line ranges.

    Each entry is a single line or a start-end pair; blank entries are skipped, and overlapping or adjacent ranges are coalesced.

    Args:
        raw_ranges: User-supplied text such as 1-3,8 naming one-based lines.

    Returns:
        Sorted disjoint inclusive line ranges covering every entry.

    Raises:
        ValueError: An endpoint is not an integer of at least one, a range ends before it starts, or the text contains no range at all.
    """
    ranges: list[LineRange] = []
    for chunk in raw_ranges.split(","):
        value = chunk.strip()
        if not value:
            continue
        if "-" in value:
            start_raw, end_raw = value.split("-", 1)
        else:
            start_raw = end_raw = value
        start = _parse_positive_line(start_raw, value)
        end = _parse_positive_line(end_raw, value)
        if end < start:
            raise ValueError(f"invalid changed range {value!r}: end must be >= start")
        ranges.append(LineRange(start, end))
    if not ranges:
        raise ValueError("--changed-ranges must include at least one line or range")
    return tuple(_merge_ranges(ranges))


def _parse_positive_line(raw_line: str, original: str) -> int:
    """Validate a changed-range endpoint and preserve the entered range in error messages.

    Args:
        raw_line: Endpoint text to interpret as a one-based line number.
        original: Complete range token to name if its endpoint is invalid.

    Returns:
        Positive line number accepted for changed-region selection.

    Raises:
        ValueError: The endpoint is not an integer or is below one.
    """
    try:
        value = int(raw_line)
    except ValueError as exc:
        raise ValueError(f"invalid changed range {original!r}: line numbers must be integers") from exc
    if value < 1:
        raise ValueError(f"invalid changed range {original!r}: line numbers must be >= 1")
    return value


def _merge_ranges(ranges: list[LineRange] | tuple[LineRange, ...]) -> list[LineRange]:
    """Coalesce overlapping or adjacent changed ranges without altering the caller's list.

    Args:
        ranges: Inclusive line ranges that may be unsorted or overlap.

    Returns:
        Sorted disjoint ranges, or an empty list when no ranges were supplied.
    """
    merged: list[LineRange] = []
    for current in sorted(ranges, key=lambda item: (item.start, item.end)):
        if not merged or current.start > merged[-1].end + 1:
            merged.append(current)
            continue
        previous = merged[-1]
        merged[-1] = LineRange(previous.start, max(previous.end, current.end))
    return merged


def _with_whole_files(changed: ChangedRegionSet, whole_paths: list[str]) -> ChangedRegionSet:
    """Return a copy of a changed-region set with extra paths, such as untracked files, treated as entirely changed.

    Each added path is normalised and given an empty hunk entry when it has none; the input set is not modified.

    Args:
        changed: Changed-region set parsed from the diff.
        whole_paths: Paths to analyse in full; an empty list returns an equivalent copy.

    Returns:
        A new changed-region set with the same source label, the original hunks, and the added whole-file scopes.
    """
    whole = set(changed.whole_files)
    ranges_by_file = dict(changed.ranges_by_file)
    for path in whole_paths:
        normalised = _normalise_path(path)
        whole.add(normalised)
        ranges_by_file.setdefault(normalised, ())
    return ChangedRegionSet(
        source=changed.source,
        ranges_by_file=ranges_by_file,
        whole_files=frozenset(whole),
    )


def _git(project_root: Path, args: list[str]) -> str:
    """Run a Git command against the project repository and return its standard output.

    Args:
        project_root: Repository directory passed to git -C.
        args: Git subcommand, options and pathspecs to run.

    Returns:
        The command's standard output as text.

    Raises:
        ValueError: Git cannot be launched or exits with a non-zero status; the message carries the underlying error.
    """
    try:
        completed = subprocess.run(
            ["git", "-C", str(project_root), *args],
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ValueError(f"unable to resolve git diff: {exc}") from exc
    return completed.stdout


def _git_lines(project_root: Path, args: list[str]) -> list[str]:
    """Run a Git command and return its non-empty output lines, used to list untracked files.

    Args:
        project_root: Repository directory passed to git -C.
        args: Git subcommand, options and pathspecs to run.

    Returns:
        Nonempty output lines in Git's order, with spacing preserved. The list is empty when there are no nonempty lines.
    """
    output = _git(project_root, args)
    return [line for line in output.splitlines() if line]


def _diff_header_path(raw: str) -> str | None:
    """Extract the file path from a unified-diff old-side or new-side header, recognising the absent side of an added or deleted file.

    Args:
        raw: Header text after the leading marker, possibly followed by a tab and timestamp.

    Returns:
        Decoded display path with its prefix retained for pairing, or None for /dev/null.
    """
    value = raw.split("\t", 1)[0].strip()
    if value == "/dev/null":
        return None
    return _normalise_path(_unquote_diff_path(value))


def _strip_diff_prefix(path: str) -> str:
    """Turn a Git diff path token into the project-relative display path used to key changed regions.

    Args:
        path: Path token from a diff --git header or a ---/+++ header, possibly quoted and prefixed.

    Returns:
        The decoded path without its a/ or b/ prefix, normalised into the changed-region key form.
    """
    # Unquote tokens like "b/caf\303\251.py" first so the b/ prefix is stripped and diff filtering can match the decoded path.
    decoded = _unquote_diff_path(path)
    if decoded.startswith("a/") or decoded.startswith("b/"):
        decoded = decoded[2:]
    return _normalise_path(decoded)


def _unquote_diff_path(value: str) -> str:
    """Decode a Git C-quoted path token, leaving unquoted tokens unchanged.

    Args:
        value: Path token from a diff --git, +++ or --- header, decoded only when enclosed in double quotes.

    Returns:
        The decoded token with any a/ or b/ prefix preserved and invalid UTF-8 bytes replaced, or the original unquoted token.
    """
    if len(value) < 2 or value[0] != '"' or value[-1] != '"':
        return value
    inner = value[1:-1]
    escapes = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}
    decoded = bytearray()
    index = 0
    while index < len(inner):
        char = inner[index]
        if char != "\\" or index + 1 >= len(inner):
            decoded.extend(char.encode("utf-8"))
            index += 1
            continue
        nxt = inner[index + 1]
        octal = inner[index + 1 : index + 4]
        if nxt in "0123" and len(octal) == 3 and all(digit in "01234567" for digit in octal):
            decoded.append(int(octal, 8))
            index += 4
        elif nxt in escapes:
            decoded.append(escapes[nxt])
            index += 2
        else:
            decoded.extend(nxt.encode("utf-8"))
            index += 2
    return decoded.decode("utf-8", errors="replace")


def _normalise_path(path: str) -> str:
    """Normalise a path into the form used as a changed-region key so diff paths and discovered display paths compare equal.

    Args:
        path: Path from a diff, a Git listing, an explicit range target, a discovered file or a finding.

    Returns:
        The path with forward slashes, leading ./ segments removed, and leading and trailing slashes stripped.
    """
    normalised = path.replace("\\", "/")
    while normalised.startswith("./"):
        normalised = normalised[2:]
    return normalised.strip("/")
