"""Parse changed regions and keep only the findings that fall on changed code.

Reached when a run is scoped to changed code, such as with ``--diff working-tree``, ``--changed-ranges`` or a patch piped to ``--diff -``.
Git diff output, piped patch text or explicit ranges become per-file line ranges; a Git diff or patch also narrows discovery to changed files.
After rules run, findings outside those ranges are dropped, and symbol scope keeps findings for each edited declaration.
"""

from __future__ import annotations

import ast
import os
import re
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath

from gruffpy.analysis.patch_binary import (
    consume_binary_block,
    has_unconfirmed_prefixes,
    is_binary_marker,
    is_valid_git_mode,
    prefix_error,
    step_git_metadata_pair,
)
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
    """Map a changed-code scan to the files to parse and the lines to check.

    An empty diff selects no files. An inactive filter lets the scan use every discovered file.
    A file with no hunks can still count as changed, for example when only its permissions changed.

    Attributes:
        source: Human-readable source for the changed-region data.
        ranges_by_file: Changed hunks keyed by project-relative display path.
        whole_files: Paths treated as entirely changed, such as untracked files.
        introduced_files: New files and rename or copy destinations in a piped patch, the only files whose whole-file findings it can show.
    """

    source: str
    ranges_by_file: dict[str, tuple[LineRange, ...]] = field(default_factory=dict)
    whole_files: frozenset[str] = frozenset()
    introduced_files: frozenset[str] = frozenset()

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
    in_git_metadata: bool = False
    deleted: bool = False
    rename_target: str | None = None
    introduced_files: set[str] = field(default_factory=set)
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


_HUNK_RE = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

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
    _finish_pure_rename(state, whole_files)

    collapsed = {path: tuple(_merge_ranges(ranges)) for path, ranges in ranges_by_file.items()}
    for file_path in changed_files:
        collapsed.setdefault(file_path, ())
    return ChangedRegionSet(source, collapsed, frozenset(whole_files), frozenset(state.introduced_files))


# These headers can complete a permission change, rename or copy without a hunk.
# Additions and deletions need separate checks because a mode header alone can be the end of a truncated patch.
_GIT_METADATA_ONLY_PREFIXES = ("new mode ", "rename to ", "copy to ")
_GIT_MOVE_PREFIXES = ("rename from ", "rename to ", "copy from ", "copy to ")
# A Git header whose two sides name one file under different one-letter prefixes.
_ONE_FILE_GIT_HEADER = re.compile(r'diff --git ("?)(\w)/(.+)\1 \1(\w)/\3\1')


def changed_regions_from_stdin(project_root: Path, patch: str | bytes) -> ChangedRegionSet:
    """Validate a piped patch and keep only changes inside the selected project.

    For example, a Git diff relative to work/ can name pkg/app.py when the selected project is work/pkg/.
    The scan needs app.py so it can match the path that source discovery reports.

    Args:
        project_root: Package being scanned, which may be below the Git repository root.
        patch: Git diff (repository-relative or launch-directory-relative), or a plain unified patch. Empty selects no files.

    Returns:
        Changed lines and whole-file changes keyed by path relative to the project.

    Raises:
        ValueError: The patch is malformed, incomplete or uses unsupported path prefixes.
    """
    text = patch.decode("utf-8", errors="replace") if isinstance(patch, bytes) else patch
    validate_stdin_patch(text)
    changed = parse_unified_diff("stdin", text)
    # Plain unified patches already use project-relative paths. An empty change set needs no Git lookup.
    if not changed.changed_files or re.search(r"^diff --git ", text, re.MULTILINE) is None:
        return changed
    try:
        repo_prefix = _git(project_root, ["rev-parse", "--show-prefix"]).rstrip("\r\n")
        repo_root_text = _git(project_root, ["rev-parse", "--show-toplevel"]).rstrip("\r\n")
    except ValueError:
        # Without Git metadata, a saved patch must already use project-relative paths.
        return changed
    repo_root = Path(repo_root_text)
    launch_from_repo = _launch_directory_prefix(repo_root)
    # For a saved patch read from outside the checkout, keep the selected project as the alternative root.
    if launch_from_repo is None:
        launch_from_repo = repo_prefix
    if launch_from_repo and _stdin_patch_prefers_launch_root(repo_root / launch_from_repo, repo_root, launch_from_repo, text, changed):
        if launch_from_repo == repo_prefix:
            return changed
        # First map launch-relative paths into the repository, then select the requested project below.
        changed = replace(
            changed,
            ranges_by_file={launch_from_repo + path: ranges for path, ranges in changed.ranges_by_file.items()},
            whole_files=frozenset(launch_from_repo + path for path in changed.whole_files),
            introduced_files=frozenset(launch_from_repo + path for path in changed.introduced_files),
        )
    if not repo_prefix:
        return changed
    return replace(
        changed,
        ranges_by_file={path.removeprefix(repo_prefix): ranges for path, ranges in changed.ranges_by_file.items() if path.startswith(repo_prefix)},
        whole_files=frozenset(path.removeprefix(repo_prefix) for path in changed.whole_files if path.startswith(repo_prefix)),
        introduced_files=frozenset(path.removeprefix(repo_prefix) for path in changed.introduced_files if path.startswith(repo_prefix)),
    )


def _launch_directory_prefix(repo_root: Path) -> str | None:
    """Locate the launch directory so a relative Git patch can be compared with repository paths.

    Args:
        repo_root: Top-level directory reported by Git for the selected project.

    Returns:
        The directory prefix with a trailing slash, or an empty string at the repository root.
        None means the caller must use the selected project as the alternative to the repository root.
    """
    try:
        resolved_root = repo_root.resolve()
        resolved_launch = Path.cwd().resolve()
    except OSError:
        # A deleted working directory leaves no launch path to compare.
        return None
    if resolved_launch == resolved_root:
        return ""
    try:
        rel = resolved_launch.relative_to(resolved_root)
    except ValueError:
        # A scan launched outside the checkout can still read a saved patch.
        return None
    return f"{rel.as_posix()}/"


_INDEX_PAIR_RE = re.compile(r"^index ([0-9a-f]{4,})\.\.([0-9a-f]{4,})(?: [0-7]{6})?$")
_PARTIAL_INDEX_RE = re.compile(r"^index [0-9a-f]*\.{0,2}[0-9a-f]* ?$")
# Git can abbreviate the empty blob in both SHA-1 and SHA-256 repositories.
_EMPTY_BLOBS = ("e69de29bb2d1d6434b8b29ae775ad8c2e48c5391", "473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813")


def _index_needs_content(line: str, expected_patch_part: str) -> bool | None:
    """Check whether an index line requires content or completes an empty file change.

    Args:
        line: Non-hunk header line inside a Git file section.
        expected_patch_part: Outstanding header or change for the current file.

    Returns:
        True for changed content or a partial index, False for a proven empty file change, otherwise None.
    """
    if not line.startswith("index "):
        return None
    one_sided = expected_patch_part in ("new file", "deleted file")
    match = _INDEX_PAIR_RE.match(line)
    if match is None:
        return True if one_sided or _PARTIAL_INDEX_RE.match(line) else None
    old_blob, new_blob = match.group(1), match.group(2)
    if expected_patch_part == "new file" and not old_blob.strip("0"):
        present_blob_id = new_blob
    elif expected_patch_part == "deleted file" and not new_blob.strip("0"):
        present_blob_id = old_blob
    else:
        return True if one_sided or old_blob != new_blob else None
    return not any(blob.startswith(present_blob_id) for blob in _EMPTY_BLOBS)


_INDEX_NEW_BLOB_RE = re.compile(r"^index [0-9a-f]+\.\.([0-9a-f]{4,})(?: [0-7]+)?$")


def _stdin_patch_prefers_launch_root(
    launch_dir: Path,
    repo_root: Path,
    prefix: str,
    text: str,
    changed: ChangedRegionSet,
) -> bool:
    """Choose one base directory for every path in a Git patch.

    Matching file contents take precedence over matching names. Ties favor the repository root.

    Args:
        launch_dir: Directory to try for a relative diff, which can be above or below the selected project.
        repo_root: Enclosing Git repository root.
        prefix: Path from the repository root to the launch directory, including the trailing slash.
        text: Validated unified diff text from stdin.
        changed: Parsed paths to check when the patch headers supply no candidates.

    Returns:
        True to resolve paths from the launch directory, False to use the repository root.
    """
    all_paths, surviving_destinations, blob_by_dest = _extract_stdin_root_evidence(text)
    candidate_paths = {rel for rel in (all_paths or set(changed.changed_files)) if _is_safe_relative_patch_path(rel)}
    # Without a local file to support a launch-relative reading, default to the repository root.
    if not any(_is_regular_file(launch_dir / rel) for rel in candidate_paths):
        return False
    if blob_by_dest:
        launch_matches, repo_matches = _count_stdin_blob_matches(blob_by_dest, launch_dir, repo_root, prefix)
        if launch_matches > 0 or repo_matches > 0:
            return launch_matches > repo_matches
    # Without a content match, count only destinations. A deleted file can still exist under the wrong root.
    safe_destinations = {rel for rel in surviving_destinations if _is_safe_relative_patch_path(rel)}
    launch_destinations = sum(1 for rel in safe_destinations if _is_regular_file(launch_dir / rel))
    repo_destinations = sum(1 for rel in safe_destinations if _is_regular_file(repo_root / rel))
    return launch_destinations > repo_destinations


def _is_safe_relative_patch_path(rel: str) -> bool:
    """Report whether ``rel`` is a safe project-relative patch path without parent traversal or absolute prefixes.

    Args:
        rel: Normalised path string extracted from a diff header.

    Returns:
        True when ``rel`` contains at least one normal path segment and no ``..``, NUL, or root/drive prefix.
    """
    if (
        not rel
        or rel == "."
        or any(ch in rel for ch in ("\0", "\r", "\n"))
        or rel.startswith(("/", "\\"))
        or (len(rel) >= 2 and rel[0].isalpha() and rel[1] == ":")
    ):
        return False
    parts = PurePosixPath(rel.replace("\\", "/")).parts
    return bool(parts) and ".." not in parts


def _is_regular_file(path: Path) -> bool:
    """Check whether an absolute patch path identifies a regular file without any symlink components.

    Args:
        path: Absolute path under one of the two candidate directories.

    Returns:
        False for missing or inaccessible files, directories, and paths through links.
    """
    try:
        return path.resolve(strict=True) == path and path.is_file()
    except (OSError, RuntimeError):
        # A missing file or a symlink loop supplies no evidence for either patch root.
        return False


def _extract_stdin_root_evidence(text: str) -> tuple[set[str], set[str], dict[str, str]]:
    """Collect candidate paths, surviving destinations, and non-deleted new-side blob prefixes from validated stdin diff headers.

    Args:
        text: Validated unified diff text; hunk bodies are skipped by ``_stdin_patch_headers``.

    Returns:
        A triple ``(all_paths, surviving_destinations, blob_by_dest)`` of all named paths, surviving non-link destinations,
        and those destinations with an ``index`` line mapped to their lowercase new blob prefix.
    """
    all_paths: set[str] = set()
    surviving_destinations: set[str] = set()
    blob_by_dest: dict[str, str] = {}
    section_blob: str | None = None
    section_dest: str | None = None
    section_header_dest: str | None = None
    section_link = False
    section_deleted = False

    def _flush() -> None:
        """Record the active section's surviving destination and new-side blob prefix before resetting state.

        Returns:
            None. Updates ``surviving_destinations`` and ``blob_by_dest`` and resets per-section state variables in place.
        """
        nonlocal section_blob, section_dest, section_header_dest, section_deleted, section_link
        dest = None if section_deleted else (section_dest or section_header_dest)
        # A regular file at a symlink destination is not evidence for that root, even if it contains the target name.
        if dest and not section_link:
            surviving_destinations.add(dest)
            if section_blob:
                blob_by_dest[dest] = section_blob
        section_blob = section_dest = section_header_dest = None
        section_link = False
        section_deleted = False

    for line in _stdin_patch_headers(text):
        if line.startswith("diff --git "):
            _flush()
            old_path, new_path = _parse_git_header_paths(line)
            if old_path:
                all_paths.add(old_path)
            if new_path:
                all_paths.add(new_path)
                section_header_dest = new_path
            continue
        if line in {"new file mode 120000", "new mode 120000"} or (line.startswith("index ") and line.endswith(" 120000")):
            section_link = True
        section_blob, section_dest, section_deleted = _record_evidence_header(
            line,
            all_paths,
            section_blob=section_blob,
            section_dest=section_dest,
            section_deleted=section_deleted,
        )
    _flush()
    return all_paths, surviving_destinations, blob_by_dest


def _record_evidence_header(
    line: str,
    all_paths: set[str],
    *,
    section_blob: str | None,
    section_dest: str | None,
    section_deleted: bool,
) -> tuple[str | None, str | None, bool]:
    """Update per-section destination, deletion, and blob evidence for one non-``diff --git`` header line.

    Args:
        line: Non-hunk patch header line.
        all_paths: Set of named patch paths updated in place.
        section_blob: Recorded new-side blob prefix for the active section, or None.
        section_dest: Recorded surviving destination path for the active section, or None.
        section_deleted: Whether the active section deletes its file.

    Returns:
        Updated ``(section_blob, section_dest, section_deleted)`` tuple.
    """
    if line.startswith("--- "):
        old_path = _diff_header_path(line[4:])
        if old_path:
            all_paths.add(_strip_diff_prefix(old_path))
    elif line.startswith("+++ "):
        new_path = _diff_header_path(line[4:])
        if new_path is None:
            section_deleted = True
        else:
            cleaned = _strip_diff_prefix(new_path)
            all_paths.add(cleaned)
            section_dest = cleaned
    elif line.startswith("deleted file mode "):
        section_deleted = True
    elif line.startswith(("rename from ", "copy from ")):
        from_path = _normalise_path(_unquote_diff_path(line.split(" from ", 1)[1]))
        if from_path:
            all_paths.add(from_path)
    elif line.startswith(("rename to ", "copy to ")):
        to_path = _normalise_path(_unquote_diff_path(line.split(" to ", 1)[1]))
        if to_path:
            all_paths.add(to_path)
            section_dest = to_path
    else:
        blob_match = _INDEX_NEW_BLOB_RE.match(line)
        if blob_match and any(ch != "0" for ch in blob_match.group(1)):
            section_blob = blob_match.group(1).lower()
    return section_blob, section_dest, section_deleted


def _parse_git_header_paths(line: str) -> tuple[str | None, str | None]:
    """Extract normalised old and new paths from a ``diff --git`` header line.

    Args:
        line: Full ``diff --git ...`` header line.

    Returns:
        Tuple ``(old_path, new_path)`` with ``a/`` and ``b/`` stripped, or ``(None, None)`` when unparseable.
    """
    same_path = re.fullmatch(r'diff --git ("?)a/(.+)\1 (\1b/\2\1)', line)
    if same_path:
        cleaned = _strip_diff_prefix(same_path.group(3))
        return cleaned, cleaned
    rest = line[len("diff --git ") :].strip()
    first, cursor = _read_git_header_token(rest, 0)
    second, _ = _read_git_header_token(rest, cursor) if first is not None else (None, cursor)
    old_path = _strip_diff_prefix(first) if first and first != "/dev/null" else None
    new_path = _strip_diff_prefix(second) if second and second != "/dev/null" else None
    return old_path, new_path


def _read_git_header_token(text: str, start: int) -> tuple[str | None, int]:
    """Read one C-quoted or space-delimited path token from a ``diff --git`` header tail.

    Args:
        text: Tail of the ``diff --git`` line after the prefix.
        start: Character index where scanning begins.

    Returns:
        Pair ``(token, next_index)``, or ``(None, len(text))`` when no token remains.
    """
    cursor = start
    while cursor < len(text) and text[cursor] == " ":
        cursor += 1
    if cursor >= len(text):
        return None, cursor
    if text[cursor] != '"':
        space = text.find(" ", cursor)
        end = len(text) if space == -1 else space
        return text[cursor:end], end
    token_start = cursor
    cursor += 1
    while cursor < len(text):
        if text[cursor] == "\\":
            cursor += 2
            continue
        if text[cursor] == '"':
            return text[token_start : cursor + 1], cursor + 1
        cursor += 1
    return text[token_start:], len(text)


def _count_stdin_blob_matches(
    blob_by_dest: dict[str, str],
    launch_dir: Path,
    repo_root: Path,
    prefix: str,
) -> tuple[int, int]:
    """Count how many destinations match the patch under each candidate directory.
    A staged file can match the patch in the index even after another edit on disk.

    Args:
        blob_by_dest: Map of destination paths to expected lowercase new-side blob prefixes.
        launch_dir: Directory used to resolve paths in a relative Git diff.
        repo_root: Git repository root directory.
        prefix: Repository-relative prefix for looking up launch directory files in the index.

    Returns:
        Launch and repository match counts, in that order. Each destination counts at most once per directory.
    """
    entries = [(rel, expected) for rel, expected in blob_by_dest.items() if _is_safe_relative_patch_path(rel)]
    if not entries:
        return 0, 0
    abs_launch = Path(os.path.abspath(launch_dir))
    abs_repo = Path(os.path.abspath(repo_root))
    expected_by_path: dict[Path, set[str]] = {}
    for directory in (abs_launch, abs_repo):
        for rel, expected in entries:
            expected_by_path.setdefault(directory / rel, set()).add(expected)
    disk_blobs = _git_hash_existing_files(abs_repo, expected_by_path)
    index_blobs = _git_lookup_index_blobs(abs_repo, [f":{base}{rel}" for base in (prefix, "") for rel, _ in entries])

    counts = []
    for directory, index_prefix in ((abs_launch, prefix), (abs_repo, "")):
        counts.append(
            sum(
                expected in disk_blobs.get(directory / rel, ()) or index_blobs.get(f":{index_prefix}{rel}", "").startswith(expected)
                for rel, expected in entries
            )
        )
    return counts[0], counts[1]


def _git_hash_existing_files(repo_root: Path, paths: dict[Path, set[str]]) -> dict[Path, set[str]]:
    """Match patch hashes against Git's normalized bytes and the bytes on disk.

    Args:
        repo_root: Repository directory passed to ``git -C``.
        paths: Expected lowercase blob prefixes by absolute candidate path. Missing files, links and directories are skipped.

    Returns:
        Matching prefixes by path for files Git could hash without invoking external clean filters.
    """
    existing = [path for path in paths if _is_regular_file(path)]
    if not existing:
        return {}
    git = ["git", "-C", str(repo_root)]
    try:
        attributes = subprocess.run(
            [*git, "check-attr", "-z", "--stdin", "filter"],
            input="".join(f"{path}\0" for path in existing),
            check=True,
            capture_output=True,
            text=True,
        ).stdout.split("\0")
    except (OSError, subprocess.CalledProcessError):
        # If Git cannot report attributes, hash all files as raw bytes to avoid running an unknown filter.
        attributes = []
    # Each check-attr record contains the path, attribute and value. A driver can share the name of an attribute state.
    safe_filter_states = _unambiguous_filter_states(git) if attributes else set()
    convertible = {Path(path) for path, value in zip(attributes[::3], attributes[2::3], strict=False) if value in safe_filter_states}
    matches: dict[Path, set[str]] = {}
    for options in ([], ["--no-filters"]):
        # Git may retain committed CRLF even when hash-object applies the current line-ending conversion.
        # Try original bytes only for unresolved prefixes, always with external clean filters disabled.
        batch = [path for path in existing if paths[path] != matches.get(path)] if options else [path for path in existing if path in convertible]
        if not batch:
            continue
        try:
            result = subprocess.run(
                [*git, "hash-object", *options, "--stdin-paths"],
                input="".join(f"{path}\n" for path in batch),
                check=True,
                capture_output=True,
                text=True,
            )
        except (OSError, subprocess.CalledProcessError):
            # One file disappearing during hashing can invalidate the batch. The other batch and the index can still supply matches.
            continue
        lines = result.stdout.splitlines()
        if len(lines) == len(batch):
            for path, blob in zip(batch, lines, strict=True):
                matches.setdefault(path, set()).update(prefix for prefix in paths[path] if blob.startswith(prefix))
    return matches


def _unambiguous_filter_states(git: list[str]) -> set[str]:
    """Identify when Git can apply line-ending conversions without running a clean filter.

    Git prints unset and unspecified for attribute states and for drivers with those literal names.
    If a driver shares a name with a state, the caller hashes the original bytes for that value.

    Args:
        git: Git command prefix for the candidate repository.

    Returns:
        States safe for text conversion, or an empty set if configuration cannot be checked.
    """
    try:
        result = subprocess.run(
            [*git, "config", "--name-only", "--get-regexp", r"^filter\.(unset|unspecified)\."],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return set()
    # Git exits 1 when no key matches.
    if result.returncode not in (0, 1):
        return set()
    return {"unset", "unspecified"} - {key.split(".")[1] for key in result.stdout.splitlines()}


def _git_lookup_index_blobs(repo_root: Path, specs: list[str]) -> dict[str, str]:
    """Resolve Git index blob object IDs for ``:path`` specs in one ``git cat-file --batch-check`` call.

    Args:
        repo_root: Repository directory passed to ``git -C``.
        specs: Index specs such as ``:pkg/app.py``.

    Returns:
        Mapping from spec to a SHA-1 or SHA-256 blob ID for entries present in Git's index.
    """
    unique = list(dict.fromkeys(specs))
    if not unique:
        return {}
    try:
        completed = subprocess.run(
            ["git", "-C", str(repo_root), "cat-file", "--batch-check=%(objectname)"],
            input="\n".join(unique) + "\n",
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        # If Git cannot read the index, matches from the working tree still count.
        return {}
    lines = completed.stdout.splitlines()
    # Missing rows would pair blob IDs with the wrong paths.
    if len(lines) != len(unique):
        return {}
    return {spec: line for spec, line in zip(unique, lines, strict=True) if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", line)}


def validate_stdin_patch(patch: str | bytes) -> None:
    """Refuse non-empty stdin text that records no change, so a piped error message cannot pass as a clean patch.

    A hunk under a ``---``/``+++`` pair naming both paths is a change, and so is Git metadata such as ``rename to`` after ``diff --git``.
    An empty patch is valid too, because a clean ``git diff`` prints nothing.

    Args:
        patch: Patch text read from stdin.

    Returns:
        None for blank input or a patch with at least one change and no unfinished sections.

    Raises:
        ValueError: The input has no recognizable change, a disallowed path or prefix, or an incomplete file section.
            This includes mismatched hunk counts and missing binary data.
    """
    text = patch.decode("utf-8", errors="replace") if isinstance(patch, bytes) else patch
    # Piping a clean git diff to the hook selects no changes.
    if not text.strip():
        return
    has_git_header = False
    has_file_pair = False
    needs_content_diff = False
    # A section needs either a metadata change or a complete file-header pair followed by a hunk.
    expected_patch_part = ""
    has_change = False
    # Check each file section after the reader accounts for its hunk body.
    for line in _checked_patch_headers(text):
        # The old path must be followed immediately by its new path before the hook can locate a finding.
        if expected_patch_part == "new header" and not line.startswith("+++ "):
            raise ValueError("incomplete unified diff file headers on stdin")
        # A hunk supplies line ranges only after the patch has identified its file.
        if line.startswith("@@"):
            # A hunk without a file pair has no path to report.
            if not has_file_pair:
                raise ValueError("stdin did not contain a unified diff with a valid hunk header")
            has_change = True
            needs_content_diff = False
            expected_patch_part = ""
        elif line.startswith("diff --git "):
            # Starting the next file cannot complete the previous file's unfinished header.
            if expected_patch_part:
                raise ValueError("incomplete unified diff file section on stdin")
            has_git_header, has_file_pair, needs_content_diff = True, False, False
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
        elif has_git_header and not has_file_pair:
            changed, expected_patch_part, needs_content_diff = _validate_stdin_git_metadata_line(
                line,
                expected_patch_part,
                needs_content_diff,
            )
            has_change = has_change or changed
        # Text before the first file is prose, so a commit message may say "rename from the old layout".
        elif line == "GIT binary patch" or ((has_git_header or has_file_pair) and line.startswith(_GIT_MOVE_PREFIXES)):
            raise ValueError("incomplete unified diff file metadata on stdin")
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
    _assert_stdin_header_path_safe(line[4:].split("\t", 1)[0].strip(), strip_prefix="a/" if line.startswith("--- ") else "b/")


def _assert_stdin_header_path_safe(raw_token: str, *, strip_prefix: str = "") -> None:
    """Reject a stdin diff header path that escapes the project root or uses an absolute path.

    Args:
        raw_token: Raw path token from a diff header, possibly C-quoted.
        strip_prefix: Optional leading Git prefix such as ``a/`` or ``b/`` to remove before safety checks.

    Returns:
        None when the path is ``/dev/null`` or stays safely inside the project root.

    Raises:
        ValueError: When the decoded path traverses above root or is absolute.
    """
    decoded = _unquote_diff_path(raw_token)
    if decoded == "/dev/null":
        return
    if strip_prefix and decoded.startswith(strip_prefix):
        decoded = decoded[len(strip_prefix) :]
    if not _is_safe_relative_patch_path(decoded):
        raise ValueError(f"stdin patch contains a path outside the project: {decoded}")


def _checked_patch_headers(text: str) -> Iterator[str]:
    """Use rename or copy metadata to distinguish literal directories from mnemonic or reversed Git prefixes.

    For example, a move from i/old.py to w/new file.py names both directories in its metadata.
    Without that evidence, treating i/ and w/ as directories could silently select no files.

    Args:
        text: Unified patch from stdin.

    Yields:
        Header lines in their original order, excluding hunk bodies.

    Raises:
        ValueError: A metadata pair is incomplete or a possible prefix pair lacks matching metadata in its own section.
    """
    unconfirmed_paths = None
    expected = source = ""
    in_git_meta = False
    for line in _stdin_patch_headers(text):
        # Only metadata from this section can confirm the paths before the first text hunk.
        if unconfirmed_paths and line.startswith(("diff --git ", "--- ")):
            raise prefix_error(unconfirmed_paths)
        if line.startswith(("diff --git ", "--- ", "+++ ", "@@")):
            if expected:
                raise ValueError("incomplete unified diff file metadata on stdin")
            in_git_meta = line.startswith("diff --git ")
            if in_git_meta:
                unconfirmed_paths = _check_stdin_git_header(line)
        elif in_git_meta:
            expected, source, unconfirmed_paths = step_git_metadata_pair(line, expected, source, unconfirmed_paths)
        yield line
    if expected:
        raise ValueError("incomplete unified diff file metadata on stdin")
    if unconfirmed_paths:
        raise prefix_error(unconfirmed_paths)


def _check_stdin_git_header(line: str) -> str | None:
    """Check paths and flag possible mnemonic or reversed prefixes for comparison with rename or copy metadata.

    Args:
        line: Full ``diff --git ...`` header line read from stdin.

    Returns:
        The unsplit paths for a possible prefix pair that needs matching move metadata, otherwise None.

    Raises:
        ValueError: When either path escapes root.
    """
    same_path = _ONE_FILE_GIT_HEADER.fullmatch(line)
    # Keep equal suffixes intact even when a filename contains spaces.
    if same_path is not None and (same_path.group(2), same_path.group(4)) == ("a", "b"):
        _assert_stdin_header_path_safe(f"{same_path.group(1)}{same_path.group(3)}{same_path.group(1)}")
        return None
    rest = line[len("diff --git ") :]
    # Defer the split until the move metadata gives us both filenames, including any spaces.
    if has_unconfirmed_prefixes(rest):
        return rest
    first, cursor = _read_git_header_token(rest, 0)
    second, tail_cursor = _read_git_header_token(rest, cursor) if first is not None else (None, cursor)
    if rest[tail_cursor:].strip():
        # Unquoted space-bearing rename/copy headers split cleanly on the last " b/" separator so both paths are validated.
        dest_split = rest.rfind(" b/")
        if dest_split != -1:
            _assert_stdin_header_path_safe(rest[:dest_split], strip_prefix="a/")
            _assert_stdin_header_path_safe(rest[dest_split + 1 :], strip_prefix="b/")
            return None
    if first is not None:
        _assert_stdin_header_path_safe(first, strip_prefix="a/")
    if second is not None:
        _assert_stdin_header_path_safe(second, strip_prefix="b/")
    return None


def _similarity_needs_content_diff(line: str) -> bool:
    """Report whether a Git similarity (<100%) or dissimilarity header implies a following content diff.

    Args:
        line: Non-hunk Git metadata line.

    Returns:
        True when ``line`` is a dissimilarity header or a similarity header below 100%.
    """
    if line.startswith("dissimilarity index "):
        return True
    if not line.startswith("similarity index "):
        return False
    pct_text = line[len("similarity index ") :].strip().removesuffix("%")
    return not pct_text.isdigit() or int(pct_text) < 100


def _validate_stdin_git_metadata_line(
    line: str,
    expected_patch_part: str,
    needs_content_diff: bool,
) -> tuple[bool, str, bool]:
    """Validate one Git metadata line between ``diff --git`` and text headers on stdin.

    Args:
        line: Non-hunk Git metadata line.
        expected_patch_part: Current unfinished section marker before reading ``line``.
        needs_content_diff: Whether earlier metadata still requires content or proof of an empty file.

    Returns:
        Triple ``(records_change, updated_expected_part, updated_needs_content_diff)``.

    Raises:
        ValueError: When a mode or binary marker is malformed or a rename or copy path escapes the project root.
    """
    index_needs_content = _index_needs_content(line, expected_patch_part)
    # Only False proves an empty file. None leaves any unfinished header or content requirement in place.
    if index_needs_content is False:
        return True, "", False
    if index_needs_content or _similarity_needs_content_diff(line):
        return False, "text diff", True
    if line.startswith(("new file mode ", "deleted file mode ")):
        change, mode = line.split(" mode ", 1)
        if not is_valid_git_mode(mode):
            raise ValueError("invalid Git mode value in stdin patch")
        # A second file mode cannot undo the first header's requirement for content.
        return True, "text diff" if needs_content_diff else change, True
    is_binary = is_binary_marker(line)
    if line.startswith("Binary files ") and not is_binary:
        raise ValueError("incomplete binary marker in stdin patch")
    if line.startswith(_GIT_METADATA_ONLY_PREFIXES) or is_binary:
        _assert_stdin_metadata_path_safe(line)
        if is_binary:
            needs_content_diff = False
        return True, "text diff" if needs_content_diff else "", needs_content_diff
    if line.startswith(("rename from ", "copy from ")):
        _assert_stdin_metadata_path_safe(line)
    return False, expected_patch_part, needs_content_diff


def _assert_stdin_metadata_path_safe(line: str) -> None:
    """Reject escaping or absolute paths in ``rename``/``copy`` metadata headers.

    Args:
        line: Git metadata header line from stdin.

    Returns:
        None when the line is not a rename/copy path header or its decoded path stays inside the project root.

    Raises:
        ValueError: When a rename/copy header names an outside or absolute path.
    """
    for prefix in _GIT_MOVE_PREFIXES:
        if line.startswith(prefix):
            _assert_stdin_header_path_safe(line[len(prefix) :].strip())
            return


def _stdin_patch_headers(text: str) -> Iterator[str]:
    """Yield patch headers while checking text hunk lengths and the structure of Git binary blocks.

    Args:
        text: Decoded patch from stdin. Empty input yields no records.

    Yields:
        Lines the file-section validator checks for paired paths, hunk headers and Git metadata.

    Raises:
        ValueError: A hunk header is malformed, the body disagrees with its line counts, or a binary block is incomplete.
    """
    old_lines_remaining = new_lines_remaining = 0
    lines = iter(_patch_lines(text))
    binary_blocks = 0
    for line in lines:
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
        if binary_blocks and line.startswith(("literal ", "delta ")):
            # A valid GIT binary patch has at most one forward block and one optional reverse block.
            if binary_blocks >= 2:
                raise ValueError("incomplete unified diff file section on stdin (extra binary block)")
            consume_binary_block(lines, line)
            binary_blocks += 1
            continue
        binary_blocks = 1 if line == "GIT binary patch" else 0
        if binary_blocks:
            consume_binary_block(lines, next(lines, ""))
        # Let the file-section validator check the path before reading the hunk that belongs to it.
        yield line
        if line.startswith("@@"):
            old_lines_remaining, new_lines_remaining = _checked_hunk_counts(line)
    # A truncated final hunk could hide lines the caller expected to check.
    if old_lines_remaining or new_lines_remaining:
        raise ValueError("incomplete unified diff hunk on stdin")


def _checked_hunk_counts(line: str) -> tuple[int, int]:
    """Check both sides of a unified diff hunk before reading its body.

    Args:
        line: The hunk header supplied on stdin.

    Returns:
        Old and new line counts. An omitted count means one, so only an explicit empty range can start at zero.

    Raises:
        ValueError: The header is malformed or a nonempty range starts at zero.
    """
    header = _HUNK_RE.match(line)
    if header:
        old_count = int(header.group(2) or 1)
        new_count = int(header.group(4) or 1)
        if (old_count == 0 or int(header.group(1)) > 0) and (new_count == 0 or int(header.group(3)) > 0):
            return old_count, new_count
    raise ValueError("stdin did not contain a unified diff with a valid hunk header")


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
        _finish_pure_rename(state, whole_files)
        _consume_diff_git_header(line, state)
        return True
    # A deleted file carries no surviving destination on disk, including deleted binary files.
    if line.startswith("deleted file mode "):
        state.deleted = True
        state.current_path = None
        return True
    # A mode-only change or an empty added file has no text hunk. Discovery still needs to visit the selected path.
    if line.startswith(("new file mode ", "new mode ")):
        state.new_file = line.startswith("new file mode ")
        if state.current_path is not None:
            changed_files.add(state.current_path)
            # An empty new file has no hunk to mark it as wholly new.
            if state.new_file:
                whole_files.add(state.current_path)
                state.introduced_files.add(state.current_path)
        return True
    # Git prints no hunks for a file it treats as binary, such as source holding a NUL byte or a path marked -diff.
    # Surviving binary files count as wholly changed; deleted binary files leave no destination to scan.
    if line.startswith("Binary files ") or line == "GIT binary patch":
        if state.current_path is not None and not state.deleted:
            changed_files.add(state.current_path)
            whole_files.add(state.current_path)
        return True
    # A pure rename or copy can bring a file into Python analysis without changing any lines, for example notes.txt to app.py.
    if state.in_git_metadata and line.startswith(("rename to ", "copy to ")):
        state.current_path = _normalise_path(_unquote_diff_path(line.split(" to ", 1)[1]))
        state.rename_target = state.current_path
        state.introduced_files.add(state.current_path)
        changed_files.add(state.current_path)
        return True
    if line.startswith("--- "):
        _consume_old_file_header(line, state)
        return True
    if line.startswith("+++ "):
        _consume_new_file_header(line, state, changed_files, whole_files)
        return True
    return False


def _finish_pure_rename(state: _PatchState, whole_files: set[str]) -> None:
    """Promote a pure rename or copy section (with no text hunks) to whole-file coverage per FAMILY-CONTRACT.md section 7.

    Args:
        state: Active patch parse state whose ``rename_target`` is checked and cleared.
        whole_files: Set of whole-file changed paths updated in place.

    Returns:
        None. Adds ``state.rename_target`` to ``whole_files`` when set, then clears it.
    """
    if state.rename_target is not None:
        whole_files.add(state.rename_target)
        state.rename_target = None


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
    state.deleted = False
    state.git_header = True
    state.in_git_metadata = True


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
    state.rename_target = None
    state.in_git_metadata = False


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
    # A /dev/null destination is a deleted file with no surviving path on disk to analyse.
    if parsed is None:
        state.current_path = None
        state.old_path = None
        return
    state.current_path = parsed
    changed_files.add(state.current_path)
    if state.new_file:
        whole_files.add(state.current_path)
        state.introduced_files.add(state.current_path)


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
    start = int(match.group(3))
    count = int(match.group(4) or "1")
    state.new_line = start
    state.old_remaining = int(match.group(2) or "1")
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


# Line numbers must refer to the source even when Git uses a text converter.
# Keep hunk headers plain and the a/ and b/ prefixes stable across user configurations.
GIT_PATCH_OPTIONS = ("--no-color", "--relative", "-U0", "--no-ext-diff", "--no-textconv", "--find-renames", "--src-prefix=a/", "--dst-prefix=b/")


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
        In unstaged mode, files with an unresolved merge conflict get it too.

    Raises:
        ValueError: Git could not produce the diff or, in working-tree mode, list untracked files.
            Also raised in staged mode when a staged file has unstaged edits or a merge conflict remains.
    """
    paths = _with_link_targets(project_root, paths)
    if mode == "working-tree":
        return working_tree_changes(project_root, "HEAD", mode, paths)
    if mode == "staged":
        # Naming the folder stops Git 2.43 from crashing on `--cached --relative` while a file outside it has a merge conflict.
        paths = paths or (".",)
        # The index holds two or three versions of a conflicted file, so there is no staged version to check.
        if conflicted := conflicted_files(project_root, paths):
            names = ", ".join(conflicted)
            raise ValueError(
                f"staged changes cannot be checked while merge conflicts remain in {names}; resolve and stage them, or use --diff unstaged"
            )
        staged = parse_unified_diff("staged", _git(project_root, ["diff", "--cached", *GIT_PATCH_OPTIONS, "--", *paths]))
        _refuse_unstaged_edits(project_root, paths)
        return staged
    if mode == "unstaged":
        conflicted = conflicted_files(project_root, paths)
        # Git describes a conflicted file against both sides at once, which is not a line patch, so check that file whole.
        selection = [*(paths or (".",)), *(f":(exclude,literal){path}" for path in conflicted)] if conflicted else paths
        patch = _git(project_root, ["diff", *GIT_PATCH_OPTIONS, "--", *selection])
        return _with_whole_files(parse_unified_diff("unstaged", patch), conflicted)
    if mode.startswith("-"):
        raise ValueError(f"Invalid Git diff ref '{mode}': refs cannot start with '-'.")
    return parse_unified_diff(
        mode,
        _git(
            project_root,
            ["diff", "--merge-base", *GIT_PATCH_OPTIONS, "--end-of-options", mode, "--", *paths],
        ),
    )


def conflicted_files(project_root: Path, paths: tuple[str, ...] = ()) -> list[str]:
    """List files with an unresolved merge conflict. Editing a file does not resolve it; only ``git add`` or ``git rm`` does.

    Args:
        project_root: Repository directory passed to git -C, which the listed paths are relative to.
        paths: Pathspecs limiting the list. An empty tuple covers the whole project.

    Returns:
        Conflicted paths in name order, or an empty list when no merge is unfinished.
    """
    listing = _git(project_root, ["diff", "--name-only", "--diff-filter=U", "--relative", "-z", "--", *paths])
    return sorted(set(listing.split("\0")) - {""})


def _with_link_targets(project_root: Path, paths: tuple[str, ...]) -> tuple[str, ...]:
    """Add the real path of each requested path, because Git matches names and never follows links.

    Args:
        project_root: Root that relative paths start from.
        paths: Requested paths, which may name a link or go through one.

    Returns:
        The requested paths followed by their targets inside the project, without repeats.
    """
    root = Path(os.path.realpath(project_root))
    # realpath also accepts a link that points to itself; discovery reports that one.
    resolved = [Path(os.path.realpath(root / path)) for path in paths]
    targets = [path.relative_to(root).as_posix() for path in resolved if path.is_relative_to(root)]
    return tuple(dict.fromkeys((*paths, *targets)))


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
    return replace(changed, ranges_by_file=ranges_by_file, whole_files=frozenset(whole))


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
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ValueError(f"unable to resolve git diff: {exc}") from exc
    return completed.stdout.decode("utf-8", errors="replace")


def working_tree_changes(project_root: Path, commit: str, source: str, paths: tuple[str, ...]) -> ChangedRegionSet:
    """Compare the working tree with a specific commit, including untracked files.
    ``git diff`` omits untracked files, so a separate listing keeps their first violations visible to the hook.

    Args:
        project_root: Directory used for both Git commands.
        commit: HEAD or the verified commit used for prior measurements.
        source: User-facing diff selector.
        paths: Pathspecs limiting both tracked and untracked changes.

    Returns:
        Changed hunks and whole-file coverage for non-ignored untracked paths.
    """
    patch = _git(project_root, ["diff", *GIT_PATCH_OPTIONS, "--end-of-options", commit, "--", *paths])
    untracked = _git(project_root, ["ls-files", "-z", "--others", "--exclude-standard", "--", *paths])
    return _with_whole_files(parse_unified_diff(source, patch), [path for path in untracked.split("\0") if path])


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
