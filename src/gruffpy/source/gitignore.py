"""Reads and applies project ``.gitignore`` files for source discovery."""

import re
from dataclasses import dataclass, field
from pathlib import Path

from pathspec import GitIgnoreSpec


def _load_spec(directory: Path) -> GitIgnoreSpec | None:
    """Parse the .gitignore file that sits directly in a directory into a spec the matcher can apply.

    Undecodable bytes are replaced rather than rejected, so a file with a bad encoding still loads.

    Args:
        directory: Directory whose own .gitignore file is read; parent and child directories are not consulted.

    Returns:
        Spec built from the file's lines, or None when the directory has no .gitignore file or reading it fails with an OSError.
    """
    gitignore = directory / ".gitignore"
    if not gitignore.is_file():
        return None
    try:
        content = gitignore.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return GitIgnoreSpec.from_lines(_usable_lines(content.splitlines()))


def _usable_lines(lines: list[str]) -> list[str]:
    """Drop each .gitignore line pathspec cannot compile, so one bad line costs only itself instead of ending the scan with a traceback.

    Git treats a lone ``!`` or a pattern ending in an unescaped backslash as matching nothing; pathspec raises a
    ValueError for both. A reversed range such as ``[z-a]`` gets past pathspec, but ``re`` refuses to compile it.
    Git still matches that range's first character; here the line is dropped like the others.

    Args:
        lines: The file's lines, comments and blank lines included.

    Returns:
        The lines in their original order, without those pathspec rejects; comments and blank lines are kept.
    """
    usable = []
    for line in lines:
        try:
            GitIgnoreSpec.from_lines([line])
        except (ValueError, re.error):
            continue
        usable.append(line)
    return usable


@dataclass(frozen=True, slots=True)
class GitignoreMatcher:
    """Resolves whether a path is gitignored under a given project root.

    Loads ``.gitignore`` files on demand as paths are checked and applies them
    with git's nested-gitignore precedence: deeper files override shallower
    ones, and the deepest matching pattern decides.
    """

    root: Path
    _specs_by_dir: dict[Path, GitIgnoreSpec] = field(default_factory=dict)
    _loaded_dirs: set[Path] = field(default_factory=set)
    _specs_inside: dict[str, tuple[tuple[int, GitIgnoreSpec], ...] | None] = field(default_factory=dict)

    @classmethod
    def from_root(cls, root: Path) -> "GitignoreMatcher":
        """Create a matcher rooted at a project directory.

        Args:
            root: Project root whose nested .gitignore files should apply.

        Returns:
            Matcher with a cached root spec when its .gitignore is readable; otherwise the root check is cached without a spec.
        """
        resolved = root.resolve() if root.exists() else root
        matcher = cls(root=resolved)
        matcher._ensure_loaded(resolved)
        return matcher

    def has_rules(self) -> bool:
        """Return whether any readable .gitignore file has been cached, even if it contains no patterns.

        Returns:
            True when at least one parsed spec is cached, including an empty spec; False otherwise.
        """
        return bool(self._specs_by_dir)

    def is_ignored(self, path: Path, *, is_dir: bool = False) -> bool:
        """Report whether the .gitignore files between the root and ``path`` exclude it.

        Args:
            path: Path to check; a relative path is read from the root.
            is_dir: Whether the path is a directory.

        Returns:
            True when a rule excludes the path or one of its parent directories below the root.
        """
        abs_path = path if path.is_absolute() else self.root / path
        try:
            rel = abs_path.relative_to(self.root)
        except ValueError:
            return False
        if ".." in rel.parts:
            return False
        return self.is_relative_path_ignored("/".join(rel.parts), is_dir=is_dir)

    def is_relative_path_ignored(self, rel: str, *, is_dir: bool) -> bool:
        """Report whether a path written relative to the root with forward slashes is excluded.

        Args:
            rel: Path below the root, without ``..`` segments; empty means the root.
            is_dir: Whether the path is a directory.

        Returns:
            True when a rule excludes the path or one of its parent directories below the root.
        """
        if not rel:
            return False
        parent, _, _ = rel.rpartition("/")
        specs = self._directory_specs(parent)
        return specs is None or self._matches(specs, rel, is_dir=is_dir)

    def _directory_specs(self, rel: str) -> tuple[tuple[int, GitIgnoreSpec], ...] | None:
        """Return the rules that apply inside one directory, working each directory out once.

        Args:
            rel: Directory relative to the root; empty means the root.

        Returns:
            Each applicable spec, outermost first, with the length of the path prefix it is relative to; None when the directory is excluded.
        """
        if rel in self._specs_inside:
            return self._specs_inside[rel]

        # An explicit path can be deeper than the recursion limit on its first lookup.
        pending: list[str] = []
        ancestor = rel
        while ancestor and ancestor not in self._specs_inside:
            pending.append(ancestor)
            ancestor = ancestor.rpartition("/")[0]
        if ancestor not in self._specs_inside:
            pending.append(ancestor)

        specs: tuple[tuple[int, GitIgnoreSpec], ...] | None = self._specs_inside.get(ancestor, ())
        for current in reversed(pending):
            if specs is None or (current and self._matches(specs, current, is_dir=True)):
                self._specs_inside[current] = None
                return None
            directory = self.root / current if current else self.root
            self._ensure_loaded(directory)
            own = self._specs_by_dir.get(directory)
            if own is not None:
                specs = (*specs, (len(current) + 1 if current else 0, own))
            self._specs_inside[current] = specs
        return specs

    def _matches(self, specs: tuple[tuple[int, GitIgnoreSpec], ...], rel: str, *, is_dir: bool) -> bool:
        """Apply each spec in turn; the innermost rule that matches decides.

        Args:
            specs: Applicable specs with their prefix lengths, outermost first.
            rel: Path relative to the root.
            is_dir: Whether the path is a directory.

        Returns:
            True when the last matching rule excludes the path.
        """
        is_ignored: bool | None = None
        for prefix, spec in specs:
            verdict = self._is_spec_ignored(spec, rel[prefix:].replace("\\", "/"), is_dir)
            if verdict is not None:
                is_ignored = verdict
        return is_ignored is True

    @staticmethod
    def _is_spec_ignored(
        spec: GitIgnoreSpec,
        rel_str: str,
        is_dir: bool,
    ) -> bool | None:
        """Ask one gitignore spec for its verdict on a relative path, treating a directory matched only by a trailing /** as undecided.

        pathspec matches a pattern such as build/** against the trailing-slash form of the build directory itself, while git applies it only to what
        is inside. Returning None lets the caller keep any verdict from a shallower .gitignore.

        Args:
            spec: Parsed .gitignore spec to check against.
            rel_str: Forward-slash path relative to the spec's directory, without a trailing slash.
            is_dir: Whether the path is a directory; when set, a trailing slash is added before matching, and an ignore verdict that comes only from a
                contents-only /** match is treated as undecided.

        Returns:
            True when the deciding pattern ignores the path, False when a negation pattern re-includes it, or None when no pattern matches, or when a
            directory is ignored only by a deciding pattern ending in /** and the path without its trailing slash matches no pattern.
        """
        result = spec.check_file(_match_path(rel_str, is_dir))
        if result.include is None:
            return None
        if is_dir and result.include is True and GitignoreMatcher._is_directory_match_contents_only(spec, rel_str, result.index):
            return None
        return bool(result.include)

    @staticmethod
    def _is_directory_match_contents_only(
        spec: GitIgnoreSpec,
        rel_str: str,
        pattern_index: int | None,
    ) -> bool:
        """Detect a directory whose match was decided by a pattern ending in /**, which git applies to its contents rather than itself.

        Args:
            spec: Parsed .gitignore spec that produced the directory match.
            rel_str: Directory path relative to the spec's directory, without a trailing slash, rechecked to see whether any pattern matches it on its
                own.
            pattern_index: Index into the spec's patterns of the pattern that decided the trailing-slash match; None means no pattern decided.

        Returns:
            True when the path without its trailing slash matches nothing and the deciding pattern, ignoring a leading !, ends with /**; False
            otherwise, including when pattern_index is None.
        """
        if pattern_index is None:
            return False
        without_slash = spec.check_file(rel_str)
        if without_slash.include is not None:
            return False
        pattern = spec.patterns[pattern_index].pattern
        return isinstance(pattern, str) and pattern.lstrip("!").endswith("/**")

    def _ensure_loaded(self, directory: Path) -> None:
        """Load and cache a directory's .gitignore the first time the matcher reaches that directory, so each file is read at most once.

        The directory is recorded as loaded even when it has no readable .gitignore, so a missing file is not looked up again; only directories with a
        spec are added to the spec cache.

        Args:
            directory: Directory whose .gitignore should be loaded if it has not been checked already.

        Returns:
            None. Marks an unchecked directory as loaded and caches its parsed spec when available.
        """
        if directory in self._loaded_dirs:
            return
        self._loaded_dirs.add(directory)
        spec = _load_spec(directory)
        if spec is not None:
            self._specs_by_dir[directory] = spec


def _match_path(rel_str: str, is_dir: bool) -> str:
    """Add the trailing slash that marks a directory, so directory-only gitignore patterns such as build/ can match it.

    Args:
        rel_str: Forward-slash path relative to the .gitignore's directory.
        is_dir: Whether the path is a directory; when False the path is returned unchanged.

    Returns:
        rel_str with one trailing slash when is_dir is set and it does not already end in a slash; otherwise rel_str unchanged.
    """
    if is_dir and not rel_str.endswith("/"):
        return f"{rel_str}/"
    return rel_str
