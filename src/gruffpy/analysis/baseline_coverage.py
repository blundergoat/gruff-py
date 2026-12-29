"""Compare disappearing baseline counts with the files and rules actually checked."""

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from gruffpy.analysis.baseline import BaselineData, BaselineEntry, BaselineError, BaselineStore, foreign_baseline_error
from gruffpy.finding.baseline_identity import TOOL_LANGUAGE
from gruffpy.rule.docs._helpers import is_test_file


@dataclass(frozen=True, slots=True)
class BaselineCoverage:
    """Use the selected files and rules to decide which saved reviews a replacement can retire.

    Attributes:
        root: Project used for identity paths.
        destination: File the user asked to replace.
        scanned: Paths included in the new scan.
        limited: Paths that exceeded the deep scan budget.
        ignored: Paths retired by project ignore settings.
        active: Rules selected for this run.
        configured: Rules enabled before invocation filters.
        full_project: Whether rules received whole-project context.
        normal_counts: Lazy project comparison, only needed for configuration overrides.
    """

    root: Path
    destination: Path
    scanned: frozenset[str]
    limited: frozenset[str]
    ignored: tuple[str, ...]
    active: frozenset[str]
    configured: frozenset[str]
    full_project: bool
    normal_counts: Callable[[], tuple[dict[str, int], frozenset[str]]] | None

    def check(self, replacement: BaselineData) -> None:
        """Refuse to remove reviews a new scan could not check.

        Args:
            replacement: Proposed file before the atomic write.

        Returns:
            None. Raises BaselineError if any lost occurrence is unchecked, which includes every review of another tool.
        """
        path = self.root / self.destination
        if not path.exists():
            return
        if not path.is_file():
            raise BaselineError(f"Cannot inspect baseline {self.destination}.")
        previous = BaselineStore(self.root).read(self.destination)
        if previous.tool_language != TOOL_LANGUAGE:
            raise BaselineError(f"{foreign_baseline_error(previous.path, previous.tool_language)} Pass --force to overwrite it.")
        counts = {row.identity: row.count for row in replacement.entries}
        lost = [(row, row.count - counts.get(row.identity, 0)) for row in previous.entries if row.count > counts.get(row.identity, 0)]
        if not lost:
            return
        usual, limited = self.normal_counts() if self.normal_counts else ({}, frozenset())
        unchecked = 0
        for row, decrease in lost:
            if self._unchecked(row) or row.path in limited:
                unchecked += decrease
            else:
                # Protect only the part of this decrease still reported under project settings and omitted from the replacement.
                unchecked += min(decrease, max(0, usual.get(row.identity, 0) - counts.get(row.identity, 0)))
        if unchecked:
            raise BaselineError(f"Refusing to drop {unchecked} unchecked reviews from {self.destination}. Rerun the full scan or use --force.")

    def _unchecked(self, row: BaselineEntry) -> bool:
        """Determine whether the saved rule ran where it needed to.

        Args:
            row: Review whose count fell.

        Returns:
            True when missing review metadata, a different parent file or incomplete coverage prevents retirement under the project settings.
        """
        if not row.path or not row.rule_id:
            return True
        project_rule = row.rule_id == "docs.missing-readme"
        if not project_rule and self._ancestor_copy(row.path):
            return True
        if not project_rule and not (self.root / row.path).exists():
            return False
        if self.normal_counts is None:
            if row.rule_id not in self.configured and row.rule_id not in self.active:
                return False
            if any(row.path == ignored or row.path.startswith(ignored.rstrip("/") + "/") for ignored in self.ignored):
                return False
        if not self.full_project and _needs_project_context(row):
            return True
        return row.rule_id not in self.active or (not project_rule and (row.path not in self.scanned or row.path in self.limited))

    def _ancestor_copy(self, path: str) -> bool:
        """Check whether a child project could be discarding a review from its parent.

        Args:
            path: Saved project-relative file.

        Returns:
            True if an external baseline could refer to a different file at the same path in an enclosing project up to the checkout root.
        """
        if (self.root / self.destination).resolve().is_relative_to(self.root):
            return False
        current = self.root / path
        directory = self.root
        while directory.parent != directory and not (directory / ".git").exists():
            directory = directory.parent
            candidate = directory / path
            if candidate.exists() and (not current.exists() or not candidate.samefile(current)):
                return True
        return False


def _needs_project_context(row: BaselineEntry) -> bool:
    """Check the three rules that deliberately withhold findings on a partial scan.

    Args:
        row: Stored rule and symbol subject whose reviewed count decreased.

    Returns:
        True when that kind of finding needs whole-project context.
    """
    symbol, _, _ordinal = row.subject.rpartition("#")
    if row.rule_id == "waste.empty-function":
        return not is_test_file(row.path) and (not symbol or "." in symbol)
    if row.rule_id == "dead-code.unused-private-attribute":
        return not symbol.rsplit(".", 1)[-1].startswith("__")
    return row.rule_id == "dead-code.exported-but-unreferenced"
