"""Per-run context passed to every rule (project root + resolved config)."""

import ast
from dataclasses import dataclass

from gruffpy.config.analysis_config import AnalysisConfig
from gruffpy.config.rule_settings import RuleSettings
from gruffpy.rule.definition import RuleDefinition


@dataclass(frozen=True, slots=True)
class RuleContext:
    """Read-only context handed to every rule's ``analyse()`` call.

    Carries the project root (for resolving ``pyproject.toml`` / paths)
    and the resolved ``AnalysisConfig`` so rules can look up their own
    settings via ``settings_for()``.

    Attributes:
        project_root: Absolute project root used to resolve
            ``pyproject.toml`` and display paths.
        config: Resolved analysis configuration for the run; rules read
            their own settings from it via :meth:`settings_for`.
        scan_scope: The runner's run classification
            (``"full-project"`` / ``"partial-scope"``) so scope-sensitive
            project rules can suppress themselves on partial context
            (ADR-025); the default is the suppressed-safe value for any
            constructor that does not thread it.
        reference_trees: Parsed modules that configured ``paths.ignore``
            globs keep out of the report. A project rule may count
            references in them but never reports on them; empty unless a
            full-project run ignores paths.
        has_unparsed_files: True when a scanned Python file has no syntax tree.
            That alone makes a scan partial, although all other files were
            still read.
    """

    project_root: str
    config: AnalysisConfig
    scan_scope: str = "partial-scope"
    reference_trees: tuple[ast.Module, ...] = ()
    has_unparsed_files: bool = False

    def settings_for(self, definition: RuleDefinition) -> RuleSettings:
        """Return the per-rule settings selected by definition.id.

        Rules can pass their definition directly without reading the configuration dictionary.

        Args:
            definition: Rule definition whose id selects the settings.

        Returns:
            Resolved RuleSettings (thresholds, options, enabled flag).

        Raises:
            KeyError: The definition's ID has no entry in the configuration.
        """
        return self.config.rule_settings(definition.id)
