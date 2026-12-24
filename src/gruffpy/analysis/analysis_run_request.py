"""Request model for end-to-end analysis runs.

The CLI and dashboard both validate user input before calling the shared
analysis pipeline. This module keeps that call contract explicit without
making ``run_analysis`` itself own every individual option as a parameter.
"""

from dataclasses import dataclass
from pathlib import Path

from gruffpy.analysis.baseline import BaselineOptions
from gruffpy.finding.confidence import Confidence
from gruffpy.finding.fail_threshold import FailThreshold
from gruffpy.finding.output_format import OutputFormat
from gruffpy.reporting.finding_display_filter import FindingDisplayFilter
from gruffpy.source.discovery import LaunchExclusions


@dataclass(frozen=True, slots=True)
class AnalysisRunRequest:
    """Carry validated user choices into one end-to-end analysis run.

    Use after the CLI, dashboard, or API has resolved its options and paths.
    The runner reads this single boundary to produce the report returned to that caller.

    Attributes:
        paths: CLI-supplied paths; empty tuple is reported as ``(".",)``.
        config_path: Explicit YAML/TOML config path, or ``None`` to use auto-discovery.
        no_config: When true, skip auto-loading the default config file.
        output: Requested output format recorded on the report.
        fail_threshold: Severity that determines the non-zero exit code.
        include_ignored: When true, scan normally excluded paths.
        project_root: Resolved project root used for display paths and discovery.
        display_filter: Reporter-side filter for severity, pillar, and rule selection.
        baseline: Baseline apply/generate/disable selection.
        config_severity_command: Optional command name for config minimum-severity lookup.
        changed_ranges: Explicit line ranges such as ``3-3,8-10``; ``None`` when the flag was not given.
            An empty string means the caller asked for a scoped run and named no range, which is refused.
        since: Git base ref for changed-region filtering.
        diff_mode: ``working-tree``, ``staged``, ``unstaged``, a base ref, or ``-``.
        diff_patch: Unified diff text read from stdin for ``--diff -``.
        retain_source_paths: Keep discovered display paths for hook range selection after analysis.
        launch_exclusions: Nested project prefix and outer ignore patterns, also used for Git replay.
        gitignore_project_root: Live project whose Git ignores apply when scanning a temporary copy of a base revision.
        source_file_scope: Project-relative files to parse. None leaves discovery in charge. An empty set means the diff selected no files.
        changed_scope: ``symbol`` or ``hunk`` filtering.
        execution_exclude_rules: Rule ids excluded before analysis execution.
        execution_include_rules: Rule ids the run narrows to before execution; empty runs every configured rule.
        execution_include_pillars: Pillars the run narrows to before execution; empty runs every configured pillar.
        execution_exclude_pillars: Pillars excluded before analysis execution.
        strict_config: When true, unknown rule-level config keys raise instead
            of downgrading to warnings.
        deep_scan_budget: Atomic CLI override in ``LINES:BYTES`` or ``off`` form.
        min_confidence: Lowest confidence that can trigger the severity gate.
        security_profile: Replace configured rule selection and scoring with security and sensitive-data.
        fail_on_new: Exit 1 for a finding the applied baseline classifies as new.
    """

    paths: tuple[str, ...]
    config_path: Path | None
    no_config: bool
    output: OutputFormat
    fail_threshold: FailThreshold
    include_ignored: bool
    project_root: Path
    display_filter: FindingDisplayFilter
    baseline: BaselineOptions | None = None
    config_severity_command: str = ""
    changed_ranges: str | None = None
    since: str = ""
    diff_mode: str = ""
    diff_patch: str = ""
    changed_scope: str = "symbol"
    execution_exclude_rules: tuple[str, ...] = ()
    execution_include_rules: tuple[str, ...] = ()
    execution_include_pillars: tuple[str, ...] = ()
    execution_exclude_pillars: tuple[str, ...] = ()
    strict_config: bool = False
    deep_scan_budget: str = ""
    min_confidence: Confidence = Confidence.LOW
    fail_on_new: bool = False
    security_profile: bool = False
    source_file_scope: frozenset[str] | None = None
    retain_source_paths: bool = False
    launch_exclusions: LaunchExclusions | None = None
    gitignore_project_root: Path | None = None
