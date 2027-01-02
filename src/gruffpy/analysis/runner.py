"""Run the analysis shared by the CLI, dashboard and coding-agent hook.

The runner turns paths and rule settings into findings, diagnostics, scores and an exit status.
Reporters use the completed result without applying configuration or suppressions again.
"""

import ast
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from gruffpy.analysis.analysis_run_request import AnalysisRunRequest
from gruffpy.analysis.baseline import (
    BaselineCollision,
    BaselineEntry,
    BaselineError,
    BaselineOptions,
    BaselineReport,
    apply_baseline,
    default_baseline_path,
    generate_baseline,
    is_unreviewed_baseline_status,
    migrate_baseline,
    require_overwritable_default_path,
    require_separate_destination,
)
from gruffpy.analysis.baseline_coverage import BaselineCoverage
from gruffpy.analysis.changed_region import (
    CHANGED_REGION_DIAGNOSTIC_TYPE,
    ChangedRegionSet,
    changed_regions_from_git,
    changed_regions_from_stdin,
    filter_findings_for_changed_regions,
    filter_sources_for_changed_regions,
    is_finding_location_changed,
    parse_explicit_ranges,
)
from gruffpy.analysis.report import AnalysisReport, MachineReportContext, ReportExtensions
from gruffpy.analysis.run_diagnostic import RunDiagnostic
from gruffpy.analysis.suppression_summary import SuppressedFinding, SuppressionSummary
from gruffpy.config.analysis_config import AnalysisConfig, DeepScanBudget
from gruffpy.config.exceptions import ConfigError
from gruffpy.config.loader import ConfigLoader
from gruffpy.config.rule_selection import RuleSelection
from gruffpy.finding.baseline_identity import (
    DeclarationPositionResolver,
    declaration_position_from_spans,
    declaration_spans,
    finding_identities,
    has_baseline_identity,
)
from gruffpy.finding.confidence import Confidence
from gruffpy.finding.fail_threshold import FailThreshold
from gruffpy.finding.finding import Finding
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.python_parser import PythonFileParser
from gruffpy.reporting.finding_display_filter import FindingDisplayFilter
from gruffpy.rule.context import RuleContext
from gruffpy.rule.dead_code.exported_but_unreferenced_rule import ExportedButUnreferencedRule
from gruffpy.rule.project_rule import ProjectRuleProtocol
from gruffpy.rule.registry import RuleRegistry
from gruffpy.rule_ids import canonical_rule_id
from gruffpy.scoring.score_calculator import ScoreCalculator
from gruffpy.scoring.score_report import ScoreReport
from gruffpy.source.discovery import SourceDiscovery, SourceDiscoveryResult, assert_portable_source_files
from gruffpy.source.source_file import SourceFile
from gruffpy.suppression.filter import apply_suppressions
from gruffpy.suppression.generated_file_filter import drop_generated_file_findings
from gruffpy.suppression.inline_suppression_filter import apply_inline_suppressions
from gruffpy.suppression.parser import ParsedSuppressions, parse_suppressions
from gruffpy.suppression.sensitive_exclusion_filter import (
    apply_built_in_test_path_skip,
    partition_sensitive_exclusions,
)
from gruffpy.version import VERSION

_SECURITY_PILLARS = ("security", "sensitive-data")
_PARTIAL_PROJECT_CONTEXT_CAVEAT = "partial project scan: project-wide rules may need full-project context"


@dataclass(frozen=True, slots=True)
class _ReportAssembly:
    """Hold the completed scan state used to build one user-facing report.

    This keeps report rendering separate from discovery, analysis, and filtering.
    CLI and dashboard consumers receive the same assembled view.
    """

    request: AnalysisRunRequest
    config: AnalysisConfig
    config_loaded_from: str | None
    fail_threshold: FailThreshold
    discovery_result: SourceDiscoveryResult
    scanned_paths: tuple[str, ...]
    diagnostics: list[RunDiagnostic]
    summary_findings: list[Finding]
    display_findings: list[Finding]
    exit_code: int
    score: ScoreReport
    display_filter: FindingDisplayFilter
    partial_context_caveat: str | None
    baseline_report: BaselineReport | None
    changed: ChangedRegionSet
    changed_suppressed_count: int
    config_warnings: tuple[str, ...]
    suppressions: tuple[SuppressionSummary, ...]
    suppressed_findings: tuple[SuppressedFinding, ...]
    size_namesakes: dict[str, int]


def _evaluated_file_count(units: list[AnalysisUnit]) -> int:
    """Count successfully parsed Python files for the scoring denominator.

    Text inputs contribute to files_parsed but carry no Python to score.

    Args:
        units: Parsed analysis units for the run, including any that failed to parse.

    Returns:
        Number of Python files without fatal parser diagnostics. Zero means there are no Python files in the scoring denominator.
    """
    return sum(1 for unit in units if not unit.has_parse_errors() and unit.file.is_python())


def run_analysis(request: AnalysisRunRequest) -> AnalysisReport:
    """Run the requested scan and return one result for the terminal, dashboard or hook.
    The runner applies path selection, rule settings and baseline choices before it scores findings or decides the exit code.

    Args:
        request: Selects the project and inputs, rule settings, baseline operation and report filters.

    Returns:
        Fully-populated report ready to be handed to a reporter.
    """
    request = _resolve_rule_aliases(request)
    registry = RuleRegistry.defaults()
    config, config_loaded_from, diagnostics, config_warnings = _load_analysis_config(
        project_root=request.project_root,
        config_path=request.config_path,
        no_config=request.no_config,
        registry=registry,
        strict_config=request.strict_config,
    )
    # Explicit outer rules still use the nested project's own project-relative exclusions, including during Git replay.
    if request.launch_exclusions and request.launch_exclusions.nested_patterns is not None:
        config = config.with_ignored_path_patterns(request.launch_exclusions.nested_patterns)
    project_config = config
    config, fail_threshold = _resolve_threshold_and_exclusions(request, config, registry)
    profile_pillars = _active_security_pillars(config, registry) if request.security_profile else None
    config = _apply_deep_scan_budget_override(config, request.deep_scan_budget)

    discovery_result, units, scanned_paths, changed = _discover_and_parse_sources(request, config, diagnostics)
    scope_failed = any(diagnostic.type == CHANGED_REGION_DIAGNOSTIC_TYPE for diagnostic in diagnostics)
    scan_scope = "partial-scope" if scope_failed else _resolve_scan_scope(request, changed, discovery_result, units)
    reference_trees = _reference_only_trees(request, config, registry, scan_scope, discovery_result)
    # If even one ignored Python file could not be parsed, unused-export checks lack a complete reference graph.
    if reference_trees is None:
        scan_scope = "partial-scope"
    # SARIF identities and baseline matching share declaration positions so duplicate names receive the same ordinals.
    declaration_position = declaration_position_from_spans({unit.file.display_path: declaration_spans(unit.tree) for unit in units})
    findings, suppressions, suppressed_findings = _collect_unsuppressed_findings(
        registry=registry,
        units=units,
        config=config,
        project_root=request.project_root,
        scan_scope=scan_scope,
        diagnostics=diagnostics,
        declaration_position=declaration_position,
        reference_trees=reference_trees or (),
    )
    # A rule that never ran cannot confirm a fix. Limit stale baseline checks while preserving file coverage for project-wide rules.
    baseline_scope = scan_scope if config.rule_selection == project_config.rule_selection else "partial-scope"
    baseline_report, baseline_statuses = _handle_baseline(
        project_root=request.project_root,
        findings=findings,
        diagnostics=diagnostics,
        options=request.baseline or BaselineOptions(),
        coverage=_write_coverage(request, config, project_config, registry, discovery_result, diagnostics, scan_scope),
        scan_scope=baseline_scope,
        declaration_position=declaration_position,
        changed=changed,
    )
    changed_filter_result = filter_findings_for_changed_regions(findings, units, changed, request.changed_scope)
    findings = changed_filter_result.findings
    suppressed_findings = _filter_suppressed_findings_for_changed_regions(
        suppressed_findings,
        units,
        changed,
        request.changed_scope,
    )
    # If the requested scope fails to resolve, omit findings and suppressed results so the report cannot be mistaken for a scoped scan.
    if scope_failed:
        findings = []
        suppressed_findings = ()
    score = ScoreCalculator().calculate(
        findings,
        _evaluated_file_count(units),
        diff_active=changed.active,
        profile_pillars=profile_pillars,
    )

    gate_findings = findings
    if baseline_report is not None and baseline_report.stale_evaluation == "generated":
        gate_findings = [item for item in findings if not has_baseline_identity(item)]
        baseline_statuses = {id(item): "notEligible" for item in gate_findings}
    exit_code = compute_exit_code(
        gate_findings,
        diagnostics,
        fail_threshold,
        min_confidence=request.min_confidence,
        new_statuses=baseline_statuses if request.fail_on_new else None,
    )
    display_filter = request.display_filter.with_configured_floor(config.display_floor)
    display_findings = display_filter.filter_findings(findings)
    partial_context_caveat = _partial_project_context_caveat(registry, config, scan_scope)

    return _build_report(
        _ReportAssembly(
            request=request,
            config=config,
            config_loaded_from=config_loaded_from,
            fail_threshold=fail_threshold,
            discovery_result=discovery_result,
            scanned_paths=scanned_paths,
            diagnostics=diagnostics,
            summary_findings=findings,
            display_findings=display_findings,
            exit_code=exit_code,
            score=score,
            display_filter=display_filter,
            partial_context_caveat=partial_context_caveat,
            baseline_report=baseline_report,
            changed=changed,
            changed_suppressed_count=changed_filter_result.suppressed_count,
            config_warnings=config_warnings,
            suppressions=suppressions,
            suppressed_findings=suppressed_findings,
            size_namesakes=_size_namesakes(findings, declaration_position),
        )
    )


def _size_namesakes(findings: list[Finding], declaration_position: DeclarationPositionResolver) -> dict[str, int]:
    """Count the functions that share each oversized function's name, so the hook compares lengths only when both versions hold as many.

    Args:
        findings: Findings with their baseline identities assigned.
        declaration_position: Lists every declaration of a name in a file, including those with no finding.

    Returns:
        Counts keyed by baseline identity. A finding without an identity adds nothing.
    """
    return {
        finding.baseline_identity: len(declaration_position.same_named_positions(finding))
        for finding in findings
        if finding.rule_id == "size.function-length" and finding.baseline_identity is not None
    }


def _collect_unsuppressed_findings(
    *,
    registry: RuleRegistry,
    units: list[AnalysisUnit],
    config: AnalysisConfig,
    project_root: Path,
    scan_scope: str,
    diagnostics: list[RunDiagnostic],
    declaration_position: DeclarationPositionResolver,
    reference_trees: tuple[ast.Module, ...] = (),
) -> tuple[list[Finding], tuple[SuppressionSummary, ...], tuple[SuppressedFinding, ...]]:
    """Collect the findings that reach baseline matching after suppression policies.
    Audit rows explain what was removed, and the remaining findings carry the identities the baseline will use.

    Args:
        registry: Rule registry whose enabled rules run.
        units: Parsed source units in scan order.
        config: Effective analysis configuration, including sensitive-data exclusions.
        project_root: Project root the rule context reports paths against.
        scan_scope: Resolved scope label the rule context carries.
        diagnostics: Run diagnostics; inline-suppression diagnostics are appended in place.
        declaration_position: Maps a finding to its declaration start and supplies positions for ranking same-named declarations.
        reference_trees: Modules the configured ignore globs keep out of the report, which project rules may
            read references from; empty means none apply.

    Returns:
        Tuple (findings, suppressions, removed): findings surviving native directives, sensitive-data exclusions,
        test-path skipping, other tools' comments and repeated-claim merging, with available baseline identities;
        accumulated audit rows; and findings removed by those comments or claim merging, with their reasons.
    """
    context = RuleContext(
        project_root=str(project_root),
        config=config,
        scan_scope=scan_scope,
        reference_trees=reference_trees,
        has_unparsed_files=_has_unparsed_files(units),
    )
    suppressions_by_file = _parse_suppressions(units, registry)
    diagnostics.extend(_suppression_diagnostics(suppressions_by_file))
    findings = _collect_findings(
        registry=registry,
        units=units,
        context=context,
        suppressions_by_file=suppressions_by_file,
    )
    # Configured sensitive-data exclusions remove findings before baselining and gating and keep their counts in the report.
    findings, suppressions = partition_sensitive_exclusions(findings, config.sensitive_exclusions)
    # A configured entry claims its findings first, so its count stays what the user wrote it for.
    findings, suppressions = apply_built_in_test_path_skip(findings, suppressions)
    # Assign available baseline identities before filtering so SARIF and baseline matching can reuse the same occurrence ordinals.
    findings = _with_baseline_identities(findings, declaration_position)
    # Preserve assigned identities on findings removed by another tool's comment or claim merging so SARIF can still report them.
    sources = {unit.file.display_path: unit.source for unit in units if not unit.is_deep_scan_bounded()}
    return apply_inline_suppressions(findings, suppressions, sources)


def _build_report(assembly: _ReportAssembly) -> AnalysisReport:
    """Project completed scan state into the report consumed by CLI and dashboard users.

    Args:
        assembly: Completed scan state for one run; its display findings become the report findings, while its summary findings travel in the machine
            context.

    Returns:
        Report ready for a reporter, with requested paths defaulting to the project root when none were given and the diff extension and suppressed
        count present only when changed-region filtering is active.
    """
    return AnalysisReport(
        tool_version=VERSION,
        requested_paths=tuple(assembly.request.paths) if assembly.request.paths else (".",),
        format=assembly.request.output.value,
        fail_on=assembly.fail_threshold.value,
        files_discovered=len(assembly.discovery_result.files),
        files_parsed=len(assembly.scanned_paths),
        ignored_paths=assembly.discovery_result.ignored_paths,
        ignored_path_details=assembly.discovery_result.ignored_path_reasons,
        missing_paths=assembly.discovery_result.missing_paths,
        diagnostics=tuple(assembly.diagnostics),
        findings=tuple(assembly.display_findings),
        exit_code=assembly.exit_code,
        config_path=assembly.config_loaded_from,
        score=assembly.score,
        # The effective filter, so a configured minimumSeverity floor is reported exactly as the flag is.
        filters=assembly.display_filter,
        hidden_by_display_filter=len(assembly.summary_findings) - len(assembly.display_findings),
        partial_context_caveat=assembly.partial_context_caveat,
        extensions=ReportExtensions(
            baseline=assembly.baseline_report,
            diff=_changed_region_payload(assembly.changed, assembly.changed_suppressed_count),
        ),
        output_volume_hint_threshold=assembly.config.output_volume_hint_threshold,
        suppressed_count=(assembly.changed_suppressed_count if assembly.changed.active else None),
        config_warnings=assembly.config_warnings,
        suppressions=assembly.suppressions,
        suppressed_findings=assembly.suppressed_findings,
        scoped_source_paths=(
            frozenset(file.display_path for file in assembly.discovery_result.files)
            if assembly.request.source_file_scope is not None or assembly.request.retain_source_paths
            else None
        ),
        machine_context=MachineReportContext(
            project_root=str(assembly.request.project_root),
            include_ignored=assembly.request.include_ignored,
            summary_findings=tuple(assembly.summary_findings),
            scanned_paths=assembly.scanned_paths,
            size_namesakes=assembly.size_namesakes,
        ),
    )


def _resolve_threshold_and_exclusions(
    request: AnalysisRunRequest,
    config: AnalysisConfig,
    registry: RuleRegistry,
) -> tuple[AnalysisConfig, FailThreshold]:
    """Resolve the effective rule set and exit threshold for this command.
    For example, `analyse` can use its configured gate when the user leaves `--fail-on` unset.

    Args:
        request: Supplies the requested fail threshold, command-specific config key and execution rule selectors.
        config: Config resolved from defaults and the user's config file.
        registry: Supplies rule definitions for matching CLI selectors.

    Returns:
        The config with execution selectors merged and the command's configured fail threshold, falling back to the request threshold.
    """
    fail_threshold = request.fail_threshold
    # An explicit CLI threshold leaves the config lookup disabled for this invocation.
    if request.config_severity_command:
        configured_threshold = config.minimum_severity.get(request.config_severity_command)
        # A command with no saved gate keeps the threshold that came with the request.
        if configured_threshold is not None:
            fail_threshold = configured_threshold
    _require_known_display_rules(config, request.display_filter)
    config = _with_execution_selectors(config, request, registry)
    return config, fail_threshold


def _partial_project_context_caveat(
    registry: RuleRegistry,
    config: AnalysisConfig,
    scan_scope: str,
) -> str | None:
    """Return the caveat users need when project-wide rules receive only part of a project.

    Args:
        registry: Rule registry whose enabled rules are checked for project-wide rules.
        config: Effective analysis configuration that decides which rules are enabled.
        scan_scope: Resolved scope label; a full-project scan never needs the caveat.

    Returns:
        The partial project scan caveat text when the scan is partial and at least one enabled rule is project-wide; None otherwise.
    """
    if scan_scope == "full-project":
        return None
    if any(isinstance(rule, ProjectRuleProtocol) for rule in registry.enabled_rules(config)):
        return _PARTIAL_PROJECT_CONTEXT_CAVEAT
    return None


def _active_security_pillars(config: AnalysisConfig, registry: RuleRegistry) -> tuple[str, ...]:
    """Select the security pillars backed by rules that will actually run.

    Args:
        config: Resolved settings including execution filters.
        registry: Registered rules with their pillar definitions.

    Returns:
        Active pillars in profile order.

    Raises:
        ConfigError: When the filters exclude every rule in the profile.
    """
    enabled = {rule.definition().pillar.value for rule in registry.enabled_rules(config)}
    pillars = tuple(pillar for pillar in _SECURITY_PILLARS if pillar in enabled)
    if not pillars:
        raise ConfigError("Execution selectors leave no rules enabled for --profile security.")
    return pillars


def _resolve_rule_aliases(request: AnalysisRunRequest) -> AnalysisRunRequest:
    """Resolve both sets of CLI filters before execution and display validate their IDs separately.

    Args:
        request: Scan options from the CLI, hook or dashboard.

    Returns:
        Request whose filters use the same IDs as the findings they select.
    """
    return replace(
        request,
        execution_include_rules=tuple(map(canonical_rule_id, request.execution_include_rules)),
        execution_exclude_rules=tuple(map(canonical_rule_id, request.execution_exclude_rules)),
        display_filter=replace(
            request.display_filter,
            include_rules=tuple(map(canonical_rule_id, request.display_filter.include_rules)),
            exclude_rules=tuple(map(canonical_rule_id, request.display_filter.exclude_rules)),
        ),
    )


def _with_execution_selectors(config: AnalysisConfig, request: AnalysisRunRequest, registry: RuleRegistry) -> AnalysisConfig:
    """Choose which rules run from the rules and pillars the user typed on the command line.
    Unlike a display filter, this changes which findings count toward the score, the exit gate and any baseline written by the scan.

    Args:
        config: Effective configuration from defaults and any project file.
        request: The user's run request, carrying any selectors they typed.
        registry: Supplies definitions to resolve the invocation's rule and pillar filters.

    Returns:
        Config that runs every rule the user named, plus any named pillar's rules that the project allows, minus the rules this command excludes.

    Raises:
        ConfigError: When the invocation names an unknown rule.
    """
    # Replace selection before applying CLI refinements. Keep the project's thresholds and options.
    if request.security_profile:
        config = replace(
            config,
            rules={rule_id: replace(settings, enabled=True) for rule_id, settings in config.rules.items()},
            rule_selection=RuleSelection(pillars=_SECURITY_PILLARS),
        )
    selection = config.rule_selection
    unknown_rule_ids = sorted(set(request.execution_include_rules + request.execution_exclude_rules) - config.rules.keys())
    # A misspelling must fail visibly instead of letting a scan pass with the wrong checks.
    if unknown_rule_ids:
        raise ConfigError(f"Unknown execution rule IDs: {', '.join(unknown_rule_ids)}.")
    requested_rules = set(request.execution_include_rules)
    # A rule the user names runs for this command, even where the project turns it off or selects other rules.
    if requested_rules:
        withheld = tuple(
            definition.id
            for rule in registry.all()
            if (definition := rule.definition()).id not in requested_rules and not selection.is_allowed(definition)
        )
        selection = RuleSelection(exclude_rules=withheld)
        config = replace(
            config,
            rules={rule_id: replace(settings, enabled=settings.enabled or rule_id in requested_rules) for rule_id, settings in config.rules.items()},
            rule_selection=selection,
        )
    requested_exclusions = (*selection.exclude_rules, *request.execution_exclude_rules)
    excluded_pillars = tuple(dict.fromkeys((*selection.exclude_pillars, *request.execution_exclude_pillars)))
    # An include list leaves out every rule it does not match. A pillar alone cannot bring back a disabled rule.
    if request.execution_include_rules or request.execution_include_pillars:
        invocation_selection = RuleSelection(rules=request.execution_include_rules, pillars=request.execution_include_pillars)
        requested_exclusions += tuple(
            definition.id for rule in registry.all() if not invocation_selection.is_allowed(definition := rule.definition())
        )
    excluded_rules = tuple(dict.fromkeys(requested_exclusions))
    # With no effective rule change, the existing project settings remain the source of truth for this run.
    if excluded_rules == selection.exclude_rules and excluded_pillars == selection.exclude_pillars:
        return config
    return config.with_rule_selection(replace(selection, exclude_rules=excluded_rules, exclude_pillars=excluded_pillars))


def _require_known_display_rules(config: AnalysisConfig, display_filter: FindingDisplayFilter) -> None:
    """Refuse a display filter that names a rule this port does not register.

    Args:
        config: Effective configuration whose rule table holds every registered rule ID.
        display_filter: The invocation's display filter, carrying the --show-rule and --hide-rule values.

    Returns:
        None. Returns normally when every rule the filter names is registered.

    Raises:
        ConfigError: When --show-rule or --hide-rule names an unknown or retired rule.
    """
    unknown_rule_ids = sorted(set(display_filter.include_rules + display_filter.exclude_rules) - config.rules.keys())
    # A misspelt --show-rule hides every finding and a misspelt --hide-rule hides none, while the score and exit code still count them all.
    if unknown_rule_ids:
        raise ConfigError(f"Unknown display rule IDs: {', '.join(unknown_rule_ids)}.")


def _discover_and_parse_sources(
    request: AnalysisRunRequest,
    config: AnalysisConfig,
    diagnostics: list[RunDiagnostic],
) -> tuple[
    SourceDiscoveryResult,
    list[AnalysisUnit],
    tuple[str, ...],
    ChangedRegionSet,
]:
    """Discover requested files, narrow diff scans, and parse sources for rule execution.

    Args:
        request: The selected project, paths, launch exclusions and changed-region options.
        config: Configured ignore patterns and deep-scan budget.
        diagnostics: Receives changed-region, input and parser diagnostics in that order.

    Returns:
        The discovery result, one unit per selected file, the paths of units without fatal parser diagnostics, and the changed-region set.
        A hook can supply a file set even without a diff selector. An empty set skips parsing, while None leaves discovery unrestricted.
        An active Git diff or stdin patch further limits the files to parse. A failed selector records a diagnostic and skips parsing.
    """
    has_diff_narrowing = request.source_file_scope is not None or bool(request.diff_mode or request.since or request.diff_patch)
    discovery = SourceDiscovery(
        request.project_root, launch_exclusions=request.launch_exclusions, gitignore_project_root=request.gitignore_project_root
    )
    discovery_result = discovery.discover(
        list(request.paths),
        include_ignored=request.include_ignored,
        configured_ignore_patterns=config.ignored_path_patterns,
        validate_portable_paths=not has_diff_narrowing,
    )
    changed = _resolve_changed_regions(
        project_root=request.project_root,
        paths=request.paths,
        source_paths=tuple(file.display_path for file in discovery_result.files),
        changed_ranges=request.changed_ranges,
        since=request.since,
        diff_mode=request.diff_mode,
        diff_patch=request.diff_patch,
        diagnostics=diagnostics,
    )
    # An invalid selector also returns an inactive filter. Parsing would then scan every discovered file.
    if any(diagnostic.type == CHANGED_REGION_DIAGNOSTIC_TYPE for diagnostic in diagnostics):
        return replace(discovery_result, files=()), [], (), changed
    # A supplied file set limits parsing. An empty patch must skip even a broken source file elsewhere in the project.
    source_file_scope = request.source_file_scope
    if source_file_scope is not None:
        # The diff scope spells every name with forward slashes. Match dir\name.py that way so the check below refuses it instead of skipping it.
        discovery_result = replace(
            discovery_result,
            files=tuple(file for file in discovery_result.files if file.display_path.replace("\\", "/") in source_file_scope),
        )
    if changed.active and request.changed_ranges is None:
        discovery_result = replace(
            discovery_result,
            files=filter_sources_for_changed_regions(discovery_result.files, changed),
        )
    if has_diff_narrowing:
        assert_portable_source_files(discovery_result.files)
    units, scanned_paths, parse_diagnostics = _parse_sources(
        discovery_result.files,
        config.deep_scan_budget,
    )
    diagnostics.extend(_missing_path_diagnostics(discovery_result.missing_paths))
    diagnostics.extend(
        RunDiagnostic(type="target-error", message=f"Input path resolves outside the project root: {path}", path=path)
        for path in discovery_result.outside_paths
    )
    diagnostics.extend(parse_diagnostics)
    return discovery_result, units, scanned_paths, changed


def _resolve_changed_regions(
    *,
    project_root: Path,
    paths: tuple[str, ...],
    source_paths: tuple[str, ...],
    changed_ranges: str | None,
    since: str,
    diff_mode: str,
    diff_patch: str,
    diagnostics: list[RunDiagnostic],
) -> ChangedRegionSet:
    """Resolve the user's explicit ranges, patch, or Git selector into changed source regions.

    Args:
        project_root: Project root that the since ref and Git diff selectors are resolved in, passed to git -C.
        paths: Requested paths that limit a Git diff.
        source_paths: Display paths of the discovered files; explicit ranges apply to each of them.
        changed_ranges: Explicit line ranges. None means omitted, while an empty string produces a diagnostic.
        since: Git ref from --since, or an empty string when omitted.
        diff_mode: A dash selects stdin, another nonempty value selects a Git diff, and an empty string means no --diff option.
        diff_patch: Nonempty patch text also selects stdin handling without a dash. A blank patch selects no files.
        diagnostics: Receives a changed-region diagnostic if Git fails or the parser rejects a patch or range.

    Returns:
        Changed regions from the first applicable source, in priority order from explicit ranges to stdin, --since and other --diff modes.
        No selector and a failed selector both return an inactive set. Only a failure adds a diagnostic that makes the runner withhold findings.
    """
    try:
        if changed_ranges is not None:
            return parse_explicit_ranges(source_paths, changed_ranges)
        # Text that is not a patch, such as an upstream command's error message, is refused instead of scanning nothing.
        if diff_mode == "-" or diff_patch:
            return changed_regions_from_stdin(project_root, diff_patch)
        if since:
            return changed_regions_from_git(project_root, since, paths)
        if diff_mode:
            return changed_regions_from_git(project_root, diff_mode, paths)
    # For example, a malformed --changed-ranges value becomes a CLI diagnostic rather than a traceback.
    except ValueError as exc:
        diagnostics.append(RunDiagnostic(type=CHANGED_REGION_DIAGNOSTIC_TYPE, message=str(exc)))
        return ChangedRegionSet(source="")
    return ChangedRegionSet(source="")


def _changed_region_payload(
    changed: ChangedRegionSet,
    suppressed_count: int,
) -> dict[str, object] | None:
    """Describe active changed-region filtering in the JSON extension shown to users.

    Args:
        changed: Resolved changed-region set; only an active set produces a payload.
        suppressed_count: Number of findings changed-region filtering removed, reported as suppressedCount.

    Returns:
        Diff extension mapping with enabled, source, changedFiles, suppressedCount and a caveat about project-wide rules; None when changed-region
        filtering is inactive.
    """
    if not changed.active:
        return None
    return {
        "enabled": True,
        "source": changed.source,
        "changedFiles": list(changed.changed_files),
        "suppressedCount": suppressed_count,
        "caveat": "diff mode is changed-region scoped and project-wide rules may need full context",
    }


def _collect_findings(
    *,
    registry: RuleRegistry,
    units: list[AnalysisUnit],
    context: RuleContext,
    suppressions_by_file: dict[str, ParsedSuppressions],
) -> list[Finding]:
    """Run enabled rules and inline suppressions, then order the findings shown to the user.

    Args:
        registry: Rule registry that analyses the units.
        units: Parsed source units in scan order.
        context: Rule context carrying the project root, config, scan scope and reference trees.
        suppressions_by_file: Parsed suppression directives keyed by display path; a file absent from it has no directives applied.

    Returns:
        Findings that survive the directives and the generated-file check, sorted by file path, line (a finding without a line sorts as
        line 0), rule id and message.
    """
    findings = drop_generated_file_findings(registry.analyse(units, context), units)
    findings = apply_suppressions(findings, suppressions_by_file)
    # Findings without a source line sort at the file start so repeated CLI runs remain stable.
    findings.sort(key=lambda f: (f.file_path, f.line if f.line is not None else 0, f.rule_id, f.message))
    return findings


def _with_baseline_identities(findings: list[Finding], declaration_position: DeclarationPositionResolver) -> list[Finding]:
    """Attach each baseline-eligible finding's durable identity for SARIF code scanning.

    Args:
        findings: This run's findings, before any baseline filtering.
        declaration_position: Supplies the start line and rank candidates for the finding's enclosing declaration.

    Returns:
        A new list in input order, with identity and subject set for eligible findings.
        Sensitive findings and findings whose symbols contain the ordinal separator reuse their input objects.
    """
    identities = finding_identities(findings, declaration_position)
    return [
        finding
        if named is None
        else replace(
            finding,
            baseline_identity=named.identity,
            baseline_subject=named.subject,
            declaration_count=named.declaration_count,
            has_moved_ordinal=named.has_moved_ordinal,
        )
        for finding, named in zip(findings, identities, strict=True)
    ]


def _filter_suppressed_findings_for_changed_regions(
    suppressed_findings: tuple[SuppressedFinding, ...],
    units: list[AnalysisUnit],
    changed: ChangedRegionSet,
    scope: str,
) -> tuple[SuppressedFinding, ...]:
    """Scope SARIF in-source suppressed findings to the same changed regions as active findings.

    Keeps diff-scoped SARIF uploads aligned with active findings so untouched ``# nosec`` lines do not appear in PR reports.

    Args:
        suppressed_findings: Findings removed by inline comments or duplicate merging; empty returns an empty tuple immediately.
        units: Parsed analysis units used to resolve enclosing declarations under symbol scope; empty skips symbol expansion.
        changed: Resolved changed-region set from ``--diff``, ``--since``, or ``--changed-ranges``; an inactive set returns all entries unchanged.
        scope: Changed-region scope selected by the user (``symbol`` or ``hunk``).

    Returns:
        Suppressed findings whose underlying finding survives changed-region filtering, in input order; empty when none fall in scope.
    """
    # A full scan keeps every suppression row, so SARIF lists them all.
    if not changed.active or not suppressed_findings:
        return suppressed_findings
    kept_ids = {
        id(finding)
        for finding in filter_findings_for_changed_regions(
            [entry.finding for entry in suppressed_findings],
            units,
            changed,
            scope,
        ).findings
    }
    return tuple(entry for entry in suppressed_findings if id(entry.finding) in kept_ids)


def _write_coverage(
    request: AnalysisRunRequest,
    config: AnalysisConfig,
    project_config: AnalysisConfig,
    registry: RuleRegistry,
    discovery: SourceDiscoveryResult,
    diagnostics: list[RunDiagnostic],
    scan_scope: str,
) -> BaselineCoverage | None:
    """Keep coverage information only for writes that can replace previous reviews.

    Args:
        request: Targets, baseline options and configuration overrides.
        config: Selected settings used by this run.
        project_config: Settings before CLI selectors.
        registry: Rules available to this tool.
        discovery: Scanned and ignored inputs.
        diagnostics: Includes per-file deep scan limits.
        scan_scope: Whether project-wide rules received complete source context.

    Returns:
        A replacement check or None if this command does not need one.
    """
    options = request.baseline or BaselineOptions()
    if options.generate_path is not None and not options.force_overwrite:
        return BaselineCoverage(
            root=request.project_root,
            destination=options.generate_path,
            scanned=frozenset(file.display_path for file in discovery.files),
            limited=frozenset(d.file_path or d.path or "" for d in diagnostics if d.type == "bounded-deep-scan"),
            ignored=discovery.ignored_paths,
            active=frozenset(rule.definition().id for rule in registry.enabled_rules(config)),
            configured=frozenset(rule.definition().id for rule in registry.enabled_rules(project_config)),
            full_project=scan_scope == "full-project",
            normal_counts=(lambda: _normal_review_counts(request)) if request.no_config or request.config_path else None,
        )
    return None


def _normal_review_counts(request: AnalysisRunRequest) -> tuple[dict[str, int], frozenset[str]]:
    """Check whether the usual project thresholds still report a disappearing review.

    Args:
        request: Original scan targets. Disable baseline operations and remove invocation filters.

    Returns:
        Counts per ordinary identity and paths the ordinary run could not check deeply.

    Raises:
        BaselineError: If project settings could not be checked.
    """
    ordinary = run_analysis(
        replace(
            request,
            config_path=None,
            no_config=False,
            security_profile=False,
            execution_include_rules=(),
            execution_exclude_rules=(),
            execution_include_pillars=(),
            execution_exclude_pillars=(),
            baseline=BaselineOptions(disabled=True),
            fail_on_new=False,
        )
    )
    if ordinary.exit_code == 2:
        raise BaselineError("Cannot verify reviews with the project configuration.")
    counts = Counter(item.baseline_identity for item in ordinary.machine_context.summary_findings or () if item.baseline_identity)
    limited = frozenset(d.file_path or d.path or "" for d in ordinary.diagnostics if d.type == "bounded-deep-scan")
    return counts, limited


def _handle_baseline(
    *,
    project_root: Path,
    findings: list[Finding],
    diagnostics: list[RunDiagnostic],
    options: BaselineOptions,
    scan_scope: str,
    declaration_position: DeclarationPositionResolver,
    changed: ChangedRegionSet | None = None,
    coverage: BaselineCoverage | None = None,
) -> tuple[BaselineReport | None, dict[int, str]]:
    """Apply, generate or migrate the baseline requested for this scan.
    Use this before scoring, with declaration positions that keep same-named findings distinct and diagnostics that prevent unsafe writes.

    Args:
        project_root: Project root that baseline paths are resolved against.
        findings: This run's named findings; replaced in place with the surviving findings when a baseline is applied.
        diagnostics: Run diagnostics; option conflicts, baseline errors and identity collisions are appended in place.
        options: The user's baseline flags; conflicts are refused, generation precedes disabling, and disabled skips application.
        coverage: Guard for unchecked reviews when replacing an existing file.
        scan_scope: Coverage of both files and rules. A partial scan can match reviews but cannot mark missing findings as resolved.
        declaration_position: Specifies which declaration a finding belongs to when matching or generating baseline identities.
        changed: Optional changed-region set; when active, unchanged occurrences spend reviewed counts before changed ones.

    Returns:
        The generated or applied baseline report and any finding classifications. The report is absent when no baseline operation succeeds.
    """
    conflict = _baseline_option_conflict(options, is_changed_line_run=changed is not None and changed.active)
    # Conflicting flags leave the baseline untouched and put the next action in the report.
    if conflict is not None:
        diagnostics.append(conflict)
        return None, {}
    # A generation run saves reviewed counts while leaving the current findings visible for inspection.
    if options.generate_path is not None:
        # A missing operand or invalid line range must never replace an existing review with an incomplete scan.
        if any(diagnostic.invalidates_run is not False for diagnostic in diagnostics):
            return None, {}
        generated = _generate_baseline_safely(
            project_root=project_root,
            findings=findings,
            diagnostics=diagnostics,
            path=options.generate_path,
            migrate_path=options.migrate_path,
            force_overwrite=options.force_overwrite,
            coverage=coverage,
            declaration_position=declaration_position,
        )
        return generated, {}
    # `--no-baseline` shows all otherwise reportable findings even when the default baseline exists.
    if options.disabled:
        return None, {}
    return _apply_baseline_if_present(
        project_root=project_root,
        findings=findings,
        diagnostics=diagnostics,
        explicit_path=options.apply_path,
        scan_scope=scan_scope,
        declaration_position=declaration_position,
        changed=changed,
    )


def _reference_only_trees(
    request: AnalysisRunRequest,
    config: AnalysisConfig,
    registry: RuleRegistry,
    scan_scope: str,
    discovery_result: SourceDiscoveryResult,
) -> tuple[ast.Module, ...] | None:
    """Read configured-ignored Python files as references for the unused-export rule.
    A whole-project scan can account for imports from these files without reporting findings on them or ignoring the scan budget.

    Args:
        request: Run request whose paths and ignore flag the second discovery repeats.
        config: Effective configuration carrying the configured ignore globs.
        registry: Rule registry used to confirm the rule that reads references is enabled.
        scan_scope: Resolved scope; only a full-project run has whole-project references to add.
        discovery_result: The run's own discovery, whose files are already analysed units.

    Returns:
        Parsed modules found only when configured globs are dropped, or None when their reference graph is incomplete.
    """
    enabled_rule_ids = {rule.definition().id for rule in registry.enabled_rules(config)}
    # Only a full-project scan that ignores paths, with the reference-reading rule on, has references to add.
    if scan_scope != "full-project" or not config.ignored_path_patterns or ExportedButUnreferencedRule.ID not in enabled_rule_ids:
        return ()
    analysed = {source_file.absolute_path for source_file in discovery_result.files}
    # These files never appear in a report, so a name that reports cannot show must not stop the scan.
    unfiltered = SourceDiscovery(request.project_root).discover(
        list(request.paths), include_ignored=request.include_ignored, validate_portable_paths=False
    )
    parser = PythonFileParser()
    trees: list[ast.Module] = []
    # Successfully parsed Python files removed by the configured globs contribute references, and nothing else is parsed twice.
    for source_file in unfiltered.files:
        # Analysed files contribute through their units, and text files carry no Python references.
        if source_file.absolute_path in analysed or not source_file.is_python():
            continue
        tree = parser.parse(source_file, config.deep_scan_budget).tree
        # An ignored file over the budget could reference an export the analyser would otherwise flag as unused.
        if not isinstance(tree, ast.Module):
            return None
        trees.append(tree)
    return tuple(trees)


def _resolve_scan_scope(
    request: AnalysisRunRequest,
    changed: ChangedRegionSet,
    discovery_result: SourceDiscoveryResult,
    units: list[AnalysisUnit],
) -> str:
    """Decide whether project-wide rules have complete file coverage.

    A Git diff or stdin patch limits files before rules run. Explicit --changed-ranges filters findings later.
    The runner checks rule selection separately when deciding whether a baseline entry is stale.

    Args:
        request: Run request whose changed ranges, paths and project root decide the scope.
        changed: Resolved changed-region set; an active set without explicit changed ranges makes the run partial.
        discovery_result: Input discovery, including any paths it could not read.
        units: Selected sources, whose Python trees can be absent after parser errors or budget limits.

    Returns:
        The scope label partial-scope or full-project.
    """
    # A broken input, such as a symlink loop, or an active diff or patch leaves the scan without complete project context.
    if request.source_file_scope is not None or discovery_result.has_input_errors() or (changed.active and request.changed_ranges is None):
        return "partial-scope"
    # A launch exclusion can hide files covered by the nested project's own baseline.
    if request.launch_exclusions and any(reason.pattern in request.launch_exclusions.patterns for reason in discovery_result.ignored_path_reasons):
        return "partial-scope"
    scope = _scan_scope(request.paths, request.project_root)
    # A syntax error or a budget limit can leave Python source out of cross-file checks.
    return "partial-scope" if _has_unparsed_files(units) else scope


def _has_unparsed_files(units: list[AnalysisUnit]) -> bool:
    """Find Python files that a syntax error or a budget limit left without a syntax tree.

    Args:
        units: Selected sources.

    Returns:
        True when at least one Python file has no tree.
    """
    return any(unit.file.is_python() and unit.tree is None for unit in units)


def _scan_scope(paths: tuple[str, ...], project_root: Path) -> str:
    """Classify the requested paths as a full-project or partial scan.

    Spellings such as ./ or src/.. count as full-project when they resolve to the project root.

    Args:
        paths: Requested paths; empty means the whole project.
        project_root: Project root each requested path is resolved against.

    Returns:
        full-project when no paths were given or any path resolves to the project root; otherwise partial-scope.
    """
    if not paths:
        return "full-project"
    root = project_root.resolve()
    if any((root / path).resolve() == root for path in paths):
        return "full-project"
    return "partial-scope"


def _baseline_option_conflict(options: BaselineOptions, *, is_changed_line_run: bool) -> RunDiagnostic | None:
    """Explain incompatible baseline flags before the scan suppresses findings or writes anything.
    For example, the same invocation cannot apply reviewed counts and generate a replacement baseline.

    Args:
        options: The user's baseline flags to check for incompatible combinations.
        is_changed_line_run: Whether --diff, --diff-base, --since or --changed-ranges limits this run to changed lines.

    Returns:
        A baseline-error diagnostic for the first conflict found (baseline or a changed-line run with generate-baseline, no-baseline with
        baseline, or migrate-baseline without generate-baseline); None when the flags are compatible.
    """
    # Applying reviewed counts and saving a fresh review are separate operations.
    if options.generate_path is not None and options.apply_path is not None:
        return RunDiagnostic(
            type="baseline-error",
            message="--baseline and --generate-baseline are mutually exclusive.",
        )
    # A changed-line run holds only part of the findings, so saving it would drop every review outside the change.
    if options.generate_path is not None and is_changed_line_run:
        return RunDiagnostic(
            type="baseline-error",
            message="--generate-baseline cannot be combined with --diff, --diff-base, --since, or --changed-ranges.",
            path=str(options.generate_path),
        )
    # Two opposite baseline choices must not silently cancel each other.
    if options.disabled and options.apply_path is not None:
        return RunDiagnostic(
            type="baseline-error",
            message="--no-baseline cannot be combined with --baseline.",
            path=str(options.apply_path),
        )
    # Migration writes a second file rather than converting one, so it needs the destination the user chose for it.
    if options.migrate_path is not None and options.generate_path is None:
        return RunDiagnostic(
            type="baseline-error",
            message="--migrate-baseline requires --generate-baseline=<new path>; the 0.5 file is never converted in place.",
            path=str(options.migrate_path),
        )
    return None


def _generate_baseline_safely(
    *,
    project_root: Path,
    findings: list[Finding],
    diagnostics: list[RunDiagnostic],
    path: Path,
    migrate_path: Path | None,
    force_overwrite: bool,
    declaration_position: Callable[[Finding], int],
    coverage: BaselineCoverage | None = None,
) -> BaselineReport | None:
    """Write the requested baseline, from this run alone or carried across from a 0.5 file, reporting failures in-band.

    Args:
        project_root: Project root the baseline is written for.
        findings: This run's named findings to record.
        diagnostics: Run diagnostics; a baseline failure is appended in place as a baseline-error diagnostic for path.
        path: Destination the new baseline is written to.
        migrate_path: A 0.5 baseline whose reviews are carried into path while the original stays untouched; None generates from this run alone.
        force_overwrite: When true, writing may replace a file at the shared default path that this version would not read, such as a 0.5 baseline;
            otherwise that write is refused.
        declaration_position: Resolver giving the declaration position each finding is named by.
        coverage: Checks lost occurrences before the atomic write.

    Returns:
        Report for the written baseline; None when the destination cannot be overwritten or writing or migration failed, with the reason in
        diagnostics.
    """
    try:
        # Version 0.8 reads only v3, so not even --force may replace this port's own v3 file.
        require_separate_destination(project_root, path)
        # A generate at the shared default path never destroys a 0.5 baseline by accident; --force is the way to mean it.
        require_overwritable_default_path(project_root, path, force_overwrite)
        # A migration re-identifies the 0.5 reviews from this scan and writes them beside the original, which is untouched.
        if migrate_path is not None:
            return migrate_baseline(
                project_root=project_root,
                input_path=migrate_path,
                output_path=path,
                findings=findings,
                declaration_position=declaration_position,
                check=coverage.check if coverage else None,
            )
        return generate_baseline(
            project_root=project_root,
            path=path,
            findings=findings,
            declaration_position=declaration_position,
            check=coverage.check if coverage else None,
        )
    # For example, an unwritable path, or a migration output that is its own input, explains itself without a traceback.
    except BaselineError as exc:
        diagnostics.append(RunDiagnostic(type="baseline-error", message=str(exc), path=str(path)))
        return None


def _apply_baseline_if_present(
    *,
    project_root: Path,
    findings: list[Finding],
    diagnostics: list[RunDiagnostic],
    explicit_path: Path | None,
    scan_scope: str,
    declaration_position: Callable[[Finding], int],
    changed: ChangedRegionSet | None = None,
) -> tuple[BaselineReport | None, dict[int, str]]:
    """Apply reviewed counts from an explicit or discovered baseline.
    A malformed or unreadable baseline becomes a run diagnostic and the scan keeps the findings the file would have hidden.

    Args:
        project_root: Project root whose default baseline is looked up when no explicit path is given.
        findings: This run's named findings; replaced in place with the findings the baseline leaves visible.
        diagnostics: Run diagnostics; baseline errors and identity collisions are appended in place.
        explicit_path: Baseline path the user supplied; None uses the default baseline when that file exists.
        scan_scope: Only full-project coverage allows unmatched reviews to count as resolved.
        declaration_position: Resolver giving the declaration position each finding is named by.
        changed: Optional changed-region set; when active, unchanged occurrences spend reviewed counts before changed ones.

    Returns:
        The applied baseline report and per-finding classifications, or no report and an empty map when no baseline was applied.
    """
    selected_path, source = _resolve_baseline_selection(project_root, explicit_path)
    # With no baseline to apply, findings have no reviewed or new status for the exit gate.
    if selected_path is None:
        return None, {}
    # During a changed-code scan, let untouched occurrences spend baseline credit before newly edited lines.
    is_changed = (lambda finding: is_finding_location_changed(finding, changed)) if (changed is not None and changed.active) else None
    try:
        result = apply_baseline(
            project_root=project_root,
            path=selected_path,
            findings=findings,
            source=source,
            scan_scope=scan_scope,
            declaration_position=declaration_position,
            is_in_changed_region=is_changed,
        )
    # For example, invalid JSON, a 0.5 layout, or another port's file becomes a diagnostic and leaves findings intact.
    except BaselineError as exc:
        diagnostics.append(RunDiagnostic(type="baseline-error", message=str(exc), path=str(selected_path)))
        return None, {}
    diagnostics.extend(review_diagnostics(result.uncertain, is_anything_visible=bool(result.findings)))
    diagnostics.extend(collision_diagnostics(result.collisions))
    findings[:] = result.findings
    return result.report, result.statuses


def collision_diagnostics(collisions: tuple[BaselineCollision, ...]) -> list[RunDiagnostic]:
    """Name every identity shared by multiple declarations so users can identify findings the baseline cannot distinguish.

    No colliding finding is suppressed, so one review cannot hide another declaration's finding.

    Args:
        collisions: Identity collisions found while applying the baseline.

    Returns:
        One baseline-collision diagnostic per collision, each marked as not invalidating the run and naming the identity, subjects, rule and path;
        empty when there are none.
    """
    return [
        RunDiagnostic(
            type="baseline-collision",
            message=(
                f"collision: identity {collision.identity} covers {len(collision.subjects)} declarations of "
                f"{', '.join(collision.subjects)} for rule {collision.rule_id} in {collision.path}; none is suppressed"
            ),
            file_path=collision.path,
            invalidates_run=False,
        )
        for collision in collisions
    ]


def review_diagnostics(uncertain: Sequence[BaselineEntry], *, is_anything_visible: bool) -> list[RunDiagnostic]:
    """Tell the user once that some v3 reviews could not be matched to one declaration.

    Args:
        uncertain: The affected v3 rows this run or hook has to account for.
        is_anything_visible: Whether the run still shows a finding, because otherwise there is nothing to review.

    Returns:
        One baseline-review-required diagnostic that does not invalidate the run; empty when no review is affected.
    """
    withheld = sum(entry.count for entry in uncertain)
    if not withheld:
        return []
    message = (
        f"Cannot confirm declaration ownership for {withheld} Python v3 review(s). Review affected findings or verify the original source and "
        "settings before saving v4 to a separate path."
        if is_anything_visible
        else f"{withheld} Python v3 review(s) match no current finding. There is nothing to review, but Gruff cannot count them as resolved. "
        "Save v4 to a separate path to clear this notice."
    )
    return [RunDiagnostic(type="baseline-review-required", message=message, invalidates_run=False)]


def _resolve_baseline_selection(project_root: Path, explicit_path: Path | None) -> tuple[Path | None, str]:
    """Choose the explicit or default baseline path a user asked the scan to apply.

    Args:
        project_root: Project root whose default baseline file is checked.
        explicit_path: Baseline path the user supplied; when given it is returned without checking that it exists.

    Returns:
        Tuple (path, source) with source explicit or default; the default baseline is returned as its bare file name, and path is None when no default
        baseline file exists.
    """
    if explicit_path is not None:
        return explicit_path, "explicit"
    default_path = default_baseline_path(project_root)
    if not default_path.is_file():
        return None, "default"
    return Path(default_path.name), "default"


def _load_analysis_config(
    *,
    project_root: Path,
    config_path: Path | None,
    no_config: bool,
    registry: RuleRegistry,
    strict_config: bool = False,
) -> tuple[AnalysisConfig, str | None, list[RunDiagnostic], tuple[str, ...]]:
    """Load settings for this request and preserve the config source and warnings for users.

    Args:
        project_root: Project root the config loader searches from.
        config_path: Explicit config path; None lets the loader discover the project config.
        no_config: When true, no config file is read and registry defaults apply; combined with config_path it produces a config-error diagnostic
            instead.
        registry: Rule registry the default configuration is built from.
        strict_config: When true, any problem the loader would record as a warning stops the load with a ConfigError instead.

    Returns:
        Tuple of the effective config, selected config file path, diagnostics list and loader warnings. Without a selected config source, the path is
        None and the config uses registry defaults. The diagnostics list is empty unless no_config conflicts with config_path.
    """
    config = AnalysisConfig.from_registry(registry)
    if no_config and config_path is not None:
        return (
            config,
            None,
            [
                RunDiagnostic(
                    type="config-error",
                    message="--no-config cannot be combined with an explicit --config path.",
                )
            ],
            (),
        )
    if no_config:
        return config, None, [], ()

    loader = ConfigLoader(project_root, config, strict=strict_config)
    loaded_config, source = loader.load(config_path)

    if source is None:
        return loaded_config, None, [], loader.warnings
    # A relative --config path is read from the launch directory, so record its full location.
    # Reports name it relative to the project root, which may be a different directory.
    return loaded_config, str(source if source.is_absolute() else Path.cwd() / source), [], loader.warnings


def _parse_sources(
    source_files: tuple[SourceFile, ...],
    deep_scan_budget: DeepScanBudget,
) -> tuple[list[AnalysisUnit], tuple[str, ...], list[RunDiagnostic]]:
    """Parse discovered files and retain parse failures for the final CLI report.

    Args:
        source_files: Discovered files in scan order.
        deep_scan_budget: Line and byte budget the parser applies to each file.

    Returns:
        The tuple contains one unit per source file, the paths of units without fatal parser diagnostics, and file-tagged parser diagnostics.
        Coverage includes non-Python files read as text and Python files whose deep scan was skipped. Non-fatal diagnostics leave the run valid.
    """
    parser = PythonFileParser()
    units: list[AnalysisUnit] = []
    diagnostics: list[RunDiagnostic] = []
    scanned_paths: list[str] = []

    for source_file in source_files:
        unit = parser.parse(source_file, deep_scan_budget)
        units.append(unit)
        if not unit.has_parse_errors():
            scanned_paths.append(source_file.display_path)
        diagnostics.extend(
            RunDiagnostic(
                type=diagnostic.type,
                message=diagnostic.message,
                file_path=source_file.display_path,
                line=diagnostic.line,
                invalidates_run=False if diagnostic.non_fatal else None,
            )
            for diagnostic in unit.diagnostics
        )

    return units, tuple(scanned_paths), diagnostics


def _missing_path_diagnostics(missing_paths: tuple[str, ...]) -> list[RunDiagnostic]:
    """Turn requested paths that do not exist into diagnostics users can act on.

    Args:
        missing_paths: Requested paths that discovery could not find.

    Returns:
        One missing-path diagnostic per path; empty when every requested path exists.
    """
    return [RunDiagnostic(type="missing-path", message="path not found", path=missing) for missing in missing_paths]


def _parse_suppressions(
    units: list[AnalysisUnit],
    registry: RuleRegistry,
) -> dict[str, ParsedSuppressions]:
    """Parse inline suppression directives before findings are prepared for the user.

    Args:
        units: Parsed units; a unit with no source or a bounded deep scan is skipped.
        registry: Rule registry whose full rule list, disabled rules included, defines the rule ids a directive may name.

    Returns:
        Parsed directives keyed by display path; skipped units have no entry.
    """
    known_rule_ids = frozenset(rule.definition().id for rule in registry.all())
    return {
        unit.file.display_path: parse_suppressions(
            unit.source,
            known_rule_ids=known_rule_ids,
        )
        for unit in units
        if unit.source and not unit.is_deep_scan_bounded()
    }


def _suppression_diagnostics(
    suppressions_by_file: dict[str, ParsedSuppressions],
) -> list[RunDiagnostic]:
    """Expose malformed or unknown suppression directives alongside scan findings.

    Args:
        suppressions_by_file: Parsed suppression directives keyed by display path.

    Returns:
        Parser diagnostics with file paths and lines. Unknown rules warn without stopping the run. Malformed directives remain fatal.
    """
    diagnostics: list[RunDiagnostic] = []
    for file_path, suppressions in suppressions_by_file.items():
        diagnostics.extend(
            RunDiagnostic(
                type=diagnostic.type,
                message=diagnostic.message,
                file_path=file_path,
                line=diagnostic.line,
                invalidates_run=False if diagnostic.type == "suppression-unknown-rule" else None,
            )
            for diagnostic in suppressions.diagnostics
        )
    return diagnostics


def compute_exit_code(
    findings: list[Finding],
    diagnostics: list[RunDiagnostic],
    fail_threshold: FailThreshold,
    *,
    min_confidence: Confidence = Confidence.LOW,
    new_statuses: Mapping[int, str] | None = None,
) -> int:
    """Turn the scan's diagnostics and findings into the status returned to the caller.
    Fatal diagnostics take precedence. Presentation filters do not affect the severity or new-finding gates.

    Args:
        findings: Findings remaining after suppression, baseline and changed-region handling, before display filtering.
        diagnostics: Run-level diagnostics (config errors, parse failures, missing paths).
        fail_threshold: Effective failure threshold after any command-specific configuration override.
        min_confidence: Lowest confidence that reaches the severity gate.
        new_statuses: Applied baseline classifications. None or an empty map leaves only the severity and confidence gate.

    Returns:
        2 for invalidating diagnostics, 1 for a finding that reaches either gate, and 0 otherwise.
    """
    # An unreadable input is a failed scan even if no findings are available to gate on.
    if any(diagnostic.invalidates_run is not False for diagnostic in diagnostics):
        return 2
    # Any retained finding can block CI, including one hidden by the eventual display filter.
    for finding in findings:
        # Unreviewed findings under an applied baseline (new, collision, or baseline-ineligible) trigger --fail-on-new.
        if new_statuses is not None and is_unreviewed_baseline_status(new_statuses.get(id(finding))):
            return 1
        # The ordinary gate requires both the chosen severity and the minimum confidence.
        if fail_threshold.is_triggered_by(finding.severity) and finding.confidence.meets(min_confidence):
            return 1
    return 0


def _apply_deep_scan_budget_override(
    config: AnalysisConfig,
    value: str,
) -> AnalysisConfig:
    """Apply the atomic CLI budget after config so both limits share provenance.

    Args:
        config: Effective configuration after the config file is applied.
        value: Deep-scan budget option value: empty keeps the configured budget, off disables the budget while keeping the configured limits, and
            LINES:BYTES enables the budget with both limits set.

    Returns:
        The config unchanged when value is empty; otherwise a copy whose deep-scan budget carries the CLI override.

    Raises:
        ConfigError: When value is not empty, not off, and not two positive integers in LINES:BYTES form.
    """
    if value == "":
        return config
    current = config.deep_scan_budget
    if value == "off":
        return config.with_deep_scan_budget(
            DeepScanBudget(
                enabled=False,
                max_lines=current.max_lines,
                max_bytes=current.max_bytes,
                override="cli",
            )
        )
    parts = value.split(":")
    if len(parts) != 2:
        raise ConfigError("--deep-scan-budget must be two positive integers as LINES:BYTES, or off.")
    try:
        max_lines, max_bytes = (int(part) for part in parts)
    except ValueError as exc:
        raise ConfigError("--deep-scan-budget must be two positive integers as LINES:BYTES, or off.") from exc
    if max_lines <= 0 or max_bytes <= 0:
        raise ConfigError("--deep-scan-budget must be two positive integers as LINES:BYTES, or off.")
    return config.with_deep_scan_budget(
        DeepScanBudget(
            enabled=True,
            max_lines=max_lines,
            max_bytes=max_bytes,
            override="cli",
        )
    )
