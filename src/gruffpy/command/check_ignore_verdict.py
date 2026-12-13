"""Explain source discovery's ignore decisions for ``gruff-py check-ignore``.

The command uses the scan's config and ignore policy without running rules. For example, an existing file named directly
gets the same ignore treatment as an explicit file operand to ``analyse``.
Verdicts retain the caller's path spelling for terminal output and coding-agent hooks.
"""

import json
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from gruffpy.command.init_config import existing_config_source
from gruffpy.config.analysis_config import AnalysisConfig
from gruffpy.config.loader import ConfigLoader
from gruffpy.rule.registry import RuleRegistry
from gruffpy.source.discovery import LaunchExclusions, SourceDiscovery


@dataclass(frozen=True, slots=True)
class CheckIgnoreVerdict:
    """One path's ignore verdict.

    Attributes:
        path: The path exactly as supplied on the command line.
        ignored: Whether gruff would skip this path.
        source: The ignore source when ignored (``config``/``gitignore``/
            ``default``/``generated``), else ``None``.
        pattern: The matched glob/directory/filename when applicable, else ``None``.
    """

    path: str
    ignored: bool
    source: str | None = None
    pattern: str | None = None

    def to_dict(self) -> dict[str, object]:
        """Return the JSON-serialisable verdict mapping.

        Returns:
            Mapping with path, ignored, source and pattern; absent source or pattern metadata remains None and serialises to JSON null.
        """
        return {
            "path": self.path,
            "ignored": self.ignored,
            "source": self.source,
            "pattern": self.pattern,
        }


def classify_paths(
    *,
    project_root: Path,
    paths: Sequence[str],
    config_path: Path | None,
    no_config: bool,
    targets: Sequence[str] | None = None,
) -> list[CheckIgnoreVerdict]:
    """Classify each path against the same ignore engine ``analyse`` uses.

    Args:
        project_root: Directory the ignore decision is resolved against.
        paths: Paths to classify, echoed verbatim into the verdicts.
        targets: Discovery operands relative to project_root or absolute, paired with paths in input order.
            None or an empty sequence classifies paths as typed.
        config_path: Explicit config path, or ``None`` for auto-discovery.
        no_config: When true, skip config loading (no ``paths.ignore``).

    Returns:
        One verdict per input path, in input order.

    Raises:
        ConfigError: When config loading fails (propagated to the CLI for exit 2).
        ValueError: When a nonempty targets sequence has a different length from paths.
    """
    launch = launch_exclusions(project_root, config_path, no_config)
    if launch and launch.nested_patterns is not None:
        patterns = launch.nested_patterns
    else:
        patterns = _load_ignore_patterns(project_root=project_root, config_path=config_path, no_config=no_config)
    discovery = SourceDiscovery(project_root, launch_exclusions=launch)
    verdicts: list[CheckIgnoreVerdict] = []
    for raw_path, target in zip(paths, targets or paths, strict=True):
        ignored = discovery.classify(target, configured_ignore_patterns=patterns)
        if ignored is None:
            verdicts.append(CheckIgnoreVerdict(path=raw_path, ignored=False))
        else:
            verdicts.append(
                CheckIgnoreVerdict(
                    path=raw_path,
                    ignored=True,
                    source=ignored.source,
                    pattern=ignored.pattern,
                )
            )
    return verdicts


def launch_exclusions(project_root: Path, config_path: Path | None, no_config: bool) -> LaunchExclusions | None:
    """Keep outer ignore patterns anchored to the launch directory when scanning a nested project.

    Args:
        project_root: Nearest project marker selected for the targets.
        config_path: Explicit configuration file, if supplied.
        no_config: Skip both project and launch policy when true.

    Returns:
        The two projects' exclusions, or None when launch policy does not affect the scan.
    """
    launch = Path.cwd()
    if no_config or project_root == launch or not project_root.is_relative_to(launch):
        return None
    explicit_launch = False
    if config_path is not None:
        discovered = existing_config_source(launch)
        try:
            explicit_launch = discovered is not None and config_path.samefile(discovered)
        except OSError:
            # Leave missing or unreadable config diagnostics to the normal loader.
            return None
        if not explicit_launch and config_path.absolute().parent != launch:
            return None
    patterns = _load_ignore_patterns(project_root=launch, config_path=config_path, no_config=False)
    prefix = project_root.relative_to(launch).as_posix()
    # Explicitly naming the discovered config must not apply its globs again relative to the child.
    if explicit_launch:
        nested = _load_ignore_patterns(project_root=project_root, config_path=None, no_config=False)
        return LaunchExclusions(prefix, patterns, nested)
    return LaunchExclusions(prefix, patterns) if patterns else None


def _load_ignore_patterns(
    *,
    project_root: Path,
    config_path: Path | None,
    no_config: bool,
) -> tuple[str, ...]:
    """Resolve the configured paths.ignore patterns that check-ignore passes to SourceDiscovery.classify.

    User config is loaded over the built-in rule defaults.

    Args:
        project_root: Directory the config loader searches for gruff-py YAML or pyproject.toml settings when no explicit config path is given.
        config_path: Explicit config file to load instead of project-root discovery, or None to discover config under project_root.
        no_config: When true, skip config loading entirely so no configured ignore patterns apply.

    Returns:
        The configured ignore patterns in the order the config lists them; an empty tuple when no_config is set, project-root discovery finds no
        config file, or the loaded config declares no paths.ignore entries.
    """
    if no_config:
        return ()
    base = AnalysisConfig.from_registry(RuleRegistry.defaults())
    loader = ConfigLoader(project_root, base)
    loaded, _source = loader.load(config_path)
    return loaded.ignored_path_patterns


def render_check_ignore_json(verdicts: Sequence[CheckIgnoreVerdict]) -> str:
    """Render verdicts as the agent-facing JSON array contract.

    Args:
        verdicts: Verdicts to serialise (ignored and non-ignored alike).

    Returns:
        Indented JSON array with a trailing newline.
    """
    return json.dumps([verdict.to_dict() for verdict in verdicts], indent=4) + "\n"


def render_check_ignore_text(verdicts: Sequence[CheckIgnoreVerdict]) -> str:
    """Render verdicts as ``git check-ignore``-style text (ignored paths only).

    Each ignored path is printed as ``<path>\\t<source>:<pattern>`` (or
    ``<path>\\t<source>`` when no pattern applies). Non-ignored paths are omitted.

    Args:
        verdicts: Verdicts to render.

    Returns:
        Newline-terminated text, empty when nothing is ignored.
    """
    lines: list[str] = []
    for verdict in verdicts:
        if not verdict.ignored:
            continue
        if verdict.pattern is not None:
            lines.append(f"{verdict.path}\t{verdict.source}:{verdict.pattern}")
        else:
            lines.append(f"{verdict.path}\t{verdict.source}")
    return "".join(f"{line}\n" for line in lines)


def check_ignore_exit_code(verdicts: Sequence[CheckIgnoreVerdict]) -> int:
    """Return the ``git check-ignore``-style exit code.

    Args:
        verdicts: Verdicts produced for the run.

    Returns:
        ``0`` when at least one path is ignored, otherwise ``1``. The CLI maps
        usage/config errors to ``2`` before calling this.
    """
    return 0 if any(verdict.ignored for verdict in verdicts) else 1
