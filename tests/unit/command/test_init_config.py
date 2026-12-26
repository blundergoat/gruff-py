"""User config generation, preservation, and fail-closed command tests.

Users reach this path through ``gruff-py init`` when creating or canonically
regenerating project settings. The suite pins full semantic round-trips,
alternate-source refusal, atomic failure behavior, and the family seed.
"""

import os
import stat
import threading
from pathlib import Path

import pytest
import yaml

from gruffpy.command import init_config
from gruffpy.command.init_config import (
    DEFAULT_INIT_IGNORED_PATH_PATTERNS,
    existing_config_source,
    render_default_config_yaml,
)
from gruffpy.config.analysis_config import (
    AnalysisConfig,
)
from gruffpy.config.exceptions import ConfigError
from gruffpy.config.loader import ConfigLoader
from gruffpy.rule.registry import RuleRegistry

_FAMILY_ACCEPTED_ABBREVIATIONS = (
    "age",
    "app",
    "db",
    "fs",
    "id",
    "io",
    "key",
    "log",
    "max",
    "min",
    "now",
    "raw",
    "rx",
    "tx",
    "ui",
    "url",
)

# Mode `open()` requests for a new file before the process umask narrows it.
_NEW_FILE_BASE_MODE = 0o666
# A deliberate non-default mode a user would set on their own config.
_USER_CHOSEN_TARGET_MODE = 0o640

_FULLY_CUSTOMISED_YAML = (
    "schemaVersion: gruff-py.config.v0.1\n"
    "minimumPythonVersion: '3.12'\n"
    "minimumSeverity: warning\n"
    "failOn:\n  analyse: error\n  report: warning\n  dashboard: advisory\n"
    "outputVolumeHintThreshold: 7\n"
    "paths:\n  ignore:\n    - custom/**\n"
    "allowlists:\n"
    "  acceptedAbbreviations:\n    - biz\n"
    "  deadCode:\n"
    "    symbols:\n    - retained_symbol\n"
    "    decorators:\n    - retained_decorator\n"
    "    paths:\n    - retained/**\n"
    "selection:\n"
    "  tiers:\n    - v0.1\n"
    "  pillars:\n    - security\n"
    "  rules:\n    - security.weak-crypto\n"
    "  excludePillars:\n    - naming\n"
    "  excludeRules:\n    - security.ssrf\n"
    "rules:\n"
    "  size.file-length:\n"
    "    enabled: false\n"
    "    threshold: 777\n"
    "    severity: warning\n"
    "  test-quality.excessive-mocking:\n"
    "    enabled: false\n"
    "    thresholds:\n"
    "      maxMocks: 9\n"
    "  naming.short-variable:\n"
    "    enabled: true\n"
    "    options:\n"
    "      acceptedShortNames:\n"
    "      - ready\n"
)

_DIFFERENT_CONFIG_SOURCES = (
    (
        ".gruff.yaml",
        "schemaVersion: gruff-py.config.v0.1\n",
        "migrate-config",
    ),
    (
        "pyproject.toml",
        '[tool.gruff-py]\nschemaVersion = "gruff-py.config.v0.1"\n',
        "TOML",
    ),
    (
        "pyproject.toml",
        '[tool.gruff]\nschemaVersion = "gruff-py.config.v0.1"\n',
        "TOML",
    ),
)


def _strict_loaded_config(project_root: Path) -> AnalysisConfig:
    """Load the user's active config with every warning promoted to failure.

    Args:
        project_root: Temporary project whose discovered config should be loaded.

    Returns:
        Resolved config, using registry defaults when no config is found or its YAML section is empty.
    """
    defaults = AnalysisConfig.from_registry(RuleRegistry.defaults())
    loaded, _ = ConfigLoader(project_root, defaults, strict=True).load()
    return loaded


def test_render_default_config_yaml_starts_with_header() -> None:
    """Open the rendered default config with its title comment.

    Returns:
        None after the assertion passes.
    """
    rendered = render_default_config_yaml()
    assert rendered.startswith("# gruff-py configuration - .gruff-py.yaml\n")


def test_render_default_config_yaml_round_trips_through_loader(tmp_path: Path) -> None:
    """Load the rendered default config, found as the project's .gruff-py.yaml, back to exactly the defaults it was rendered from.

    Args:
        tmp_path: Project root that receives the rendered config.

    Returns:
        None after the assertions pass.
    """
    target = tmp_path / ".gruff-py.yaml"
    target.write_text(render_default_config_yaml())

    defaults = AnalysisConfig.from_registry(RuleRegistry.defaults()).with_ignored_path_patterns(DEFAULT_INIT_IGNORED_PATH_PATTERNS)
    loader = ConfigLoader(tmp_path, defaults)
    loaded, source = loader.load()

    assert source == target
    assert loaded == defaults


def test_uncommented_starter_loads_only_the_example(tmp_path: Path) -> None:
    """Enable the starter example in a clean project.

    Args:
        tmp_path: Directory receiving the generated config.

    Returns:
        None. Checks the actual limit and severity read by the strict loader.
    """
    text = render_default_config_yaml()
    assert set(yaml.safe_load(text)) == {"schemaVersion", "paths", "allowlists"}
    (tmp_path / ".gruff-py.yaml").write_text(text.replace("# rules:", "rules:").replace("\n#   ", "\n  "))
    settings = _strict_loaded_config(tmp_path).rules["size.file-length"]
    assert settings.severity_threshold is not None
    assert settings.severity_threshold.threshold == 800
    assert settings.severity_threshold.severity.value == "warning"


def test_render_default_config_yaml_prefills_starter_ignore_patterns() -> None:
    """Prefill the rendered config's ignore list with the starter patterns, in order, without ignoring .github/.

    Returns:
        None after the assertions pass.
    """
    expected_patterns = [
        ".agents/",
        ".antigravitycli/",
        ".claude/",
        ".codex/",
        ".goat-flow/",
        "tests/fixtures/**",
    ]
    document = yaml.safe_load(render_default_config_yaml())
    assert document["paths"]["ignore"] == expected_patterns
    assert document["paths"]["ignore"] == list(DEFAULT_INIT_IGNORED_PATH_PATTERNS)
    assert ".github/" not in document["paths"]["ignore"]
    assert ".github/**" not in document["paths"]["ignore"]


def test_render_default_config_yaml_omits_the_removed_secret_previews_key() -> None:
    """Keep secretPreviews out of the generated config's allowlists section.

    Returns:
        None after the assertion passes.
    """
    document = yaml.safe_load(render_default_config_yaml())

    assert "secretPreviews" not in document["allowlists"]


def test_force_reports_removed_fields_and_keeps_the_override(tmp_path: Path) -> None:
    """Refresh an older generated block after editing the threshold.

    Args:
        tmp_path: Temporary project holding a valid old starter.

    Returns:
        None. Checks the dropped names and the remaining threshold pair.
    """
    path = tmp_path / ".gruff-py.yaml"
    path.write_text(
        "schemaVersion: gruff-py.config.v0.1\nfailOn:\n  analyse: advisory\n"
        "rules:\n  size.file-length:\n    enabled: true\n    threshold: 77\n    severity: error\n"
    )
    removed: list[str] = []
    init_config.initialise_project_config(tmp_path, force=True, removed=removed)
    assert removed == ["failOn.analyse", "rules.size.file-length.enabled"]
    assert yaml.safe_load(path.read_text())["rules"] == {"size.file-length": {"threshold": 77, "severity": "error"}}


def test_existing_config_source_returns_none_for_empty_directory(tmp_path: Path) -> None:
    """Find no existing config in an empty directory.

    Args:
        tmp_path: Empty project root.

    Returns:
        None. Checks that config discovery returns None for an empty project.
    """
    assert existing_config_source(tmp_path) is None


def test_existing_config_source_finds_modern_yaml(tmp_path: Path) -> None:
    """Find a .gruff-py.yaml file as the existing config.

    Args:
        tmp_path: Project root where the test writes a minimal .gruff-py.yaml.

    Returns:
        None. Checks that discovery returns the .gruff-py.yaml path.
    """
    target = tmp_path / ".gruff-py.yaml"
    target.write_text("rules: {}\n")
    assert existing_config_source(tmp_path) == target


def test_existing_config_source_finds_legacy_yaml(tmp_path: Path) -> None:
    """Find a legacy .gruff.yaml file as the existing config.

    Args:
        tmp_path: Project root where the test writes a minimal .gruff.yaml.

    Returns:
        None. Checks that discovery returns the legacy .gruff.yaml path.
    """
    target = tmp_path / ".gruff.yaml"
    target.write_text("rules: {}\n")
    assert existing_config_source(tmp_path) == target


def test_existing_config_source_finds_pyproject_table(tmp_path: Path) -> None:
    """Find a pyproject.toml with a tool.gruff-py table as the existing config.

    Args:
        tmp_path: Project root where the test writes pyproject.toml with a tool.gruff-py table.

    Returns:
        None. Checks that discovery returns pyproject.toml when it contains a tool.gruff-py table.
    """
    target = tmp_path / "pyproject.toml"
    target.write_text("[tool.gruff-py]\nminimumPythonVersion = '3.11'\n")
    assert existing_config_source(tmp_path) == target


def test_existing_config_source_finds_legacy_pyproject_table(tmp_path: Path) -> None:
    """Find a pyproject.toml with a legacy tool.gruff table as the existing config.

    Args:
        tmp_path: Project root where the test writes pyproject.toml with an empty tool.gruff table.

    Returns:
        None. Checks that discovery returns pyproject.toml even when its legacy tool.gruff table is empty.
    """
    target = tmp_path / "pyproject.toml"
    target.write_text("[tool.gruff]\n")
    assert existing_config_source(tmp_path) == target


def test_existing_config_source_ignores_pyproject_without_gruff_table(tmp_path: Path) -> None:
    """Find no existing config in a pyproject.toml without a gruff table.

    Args:
        tmp_path: Project root where the test writes pyproject.toml containing only a project table.

    Returns:
        None. Checks that a pyproject.toml with only a project table yields no config source.
    """
    (tmp_path / "pyproject.toml").write_text("[project]\nname = 'demo'\n")
    assert existing_config_source(tmp_path) is None


def test_existing_config_source_reports_unparseable_pyproject(tmp_path: Path) -> None:
    """Report an unparseable pyproject.toml as the existing config rather than skipping it.

    Args:
        tmp_path: Project root where the test writes pyproject.toml containing invalid TOML.

    Returns:
        None. Checks that discovery returns the pyproject.toml path despite invalid TOML.
    """
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text("this is = not = valid toml\n[[")
    assert existing_config_source(tmp_path) == pyproject


@pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0,
    reason="chmod 0 read-denial only enforced on POSIX as a non-root user.",
)
def test_existing_config_source_reports_unreadable_pyproject(tmp_path: Path) -> None:
    """Report an unreadable pyproject.toml as the existing config rather than skipping it.

    Skipped where read denial is not enforced: without os.geteuid or when running as root.

    Args:
        tmp_path: Project root where the test writes pyproject.toml and removes every permission during the check.

    Returns:
        None after the assertion passes and user read/write permission is restored.
    """
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text("[tool.gruff-py]\n")
    pyproject.chmod(0)
    try:
        assert existing_config_source(tmp_path) == pyproject
    finally:
        pyproject.chmod(stat.S_IRUSR | stat.S_IWUSR)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="this system has no named pipes")
def test_existing_config_source_skips_a_pyproject_that_is_a_pipe(tmp_path: Path) -> None:
    """Leave a pipe alone, because reading it waits for a writer that may never come.

    Args:
        tmp_path: Project root whose pyproject.toml is a pipe.

    Returns:
        None. Checks that the lookup ends and finds no config source.
    """
    os.mkfifo(tmp_path / "pyproject.toml")
    sources: list[Path | None] = []
    # A thread that may be left behind keeps a blocked read out of the test run.
    reader = threading.Thread(target=lambda: sources.append(existing_config_source(tmp_path)), daemon=True)
    reader.start()
    reader.join(timeout=5)
    assert sources == [None]


@pytest.mark.skipif(os.name == "nt", reason="Windows has no null device file")
def test_init_force_refuses_a_target_that_links_to_a_device(tmp_path: Path) -> None:
    """Refuse a device instead of reading it, because that may never end. The null device stands in for an endless one.

    Args:
        tmp_path: Project root whose .gruff-py.yaml links to the null device.

    Returns:
        None. Checks that init reports the problem and keeps the link.
    """
    target = tmp_path / ".gruff-py.yaml"
    target.symlink_to(os.devnull)
    with pytest.raises(ConfigError, match="not a regular file"):
        init_config.initialise_project_config(tmp_path, force=True)
    assert target.is_symlink()


def test_rendered_accepted_abbreviation_seed_matches_family_contract() -> None:
    """Keep the universal naming seed visible with replace-not-merge guidance.

    Returns:
        None. Checks the seed values and the guidance immediately above acceptedAbbreviations.
    """
    rendered = render_default_config_yaml()
    document = yaml.safe_load(rendered)
    accepted_key = "  acceptedAbbreviations:"
    accepted_key_index = rendered.splitlines().index(accepted_key)
    lines = rendered.splitlines()

    assert document["allowlists"]["acceptedAbbreviations"] == list(_FAMILY_ACCEPTED_ABBREVIATIONS)
    assert lines[accepted_key_index - 2] == ("  # acceptedAbbreviations lets naming rules accept project vocabulary.")
    assert lines[accepted_key_index - 1] == ("  # Configured values replace this seed; they do not merge with it.")


def test_init_force_preserves_all_supported_semantics(tmp_path: Path) -> None:
    """Keep every loaded user setting equal after canonical regeneration.

    Args:
        tmp_path: Project where the test writes a valid target with custom values across several config surfaces.

    Returns:
        None. Checks that forced init returns the original path and that the reloaded config equals the original.
    """
    target = tmp_path / ".gruff-py.yaml"
    target.write_text(_FULLY_CUSTOMISED_YAML)
    before = _strict_loaded_config(tmp_path)

    written_target = init_config.initialise_project_config(tmp_path, force=True)
    after = _strict_loaded_config(tmp_path)

    assert written_target == target
    assert after == before
    assert after.display_floor is not None
    assert after.display_floor.value == "warning"


@pytest.mark.skipif(os.name != "posix", reason="umask-derived modes only apply on POSIX.")
@pytest.mark.parametrize("active_umask", (0o022, 0o077), ids=("umask-022", "umask-077"))
def test_init_generates_the_same_mode_as_every_other_config_writer(
    tmp_path: Path,
    active_umask: int,
) -> None:
    """Match the mode a plain write produces, rather than mkstemp's private 0600.
    Temporarily change the process umask and restore it even if the check fails.

    Args:
        tmp_path: Empty project so init takes the first-time branch.
        active_umask: Process umask under which both writers create their file.

    Returns:
        None after the assertions pass and the previous process umask is restored.
    """
    previous_umask = os.umask(active_umask)
    try:
        written_target = init_config.initialise_project_config(tmp_path, force=False)
        plain_write = tmp_path / "written-the-ordinary-way.yaml"
        plain_write.write_text("compare: mode\n")

        init_mode = stat.S_IMODE(written_target.stat().st_mode)
        assert init_mode == stat.S_IMODE(plain_write.stat().st_mode)
        assert init_mode == _NEW_FILE_BASE_MODE & ~active_umask
    finally:
        os.umask(previous_umask)


@pytest.mark.skipif(os.name != "posix", reason="umask-derived modes only apply on POSIX.")
def test_init_force_preserves_an_existing_target_mode(tmp_path: Path) -> None:
    """Keep a user's deliberate config permissions across canonical regeneration.

    Args:
        tmp_path: Project where the test sets a chosen mode on the existing config file.

    Returns:
        None. Checks that forced init preserves the target's chosen file mode.
    """
    target = tmp_path / ".gruff-py.yaml"
    target.write_text(_FULLY_CUSTOMISED_YAML)
    target.chmod(_USER_CHOSEN_TARGET_MODE)

    written_target = init_config.initialise_project_config(tmp_path, force=True)

    assert stat.S_IMODE(written_target.stat().st_mode) == _USER_CHOSEN_TARGET_MODE


@pytest.mark.parametrize(
    ("source_name", "source_text", "expected_guidance"),
    _DIFFERENT_CONFIG_SOURCES,
    ids=("legacy-yaml", "modern-toml", "legacy-toml"),
)
def test_init_force_rejects_different_source(
    tmp_path: Path,
    source_name: str,
    source_text: str,
    expected_guidance: str,
) -> None:
    """Leave an authoritative non-target source untouched and create no YAML.

    Args:
        tmp_path: Project containing the alternate source.
        source_name: Legacy YAML or pyproject.toml filename that init discovers.
        source_text: Original config text that must remain unchanged after refusal.
        expected_guidance: Pattern matched against the ConfigError message for this source format.

    Returns:
        None. Checks the refusal message, the unchanged source text, and the absence of a .gruff-py.yaml target.
    """
    source = tmp_path / source_name
    source.write_text(source_text)

    with pytest.raises(ConfigError, match=expected_guidance):
        init_config.initialise_project_config(tmp_path, force=True)

    assert source.read_text() == source_text
    assert not (tmp_path / ".gruff-py.yaml").exists()


def test_init_force_rejects_invalid_target_without_changing_bytes(tmp_path: Path) -> None:
    """Keep a target's text unchanged when force regeneration rejects an unknown config key.

    Args:
        tmp_path: Project containing a target with an unknown config surface.

    Returns:
        None. Checks the refusal message and verifies that the invalid target's text is unchanged.
    """
    target = tmp_path / ".gruff-py.yaml"
    original = "schemaVersion: gruff-py.config.v0.1\nunknownSurface: keep-me\n"
    target.write_text(original)

    with pytest.raises(ConfigError, match="left unchanged"):
        init_config.initialise_project_config(tmp_path, force=True)

    assert target.read_text() == original


def test_init_force_rejects_rendered_semantic_change_before_replace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Keep the original target when rendered YAML reloads differently.

    Args:
        tmp_path: Project containing a valid fully customised target.
        monkeypatch: Fixture that substitutes a valid but semantically different render.

    Returns:
        None. Checks the semantic-validation error, the unchanged target text, and cleanup of the staged YAML.
    """
    target = tmp_path / ".gruff-py.yaml"
    target.write_text(_FULLY_CUSTOMISED_YAML)
    original = target.read_text()
    different_rendered_config = render_default_config_yaml()

    def render_different_config(resolved_config: AnalysisConfig) -> str:
        """Model a renderer that silently discards the user's settings.

        Args:
            resolved_config: Loaded settings deliberately ignored by the broken render.

        Returns:
            Valid starter YAML with different user-visible semantics.
        """
        del resolved_config
        return different_rendered_config

    monkeypatch.setattr(
        init_config,
        "render_resolved_config_yaml",
        render_different_config,
        raising=False,
    )

    with pytest.raises(ConfigError, match="semantic validation"):
        init_config.initialise_project_config(tmp_path, force=True)

    assert target.read_text() == original
    assert list(tmp_path.glob(".gruff-py.yaml.*.yaml")) == []


def test_init_force_atomic_replace_failure_keeps_original_target(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Keep the user file intact when the final filesystem replace fails.

    Args:
        tmp_path: Project containing a valid target before replacement.
        monkeypatch: Fixture that models a filesystem replace error.

    Returns:
        None. Checks the replacement error, the unchanged target text, and cleanup of the staged YAML.
    """
    target = tmp_path / ".gruff-py.yaml"
    target.write_text(_FULLY_CUSTOMISED_YAML)
    original = target.read_text()

    def deny_user_config_replacement(staged_config_path: Path, user_config_path: Path) -> None:
        """Model a user filesystem that refuses the final atomic rename.

        Args:
            staged_config_path: Valid temporary config awaiting the rename.
            user_config_path: Existing user file that must remain byte-identical.

        Returns:
            Never returns. Raises OSError to simulate a denied replacement.

        Raises:
            OSError: Always, as if filesystem permissions denied the replacement.
        """
        del staged_config_path, user_config_path
        raise OSError("replace denied")

    monkeypatch.setattr(
        init_config.os,
        "replace",
        deny_user_config_replacement,
        raising=False,
    )

    with pytest.raises(ConfigError, match="Unable to replace"):
        init_config.initialise_project_config(tmp_path, force=True)

    assert target.read_text() == original
    assert list(tmp_path.glob(".gruff-py.yaml.*.yaml")) == []
