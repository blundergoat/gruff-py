"""User-facing warning and strict-error contracts for rule configuration.

Normal scans continue with unsupported rule keys removed and explain what was
ignored. Strict scans stop on the same exact key without claiming it was
ignored, so CI users never mistake a rejected config for an applied one.
"""

from pathlib import Path

import pytest

from gruffpy.config.analysis_config import AnalysisConfig
from gruffpy.config.exceptions import ConfigError
from gruffpy.config.loader import ConfigLoader
from gruffpy.rule.registry import RuleRegistry

_LEGACY_COGNITIVE_YAML = (
    "schemaVersion: gruff-py.config.v0.1\nrules:\n  complexity.cognitive:\n    enabled: true\n    thresholds:\n      warning: 15\n      error: 30\n"
)

_CUSTOM_MIN_FIELDS = 6
_UNKNOWN_OPTION_WITH_VALID_SIBLING_YAML = (
    "schemaVersion: gruff-py.config.v0.1\n"
    "rules:\n"
    "  docs.dataclass-attributes:\n"
    "    options:\n"
    f"      min_fields: {_CUSTOM_MIN_FIELDS}\n"
    "      allowBullet: false\n"
)


def _defaults() -> AnalysisConfig:
    """Build the analysis config the registry's defaults produce.

    Returns:
        The default configuration.
    """
    return AnalysisConfig.from_registry(RuleRegistry.defaults())


def _write_yaml(tmp_path: Path, body: str) -> None:
    """Write raw text as the project's .gruff-py.yaml, adding no schema line.

    Args:
        tmp_path: Project root that receives the config.
        body: Complete config text.

    Returns:
        None. Writes the supplied text to .gruff-py.yaml, replacing any existing contents.
    """
    (tmp_path / ".gruff-py.yaml").write_text(body)


def test_legacy_tiered_thresholds_warn_and_rule_keeps_defaults(tmp_path: Path):
    """Warn twice for legacy warning and error tiers loaded from .gruff-py.yaml, and leave the cognitive rule at its defaults.

    Args:
        tmp_path: Project root whose config gives the cognitive rule legacy warning and error tiers.

    Returns:
        None. Checks the YAML source, two warnings and retention of the cognitive rule defaults.
    """
    _write_yaml(tmp_path, _LEGACY_COGNITIVE_YAML)
    loader = ConfigLoader(tmp_path, _defaults())
    config, source = loader.load()
    assert source == tmp_path / ".gruff-py.yaml"
    assert len(loader.warnings) == 2
    assert config.rules["complexity.cognitive"] == _defaults().rules["complexity.cognitive"]


def test_legacy_threshold_warning_lists_accepted_keys_and_migration_hint(tmp_path: Path):
    """Name the unknown tier key, the accepted keys and the migrate-config command in the first warning, which mentions TOML, not init --force.

    Args:
        tmp_path: Project root whose config gives the cognitive rule legacy warning and error tiers.

    Returns:
        None. Checks the first warning for the unknown tier key, accepted keys and TOML migration guidance.
    """
    _write_yaml(tmp_path, _LEGACY_COGNITIVE_YAML)
    loader = ConfigLoader(tmp_path, _defaults())
    loader.load()
    first = loader.warnings[0]
    assert 'Unknown threshold "rules.complexity.cognitive.thresholds.warning"' in first
    assert 'Accepted keys for "rules.complexity.cognitive": enabled, threshold, severity' in first
    assert "gruff-py migrate-config --output" in first
    assert "TOML" in first
    assert "init --force" not in first


def test_legacy_tiered_thresholds_raise_under_strict(tmp_path: Path):
    """Raise a ConfigError under strict loading that names the unknown tier key, includes the Accepted keys label and never says ignored.

    Args:
        tmp_path: Project root whose config gives the cognitive rule legacy warning and error tiers.

    Returns:
        None. Checks that the strict error names the unknown tier key, includes the Accepted keys label and omits the word ignored.
    """
    _write_yaml(tmp_path, _LEGACY_COGNITIVE_YAML)
    loader = ConfigLoader(tmp_path, _defaults(), strict=True)
    with pytest.raises(ConfigError) as excinfo:
        loader.load()
    message = str(excinfo.value)
    assert 'Unknown threshold "rules.complexity.cognitive.thresholds.warning"' in message
    assert "Accepted keys" in message
    # The lenient consequence must not leak into the abort-path error text.
    assert "ignored" not in message.lower()


def _unknown_option_warning(project_root: Path) -> str:
    """Load one option typo and return its sole user-facing warning.

    Args:
        project_root: Project root where .gruff-py.yaml is created or replaced with one valid option and one misspelled option.

    Returns:
        Non-empty warning text; an absent warning fails the one-item unpack.
    """
    _write_yaml(project_root, _UNKNOWN_OPTION_WITH_VALID_SIBLING_YAML)
    loader = ConfigLoader(project_root, _defaults())
    loader.load()
    (warning,) = loader.warnings
    return warning


def _strict_unknown_option_error(project_root: Path) -> str:
    """Load one option typo in strict mode and return the blocking message.

    Args:
        project_root: Project root where .gruff-py.yaml is created or replaced with one valid option and one misspelled option.

    Returns:
        Non-empty error text explaining why the user's config was rejected.
    """
    _write_yaml(project_root, _UNKNOWN_OPTION_WITH_VALID_SIBLING_YAML)

    with pytest.raises(ConfigError) as error:
        ConfigLoader(project_root, _defaults(), strict=True).load()

    return str(error.value)


def test_unknown_option_warning_names_key_and_lenient_consequence(tmp_path: Path) -> None:
    """Show the exact ignored key and what a normal scan still applies.

    Args:
        tmp_path: Project containing one valid option and one misspelled option.

    Returns:
        None. Checks that the warning names the exact ignored key and explains which settings still apply.
    """
    warning = _unknown_option_warning(tmp_path)

    assert 'Unknown option "rules.docs.dataclass-attributes.options.allowBullet".' in warning
    assert "Option ignored; registered defaults and valid sibling options still apply." in warning


def test_unknown_option_warning_lists_registered_alternatives(tmp_path: Path) -> None:
    """Check that the warning lists the rule's registered option names.

    Args:
        tmp_path: Project containing one valid option and one misspelled option.

    Returns:
        None. Checks the warning for allow_bullets, min_fields and require_all_fields.
    """
    warning = _unknown_option_warning(tmp_path)

    assert "options.allow_bullets" in warning
    assert "options.min_fields" in warning
    assert "options.require_all_fields" in warning


def test_unknown_option_keeps_valid_sibling_and_registered_default(tmp_path: Path) -> None:
    """Apply a valid sibling while the misspelling leaves the registered allow_bullets default intact.

    Args:
        tmp_path: Project containing one valid option and one misspelled option.

    Returns:
        None. Checks the min_fields override, the allow_bullets default and the absence of the misspelled key.
    """
    _write_yaml(tmp_path, _UNKNOWN_OPTION_WITH_VALID_SIBLING_YAML)
    defaults = _defaults()
    loader = ConfigLoader(tmp_path, defaults)

    config, _ = loader.load()
    options = config.rules["docs.dataclass-attributes"].options

    assert options["min_fields"] == _CUSTOM_MIN_FIELDS
    assert options["allow_bullets"] is defaults.rules["docs.dataclass-attributes"].options["allow_bullets"]
    assert "allowBullet" not in options


def test_unknown_option_strict_error_names_key_without_lenient_consequence(
    tmp_path: Path,
) -> None:
    """Check the strict error for the exact unknown option and the absence of lenient wording.

    Args:
        tmp_path: Project containing one valid option and one misspelled option.

    Returns:
        None. Checks that the error names allowBullet and omits the word ignored.
    """
    message = _strict_unknown_option_error(tmp_path)

    assert 'Unknown option "rules.docs.dataclass-attributes.options.allowBullet".' in message
    assert "ignored" not in message.lower()


def test_unknown_option_strict_error_lists_registered_alternatives(tmp_path: Path) -> None:
    """Check that the strict error lists the rule's registered option names.

    Args:
        tmp_path: Project containing one valid option and one misspelled option.

    Returns:
        None. Checks the strict error for allow_bullets, min_fields and require_all_fields.
    """
    message = _strict_unknown_option_error(tmp_path)

    assert "options.allow_bullets" in message
    assert "options.min_fields" in message
    assert "options.require_all_fields" in message


def test_unknown_rule_id_warns_and_section_is_skipped(tmp_path: Path):
    """Warn once for an unknown rule id and leave every rule at its default.

    Args:
        tmp_path: Project root whose config sets a rule id the registry lacks.

    Returns:
        None. Checks for one warning naming the unknown rule ID and verifies that all rule settings retain their defaults.
    """
    _write_yaml(
        tmp_path,
        "schemaVersion: gruff-py.config.v0.1\nrules:\n  complexity.npath:\n    enabled: false\n",
    )
    loader = ConfigLoader(tmp_path, _defaults())
    config, _ = loader.load()
    assert len(loader.warnings) == 1
    assert 'Unknown rule id "complexity.npath"' in loader.warnings[0]
    assert config.rules == _defaults().rules


def test_retired_rule_section_warns_without_the_migration_hint(tmp_path: Path):
    """Tell the user to delete a retired rule's section, because migrate-config leaves it in place.

    Args:
        tmp_path: Project root whose config still sets a rule that 0.7.0 retired.

    Returns:
        None. Checks that the one warning names the release and does not recommend migrate-config as the fix.
    """
    _write_yaml(
        tmp_path,
        "schemaVersion: gruff-py.config.v0.1\nrules:\n  security.header-injection:\n    enabled: false\n",
    )
    loader = ConfigLoader(tmp_path, _defaults())
    loader.load()
    assert loader.warnings == (
        'Rule "security.header-injection" in rules config was retired in 0.7.0. Section ignored. '
        "Delete its section by hand; migrate-config leaves it in place.",
    )


def test_unknown_rule_section_key_warns_and_rest_applies(tmp_path: Path):
    """Warn once for an unknown key in a rule section while still applying that section's enabled flag.

    Args:
        tmp_path: Project root whose short-variable section adds an unknown key beside its enabled flag.

    Returns:
        None. Checks for one warning naming the unknown key and verifies that the rule is disabled.
    """
    _write_yaml(
        tmp_path,
        "schemaVersion: gruff-py.config.v0.1\nrules:\n  naming.short-variable:\n    enabled: false\n    flavour: spicy\n",
    )
    loader = ConfigLoader(tmp_path, _defaults())
    config, _ = loader.load()
    assert len(loader.warnings) == 1
    assert 'Unknown key "rules.naming.short-variable.flavour"' in loader.warnings[0]
    assert config.rules["naming.short-variable"].enabled is False


def test_threshold_on_non_rubric_rule_warns_and_is_dropped(tmp_path: Path):
    """Warn once and drop a threshold and severity set on a rule with no severity rubric.

    Args:
        tmp_path: Project root whose config gives the short-variable rule a threshold and severity.

    Returns:
        None. Checks for one warning and verifies that the rule has no severity threshold.
    """
    _write_yaml(
        tmp_path,
        "schemaVersion: gruff-py.config.v0.1\nrules:\n  naming.short-variable:\n    threshold: 5\n    severity: warning\n",
    )
    loader = ConfigLoader(tmp_path, _defaults())
    config, _ = loader.load()
    assert len(loader.warnings) == 1
    assert "only supported for severity-threshold rubrics" in loader.warnings[0]
    assert config.rules["naming.short-variable"].severity_threshold is None


def test_severity_without_threshold_warns_and_is_dropped(tmp_path: Path):
    """Warn once and drop a severity set without a threshold, leaving the rule at its defaults.

    Args:
        tmp_path: Project root whose config gives the file-length rule a severity alone.

    Returns:
        None. Checks for one warning about the missing threshold and verifies that the rule keeps its defaults.
    """
    _write_yaml(
        tmp_path,
        "schemaVersion: gruff-py.config.v0.1\nrules:\n  size.file-length:\n    severity: error\n",
    )
    loader = ConfigLoader(tmp_path, _defaults())
    config, _ = loader.load()
    assert len(loader.warnings) == 1
    assert 'requires "threshold"' in loader.warnings[0]
    assert config.rules["size.file-length"] == _defaults().rules["size.file-length"]


def test_structural_rule_section_error_still_raises_without_strict(tmp_path: Path):
    """Raise a ConfigError for a rule section that is not a table, even without strict loading.

    Args:
        tmp_path: Project root whose config sets the file-length rule to a number.

    Returns:
        None. Checks that non-strict loading raises ConfigError for a rule section that is not a table.
    """
    _write_yaml(
        tmp_path,
        "schemaVersion: gruff-py.config.v0.1\nrules:\n  size.file-length: 12\n",
    )
    loader = ConfigLoader(tmp_path, _defaults())
    with pytest.raises(ConfigError, match="must be a table"):
        loader.load()


def test_unknown_top_level_key_still_raises_without_strict(tmp_path: Path):
    """Raise a ConfigError for an unknown top-level key, even without strict loading.

    Args:
        tmp_path: Project root whose config adds an unknown top-level key.

    Returns:
        None. Checks that non-strict loading raises ConfigError for an unknown top-level key.
    """
    _write_yaml(
        tmp_path,
        "schemaVersion: gruff-py.config.v0.1\nbananas: true\n",
    )
    loader = ConfigLoader(tmp_path, _defaults())
    with pytest.raises(ConfigError, match="Unknown gruff keys"):
        loader.load()


def test_warnings_reset_between_loads(tmp_path: Path):
    """Clear the previous load's warnings when the same loader reads a clean config.

    Args:
        tmp_path: Project root whose legacy config is replaced by a clean one between loads.

    Returns:
        None. Replaces the legacy config and checks that the same loader clears its warnings on the next load.
    """
    _write_yaml(tmp_path, _LEGACY_COGNITIVE_YAML)
    loader = ConfigLoader(tmp_path, _defaults())
    loader.load()
    assert len(loader.warnings) == 2
    _write_yaml(tmp_path, "schemaVersion: gruff-py.config.v0.1\n")
    loader.load()
    assert loader.warnings == ()
