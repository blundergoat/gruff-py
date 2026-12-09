import pytest

from gruffpy.rule.security.unsafe_yaml_load_rule import UnsafeYamlLoadRule
from tests.unit.rule.security._helpers import default_ctx, make_unit


@pytest.mark.parametrize(
    ("decorators", "on_error", "result", "extra", "expected"),
    (
        ("", "raise", "yaml", "", 0),
        ("", "return other_module", "yaml", "", 1),
        ("", "raise", "other_module", "", 1),
        ("@replace_importer\n", "raise", "yaml", "", 1),
        ("", "raise", "yaml", "    optional_yaml = custom_importer\n", 1),
        ("", "raise", "yaml", "    from plugins import optional_yaml\n", 1),
    ),
    ids=("import-or-raise", "recover-with-other-module", "different-return", "decorated", "rebound", "shadowed"),
)
def test_optional_yaml_module_for_safe_loader(decorators: str, on_error: str, result: str, extra: str, expected: int) -> None:
    """Accept the safe loader pair when the optional importer can only return PyYAML.

    Args:
        decorators: Wrappers applied to the module-level importer.
        on_error: Statement executed if the import fails.
        result: Expression returned after a successful import.
        extra: Additional caller statements which may bind the importer name.
        expected: Number of YAML warnings at the decoding call.

    Returns:
        None. Checks the rule's result at the shared call site.
    """
    source = (
        f"{decorators}def optional_yaml(name):\n"
        "    try:\n        import yaml\n    except ImportError:\n"
        f"        {on_error}\n    else:\n        return {result}\n"
        f"def decode(data):\n{extra}"
        "    yaml = optional_yaml('decode')\n"
        "    loader = getattr(yaml, 'CSafeLoader', yaml.SafeLoader)\n"
        "    return yaml.load(data, Loader=loader)\n"
    )
    assert len(UnsafeYamlLoadRule().analyse(make_unit(source), default_ctx())) == expected


@pytest.mark.parametrize(
    "source",
    (
        'DefaultLoader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)\n\ndef decode(data):\n    return yaml.load(data, DefaultLoader)\n',
        "def decode(data):\n"
        '    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)\n'
        "    try:\n        return yaml.load(data, Loader=loader)\n    except ValueError:\n        return None\n",
    ),
    ids=("module-assignment", "local-assignment"),
)
def test_yaml_safe_loader_fallback_stays_quiet(source: str) -> None:
    """Accept the optional C implementation with the Python safe fallback.

    Args:
        source: Loader selection and decoding statements.

    Returns:
        None. Checks that both possible loader choices are recognized as safe.
    """
    assert UnsafeYamlLoadRule().analyse(make_unit("import yaml\n" + source), default_ctx()) == []


@pytest.mark.parametrize(
    "source",
    (
        'loader = getattr(yaml, "CSafeLoader", yaml.Loader)\nyaml.load(data, loader)\n',
        "loader = getattr(yaml, requested, yaml.SafeLoader)\nyaml.load(data, loader)\n",
        'loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)\nloader = requested\nyaml.load(data, loader)\n',
        'loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)\ndef decode(data, loader):\n    return yaml.load(data, loader)\n',
        'getattr = select_loader\nloader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)\nyaml.load(data, loader)\n',
        'yaml.CSafeLoader = yaml.Loader\nloader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)\nyaml.load(data, loader)\n',
    ),
    ids=("unsafe-fallback", "runtime-name", "rebound-loader", "shadowed-loader", "shadowed-getattr", "replaced-module-loader"),
)
def test_yaml_unproven_loader_choice_still_reports(source: str) -> None:
    """Retain the warning when a fallback can produce an unproven loader.

    Args:
        source: An unsafe selection or a conflicting binding.

    Returns:
        None. Checks that the load still reports once.
    """
    findings = UnsafeYamlLoadRule().analyse(make_unit("import yaml\n" + source), default_ctx())

    assert [finding.metadata["target"] for finding in findings] == ["yaml.load"]


def test_yaml_unsafe_load_emits():
    """Report one finding for yaml.unsafe_load, with that target, the yaml-input source and the unsafe-yaml-loader sink.

    Returns:
        None. Fails the test if the finding count, target, or either label differs from the expected values.
    """
    src = "import yaml\nyaml.unsafe_load(data)\n"
    findings = UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx())

    assert len(findings) == 1
    assert findings[0].metadata["target"] == "yaml.unsafe_load"
    assert findings[0].metadata["sourceLabel"] == "yaml-input"
    assert findings[0].metadata["sinkLabel"] == "unsafe-yaml-loader"


def test_yaml_load_without_loader_emits():
    """Report one finding for yaml.load without a loader.

    Returns:
        None. Fails the test unless the call with no loader produces one finding.
    """
    src = "import yaml\nyaml.load(data)\n"
    findings = UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_yaml_load_with_loader_emits():
    """Report one finding for yaml.load with Loader=yaml.Loader.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "import yaml\nyaml.load(data, Loader=yaml.Loader)\n"
    findings = UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_yaml_load_with_unsafe_loader_emits():
    """Report one finding for yaml.load with Loader=yaml.UnsafeLoader.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "import yaml\nyaml.load(data, Loader=yaml.UnsafeLoader)\n"
    findings = UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_yaml_load_imported_alias_emits():
    """Report one finding for unsafe_load imported under another name.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "from yaml import unsafe_load as load_yaml\nload_yaml(data)\n"
    findings = UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_yaml_safe_load_skipped():
    """Report nothing for yaml.safe_load.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "import yaml\nyaml.safe_load(data)\n"
    assert UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx()) == []


def test_yaml_load_with_safe_loader_skipped():
    """Report nothing for yaml.load with Loader=yaml.SafeLoader.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "import yaml\nyaml.load(data, Loader=yaml.SafeLoader)\n"
    assert UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx()) == []


def test_yaml_load_with_positional_safe_loader_skipped():
    """Report nothing for yaml.load with yaml.SafeLoader passed positionally.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "import yaml\nyaml.load(data, yaml.SafeLoader)\n"
    assert UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx()) == []


def test_yaml_load_with_positional_unsafe_loader_emits():
    """Report one finding for yaml.load with yaml.Loader passed positionally.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "import yaml\nyaml.load(data, yaml.Loader)\n"
    findings = UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_yaml_load_with_indirect_unsafe_loader_emits():
    """Report one finding for yaml.load with a variable bound to yaml.Loader.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "import yaml\nloader = yaml.Loader\nyaml.load(data, Loader=loader)\n"
    findings = UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_yaml_load_with_indirect_safe_loader_skipped():
    """Report nothing for yaml.load with a variable bound to yaml.SafeLoader.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "import yaml\nloader = yaml.SafeLoader\nyaml.load(data, Loader=loader)\n"
    assert UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx()) == []


def test_unknown_load_skipped():
    """Report nothing for a bare load call with no PyYAML import.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "load(data)\n"
    assert UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx()) == []


def test_safe_loader_assignment_after_call_does_not_mask_unsafe_call():
    """Report exactly one finding, with target yaml.load, when a safe loader is assigned only after the call.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "import yaml\nyaml.load(data, Loader=loader)\nloader = yaml.SafeLoader\n"
    findings = UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx())
    assert [f.metadata["target"] for f in findings] == ["yaml.load"]


def test_function_scoped_safe_loader_does_not_leak_to_other_function():
    """Report exactly one finding, with target yaml.load, when the safe loader is bound only inside another function.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "import yaml\ndef safe_setup():\n    loader = yaml.SafeLoader\n    return loader\ndef attack(data):\n    yaml.load(data, Loader=loader)\n"
    findings = UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx())
    assert [f.metadata["target"] for f in findings] == ["yaml.load"]
