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
        "    return yaml.load(request.data, Loader=loader)\n"
    )
    assert len(UnsafeYamlLoadRule().analyse(make_unit(source), default_ctx())) == expected


@pytest.mark.parametrize(
    "source",
    (
        'DefaultLoader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)\n\ndef decode():\n    return yaml.load(request.data, DefaultLoader)\n',
        "def decode():\n"
        '    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)\n'
        "    try:\n        return yaml.load(request.data, Loader=loader)\n    except ValueError:\n        return None\n",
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
        'loader = getattr(yaml, "CSafeLoader", yaml.Loader)\nyaml.load(request.data, loader)\n',
        "loader = getattr(yaml, requested, yaml.SafeLoader)\nyaml.load(request.data, loader)\n",
        'loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)\nloader = requested\nyaml.load(request.data, loader)\n',
        'loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)\ndef decode(loader):\n    return yaml.load(request.data, loader)\n',
        'getattr = select_loader\nloader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)\nyaml.load(request.data, loader)\n',
        'yaml.CSafeLoader = yaml.Loader\nloader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)\nyaml.load(request.data, loader)\n',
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
    """Report one finding for yaml.unsafe_load of request data, with that target, the yaml-input source and the unsafe-yaml-loader sink.

    Returns:
        None. Fails the test if the finding count, target, or either label differs from the expected values.
    """
    src = "import yaml\nyaml.unsafe_load(request.data)\n"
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
    src = "import yaml\nyaml.load(request.data, Loader=yaml.Loader)\n"
    findings = UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_yaml_load_with_unsafe_loader_emits():
    """Report one finding for yaml.load with Loader=yaml.UnsafeLoader.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "import yaml\nyaml.load(request.data, Loader=yaml.UnsafeLoader)\n"
    findings = UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_yaml_load_imported_alias_emits():
    """Report one finding for unsafe_load imported under another name.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "from yaml import unsafe_load as load_yaml\nload_yaml(request.data)\n"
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
    src = "import yaml\nyaml.load(request.data, Loader=yaml.SafeLoader)\n"
    assert UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx()) == []


def test_yaml_load_with_positional_safe_loader_skipped():
    """Report nothing for yaml.load with yaml.SafeLoader passed positionally.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "import yaml\nyaml.load(request.data, yaml.SafeLoader)\n"
    assert UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx()) == []


def test_yaml_load_with_positional_unsafe_loader_emits():
    """Report one finding for yaml.load with yaml.Loader passed positionally.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "import yaml\nyaml.load(request.data, yaml.Loader)\n"
    findings = UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_yaml_load_with_indirect_unsafe_loader_emits():
    """Report one finding for yaml.load with a variable bound to yaml.Loader.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "import yaml\nloader = yaml.Loader\nyaml.load(request.data, Loader=loader)\n"
    findings = UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_yaml_load_with_indirect_safe_loader_skipped():
    """Report nothing for yaml.load with a variable bound to yaml.SafeLoader.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "import yaml\nloader = yaml.SafeLoader\nyaml.load(request.data, Loader=loader)\n"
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
    src = "import yaml\nyaml.load(request.data, Loader=loader)\nloader = yaml.SafeLoader\n"
    findings = UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx())
    assert [f.metadata["target"] for f in findings] == ["yaml.load"]


def test_function_scoped_safe_loader_does_not_leak_to_other_function():
    """Report exactly one finding, with target yaml.load, when the safe loader is bound only inside another function.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = (
        "import yaml\ndef safe_setup():\n    loader = yaml.SafeLoader\n    return loader\ndef attack():\n    yaml.load(request.data, Loader=loader)\n"
    )
    findings = UnsafeYamlLoadRule().analyse(make_unit(src), default_ctx())
    assert [f.metadata["target"] for f in findings] == ["yaml.load"]


_RECORDED_RIGHT_SHAPES = (
    pytest.param("import yaml\nstream = open('/srv/test.yaml', 'r')\ndata = yaml.load(stream)\n", id="module-load-without-loader"),
    pytest.param(
        "import yaml\n"
        "def upload(request):\n"
        "    if request.method == 'GET':\n"
        "        return render(request, 'lab.html')\n"
        "    try:\n"
        "        file = request.FILES['file']\n"
        "        try:\n"
        "            data = yaml.load(file, yaml.Loader)\n"
        "            return render(request, 'lab.html', {'data': data})\n"
        "        except Exception:\n"
        "            return render(request, 'lab.html', {'data': 'Error'})\n"
        "    except KeyError:\n"
        "        return None\n",
        id="django-upload-unsafe-loader",
    ),
    pytest.param(
        "import yaml\nfrom flask import request\ndef upload():\n    return yaml.unsafe_load(request.files['config'])\n",
        id="flask-upload-unsafe-load",
    ),
    pytest.param("import yaml\ndef parse():\n    return yaml.load(stream=request.data, Loader=yaml.Loader)\n", id="request-stream-keyword"),
)

_OTHER_WRITER_SHAPES = (
    pytest.param(
        "import yaml\ndef build_lang(lang):\n    config_path = stage_docs(lang)\n"
        "    config = yaml.unsafe_load(config_path.read_text(encoding='utf-8'))\n    return config\n",
        id="staged-config-file",
    ),
    pytest.param(
        "import yaml\nfrom pathlib import Path\nen_config_path = Path('docs/en') / 'mkdocs.yml'\n"
        "def get_en_config():\n    return yaml.unsafe_load(en_config_path.read_text(encoding='utf-8'))\n",
        id="repository-config-file",
    ),
    pytest.param(
        "import yaml\ndef load_settings(path):\n    with open(path) as handle:\n        return yaml.load(handle, Loader=yaml.Loader)\n",
        id="caller-path-explicit-loader",
    ),
)


# Each shape sends a raw request body to an explicit unsafe loader.
_REQUEST_BODY_SHAPES = (
    pytest.param("import yaml\ndef parse(request):\n    return yaml.load(request.body, Loader=yaml.Loader)\n", id="django-body"),
    pytest.param("import yaml\nfrom flask import request\ndef parse():\n    return yaml.unsafe_load(request.get_data())\n", id="flask-get-data"),
    pytest.param("import yaml\nasync def parse(request):\n    return yaml.unsafe_load(await request.body())\n", id="starlette-await-body"),
)


@pytest.mark.parametrize("source", _RECORDED_RIGHT_SHAPES)
def test_default_loader_and_request_data_with_unsafe_loader_report(source: str) -> None:
    """Report a load that picks no loader, and an explicit unsafe load of request data or an uploaded file.

    Args:
        source: Module whose YAML load matches a recorded right finding.

    Returns:
        None. Checks that the load reports once.
    """
    assert len(UnsafeYamlLoadRule().analyse(make_unit(source), default_ctx())) == 1


@pytest.mark.parametrize("source", _OTHER_WRITER_SHAPES)
def test_explicit_unsafe_loader_without_request_data_stays_quiet(source: str) -> None:
    """Stay quiet when an explicit unsafe loader reads a file or value that no request supplied in the same function.

    Args:
        source: Module whose YAML load matches a recorded wrong or unresolved finding.

    Returns:
        None. Checks that the load reports nothing.
    """
    assert UnsafeYamlLoadRule().analyse(make_unit(source), default_ctx()) == []


@pytest.mark.parametrize("source", _REQUEST_BODY_SHAPES)
def test_request_body_with_unsafe_loader_reports(source: str) -> None:
    """Report an explicit unsafe load of the raw request body.

    Args:
        source: Module that passes a Django, Flask or Starlette request body to an unsafe loader.

    Returns:
        None. Checks that the load reports once.
    """
    assert len(UnsafeYamlLoadRule().analyse(make_unit(source), default_ctx())) == 1


def test_unsafe_yaml_load_is_on_by_default() -> None:
    """Run the rule in default scans.

    Returns:
        None. Checks the rule definition's default.
    """
    assert UnsafeYamlLoadRule().definition().default_enabled is True
