import pytest

from gruffpy.rule.security.variable_import_rule import VariableImportRule
from tests.unit.rule.security._helpers import default_ctx, make_unit


def test_import_from_literal_loop_stays_quiet() -> None:
    """Accept a compatibility fallback over a fixed tuple of module names.

    Returns:
        None. Checks that the fallback import inside the try suite stays quiet.
    """
    source = """from importlib import import_module
def resolve():
    module = None
    for name in ("chardet", "charset_normalizer"):
        if module is None:
            try:
                module = import_module(name)
            except ImportError:
                pass
    return module
"""

    assert VariableImportRule().analyse(make_unit(source), default_ctx()) == []


@pytest.mark.parametrize(
    "body",
    (
        "for name in available:\n    import_module(name)\n",
        "for name in ('json', 'csv'):\n    name = requested\n    import_module(name)\n",
        "for name in ('json', 'csv'):\n    def load(name):\n        import_module(name)\n",
        "for name in ('json', 'csv'):\n    pass\nelse:\n    import_module(name)\n",
        "for name in ('json', 'csv'):\n    import inputs as name\n    import_module(name)\n",
    ),
    ids=("computed-iterable", "rebound-name", "nested-scope", "loop-else", "import-binding"),
)
def test_unproven_loop_import_still_reports(body: str) -> None:
    """Keep the warning when the import can use something besides a tuple item.

    Args:
        body: Loop and import statements appended to the common import declaration.

    Returns:
        None. Asserts that the analysis produces one warning.
    """
    source = "from importlib import import_module\n" + body

    assert len(VariableImportRule().analyse(make_unit(source), default_ctx())) == 1


def test_importlib_dynamic_emits():
    """Report one finding for importlib.import_module on a request-derived name.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "import importlib\nname = request.args['mod']\nimportlib.import_module(name)\n"
    findings = VariableImportRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_importlib_literal_skipped():
    """Report nothing for importlib.import_module on a literal.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "import importlib\nimportlib.import_module('os')\n"
    assert VariableImportRule().analyse(make_unit(src), default_ctx()) == []


def test_import_module_bare_emits():
    """Report one finding for a directly imported import_module on a variable.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "from importlib import import_module\nimport_module(name)\n"
    findings = VariableImportRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_module_constant_concat_skipped():
    """Report nothing for an import name built by concatenating a module string constant and a literal.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = 'import importlib\nPLUGIN_PACKAGE = "plugins.core"\nimportlib.import_module(PLUGIN_PACKAGE + ".loader")\n'
    assert VariableImportRule().analyse(make_unit(src), default_ctx()) == []


def test_module_constant_fstring_skipped():
    """Report nothing for an import name built as an f-string of a module string constant.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = 'from importlib import import_module\nPLUGIN_PACKAGE = "plugins.core"\nimport_module(f"{PLUGIN_PACKAGE}.loader")\n'
    assert VariableImportRule().analyse(make_unit(src), default_ctx()) == []


def test_function_parameter_concat_still_emits():
    """Report one finding for an import name built from a function parameter.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = 'from importlib import import_module\ndef load(pkg):\n    import_module(pkg + ".loader")\n'
    findings = VariableImportRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_non_literal_all_caps_assignment_still_emits():
    """Report one finding when the all-caps module name is assigned input().

    Returns:
        None; successful completion means the assertions passed.
    """
    src = "from importlib import import_module\nPLUGIN_PACKAGE = input()\nimport_module(PLUGIN_PACKAGE)\n"
    findings = VariableImportRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_reassigned_module_constant_still_emits():
    """Report one finding when the all-caps constant is assigned twice at module level.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = (
        "from importlib import import_module\n"
        'PLUGIN_PACKAGE = "plugins.core"\n'
        'PLUGIN_PACKAGE = "plugins.other"\n'
        'import_module(PLUGIN_PACKAGE + ".loader")\n'
    )
    findings = VariableImportRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_global_rebound_module_constant_still_emits():
    """Report one finding when a function rebinds the constant through global.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = (
        "from importlib import import_module\n"
        'PLUGIN_PACKAGE = "plugins.core"\n'
        "def configure():\n"
        "    global PLUGIN_PACKAGE\n"
        '    PLUGIN_PACKAGE = "plugins.other"\n'
        'import_module(PLUGIN_PACKAGE + ".loader")\n'
    )
    findings = VariableImportRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_lowercase_constant_boundary_still_emits():
    """Report one finding when the module-level string uses a lowercase name.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = 'from importlib import import_module\nplugin_package = "plugins.core"\nimport_module(plugin_package + ".loader")\n'
    findings = VariableImportRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_conditionally_rebound_module_constant_still_emits():
    """Report one finding when a module-level if block may rebind the constant.

    Returns:
        None; successful completion means the assertions passed.
    """
    src = (
        "from importlib import import_module\n"
        'PLUGIN_PACKAGE = "plugins.core"\n'
        "if OVERRIDE:\n"
        "    PLUGIN_PACKAGE = load_override()\n"
        'import_module(PLUGIN_PACKAGE + ".loader")\n'
    )
    findings = VariableImportRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
