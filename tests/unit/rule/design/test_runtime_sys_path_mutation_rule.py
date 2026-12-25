import ast

import pytest

from gruffpy.config.analysis_config import AnalysisConfig
from gruffpy.config.rule_settings import RuleSettings
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.rule.context import RuleContext
from gruffpy.rule.design.runtime_sys_path_mutation_rule import RuntimeSysPathMutationRule
from gruffpy.source.source_file import SourceFile


def _unit(source: str, display_path: str = "src/pkg/module.py") -> AnalysisUnit:
    """Parse source, link every non-root AST node to its parent and wrap it as an analysis unit at display_path.

    Args:
        source: Python source to parse.
        display_path: Project-relative path of the unit; defaults to a library module under src/pkg.

    Returns:
        Unit containing the supplied source and parent-linked AST under the requested display path.
    """
    tree = ast.parse(source)
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            child.parent = parent  # type: ignore[attr-defined]  # ast.AST omits the parent attribute needed by rule traversal.
    file = SourceFile(absolute_path=f"/{display_path}", display_path=display_path, type="python")
    return AnalysisUnit(file=file, source=source, tree=tree)


def _ctx() -> RuleContext:
    """Build a rule context with the runtime sys.path mutation rule enabled.

    Returns:
        Context rooted at / with the runtime sys.path mutation rule enabled.
    """
    rule = RuntimeSysPathMutationRule()
    return RuleContext(
        project_root="/",
        config=AnalysisConfig(rules={rule.definition().id: RuleSettings(enabled=True)}),
    )


def _analyse(source: str, display_path: str = "src/pkg/module.py"):
    """Run the runtime sys.path mutation rule over source at display_path.

    Args:
        source: Python source to parse.
        display_path: Project-relative path of the unit; defaults to a library module under src/pkg.

    Returns:
        Findings for reportable sys.path mutations, or an empty list if the file is exempt or no mutation qualifies.
    """
    return RuntimeSysPathMutationRule().analyse(_unit(source, display_path), _ctx())


def test_module_level_insert_zero_fires_with_metadata():
    """Flag a module-level sys.path.insert(0, ...) once, recording its method and position and warning that it shadows imports.

    Returns:
        None after asserting the finding count, method, argument position and import-shadowing warning.
    """
    src = 'import sys\n\nsys.path.insert(0, "/opt/lib")\n'
    findings = _analyse(src)
    assert len(findings) == 1
    assert findings[0].metadata["method"] == "insert"
    assert findings[0].metadata["argumentPosition"] == 0
    assert "shadows every later top-level import" in findings[0].message


def test_append_inside_library_function_fires():
    """Flag sys.path.append inside a library function once, recording the method and no argument position.

    Returns:
        None after asserting one append finding with no argument position in its metadata.
    """
    src = "import sys\n\ndef setup_paths(root):\n    sys.path.append(root)\n"
    findings = _analyse(src)
    assert len(findings) == 1
    assert findings[0].metadata["method"] == "append"
    assert "argumentPosition" not in findings[0].metadata


def test_insert_inside_main_block_is_clean():
    """Report nothing for an insert inside a __main__ guard.

    Returns:
        None after asserting the guarded insert produces no findings.
    """
    src = 'import sys\n\nif __name__ == "__main__":\n    sys.path.insert(0, "/opt/lib")\n'
    assert _analyse(src) == []


def test_reversed_main_guard_is_clean():
    """Report nothing for an insert inside a __main__ guard written with its operands reversed.

    Returns:
        None after asserting the insert under the reversed guard produces no findings.
    """
    src = 'import sys\n\nif "__main__" == __name__:\n    sys.path.insert(0, "/opt/lib")\n'
    assert _analyse(src) == []


@pytest.mark.parametrize("display_path", ["tests/helpers.py", "test/base/helpers.py", "benchmarks/part15/test_safety.py"])
def test_append_in_test_code_is_clean(display_path):
    """Report nothing for a module-level append in a file that a test folder or a test file name marks as test code.

    Args:
        display_path: Project-relative path of the test code.

    Returns:
        None after asserting the append produces no findings.
    """
    src = 'import sys\n\nsys.path.append("/helpers")\n'
    assert _analyse(src, display_path=display_path) == []


def test_conftest_is_clean():
    """Report nothing for a module-level insert in conftest.py.

    Returns:
        None after asserting the insert in conftest.py produces no findings.
    """
    src = 'import sys\n\nsys.path.insert(0, "/src")\n'
    assert _analyse(src, display_path="conftest.py") == []


def test_other_list_named_path_is_clean():
    """Report nothing for an insert into a class attribute named path.

    Returns:
        None after asserting the insert into Config.path produces no findings.
    """
    src = 'import os\n\nclass Config:\n    path = []\n\nConfig.path.insert(0, "x")\n'
    assert _analyse(src) == []


def test_compound_main_guard_is_clean():
    """Report nothing for an insert under a __main__ check joined to another condition with and.

    Returns:
        None after asserting the insert under the compound guard produces no findings.
    """
    src = 'import sys\n\nif __name__ == "__main__" and __package__ is None:\n    sys.path.insert(0, "/opt/lib")\n'
    assert _analyse(src) == []


def test_else_branch_of_main_guard_fires():
    """Flag an insert in the else branch of a __main__ guard once.

    Returns:
        None after asserting the insert in the else branch produces one finding.
    """
    # The else branch runs on import, so its mutation remains reportable even though the guard marks the file as a script.
    src = 'import sys\n\nif __name__ == "__main__":\n    pass\nelse:\n    sys.path.insert(0, "/opt/lib")\n'
    findings = _analyse(src)
    assert len(findings) == 1


_SIBLING_IMPORT_SCRIPT = (
    "import sys\n"
    "from pathlib import Path\n\n"
    "sys.path.insert(0, str(Path(__file__).resolve().parent.parent))\n\n"
    "from app.heuristics import score_role\n\n\n"
    "def main():\n"
    "    return score_role()\n"
)


@pytest.mark.parametrize(
    ("source", "display_path"),
    [
        (f'{_SIBLING_IMPORT_SCRIPT}\n\nif __name__ == "__main__":\n    main()\n', "probe/eval_role_heuristic.py"),
        (f"#!/usr/bin/env python3\n{_SIBLING_IMPORT_SCRIPT}", "probe/eval_role_heuristic.py"),
        (_SIBLING_IMPORT_SCRIPT, "scripts/eval-role-heuristic.py"),
        (_SIBLING_IMPORT_SCRIPT, "bin/eval_role_heuristic.py"),
        (_SIBLING_IMPORT_SCRIPT, "tools/release/eval_role_heuristic.py"),
        (_SIBLING_IMPORT_SCRIPT, "noxfile.py"),
    ],
    ids=["main-guard-anywhere", "shebang", "scripts-directory", "bin-directory", "tools-directory", "nox-sessions"],
)
def test_top_level_insert_in_a_standalone_script_is_clean(source: str, display_path: str) -> None:
    """Exempt top-level inserts in scripts recognized by a main guard, shebang or script directory.

    Args:
        source: Script whose top-level insert precedes the import that needs it.
        display_path: Project-relative path of the script.

    Returns:
        None. Asserts that each standalone script case produces no findings.
    """
    assert _analyse(source, display_path=display_path) == []


def test_sphinx_configuration_may_change_the_path_at_top_level():
    """Exempt the top level of a Sphinx ``conf.py``, which Sphinx runs by itself, but not a package module of the same name.

    Returns:
        None. Checks the Sphinx file, a function inside it, and a ``conf.py`` without Sphinx's ``extensions``.
    """
    insert = 'import sys\n\nsys.path.insert(0, "..")\n'
    extensions = 'extensions = ["sphinx.ext.autodoc"]\n'
    nested = 'import sys\n\nextensions = []\n\n\ndef setup(app):\n    sys.path.insert(0, "..")\n'
    assert _analyse(insert + extensions, display_path="docs/conf.py") == []
    assert [finding.line for finding in _analyse(nested, display_path="docs/conf.py")] == [7]
    assert len(_analyse(insert, display_path="src/app/conf.py")) == 1
    assert len(_analyse(insert + extensions, display_path="src/app/settings.py")) == 1


def test_top_level_insert_in_an_importable_module_still_fires():
    """Report one insert finding for a library module with no guard, shebang or script directory.

    Returns:
        None. Asserts that the findings contain exactly one method name, insert.
    """
    findings = _analyse(_SIBLING_IMPORT_SCRIPT, display_path="src/app/eval_role_heuristic.py")
    assert [finding.metadata["method"] for finding in findings] == ["insert"]


def test_insert_inside_a_function_of_a_guarded_module_still_fires():
    """Report an insert inside a function even when its module has a main guard.

    Returns:
        None. Asserts that the insert line is the only line reported.
    """
    src = (
        "import sys\n\n\n"
        "def prepare_import(path):\n"
        "    if sys.path[0] != path:\n"
        "        sys.path.insert(0, path)\n\n\n"
        'if __name__ == "__main__":\n'
        '    prepare_import(".")\n'
    )
    findings = _analyse(src, display_path="src/flask/cli.py")
    assert [finding.line for finding in findings] == [6]


def test_definition_is_advisory_high_confidence_design():
    """Define the rule as an advisory, high-confidence design rule that is enabled by default.

    Returns:
        None. Asserts the default severity, confidence, pillar and enabled state.
    """
    definition = RuntimeSysPathMutationRule().definition()
    assert definition.default_severity.value == "advisory"
    assert definition.confidence.value == "high"
    assert definition.pillar.value == "design"
    assert definition.default_enabled is True
