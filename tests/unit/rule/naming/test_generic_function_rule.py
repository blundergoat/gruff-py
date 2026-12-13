"""Unit tests for GenericFunctionRule, the naming rule that reports vague function and method names such as ``process`` or ``handle``.

The rule is off by default; once a user enables it, each finding asks for a more specific name such as ``process_<noun>``.
These tests pin which names are reported, how a method's class bases affect that, and the remediation text users see.
"""

import ast

import pytest

from gruffpy.config.analysis_config import AnalysisConfig
from gruffpy.config.rule_settings import RuleSettings
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.rule.context import RuleContext
from gruffpy.rule.naming.generic_function_rule import GenericFunctionRule
from gruffpy.rule.registry import RuleRegistry
from gruffpy.source.source_file import SourceFile


def _unit(source: str) -> AnalysisUnit:
    """Build an analysis unit for x.py with parent links that let the rule identify methods.

    Assigning parents also updates shared AST markers such as Load and Store, which keep only the last parent assigned.

    Args:
        source: Python source to parse.

    Returns:
        A unit for x.py whose AST nodes carry parent links.
    """
    tree = ast.parse(source)
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            child.parent = parent  # type: ignore[attr-defined]  # ast.AST lacks a parent field. The rule uses these links to identify methods.
    return AnalysisUnit(
        file=SourceFile(absolute_path="/x.py", display_path="x.py", type="python"),
        source=source,
        tree=tree,
    )


def _ctx(options: dict | None = None) -> RuleContext:
    """Build a rule context with the generic function rule enabled.

    Args:
        options: Overrides for the rule's generic function names. With None or an empty mapping, the rule uses its built-in names.

    Returns:
        A context whose config enables the generic function rule with those options.
    """
    rule = GenericFunctionRule()
    return RuleContext(
        project_root="/",
        config=AnalysisConfig(rules={rule.definition().id: RuleSettings(enabled=True, options=options or {})}),
    )


def test_process_fires():
    """Report a function named process once, naming it in the metadata.

    Returns:
        None after the assertions succeed.
    """
    src = "def process(x): return x\n"
    findings = GenericFunctionRule().analyse(_unit(src), _ctx())
    assert len(findings) == 1
    assert findings[0].metadata["identifier"] == "process"


def test_handle_fires():
    """Report one finding for source whose only function is named handle.

    Returns:
        None after the assertion succeeds.
    """
    src = "def handle(): pass\n"
    findings = GenericFunctionRule().analyse(_unit(src), _ctx())
    assert len(findings) == 1


def test_do_fires():
    """Report one finding for source whose only function is named do.

    Returns:
        None after the assertion succeeds.
    """
    src = "def do(): pass\n"
    findings = GenericFunctionRule().analyse(_unit(src), _ctx())
    assert len(findings) == 1


def test_process_payment_does_not_fire():
    """Report nothing for process_payment.

    Returns:
        None after the assertion succeeds.
    """
    src = "def process_payment(x): return x\n"
    findings = GenericFunctionRule().analyse(_unit(src), _ctx())
    assert findings == []


def test_handle_request_does_not_fire():
    """Report nothing for handle_request.

    Returns:
        None after the assertion succeeds.
    """
    src = "def handle_request(): pass\n"
    findings = GenericFunctionRule().analyse(_unit(src), _ctx())
    assert findings == []


def test_method_generic_fires():
    """Report a method named execute once, as C.execute.

    Returns:
        None after the assertions succeed.
    """
    src = "class C:\n    def execute(self): pass\n"
    findings = GenericFunctionRule().analyse(_unit(src), _ctx())
    assert len(findings) == 1
    assert findings[0].symbol == "C.execute"


def test_non_generic_does_not_fire():
    """Report nothing for a function named calculate under default options.

    Returns:
        None after the assertion succeeds.
    """
    src = "def calculate(): return 1\n"
    findings = GenericFunctionRule().analyse(_unit(src), _ctx())
    assert findings == []


def test_configurable_replacement():
    """Report one finding for a lone calculate function when the genericFunctions option lists it.

    Returns:
        None after the assertion succeeds.
    """
    src = "def calculate(): return 1\n"
    findings = GenericFunctionRule().analyse(_unit(src), _ctx(options={"genericFunctions": ["calculate"]}))
    assert len(findings) == 1


@pytest.mark.parametrize(
    "source",
    [
        "from django.core.management.base import BaseCommand\nclass Command(BaseCommand):\n    def handle(self): pass\n",
        "from django.core.management.base import BaseCommand as CommandBase\nclass Command(CommandBase):\n    def execute(self): pass\n",
        "from docutils.parsers.rst import Directive\nclass HazmatDirective(Directive):\n    def run(self): pass\n",
        "import threading\nclass Transport(threading.Thread):\n    def run(self): pass\n",
        "import logging\ndef test_loader():\n    class _TestHandler(logging.Handler):\n        def handle(self): pass\n",
        "import django.core.management.base as commands\nclass Command(commands.BaseCommand):\n    def handle(self): pass\n",
    ],
    ids=["django-handle", "django-execute-alias", "docutils-run", "threading-run", "nested-logging-handle", "django-module-alias"],
)
def test_required_framework_method_stays_quiet(source):
    """Preserve required dispatch names on unambiguous imported framework bases.

    Args:
        source: A required override from an observed framework family.

    Returns:
        None after the assertion succeeds.
    """
    assert GenericFunctionRule().analyse(_unit(source), _ctx()) == []


@pytest.mark.parametrize(
    "source",
    [
        "import threading\nclass Worker(threading.Thread):\n    def process(self): pass\n",
        "class Command(BaseCommand):\n    def handle(self): pass\n",
        "class BaseCommand: pass\nclass Command(BaseCommand):\n    def handle(self): pass\n",
    ],
    ids=["unrelated-method", "unimported-base", "local-base"],
)
def test_unproven_framework_method_still_fires(source):
    """Keep findings when the base or required method identity is unproven.

    Args:
        source: A generic method without a recognized required-hook contract.

    Returns:
        None after the assertion succeeds.
    """
    findings = GenericFunctionRule().analyse(_unit(source), _ctx())
    assert len(findings) == 1


@pytest.mark.parametrize(
    "shadow",
    [
        "Thread = object\n",
        "def configure(Thread): pass\n",
        "from local_workers import Thread\n",
    ],
    ids=["assigned-import", "parameter-shadow", "reimported-base"],
)
def test_shadowed_framework_import_still_fires(shadow):
    """Retain naming findings when imported-base resolution is ambiguous.

    Args:
        shadow: A binding that prevents proving the imported framework identity.

    Returns:
        None after the assertion succeeds.
    """
    source = f"from threading import Thread\n{shadow}class Worker(Thread):\n    def run(self): pass\n"
    findings = GenericFunctionRule().analyse(_unit(source), _ctx())
    assert len(findings) == 1


def test_nested_function_inside_framework_method_still_fires():
    """Exempt the direct override Worker.run and report only the nested function Worker.run.run.

    Returns:
        None after checking that Worker.run.run is the only reported symbol.
    """
    source = "import threading\nclass Worker(threading.Thread):\n    def run(self):\n        def run(): pass\n"
    findings = GenericFunctionRule().analyse(_unit(source), _ctx())
    assert [finding.symbol for finding in findings] == ["Worker.run.run"]


def test_async_function_still_fires():
    """Keep generic async functions reportable outside a required override.

    Returns:
        None after the assertion succeeds.
    """
    findings = GenericFunctionRule().analyse(_unit("async def run(): pass\n"), _ctx())
    assert len(findings) == 1


def test_default_off_and_explicit_enable_use_the_same_detector():
    """Keep the generic-function rule opt-in while preserving explicitly enabled output.

    Returns:
        None after the assertions succeed.
    """
    registry = RuleRegistry.defaults()
    unit = _unit("def process(): pass\n")
    config = AnalysisConfig.from_registry(registry)
    context = RuleContext(project_root="/", config=config)
    assert not GenericFunctionRule().definition().default_enabled
    assert not any(finding.rule_id == GenericFunctionRule.ID for finding in registry.analyse([unit], context))
    config.rules[GenericFunctionRule.ID] = RuleSettings(enabled=True)
    enabled = [finding for finding in registry.analyse([unit], context) if finding.rule_id == GenericFunctionRule.ID]
    assert len(enabled) == 1
    assert enabled[0].remediation == "Rename 'process' to ``process_<noun>``."


def test_base_too_deep_to_unparse_is_not_an_imported_base():
    """Report a vague method name whose class base nests too deeply for ``ast.unparse``, as for any unrecognized base.

    Returns:
        None after the assertion succeeds.
    """
    # Shallow enough for ast.parse but too deep for ast.unparse to rebuild as text.
    base = "{1: " * 190 + "1" + "}" * 190
    src = f"class C({base}):\n    def handle(self, data):\n        return data\n"
    findings = GenericFunctionRule().analyse(_unit(src), _ctx())
    assert [finding.metadata["identifier"] for finding in findings] == ["handle"]
