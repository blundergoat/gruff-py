"""Tests for the dead-code rule that reports private attributes a class assigns but nothing reads.

Each test parses one small module as x.py, links each AST node to its parent, and runs the rule on it.
They protect which reads keep an attribute live (instance, class, string and ``+=`` reads, in any scanned file)
and that unread public attributes are skipped.
"""

import ast

from gruffpy.config.analysis_config import AnalysisConfig
from gruffpy.config.rule_settings import RuleSettings
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.rule.context import RuleContext
from gruffpy.rule.dead_code.unused_private_attribute_rule import UnusedPrivateAttributeRule
from gruffpy.source.source_file import SourceFile


def _unit(source: str, display_path: str = "x.py") -> AnalysisUnit:
    """Parse source, link every non-root AST node to its parent and wrap it as an analysis unit.

    Args:
        source: Python source to parse.
        display_path: Project-relative path of the unit.

    Returns:
        Unit at display_path containing the supplied source and its parent-linked AST.
    """
    tree = ast.parse(source)
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            child.parent = parent  # type: ignore[attr-defined]  # The rule needs this undeclared AST attribute to qualify class names.
    return AnalysisUnit(
        file=SourceFile(absolute_path=f"/{display_path}", display_path=display_path, type="python"),
        source=source,
        tree=tree,
    )


def _ctx(scan_scope: str = "full-project") -> RuleContext:
    """Build a rule context with the unused private attribute rule enabled.

    Args:
        scan_scope: Whether the scan covered the whole project or only part of it.

    Returns:
        A context with settings for the unused private attribute rule alone.
    """
    rule = UnusedPrivateAttributeRule()
    return RuleContext(
        project_root="/",
        config=AnalysisConfig(rules={rule.definition().id: RuleSettings(enabled=True)}),
        scan_scope=scan_scope,
    )


def test_assigned_never_read_fires():
    """Report one finding naming _x for a private attribute that is assigned but never read, and say what was checked.

    Compiled code can read an attribute the rule cannot see, so the advice must send the reader there before they delete it.

    Returns:
        None after all assertions pass.
    """
    src = "class C:\n    def __init__(self):\n        self._x = 1\n    def m(self):\n        return 1\n"
    findings = UnusedPrivateAttributeRule().analyse_project([_unit(src)], _ctx())
    assert len(findings) == 1
    assert findings[0].metadata["attribute"] == "_x"
    assert findings[0].message == "Class 'C' assigns '_x', but no scanned Python file reads it."
    assert findings[0].remediation == "Check whether compiled or other unscanned code reads it. If nothing does, remove the assignment."


def test_assigned_and_read_does_not_fire():
    """Report nothing for a private attribute set during initialization and read in another method.

    Returns:
        None after all assertions pass.
    """
    src = "class C:\n    def __init__(self):\n        self._x = 1\n    def m(self):\n        return self._x\n"
    findings = UnusedPrivateAttributeRule().analyse_project([_unit(src)], _ctx())
    assert findings == []


def test_same_file_object_and_class_reads_keep_attributes_live() -> None:
    """Count reads outside the class without treating another assignment as a read.

    Returns:
        None after checking the only reported attribute.
    """
    source = """\
class Example:
    def __init__(self):
        self._label = "ready"
        self._handler = None
        self._unused = 0

def compare(instance):
    instance._unused = 1
    return instance._label, Example._handler
"""
    findings = UnusedPrivateAttributeRule().analyse_project([_unit(source)], _ctx())
    assert [finding.metadata["attribute"] for finding in findings] == ["_unused"]


def test_augmented_assignment_reads_the_previous_value() -> None:
    """Keep an attribute live when an increment reads its previous value.

    Returns:
        None after checking that the attribute has no finding.
    """
    source = "class Example:\n    def increment(self):\n        self._total += 1\n"
    assert UnusedPrivateAttributeRule().analyse_project([_unit(source)], _ctx()) == []


def test_public_attribute_skipped():
    """Report nothing for an unread public attribute.

    Returns:
        None after all assertions pass.
    """
    src = "class C:\n    def __init__(self):\n        self.x = 1\n"
    findings = UnusedPrivateAttributeRule().analyse_project([_unit(src)], _ctx())
    assert findings == []


def test_dataclass_skipped():
    """Report nothing for an unread private field of a dataclass.

    Returns:
        None after all assertions pass.
    """
    src = "from dataclasses import dataclass\n@dataclass\nclass C:\n    _x: int = 0\n"
    findings = UnusedPrivateAttributeRule().analyse_project([_unit(src)], _ctx())
    assert findings == []


def test_abc_subclass_skipped():
    """Report nothing for an unread private attribute of an ABC subclass.

    Returns:
        None after all assertions pass.
    """
    src = "from abc import ABC\nclass C(ABC):\n    def __init__(self):\n        self._x = 1\n"
    findings = UnusedPrivateAttributeRule().analyse_project([_unit(src)], _ctx())
    assert findings == []


def test_property_backing_field_skipped():
    """Report nothing for a private field behind a property getter and setter.

    Returns:
        None after all assertions pass.
    """
    src = "class C:\n    @property\n    def x(self):\n        return self._x\n    @x.setter\n    def x(self, value):\n        self._x = value\n"
    findings = UnusedPrivateAttributeRule().analyse_project([_unit(src)], _ctx())
    assert findings == []


def test_assigned_in_one_method_read_in_another():
    """Report nothing for a private attribute set from a call in one method and read in another.

    Returns:
        None after all assertions pass.
    """
    src = "class C:\n    def setup(self):\n        self._cached = compute()\n    def use(self):\n        return self._cached\n"
    findings = UnusedPrivateAttributeRule().analyse_project([_unit(src)], _ctx())
    assert findings == []


def test_read_in_another_file_keeps_the_attribute_live() -> None:
    """Count a read in any scanned file, such as a subclass or a helper that receives the object.

    Returns:
        None after checking that only the attribute no file reads is reported.
    """
    units = [
        _unit("class Request:\n    def __init__(self):\n        self._body = b''\n        self._stale = True\n", "request.py"),
        _unit("def length(request):\n    return len(request._body)\n", "length.py"),
    ]
    findings = UnusedPrivateAttributeRule().analyse_project(units, _ctx())
    assert [finding.metadata["attribute"] for finding in findings] == ["_stale"]


def test_partial_scan_reports_only_name_mangled_attributes() -> None:
    """Stay quiet about ``_x`` when other files are missing, but still report ``__x``, which only its class can read.

    Returns:
        None after checking a partial scan of one class with one attribute of each kind.
    """
    source = "class Agent:\n    def __init__(self, addr):\n        self._addr = addr\n        self.__socket = None\n"
    findings = UnusedPrivateAttributeRule().analyse_project([_unit(source)], _ctx("partial-scope"))
    assert [finding.metadata["attribute"] for finding in findings] == ["__socket"]


def test_indirect_reads_keep_attributes_live() -> None:
    """Accept a name passed as a string and a written-out mangled name, but not a ``__slots__`` entry or a nested class's attribute.

    Returns:
        None after checking that only the slot nobody reads is reported, once and for the class that owns it.
    """
    source = """\
class Event:
    __slots__ = ("_key", "_unread")

    def __init__(self):
        self._key = 1
        self._unread = 2
        self.__token = 3

    class Inner:
        def __init__(self):
            self._unread = 4

def describe(event):
    return getattr(event, "_key"), event._Event__token
"""
    findings = UnusedPrivateAttributeRule().analyse_project([_unit(source)], _ctx())
    assert [finding.symbol for finding in findings] == ["Event._unread", "Event.Inner._unread"]


def test_names_built_with_an_f_string_keep_attributes_live() -> None:
    """Accept attributes whose names start like an f-string that ``getattr`` reads in any scanned file, unless only an underscore is fixed.

    Returns:
        None after checking that the attribute no built name can reach is still reported.
    """
    owner = "class Input:\n    def __init__(self):\n        self._reactive_current = 1\n        self._leftover = self.__spare = 2\n"
    reader = 'def read(node, name):\n    return getattr(node, f"_reactive_{name}"), f"_{name}", f"", "__*", f"_left{name}"\n'
    findings = UnusedPrivateAttributeRule().analyse_project([_unit(owner), _unit(reader, "dom.py")], _ctx())
    assert [finding.metadata["attribute"] for finding in findings] == ["_leftover", "__spare"]


def test_assignments_that_run_code_keep_attributes_live() -> None:
    """Accept a property and a class attribute built by a call, because assigning to them has an effect, but not a plain default.

    Returns:
        None after checking that only the attribute with a plain default is reported.
    """
    source = """class Screen:
    _pointer_shape: var[str] = var("default")
    _title = reactive("")
    _plain = "default"

    @property
    def _size(self):
        return self.layout.size

    @_size.setter
    def _size(self, value):
        self.layout.size = value

    def update(self):
        self._pointer_shape = self._title = self._size = self._plain = "text"
"""
    findings = UnusedPrivateAttributeRule().analyse_project([_unit(source)], _ctx())
    assert [finding.metadata["attribute"] for finding in findings] == ["_plain"]


def test_names_elsewhere_do_not_keep_attributes_live() -> None:
    """Report an unread attribute although ``__slots__`` lists it or another class has a container of the same name.

    Returns:
        None after checking that both attributes are reported.
    """
    owner = """class Store:
    __slots__: tuple[str, ...] = ("_cache", "_size")

    def clear(self):
        self._cache = {}
        self._size = 0
"""
    other = "class Other:\n    _cache = dict()\n"
    findings = UnusedPrivateAttributeRule().analyse_project([_unit(owner), _unit(other, "other.py")], _ctx())
    assert [finding.symbol for finding in findings] == ["Store._cache", "Store._size"]
