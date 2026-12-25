import pytest

from gruffpy.config.analysis_config import AnalysisConfig
from gruffpy.config.rule_settings import RuleSettings
from gruffpy.rule.context import RuleContext
from gruffpy.rule.docs.dataclass_attributes_rule import DataclassAttributesRule
from tests.unit.rule.docs._helpers import default_ctx, make_unit


def test_public_dataclass_without_attribute_docs_emits():
    """Report an undocumented three-field public dataclass once, listing every field as missing.

    Returns:
        None. Asserts one finding with the dataclass symbol, field count and complete list of missing fields.
    """
    src = """\
from dataclasses import dataclass

@dataclass(frozen=True)
class AnalysisReport:
    tool_version: str
    findings: tuple[str, ...]
    exit_code: int
"""

    findings = DataclassAttributesRule().analyse(make_unit(src), default_ctx())

    assert len(findings) == 1
    assert findings[0].symbol == "AnalysisReport"
    assert findings[0].metadata["fieldCount"] == 3
    assert findings[0].metadata["missingFields"] == ["tool_version", "findings", "exit_code"]


def test_attributes_section_is_accepted():
    """Report nothing when an Attributes section documents every field.

    Returns:
        None. Asserts an empty finding list for the fixture with complete Attributes documentation.
    """
    src = '''\
from dataclasses import dataclass

@dataclass(frozen=True)
class AnalysisReport:
    """Immutable payload shared by reporters.

    Attributes:
        tool_version: Version that produced the report.
        findings: Stable finding list.
        exit_code: Process exit code.
    """

    tool_version: str
    findings: tuple[str, ...]
    exit_code: int
'''

    assert DataclassAttributesRule().analyse(make_unit(src), default_ctx()) == []


def test_bullet_field_list_is_accepted_by_default():
    """Report nothing when a bullet list documents every field under the default options.

    Returns:
        None. Asserts an empty finding list for the bullet-list fixture under default settings.
    """
    src = '''\
from dataclasses import dataclass

@dataclass
class Payload:
    """Transport payload.

    - name: Display name.
    - value: Stored value.
    - status: Current state.
    """

    name: str
    value: int
    status: str
'''

    assert DataclassAttributesRule().analyse(make_unit(src), default_ctx()) == []


def test_min_fields_option_can_raise_threshold():
    """Report nothing for an undocumented three-field dataclass when min_fields is 4.

    Returns:
        None. Asserts an empty finding list when the dataclass falls below the configured field threshold.
    """
    src = """\
from dataclasses import dataclass

@dataclass
class Payload:
    name: str
    value: int
    status: str
"""
    rule = DataclassAttributesRule()
    ctx = RuleContext(
        project_root="/",
        config=AnalysisConfig(rules={rule.definition().id: RuleSettings(options={"min_fields": 4})}),
    )

    assert rule.analyse(make_unit(src), ctx) == []


def test_require_all_fields_reports_partial_attribute_section():
    """Report the two undocumented fields once when require_all_fields is set and the section covers one field.

    Returns:
        None. Asserts one finding that lists name as documented and value and status as missing.
    """
    src = '''\
from dataclasses import dataclass

@dataclass
class Payload:
    """Transport payload.

    Attributes:
        name: Display name.
    """

    name: str
    value: int
    status: str
'''
    rule = DataclassAttributesRule()
    ctx = RuleContext(
        project_root="/",
        config=AnalysisConfig(rules={rule.definition().id: RuleSettings(options={"require_all_fields": True})}),
    )

    findings = rule.analyse(make_unit(src), ctx)

    assert len(findings) == 1
    assert findings[0].metadata["documentedFields"] == ["name"]
    assert findings[0].metadata["missingFields"] == ["value", "status"]


def test_adjacent_field_docstrings_combine_with_class_docs():
    """Returns no value. Verify strict coverage counts only a field's immediate nonblank string."""
    src = '''
from dataclasses import dataclass

@dataclass
class Payload:
    """Record.

    Attributes:
        name: Display name.
    """
    name: str
    value: int
    """Stored value."""
    enabled: bool
    marker = 1
    """Marker value."""
'''
    rule = DataclassAttributesRule()
    ctx = RuleContext(project_root="/", config=AnalysisConfig(rules={rule.ID: RuleSettings(options={"require_all_fields": True})}))
    findings = rule.analyse(make_unit(src), ctx)
    assert len(findings) == 1
    assert findings[0].metadata["missingFields"] == ["enabled"]


def test_private_dataclass_is_skipped():
    """Report nothing for an undocumented private dataclass.

    Returns:
        None. Asserts an empty finding list for the undocumented private dataclass.
    """
    src = """\
from dataclasses import dataclass

@dataclass
class _Payload:
    name: str
    value: int
    status: str
"""

    assert DataclassAttributesRule().analyse(make_unit(src), default_ctx()) == []


def test_comments_on_most_fields_document_the_payload():
    """Accept a comment on or above at least half of the fields, but not one stray comment or a tool comment.

    Returns:
        None. Asserts that the commented class passes and the class with one real comment is reported.
    """
    commented = "    # Name shown in reports.\n    name: str\n    value: int  # Stored value.\n    status: str\n"
    stray = "    # Name shown in reports.\n    name: str\n    value: Any  # noqa: ANN401\n    status: str\n"
    # The form feed is not a line break, so it must not shift the comments away from their fields.
    header = "from dataclasses import dataclass\n\x0c\n@dataclass\nclass Payload:\n"
    assert DataclassAttributesRule().analyse(make_unit(header + commented), default_ctx()) == []
    assert len(DataclassAttributesRule().analyse(make_unit(header + stray), default_ctx())) == 1


@pytest.mark.parametrize(
    ("source", "path", "reported"),
    [
        ("@dataclass\nclass Check(Error):\n    name = 'no-cwd'\n    code = 177\n    categories = ('path',)\n", "check.py", False),
        ("@attr.s\nclass Host:\n    name = attr.ib()\n    port = attr.ib(default=80)\n    path = attr.ib()\n", "host.py", True),
        ("@define\nclass Host:\n    name = field()\n    port = field(default=80)\n    path = field()\n", "host.py", True),
        ("def test_load():\n    @dataclass\n    class Row:\n        name: str\n        size: int\n        path: str\n", "tests/test_row.py", False),
        ("def load():\n    @dataclass\n    class Row:\n        name: str\n        size: int\n        path: str\n", "row.py", True),
        (
            '@dataclass\nclass Slice:\n    """Part of a text.\n\n    Args:\n        text (str or bytes): Text to cut.\n        start: First index.\n'
            '    """\n\n    text: str\n    start: int\n    end: int\n',
            "slice.py",
            False,
        ),
        (
            '@dataclass\nclass Change:\n    """``lines`` maps a path to its new lines. ``whole`` holds untracked files."""\n\n'
            "    root: str\n    lines: dict\n    whole: set\n",
            "change.py",
            False,
        ),
        (
            '@dataclass\nclass Change:\n    """Holds the ``lines`` of one change."""\n\n    root: str\n    lines: dict\n    whole: set\n',
            "change.py",
            True,
        ),
    ],
    ids=[
        "class-attributes-are-not-fields",
        "attrs-fields",
        "define-fields",
        "written-inside-a-test",
        "written-inside-a-function",
        "args-section",
        "names-in-backticks",
        "one-name-in-backticks",
    ],
)
def test_counts_only_real_fields_that_nothing_explains(source: str, path: str, reported: bool) -> None:
    """Report a class with three unexplained fields, but not plain class attributes, a test's own data or fields that the docstring explains.

    Args:
        source: Module source with one decorated class.
        path: Path that the file is scanned under.
        reported: Whether its fields still need documentation.

    Returns:
        None. Asserts that a finding appears exactly when the fields need documentation.
    """
    assert bool(DataclassAttributesRule().analyse(make_unit(source, path), default_ctx())) is reported
