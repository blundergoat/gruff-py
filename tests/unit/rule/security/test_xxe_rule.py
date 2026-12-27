import pytest

from gruffpy.rule.security.xxe_rule import XxeRule
from tests.unit.rule.security._helpers import default_ctx, make_unit

# Python's own parsers read other files only after this setting, so the tests that expect one of them to report need it.
_ENTITIES_ON = "from xml.sax.handler import feature_external_ges\nreader.setFeature(feature_external_ges, True)\n"


def test_etree_parse_via_aliased_import_emits():
    """Report one finding, with target xml.etree.ElementTree.parse, for parse through an aliased module import.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = _ENTITIES_ON + "import xml.etree.ElementTree as ET\ntree = ET.parse('x.xml')\n"
    findings = XxeRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].metadata["target"] == "xml.etree.ElementTree.parse"


def test_etree_fromstring_via_from_import_emits():
    """Report one finding, with target xml.etree.ElementTree.fromstring, for fromstring through an aliased import.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = _ENTITIES_ON + "from xml.etree import ElementTree as ET\nET.fromstring(payload)\n"
    findings = XxeRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].metadata["target"] == "xml.etree.ElementTree.fromstring"


def test_etree_parse_via_direct_function_import_emits():
    """Report one finding for parse imported directly from xml.etree.ElementTree.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = _ENTITIES_ON + "from xml.etree.ElementTree import parse\nparse('x.xml')\n"
    findings = XxeRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_sax_parse_emits():
    """Report one finding for xml.sax.parse.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = _ENTITIES_ON + "import xml.sax\nxml.sax.parse(stream, handler)\n"
    findings = XxeRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_minidom_parse_emits():
    """Report one finding for xml.dom.minidom.parse.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = _ENTITIES_ON + "import xml.dom.minidom\nxml.dom.minidom.parse(stream)\n"
    findings = XxeRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_pulldom_parse_string_emits():
    """Report one finding for pulldom.parseString.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = _ENTITIES_ON + "from xml.dom import pulldom\npulldom.parseString(payload)\n"
    findings = XxeRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_lxml_etree_parse_emits():
    """Report one finding, with target lxml.etree.parse, for etree.parse after importing etree from lxml.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = "from lxml import etree\netree.parse('x.xml')\n"
    findings = XxeRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
    assert findings[0].metadata["target"] == "lxml.etree.parse"


def test_lxml_etree_fromstring_emits():
    """Report one finding for lxml.etree.fromstring.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = "import lxml.etree\nlxml.etree.fromstring(payload)\n"
    findings = XxeRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_defusedxml_file_suppresses_all_findings():
    """Treat a module-level import from a defusedxml submodule as migration and suppress all XXE findings for the file.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = (
        "from defusedxml.ElementTree import parse as safe_parse\n"
        "import xml.etree.ElementTree as ET\n"
        "tree = ET.parse('legacy.xml')\n"
        "safe_tree = safe_parse('new.xml')\n"
    ) + _ENTITIES_ON
    assert XxeRule().analyse(make_unit(src), default_ctx()) == []


def test_defusedxml_top_level_import_suppresses():
    """Report nothing when the file also imports defusedxml.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = _ENTITIES_ON + "import defusedxml\nimport xml.etree.ElementTree as ET\nET.parse('x.xml')\n"
    assert XxeRule().analyse(make_unit(src), default_ctx()) == []


def test_non_xml_parse_call_not_flagged():
    """Report nothing for a file holding csv.reader and an unrelated parse method call.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = "import csv\ncsv.reader('x.csv')\nfoo.parse('y')\n"
    assert XxeRule().analyse(make_unit(src), default_ctx()) == []


def test_unrelated_module_with_parse_method_not_flagged():
    """Report nothing for urllib.parse.urlparse.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = "import urllib.parse\nurllib.parse.urlparse('https://x')\n"
    assert XxeRule().analyse(make_unit(src), default_ctx()) == []


def test_carries_security_metadata():
    """Label the ET.parse finding with the xml-parser sink and xml-input source.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = _ENTITIES_ON + "import xml.etree.ElementTree as ET\nET.parse('x.xml')\n"
    finding = XxeRule().analyse(make_unit(src), default_ctx())[0]
    assert finding.metadata["sinkLabel"] == "xml-parser"
    assert finding.metadata["sourceLabel"] == "xml-input"


@pytest.mark.parametrize(
    ("setting", "reported"),
    [
        ("", False),
        ("parser.setFeature(handler.feature_external_ges, False)", False),
        ("parser.setFeature(handler.feature_external_ges, True)", True),
        ("parser.setFeature(handler.feature_external_ges, allow_files)", True),
        ('parser.setFeature("http://xml.org/sax/features/external-general-entities", 1)', True),
        ("from xml.sax.handler import feature_external_ges as files\nparser.setFeature(files, True)", True),
        ("parser.setFeature(handler.feature_namespaces, True)", False),
        ("parser.setFeature(handler.feature_external_ges, state=True)", True),
        ("parser.setFeature(state=True, name=handler.feature_external_ges)", True),
        ("parser.setFeature(state=False, name=handler.feature_external_ges)", False),
        ("parser.setFeature(handler.feature_external_ges, **options)", True),
    ],
    ids=[
        "default",
        "off",
        "on",
        "unknown-value",
        "on-by-address",
        "on-by-alias",
        "another-feature",
        "on-by-keyword",
        "on-by-keywords-in-another-order",
        "off-by-keywords-in-another-order",
        "unknown-options",
    ],
)
def test_standard_parser_reports_only_when_external_entities_are_on(setting: str, reported: bool) -> None:
    """Report Python's own parsers only in a file that lets them read other files.

    Args:
        setting: Code that configures the parser.
        reported: Whether the parser can then read another file, or the rule cannot tell.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = f"from xml.dom import pulldom\nfrom xml.sax import handler\nparser = build_parser()\n{setting}\npulldom.parse(stream, parser)\n"
    assert bool(XxeRule().analyse(make_unit(src), default_ctx())) is reported


@pytest.mark.parametrize(
    ("call", "reported"),
    [
        ("etree.parse(path, etree.XMLParser(resolve_entities=False))", False),
        ("etree.fromstring(text, parser=etree.XMLParser(resolve_entities=False, load_dtd=False))", False),
        ("etree.parse(path, etree.XMLParser(huge_tree=True))", True),
        ("etree.parse(path, etree.XMLParser(resolve_entities=False, load_dtd=True))", True),
        ("etree.parse(path, etree.XMLParser(resolve_entities=False, dtd_validation=True))", True),
        ("etree.parse(path, etree.XMLParser(resolve_entities=False, attribute_defaults=True))", True),
        ("etree.parse(path, etree.XMLParser(resolve_entities=False, **options))", True),
        ("etree.parse(path, shared_parser)", True),
    ],
    ids=["entities-off", "entities-and-dtd-off", "other-option", "loads-dtd", "validates-dtd", "dtd-defaults", "unknown-options", "unknown-parser"],
)
def test_lxml_call_is_safe_only_with_a_parser_that_reads_no_other_file(call: str, reported: bool) -> None:
    """Report an lxml call unless its parser refuses entities and every option that loads a DTD.

    Args:
        call: lxml call with its own parser.
        reported: Whether some lxml release would read another file through it, or the rule cannot tell.

    Returns:
        None. Successful completion means the assertions passed.
    """
    findings = XxeRule().analyse(make_unit(f"from lxml import etree\n{call}\n"), default_ctx())
    assert bool(findings) is reported
    assert all("resolve_entities=False" in (finding.remediation or "") for finding in findings)


def test_a_safe_lxml_parser_excuses_only_the_calls_that_get_it() -> None:
    """Keep reporting calls with no parser, an unknown one or one that is replaced, although the file also has a safe parser.

    Returns:
        None. Successful completion means the assertions passed.
    """
    src = (
        "from lxml import etree\n"
        "class Reader:\n"
        "    _parser = etree.XMLParser(resolve_entities=False)\n"
        "    def read(self, data, other):\n"
        "        etree.fromstring(data, self._parser)\n"
        "        etree.fromstring(data, parser=self._parser)\n"
        "        etree.fromstring(data, parser=None)\n"
        "        etree.fromstring(data, other)\n"
        "changed = etree.XMLParser(resolve_entities=False)\n"
        "changed = etree.XMLParser()\n"
        "etree.fromstring(data, changed)\n"
    )
    assert sorted(finding.line or 0 for finding in XxeRule().analyse(make_unit(src), default_ctx())) == [7, 8, 11]


def test_lxml_parser_hardening_belongs_to_its_binding() -> None:
    """A parse call gets credit for the hardened parser it receives.

    Returns:
        None. The finding locations distinguish verified and unverified bindings.
    """
    src = """from lxml import etree
def first(data):
    parser = etree.XMLParser(resolve_entities=False)
    etree.fromstring(data, parser)
def second(data, parser):
    etree.fromstring(data, parser)
class Reader:
    parser = etree.XMLParser(resolve_entities=False)
    def read(self, data, other):
        etree.fromstring(data, self.parser)
        etree.fromstring(data, other.parser)
class OtherReader:
    def read(self, data):
        etree.fromstring(data, self.parser)
def make(data, factory):
    parser = factory.XMLParser(resolve_entities=False)
    etree.fromstring(data, parser)
shared = etree.XMLParser(resolve_entities=False)
def replace(parser):
    global shared
    shared = parser
def read_shared(data):
    etree.fromstring(data, shared)
"""
    assert sorted(finding.line for finding in XxeRule().analyse(make_unit(src), default_ctx()) if finding.line is not None) == [6, 11, 14, 17, 23]


def test_a_constructor_vouches_for_a_parser_only_when_every_call_sets_it() -> None:
    """Keep reporting a parser that a returning constructor can leave unset, and one that belongs to the class rather than its instances.

    Returns:
        None. The assertions compare finding locations with the marked parse calls.
    """
    src = """from lxml import etree
class ReturnsEarly:
    parser = etree.XMLParser(resolve_entities=True)
    def __init__(self, reuse):
        if reuse:
            return
        self.parser = etree.XMLParser(resolve_entities=False)
    def read(self, data):
        return etree.fromstring(data, self.parser)  # report
class SafeEitherWay:
    parser = etree.XMLParser(resolve_entities=False)
    def __init__(self, reuse):
        if reuse:
            return
        self.parser = etree.XMLParser(resolve_entities=False, huge_tree=True)
    def read(self, data):
        return etree.fromstring(data, self.parser)
class SetsAndReturnsOnOneLine:
    def __init__(self):
        self.parser = etree.XMLParser(resolve_entities=False); return
    def read(self, data):
        return etree.fromstring(data, self.parser)
class RefusesOrSets:
    def __init__(self, data):
        def ready():
            return True
        if data is None:
            raise ValueError(ready())
        self.parser = etree.XMLParser(resolve_entities=False)
        return
    def read(self, data):
        return etree.fromstring(data, self.parser)
class Shared:
    parser = etree.XMLParser(resolve_entities=True)
    def __init__(self):
        self.parser = etree.XMLParser(resolve_entities=False)
    def read(self, data):
        return etree.fromstring(data, self.parser)
    @classmethod
    def load(cls, data):
        return etree.fromstring(data, cls.parser)  # report
    def __new__(cls, data):
        etree.fromstring(data, cls.parser)  # report
        return super().__new__(cls)
class SharedSafely:
    parser = etree.XMLParser(resolve_entities=False)
    @classmethod
    def load(cls, data):
        return etree.fromstring(data, cls.parser)
"""
    expected = [line for line, code in enumerate(src.splitlines(), 1) if "# report" in code]
    assert sorted(f.line for f in XxeRule().analyse(make_unit(src), default_ctx()) if f.line is not None) == expected


def test_hardened_parsers_follow_initialization_and_lexical_ownership() -> None:
    """Verify the three reported false alarms and keep the warnings for an actual rebind and a premature read.

    Returns:
        None. The assertions compare finding locations with the marked parse calls.
    """
    src = """from lxml import etree
class Reader:
    def __init__(self):
        self.parser = etree.XMLParser(resolve_entities=False)
    def read(self, data):
        return etree.fromstring(data, self.parser)
class Mutable:
    def __init__(self):
        self.parser = etree.XMLParser(resolve_entities=False)
    def replace(self, other):
        self.parser = other
    def read(self, data):
        return etree.fromstring(data, self.parser)  # report
def use_outer(data):
    return etree.fromstring(data, shared)
shared = etree.XMLParser(resolve_entities=False)
use_outer(b"<root/>")
def changeable(data):
    parser = etree.XMLParser(resolve_entities=False)
    def replace(other):
        nonlocal parser
        parser = other
    return etree.fromstring(data, parser)  # report
def independent(data):
    parser = etree.XMLParser(resolve_entities=False)
    return etree.fromstring(data, parser)
def too_early(data):
    etree.fromstring(data, parser)  # report
    parser = etree.XMLParser(resolve_entities=False)
"""
    expected = [line for line, code in enumerate(src.splitlines(), 1) if "# report" in code]
    assert sorted(f.line for f in XxeRule().analyse(make_unit(src), default_ctx()) if f.line is not None) == expected
