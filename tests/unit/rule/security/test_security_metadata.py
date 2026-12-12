"""Pin the security taxonomy on rules and findings against the official OWASP Top 10:2025 CWE lists.

``_OFFICIAL_2025_CATEGORY`` records, for each CWE the metadata cites, the one Top 10:2025 category whose official page lists
it (https://top10.owasp.org/2025/, read 2026-12-07); a CWE no 2025 page lists maps to None. A rule moves to a 2025 value only
when every recorded CWE maps to the same category.
"""

import json
import re

import pytest
from click.testing import CliRunner

from gruffpy.cli import main
from gruffpy.rule.catalog import documentation_for_rule
from gruffpy.rule.registry import RuleRegistry
from gruffpy.rule.security._security_metadata import _RULE_SECURITY_METADATA, finding_security_metadata, rule_security_metadata
from gruffpy.rule.security.xxe_rule import XxeRule
from tests.unit.rule.security._helpers import default_ctx, make_unit

_OFFICIAL_2025_TITLES = {
    "A01:2025-Broken Access Control",
    "A02:2025-Security Misconfiguration",
    "A03:2025-Software Supply Chain Failures",
    "A04:2025-Cryptographic Failures",
    "A05:2025-Injection",
    "A06:2025-Insecure Design",
    "A07:2025-Authentication Failures",
    "A08:2025-Software or Data Integrity Failures",
    "A09:2025-Security Logging and Alerting Failures",
    "A10:2025-Mishandling of Exceptional Conditions",
}
_OFFICIAL_2025_CATEGORY: dict[str, str | None] = {
    "CWE-22": "A01:2025-Broken Access Control",
    "CWE-79": "A05:2025-Injection",
    "CWE-94": "A05:2025-Injection",
    "CWE-215": "A10:2025-Mishandling of Exceptional Conditions",
    "CWE-272": None,
    "CWE-295": "A07:2025-Authentication Failures",
    "CWE-321": "A04:2025-Cryptographic Failures",
    "CWE-322": "A04:2025-Cryptographic Failures",
    "CWE-326": "A04:2025-Cryptographic Failures",
    "CWE-327": "A04:2025-Cryptographic Failures",
    "CWE-346": "A07:2025-Authentication Failures",
    "CWE-377": "A01:2025-Broken Access Control",
    "CWE-379": "A01:2025-Broken Access Control",
    "CWE-489": "A02:2025-Security Misconfiguration",
    "CWE-494": "A08:2025-Software or Data Integrity Failures",
    "CWE-502": "A08:2025-Software or Data Integrity Failures",
    "CWE-611": "A02:2025-Security Misconfiguration",
    "CWE-668": "A01:2025-Broken Access Control",
    "CWE-732": "A01:2025-Broken Access Control",
    "CWE-776": "A02:2025-Security Misconfiguration",
    "CWE-798": "A07:2025-Authentication Failures",
    "CWE-829": "A08:2025-Software or Data Integrity Failures",
    "CWE-916": "A04:2025-Cryptographic Failures",
    "CWE-918": "A01:2025-Broken Access Control",
    "CWE-942": "A02:2025-Security Misconfiguration",
    "CWE-1357": "A03:2025-Software Supply Chain Failures",
}
# Reviewed 2021 values kept because the rule's CWEs do not share one 2025 category.
_UNRESOLVED_2021 = {
    "security.cors-wildcard-with-credentials": (("CWE-942", "CWE-346"), "A05:2021-Security Misconfiguration"),
    "security.dependency-git-reference": (("CWE-829", "CWE-1357"), "A08:2021-Software and Data Integrity Failures"),
    "security.flask-debug-enabled": (("CWE-489", "CWE-215"), "A05:2021-Security Misconfiguration"),
    "security.github-actions-broad-permissions": (("CWE-272", "CWE-732"), "A01:2021-Broken Access Control"),
    "security.github-actions-pull-request-target": (("CWE-94", "CWE-829"), "A08:2021-Software and Data Integrity Failures"),
    "security.github-actions-unpinned-action": (("CWE-1357", "CWE-829"), "A08:2021-Software and Data Integrity Failures"),
    "security.hardcoded-framework-secret-key": (("CWE-798", "CWE-321"), "A02:2021-Cryptographic Failures"),
    "security.paramiko-no-host-key-check": (("CWE-295", "CWE-322"), "A07:2021-Identification and Authentication Failures"),
}
_CWE_PATTERN = re.compile(r"^CWE-[0-9]+$")


def _single_2025_category(cwes: list[str]) -> str | None:
    """Return the one 2025 category every CWE maps to, or None when they map to several or one maps to none.

    Args:
        cwes: Recorded CWE identifiers of one rule.

    Returns:
        The shared official 2025 category, or None when the mapping is ambiguous.
    """
    categories = {_OFFICIAL_2025_CATEGORY[cwe] for cwe in cwes}
    return categories.pop() if len(categories) == 1 and None not in categories else None


@pytest.mark.parametrize("rule_id", sorted(_RULE_SECURITY_METADATA))
def test_metadata_entry_is_complete(rule_id: str) -> None:
    """Give each entry a registered security rule, well-formed CWEs, one OWASP value and a security severity.

    Args:
        rule_id: Rule whose taxonomy entry is checked.

    Returns:
        None. Checks the entry's fields.
    """
    entry = rule_security_metadata(rule_id)

    assert RuleRegistry.defaults().has(rule_id)
    assert entry["cwe"]
    assert all(_CWE_PATTERN.match(cwe) for cwe in entry["cwe"])
    assert len(entry["owasp"]) == 1
    assert entry["securitySeverity"] in {"low", "medium", "high", "critical"}


@pytest.mark.parametrize("rule_id", sorted(_RULE_SECURITY_METADATA))
def test_owasp_value_follows_the_official_2025_lists(rule_id: str) -> None:
    """Use the shared 2025 category when every CWE maps to it, and otherwise keep the reviewed 2021 value.

    Args:
        rule_id: Rule whose OWASP value is checked.

    Returns:
        None. Checks the OWASP value against the official CWE lists and the unresolved table.
    """
    entry = rule_security_metadata(rule_id)
    category = _single_2025_category(entry["cwe"])

    if category is None:
        assert (tuple(entry["cwe"]), entry["owasp"][0]) == _UNRESOLVED_2021[rule_id]
    else:
        assert rule_id not in _UNRESOLVED_2021
        assert entry["owasp"] == [category]
        assert category in _OFFICIAL_2025_TITLES


def test_unresolved_table_lists_every_2021_value() -> None:
    """List every rule that keeps a 2021 value in the unresolved table, and no other rule.

    Returns:
        None. Compares the rules carrying 2021 values with the table.
    """
    still_2021 = {rule_id for rule_id, entry in _RULE_SECURITY_METADATA.items() if entry["owasp"][0].split("-")[0].endswith(":2021")}

    assert still_2021 == set(_UNRESOLVED_2021)


def test_rule_listing_and_findings_carry_the_2025_value() -> None:
    """Show a changed rule's 2025 value in rule documentation, ``list-rules`` JSON and the rule's findings.

    Returns:
        None. Checks the XXE rule's OWASP value on each surface.
    """
    expected = ["A02:2025-Security Misconfiguration"]
    result = CliRunner().invoke(main, ["list-rules", "--format", "json"])
    listed = {rule["id"]: rule for rule in json.loads(result.output)["rules"]}
    findings = XxeRule().analyse(make_unit("import xml.etree.ElementTree as ET\nET.parse(path)\n"), default_ctx())

    assert result.exit_code == 0, result.output
    assert documentation_for_rule("security.xxe").security_metadata["owasp"] == expected
    assert listed["security.xxe"]["documentation"]["security"]["owasp"] == expected
    assert [finding.metadata["owasp"] for finding in findings] == [expected]
    assert finding_security_metadata("security.xxe")["owasp"] == expected
