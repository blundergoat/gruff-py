"""Regression tests for the reviewer-verification rule posture.

Each table pins a rule ID to its expected posture: whether it is enabled, its severity, and its confidence.
A failure means a rule's posture changed, which changes which findings a run reports and how they are labelled.
"""

import pytest

from gruffpy.config.analysis_config import AnalysisConfig
from gruffpy.rule.registry import RuleRegistry

Posture = tuple[bool, str, str]


_DOCS_MISSING_POSTURE: dict[str, Posture] = {
    "docs.missing-class-docstring": (True, "warning", "high"),
    "docs.missing-function-docstring": (True, "warning", "high"),
    "docs.missing-module-docstring": (True, "advisory", "high"),
    "docs.missing-param-doc": (True, "advisory", "medium"),
    "docs.missing-raises-doc": (True, "advisory", "low"),
    "docs.missing-readme": (True, "advisory", "medium"),
    "docs.missing-return-doc": (True, "advisory", "medium"),
}

_SECURITY_POSTURE: dict[str, Posture] = {
    "security.cors-wildcard-with-credentials": (True, "error", "high"),
    "security.dangerous-function-call": (False, "error", "high"),
    "security.dependency-git-reference": (True, "warning", "high"),
    "security.dependency-local-path": (True, "warning", "high"),
    "security.dependency-url-reference": (True, "warning", "high"),
    "security.disabled-ssl-verification": (True, "error", "high"),
    "security.django-raw-sql": (False, "warning", "high"),
    "security.error-suppression": (True, "advisory", "medium"),
    "security.extract-compact-user-input": (True, "warning", "medium"),
    "security.flask-debug-enabled": (True, "error", "high"),
    "security.github-actions-broad-permissions": (True, "warning", "high"),
    "security.github-actions-pull-request-target": (True, "error", "high"),
    "security.github-actions-remote-shell": (True, "warning", "high"),
    "security.github-actions-secrets-in-pr": (False, "warning", "medium"),
    "security.github-actions-unpinned-action": (True, "warning", "high"),
    "security.hardcoded-bind-all-interfaces": (True, "warning", "medium"),
    "security.hardcoded-framework-secret-key": (False, "error", "high"),
    "security.header-injection": (False, "warning", "medium"),
    "security.insecure-random": (True, "warning", "medium"),
    "security.insecure-temp-file": (False, "warning", "medium"),
    "security.insecure-tls-protocol": (True, "error", "high"),
    "security.jinja2-autoescape-off": (True, "error", "high"),
    "security.paramiko-no-host-key-check": (True, "error", "high"),
    "security.path-traversal": (True, "error", "high"),
    "security.shell-injection": (False, "error", "high"),
    "security.silent-except": (False, "advisory", "high"),
    "security.ssrf": (True, "error", "high"),
    "security.unsafe-pickle": (False, "error", "high"),
    "security.unsafe-yaml-load": (False, "error", "high"),
    "security.variable-import": (False, "warning", "medium"),
    "security.weak-crypto": (False, "warning", "high"),
    "security.xxe": (False, "error", "high"),
}

_SENSITIVE_DATA_POSTURE: dict[str, Posture] = {
    "sensitive-data.api-key-pattern": (False, "warning", "high"),
    "sensitive-data.aws-access-key": (True, "warning", "high"),
    "sensitive-data.database-url-password": (False, "warning", "high"),
    "sensitive-data.gcp-service-account-key": (True, "warning", "high"),
    "sensitive-data.hardcoded-env-value": (True, "warning", "medium"),
    "sensitive-data.jwt-token": (True, "warning", "high"),
    "sensitive-data.phi-pattern": (True, "warning", "medium"),
    "sensitive-data.private-key": (False, "warning", "high"),
    "sensitive-data.url-credentials": (False, "warning", "high"),
}


@pytest.mark.parametrize(
    ("expected", "prefix"),
    (
        (_DOCS_MISSING_POSTURE, "docs.missing"),
        (_SECURITY_POSTURE, "security."),
        (_SENSITIVE_DATA_POSTURE, "sensitive-data."),
    ),
    ids=("docs.missing-*", "security.*", "sensitive-data.*"),
)
def test_reviewer_verification_families_keep_default_posture(expected: dict[str, Posture], prefix: str) -> None:
    """Keep the default enabled state, severity and confidence of every rule in a reviewer-verification family.

    Args:
        expected: Expected posture for each rule id in the family.
        prefix: Rule id prefix selecting the family; the cases cover missing-documentation, security and sensitive-data rules.

    Returns:
        None. Checks that the selected rule IDs and their default enabled states, severities and confidence levels match expectations.
    """
    registry = RuleRegistry.defaults()
    config = AnalysisConfig.from_registry(registry)

    actual = {
        definition.id: (
            config.rule_settings(definition.id).enabled,
            definition.default_severity.value,
            definition.confidence.value,
        )
        for rule in registry.all()
        if (definition := rule.definition()).id.startswith(prefix)
    }

    assert actual == expected
