"""Security taxonomy helpers for rule and finding metadata."""

from typing import Any

# OWASP values name a Top 10:2025 category when every recorded CWE is listed in that one 2025 category. A rule whose CWEs
# span several 2025 categories, or include one no 2025 category lists, keeps its Top 10:2021 value rather than a guess.
_RULE_SECURITY_METADATA: dict[str, dict[str, Any]] = {
    "security.disabled-ssl-verification": {
        "cwe": ["CWE-295"],
        "owasp": ["A07:2025-Authentication Failures"],
        "securitySeverity": "high",
    },
    "security.unsafe-yaml-load": {
        "cwe": ["CWE-502"],
        "owasp": ["A08:2025-Software or Data Integrity Failures"],
        "securitySeverity": "high",
    },
    "security.weak-crypto": {
        "cwe": ["CWE-327", "CWE-916"],
        "owasp": ["A04:2025-Cryptographic Failures"],
        "securitySeverity": "medium",
    },
    "security.insecure-tls-protocol": {
        "cwe": ["CWE-326", "CWE-327"],
        "owasp": ["A04:2025-Cryptographic Failures"],
        "securitySeverity": "high",
    },
    "security.flask-debug-enabled": {
        "cwe": ["CWE-489", "CWE-215"],
        "owasp": ["A05:2021-Security Misconfiguration"],
        "securitySeverity": "high",
    },
    "security.github-actions-broad-permissions": {
        "cwe": ["CWE-272", "CWE-732"],
        "owasp": ["A01:2021-Broken Access Control"],
        "securitySeverity": "medium",
    },
    "security.github-actions-pull-request-target": {
        "cwe": ["CWE-94", "CWE-829"],
        "owasp": ["A08:2021-Software and Data Integrity Failures"],
        "securitySeverity": "high",
    },
    "security.github-actions-remote-shell": {
        "cwe": ["CWE-494", "CWE-829"],
        "owasp": ["A08:2025-Software or Data Integrity Failures"],
        "securitySeverity": "high",
    },
    "security.github-actions-unpinned-action": {
        "cwe": ["CWE-1357", "CWE-829"],
        "owasp": ["A08:2021-Software and Data Integrity Failures"],
        "securitySeverity": "medium",
    },
    "security.dependency-git-reference": {
        "cwe": ["CWE-829", "CWE-1357"],
        "owasp": ["A08:2021-Software and Data Integrity Failures"],
        "securitySeverity": "medium",
    },
    "security.dependency-local-path": {
        "cwe": ["CWE-829"],
        "owasp": ["A08:2025-Software or Data Integrity Failures"],
        "securitySeverity": "medium",
    },
    "security.dependency-url-reference": {
        "cwe": ["CWE-494", "CWE-829"],
        "owasp": ["A08:2025-Software or Data Integrity Failures"],
        "securitySeverity": "medium",
    },
    "security.xxe": {
        "cwe": ["CWE-611", "CWE-776"],
        "owasp": ["A02:2025-Security Misconfiguration"],
        "securitySeverity": "high",
    },
    "security.jinja2-autoescape-off": {
        "cwe": ["CWE-79"],
        "owasp": ["A05:2025-Injection"],
        "securitySeverity": "high",
    },
    "security.paramiko-no-host-key-check": {
        "cwe": ["CWE-295", "CWE-322"],
        "owasp": ["A07:2021-Identification and Authentication Failures"],
        "securitySeverity": "high",
    },
    "security.hardcoded-bind-all-interfaces": {
        "cwe": ["CWE-668"],
        "owasp": ["A01:2025-Broken Access Control"],
        "securitySeverity": "medium",
    },
    "security.insecure-temp-file": {
        "cwe": ["CWE-377", "CWE-379"],
        "owasp": ["A01:2025-Broken Access Control"],
        "securitySeverity": "medium",
    },
    "security.cors-wildcard-with-credentials": {
        "cwe": ["CWE-942", "CWE-346"],
        "owasp": ["A05:2021-Security Misconfiguration"],
        "securitySeverity": "high",
    },
    "security.hardcoded-framework-secret-key": {
        "cwe": ["CWE-798", "CWE-321"],
        "owasp": ["A02:2021-Cryptographic Failures"],
        "securitySeverity": "high",
    },
    "security.ssrf": {
        "cwe": ["CWE-918"],
        "owasp": ["A01:2025-Broken Access Control"],
        "securitySeverity": "high",
    },
    "security.path-traversal": {
        "cwe": ["CWE-22"],
        "owasp": ["A01:2025-Broken Access Control"],
        "securitySeverity": "high",
    },
}


def rule_security_metadata(rule_id: str) -> dict[str, Any]:
    """Return optional security taxonomy for a built-in rule.

    Args:
        rule_id: Rule identifier to look up.

    Returns:
        Copy of the rule's taxonomy metadata, or an empty mapping.
    """
    return dict(_RULE_SECURITY_METADATA.get(rule_id, {}))


def finding_security_metadata(
    rule_id: str,
    *,
    source_label: str = "",
    sink_label: str = "",
) -> dict[str, Any]:
    """Return JSON-ready security metadata for an individual finding.

    Args:
        rule_id: Rule identifier to look up.
        source_label: Optional source taxonomy label for the finding.
        sink_label: Optional sink taxonomy label for the finding.

    Returns:
        Registered taxonomy plus any nonempty labels. For an unregistered rule, only supplied labels appear, so the mapping may be empty.
    """
    metadata = rule_security_metadata(rule_id)
    if source_label:
        metadata["sourceLabel"] = source_label
    if sink_label:
        metadata["sinkLabel"] = sink_label
    return metadata
