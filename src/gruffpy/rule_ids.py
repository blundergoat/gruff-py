"""Resolve Python rule IDs before the registry, config and suppression readers use them.

Existing projects can keep the old spelling. New findings use the more specific name so reports
can distinguish Python's exception handlers from PHP's error suppression operator.
"""

LEGACY_ERROR_SUPPRESSION = "security.error-suppression"
WIDE_EXCEPTION_SUPPRESSION = "security.wide-exception-suppression"


def canonical_rule_id(rule_id: str) -> str:
    """Resolve the pre-0.8 spelling and leave unknown IDs for the caller to validate.

    Args:
        rule_id: Rule ID supplied by the user or a saved review.

    Returns:
        Current Python ID for the rule, or the original string when it has no alias.
    """
    return WIDE_EXCEPTION_SUPPRESSION if rule_id == LEGACY_ERROR_SUPPRESSION else rule_id
