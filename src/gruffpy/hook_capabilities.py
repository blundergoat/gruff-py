"""The fixed feature list a coding-agent hook asks for before it scans."""

from typing import Any

from gruffpy.version import TOOL_NAME, VERSION

HOOK_CONTRACT_VERSION = "gruff.hook.v2"


def capabilities_payload() -> dict[str, Any]:
    """Return the advertised hook contract capability payload.

    Returns:
        JSON-serializable capabilities for gruff-py hook --capabilities, including the contract version and supported hook features,
        flag names and the flag-order declaration.
    """
    return {
        "contractVersion": HOOK_CONTRACT_VERSION,
        "analyzer": {"name": TOOL_NAME, "version": VERSION},
        "supports": {
            "baseline": True,
            "baselineV3": True,
            "changedRanges": True,
            "confidenceGate": True,
            "deepScanBudget": True,
            "diagnostics": True,
            "diff": True,
            "ignoreReport": True,
            "metadata": True,
            "newOnly": True,
            "scopeField": True,
            "sizeBandCrossings": True,
            "stableIdentity": True,
        },
        "flags": {
            "baseline": "--baseline",
            "changedRanges": "--changed-ranges",
            "deepScanBudget": "--deep-scan-budget",
            "diff": "--diff",
            "failOnDiagnostics": "--fail-on-diagnostics",
            "minConfidence": "--min-confidence",
            "sizeBandCrossings": "--report-size-crossings",
        },
        "flagOrder": "any",
    }
