"""Warn when a developer scans source containing a private-key header.

The raw-text check includes incomplete keys and escaped strings so truncated material still receives a warning.
Complete blocks without a key and paired marker-only constants stay quiet; previews contain no key-derived text.
"""

import re

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.rule import SourceTextRule
from gruffpy.rule.sensitive_data._secret_scanner_helper import (
    category_preview,
    compile_pattern,
    iter_matches,
)

# The label of an OpenPGP key ends in BLOCK, unlike the other kinds.
_LABEL = r"(?P<label>[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)"
_PATTERN = compile_pattern(rf"-----BEGIN {_LABEL}-----")
_MARKER_RE = re.compile(rf"-----(?P<kind>BEGIN|END) {_LABEL}-----")
# A block without key text, and the run between its markers that makes it a masked key (FAMILY-CONTRACT.md section 5).
_TEXTLESS_BLOCK_RE = re.compile(rf"-----BEGIN {_LABEL}-----(?P<body>(?:[ \t\r\n#/*.X]|\\[nrt])*+)-----END (?P=label)-----")
_MASK_RE = re.compile(r"\.{3}|\*{3}|X{3}")
# Line breaks, real, escaped or continued with a backslash, indentation, and the comment marks `#`, `/` and a leading `*`.
_MARGIN = r"(?:[ \t\r#/]|\\(?:[nrt]|\r?\n)|\n(?:[ \t]*\*)?)*+"
# A block with nothing between its markers but at most one placeholder of 60 plain characters, which is shorter than any key.
_KEYLESS_BLOCK_RE = re.compile(rf"-----BEGIN {_LABEL}-----{_MARGIN}(?:<[A-Za-z0-9 _.,'-]{{1,60}}>{_MARGIN})?-----END (?P=label)-----")
_MARKER_ASSIGNMENT_PAIR_RE = re.compile(
    r"""^[ \t]*[A-Z_][A-Z0-9_]*[ \t]*=[ \t]*b?(?P<quote>["'])"""
    rf"(?P<header>-----BEGIN {_LABEL}-----)(?P=quote)[ \t]*\n"
    r"""[ \t]*[A-Z_][A-Z0-9_]*[ \t]*=[ \t]*b?(?P<end_quote>["'])"""
    r"-----END (?P=label)-----(?P=end_quote)[ \t]*(?:\n|$)",
    re.MULTILINE,
)


class PrivateKeyRule(SourceTextRule):
    """Report private-key headers written in source text.

    Use the raw-text stage so incomplete or escaped key material still raises a warning.
    Findings show the header's source line and rotation guidance, with a redacted preview.
    """

    ID = "sensitive-data.private-key"

    def definition(self) -> RuleDefinition:
        """Supply the warning metadata for a possible committed private key.

        Returns:
            Definition for a high-confidence warning in the sensitive-data pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Private key",
            pillar=Pillar.SENSITIVE_DATA,
            tier=RuleTier.V01,
            default_severity=Severity.WARNING,
            confidence=Confidence.HIGH,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Report private-key headers that need review in the selected source.
        Complete blocks without a key and matching marker-only assignments are skipped so sample markers do not appear as keys.

        Args:
            unit: Source file selected for the scan; empty source produces no findings.
            context: Scan context supplied by the rule runner; this check uses no configurable thresholds.

        Returns:
            Warnings for the remaining headers; an empty list means no reportable header was found.
        """
        key_headers = list(iter_matches(_PATTERN, unit.source))
        if not key_headers:
            return []

        # One pass each over the whole file. A new search for every header made the scan hang on a file with thousands of them.
        # Matching marker assignments contain no key body, and the explicit example word names no credential.
        quiet_headers = _marker_only_headers(unit.source) | _placeholder_headers(unit.source)
        definition = self.definition()
        findings: list[Finding] = []
        # Every PEM header is reviewed independently so users can rotate each committed key.
        for key_header_match in key_headers:
            if key_header_match.start_offset in quiet_headers:
                continue
            # A mask in place of the body shows where a key goes and names no credential either.
            if _is_masked_pem_block(unit.source, key_header_match.start_offset):
                continue
            # Nothing between the markers, or only a placeholder such as <your key here>, is no key at all.
            if _KEYLESS_BLOCK_RE.match(unit.source, key_header_match.start_offset):
                continue
            findings.append(
                Finding(
                    rule_id=definition.id,
                    message="Private-key PEM header in source.",
                    file_path=unit.file.display_path,
                    line=key_header_match.line,
                    column=key_header_match.column,
                    severity=definition.default_severity,
                    pillar=definition.pillar,
                    tier=definition.tier,
                    confidence=definition.confidence,
                    remediation=(
                        "Move the private key out of the repository. Rotate the key, "
                        "store the new one in a secret manager, and reference it at runtime."
                    ),
                    secondary_pillars=definition.secondary_pillars,
                    metadata={"preview": category_preview("private-key")},
                ),
            )
        return findings


def _placeholder_headers(source: str) -> set[int]:
    """Find the headers of complete example blocks, whose body is the explicit word ``placeholder``.

    A block ends at the first footer with the same label, and a header inside it opens no block of its own. So a placeholder below a bare
    header still receives a warning, and so does a header whose footer is missing.

    Args:
        source: Raw scanned text containing key headers and any complete key blocks.

    Returns:
        Zero-based character positions of the headers whose stripped body is that case-sensitive word.
    """
    markers = list(_MARKER_RE.finditer(source))
    last_footers = {marker["label"]: marker.start() for marker in markers if marker["kind"] == "END"}
    headers: set[int] = set()
    opened: re.Match[str] | None = None
    for marker in markers:
        if opened is None:
            # Without a matching footer further down, this header opens no block.
            if marker["kind"] == "BEGIN" and last_footers.get(marker["label"], -1) > marker.start():
                opened = marker
        elif marker["kind"] == "END" and marker["label"] == opened["label"]:
            if source[opened.end() : marker.start()].strip() == "placeholder":
                headers.add(opened.start())
            opened = None
    return headers


def _is_masked_pem_block(source: str, header_offset: int) -> bool:
    """Check whether a mask stands where the key should be: three or more dots, asterisks or capital X in a row.

    Line breaks, written as ``\\n`` or not, indentation and comment marks may stand beside it.

    Args:
        source: Raw scanned text containing the candidate header.
        header_offset: Zero-based character position of that header.

    Returns:
        True when only such a mask separates this header from its footer. False for an empty body, for other text such as the first
        letters of a key, and when the matching footer does not follow.
    """
    block = _TEXTLESS_BLOCK_RE.match(source, header_offset)
    return block is not None and _MASK_RE.search(block.group("body")) is not None


def _marker_only_headers(source: str) -> set[int]:
    """Find the headers in adjacent uppercase assignments that hold only matching PEM markers.

    Opaque content between the assignments or an unmatched footer does not qualify for this exemption.

    Args:
        source: Raw scanned text searched for two adjacent constant assignments containing corresponding markers.

    Returns:
        Zero-based character positions of the opening markers of all such pairs.
    """
    return {pair.start("header") for pair in _MARKER_ASSIGNMENT_PAIR_RE.finditer(source)}
