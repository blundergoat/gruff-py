"""Validate Git binary patch framing and extended-header metadata pairs for stdin diffs."""

import re
from collections.abc import Iterator

_GIT_MODE_RE = re.compile(r"^[0-7]{6}$")
_BINARY_HEADER_RE = re.compile(r"(?:literal|delta) [0-9]+")
_BINARY_ROW_RE = re.compile(r"[A-Za-z](?:[!-~]{5})+")


def is_valid_git_mode(mode_value: str) -> bool:
    """Report whether a Git mode metadata value is a valid six-digit octal file mode.

    Args:
        mode_value: Substring following a Git mode header prefix.

    Returns:
        True only for valid six-digit octal modes such as ``100644`` or ``100755``.
    """
    return _GIT_MODE_RE.fullmatch(mode_value) is not None


def is_binary_marker(line: str) -> bool:
    """Report whether a Git metadata line is a complete binary diff marker.

    Args:
        line: Non-hunk metadata line inside a Git file section.

    Returns:
        True for ``GIT binary patch`` or a complete ``Binary files <src> and <dst> differ`` notice.
    """
    return line == "GIT binary patch" or (line.startswith("Binary files ") and " and " in line and line.endswith(" differ"))


def step_git_metadata_pair(
    line: str,
    expected: str,
    source: str,
    unconfirmed_paths: str | None,
) -> tuple[str, str, str | None]:
    """Validate one line inside a ``diff --git`` extended header for paired mode, rename, and copy metadata.

    Args:
        line: Non-hunk line between ``diff --git`` and the first file header or hunk.
        expected: Required second header prefix from the previous line, or empty string.
        source: Source path from a preceding ``rename from`` or ``copy from`` header.
        unconfirmed_paths: Deferred mnemonic header tail awaiting confirmation from move metadata.

    Returns:
        Updated ``(expected, source, unconfirmed_paths)`` tuple.

    Raises:
        ValueError: When either half of a pair is missing, empty, mismatched, or carries a non-octal mode.
    """
    if expected:
        if not line.startswith(expected) or len(line) == len(expected):
            raise ValueError("incomplete unified diff file metadata on stdin")
        pair_value = line[len(expected) :]
        if expected == "new mode " and not is_valid_git_mode(pair_value):
            raise ValueError("invalid Git mode value in stdin patch")
        if unconfirmed_paths and source and unconfirmed_paths == f"{source} {pair_value}":
            unconfirmed_paths = None
        return "", "", unconfirmed_paths
    if line in {"old mode ", "rename from ", "copy from "} or line.startswith(("new mode ", "rename to ", "copy to ")):
        raise ValueError("incomplete unified diff file metadata on stdin")
    if line.startswith("old mode "):
        if not is_valid_git_mode(line[9:]):
            raise ValueError("invalid Git mode value in stdin patch")
        return "new mode ", "", unconfirmed_paths
    if line.startswith(("rename from ", "copy from ")):
        move_kind, move_source = line.split(" from ", 1)
        return move_kind + " to ", move_source, unconfirmed_paths
    return expected, source, unconfirmed_paths


def consume_binary_block(lines: Iterator[str], header: str) -> None:
    """Check the framing and row lengths of a Git binary block without applying its contents.

    Args:
        lines: Remaining patch lines, starting with the encoded data.
        header: Literal or delta block header.

    Returns:
        None. Consumes the block through the terminating empty line.

    Raises:
        ValueError: The block lacks a valid header, properly sized encoded rows, or terminating blank line.
    """
    if _BINARY_HEADER_RE.fullmatch(header):
        for count, data in enumerate(lines):
            if not data and count:
                return
            if not _BINARY_ROW_RE.fullmatch(data):
                break
            marker_code = ord(data[0])
            byte_count = marker_code - (64 if marker_code <= 90 else 70)
            if len(data) != 1 + ((byte_count + 3) // 4) * 5:
                break
    raise ValueError("incomplete unified diff file section on stdin (binary patch)")
