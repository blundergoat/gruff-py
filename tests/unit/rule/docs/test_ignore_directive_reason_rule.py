import pytest

from gruffpy.rule.docs.ignore_directive_reason_rule import IgnoreDirectiveReasonRule
from tests.unit.rule.docs._helpers import default_ctx, make_unit


def test_noqa_without_reason_emits():
    """Report a bare noqa once, recording the directive with no reason.

    Returns:
        None. Asserts that one finding records noqa, an absent reason, and an empty reason string.
    """
    src = "import os  # noqa\n"

    findings = IgnoreDirectiveReasonRule().analyse(make_unit(src), default_ctx())

    assert len(findings) == 1
    assert findings[0].metadata == {"directive": "noqa", "reasonPresent": False, "reason": ""}


def test_noqa_with_substantive_reason_is_skipped():
    """Report nothing for a noqa code followed by a dash and a substantive reason.

    Returns:
        None. Asserts that the rule returns an empty findings list for the supplied noqa.
    """
    src = "from package import name  # noqa: F401 - re-exported public API\n"

    assert IgnoreDirectiveReasonRule().analyse(make_unit(src), default_ctx()) == []


def test_type_ignore_with_generic_reason_still_emits():
    """Report a type: ignore whose only reason is the word ignore, recording that generic reason.

    Returns:
        None. Asserts that one finding records the directive and marks ignore as the supplied reason.
    """
    src = "value = plugin.attr  # type: ignore[attr-defined]  # ignore\n"

    findings = IgnoreDirectiveReasonRule().analyse(make_unit(src), default_ctx())

    assert len(findings) == 1
    assert findings[0].metadata["directive"] == "type: ignore[attr-defined]"
    assert findings[0].metadata["reasonPresent"] is True
    assert findings[0].metadata["reason"] == "ignore"


def test_pragma_no_cover_with_double_dash_reason_is_skipped():
    """Report nothing for a pragma: no cover with a double-dash reason.

    Returns:
        None. Asserts that the rule returns an empty findings list for the supplied pragma.
    """
    src = "if __name__ == '__main__':  # pragma: no cover -- subprocess smoke only\n    pass\n"

    assert IgnoreDirectiveReasonRule().analyse(make_unit(src), default_ctx()) == []


def test_gruff_disable_without_reason_emits():
    """Report a reasonless gruff: disable comment once, naming the full directive.

    Returns:
        None. Asserts that one finding records the complete directive, including the disabled rule ID.
    """
    src = "# gruff: disable=docs.missing-function-docstring\n"

    findings = IgnoreDirectiveReasonRule().analyse(make_unit(src), default_ctx())

    assert len(findings) == 1
    assert findings[0].metadata["directive"] == "gruff: disable=docs.missing-function-docstring"


def test_directive_inside_string_literal_is_skipped():
    """Report nothing for directive text inside a string literal.

    Returns:
        None. Checks that the rule emits no findings for the string literal.
    """
    src = "text = '# noqa'\n"

    assert IgnoreDirectiveReasonRule().analyse(make_unit(src), default_ctx()) == []


@pytest.mark.parametrize(
    "source",
    [
        "headers = request.headers  # type: ignore[arg-type]  # urllib3#3072\n",
        "from package import name  # noqa: F401 - see mypy#4125\n",
        "value = legacy()  # type: ignore -- GH-1234\n",
    ],
    ids=["second-comment-tracker", "dash-reason-tracker", "tracker-key"],
)
def test_tracker_reference_is_a_substantive_reason(source: str) -> None:
    """Accept an issue reference as the rationale.

    Args:
        source: Suppressed line whose reason is a tracker reference.

    Returns:
        None. Asserts that the supplied line produces no findings.
    """
    assert IgnoreDirectiveReasonRule().analyse(make_unit(source), default_ctx()) == []


def test_noqa_codes_do_not_swallow_a_neighbouring_tool_directive():
    """Report noqa:F401 as reasonless when isort:skip follows it.

    Returns:
        None. Checks that one finding records noqa:F401 alone and marks its reason as absent.
    """
    src = "from _pytest.assertion.util import format_explanation  # noqa:F401, isort:skip\n"

    findings = IgnoreDirectiveReasonRule().analyse(make_unit(src), default_ctx())

    assert len(findings) == 1
    assert findings[0].metadata == {"directive": "noqa:F401", "reasonPresent": False, "reason": ""}


@pytest.mark.parametrize(
    ("source", "directive"),
    [
        ("value = load()  # ty: ignore[invalid-return-type]\n", "ty: ignore[invalid-return-type]"),
        ("value = load(1)  # ty: ignore[missing-argument, invalid-argument-type]\n", "ty: ignore[missing-argument, invalid-argument-type]"),
        ("value = load()  # ty: ignore\n", "ty: ignore"),
        ("# ty: ignore[invalid-argument-type]\nimport os\n", "ty: ignore[invalid-argument-type]"),
        ("value = 1 / 0  # fmt: skip # ty: ignore[division-by-zero]\n", "ty: ignore[division-by-zero]"),
    ],
    ids=["one-rule", "several-rules", "no-rule-list", "own-line", "after-another-comment"],
)
def test_ty_ignore_without_reason_emits(source: str, directive: str) -> None:
    """Report each form of ty's ignore comment once when it carries no reason.

    Args:
        source: Source whose one comment holds a reasonless ty ignore comment.
        directive: Directive text the finding should record.

    Returns:
        None. Asserts that one finding on line 1 records the directive with an absent, empty reason.
    """
    findings = IgnoreDirectiveReasonRule().analyse(make_unit(source), default_ctx())

    assert len(findings) == 1
    assert findings[0].line == 1
    assert findings[0].metadata == {"directive": directive, "reasonPresent": False, "reason": ""}


@pytest.mark.parametrize(
    "source",
    [
        "value = load()  # ty: ignore[invalid-return-type] - json.loads returns Any by design\n",
        "value = load()  # ty: ignore[invalid-return-type] -- upstream stub lacks the overload\n",
        "value = load()  # ty: ignore[invalid-return-type]  # upstream stub lacks the overload\n",
    ],
    ids=["dash-reason", "double-dash-reason", "second-comment-reason"],
)
def test_ty_ignore_with_substantive_reason_is_skipped(source: str) -> None:
    """Report nothing for a ty ignore comment followed by a substantive reason.

    Args:
        source: Suppressed line whose reason follows a dash, a double dash or a second comment marker.

    Returns:
        None. Asserts that the supplied line produces no findings.
    """
    assert IgnoreDirectiveReasonRule().analyse(make_unit(source), default_ctx()) == []


@pytest.mark.parametrize(
    "source",
    [
        "entries = {}  # leave this entry empty: ignore\n",
        "value = load()  # the stub is fixed upstream, so drop the ty: ignore\n",
    ],
    ids=["word-ending-in-ty", "sentence-naming-the-comment"],
)
def test_prose_that_ty_does_not_read_as_its_comment_is_skipped(source: str) -> None:
    """Report nothing for prose that ty itself does not read as an ignore comment.

    Args:
        source: Line whose comment ends in a longer word before "ignore", or names the ty comment at the end of a sentence.

    Returns:
        None. Asserts that the supplied line produces no findings.
    """
    assert IgnoreDirectiveReasonRule().analyse(make_unit(source), default_ctx()) == []


def test_unexplained_pragma_after_an_explained_ty_ignore_still_emits():
    """Report a reasonless pragma: no cover that shares its line with an explained ty ignore comment.

    Returns:
        None. Asserts that the one finding records the pragma, so the ty comment's reason does not cover it.
    """
    src = "value = load()  # ty: ignore[invalid-return-type] - upstream stub lacks the overload  # pragma: no cover\n"

    findings = IgnoreDirectiveReasonRule().analyse(make_unit(src), default_ctx())

    assert len(findings) == 1
    assert findings[0].metadata == {"directive": "pragma: no cover", "reasonPresent": False, "reason": ""}


@pytest.mark.parametrize(
    ("source", "metadata"),
    [
        (
            "value = load()  # type: ignore[assignment]  # ty: ignore[invalid-assignment]\n",
            {"directive": "type: ignore[assignment]", "reasonPresent": False, "reason": ""},
        ),
        (
            "import os  # noqa: F401  # pragma: no cover\n",
            {"directive": "noqa: F401", "reasonPresent": False, "reason": ""},
        ),
    ],
    ids=["type-then-ty", "noqa-then-pragma"],
)
def test_ignore_comment_followed_only_by_another_is_reported(source: str, metadata: dict[str, object]) -> None:
    """Report the first ignore comment on a line when nothing but another ignore comment follows it.

    Args:
        source: Line holding two ignore comments and no reason.
        metadata: Directive and empty reason the one finding should record.

    Returns:
        None. Asserts that one finding records the first comment as having no reason.
    """
    findings = IgnoreDirectiveReasonRule().analyse(make_unit(source), default_ctx())

    assert len(findings) == 1
    assert findings[0].metadata == metadata


@pytest.mark.parametrize(
    "source",
    [
        "value = load()  # type: ignore[assignment] - the stub lacks this overload  # ty: ignore[invalid-assignment]\n",
        "value = load()  # type: ignore[assignment]  # ty: ignore[invalid-assignment] - the stub lacks this overload\n",
    ],
    ids=["reason-before-second", "reason-after-second"],
)
def test_reason_beside_two_ignore_comments_is_accepted(source: str) -> None:
    """Report nothing when a substantive reason sits before or after the second of two ignore comments on a line.

    Args:
        source: Line whose two ignore comments share one substantive reason.

    Returns:
        None. Asserts that the supplied line produces no findings.
    """
    assert IgnoreDirectiveReasonRule().analyse(make_unit(source), default_ctx()) == []


def test_weak_reason_after_two_ignore_comments_is_reported() -> None:
    """Judge only the text after the second ignore comment, so its rule name cannot pass as part of a reason.

    Returns:
        None. Asserts that one finding records the one-word reason on its own.
    """
    source = "value = load()  # type: ignore[assignment]  # ty: ignore[invalid-assignment] -- fix\n"

    findings = IgnoreDirectiveReasonRule().analyse(make_unit(source), default_ctx())

    assert len(findings) == 1
    assert findings[0].metadata == {"directive": "type: ignore[assignment]", "reasonPresent": True, "reason": "fix"}


def test_long_run_of_ignore_comments_is_judged_without_deep_calls():
    """Report a line that chains more bare ignore comments than Python allows nested calls, instead of failing on it.

    Returns:
        None. Asserts that 1,500 chained comments give one finding for the first, with no reason.
    """
    src = "value = load()  " + "# noqa " * 1500 + "\n"

    findings = IgnoreDirectiveReasonRule().analyse(make_unit(src), default_ctx())

    assert len(findings) == 1
    assert findings[0].metadata == {"directive": "noqa", "reasonPresent": False, "reason": ""}


@pytest.mark.parametrize(
    ("above", "explained"),
    [
        ("# mypy cannot see that IntEnum members are ints.", True),
        ("# Type ignored because `ut` is an opaque module.", True),
        ("# Kept here for backwards compatibility.", True),
        ("# Count the active rows.", False),
        ("# https://example.test/a/very/long/reference  # noqa: E501", False),
    ],
    ids=["names-the-checker", "names-the-ignore", "old-callers", "describes-the-code", "directive-of-its-own"],
)
def test_comment_above_can_explain_the_directive(above: str, explained: bool) -> None:
    """Read the comment block above a line as the reason only when it talks about the check being ignored.

    Args:
        above: Comment on the line before the directive.
        explained: Whether it explains the directive.

    Returns:
        None. Checks that the directive is reported exactly when nothing explains it.
    """
    source = f"import os\n{above}\nrows = load()  # type: ignore[assignment]\n"
    assert (IgnoreDirectiveReasonRule().analyse(make_unit(source), default_ctx()) == []) is explained


@pytest.mark.parametrize(
    ("comment", "directives"),
    [
        ("# noqa: E501", []),
        ("# NOQA:E501", []),
        ("# noqa", ["noqa"]),
        ("# noqa: E402", ["noqa: E402"]),
        ("# noqa: E501, E402", ["noqa: E501, E402"]),
        ("# type: ignore[arg-type]  # noqa: E501", ["type: ignore[arg-type]"]),
        ("# noqa: E501  # type: ignore[arg-type]", ["type: ignore[arg-type]"]),
    ],
    ids=["line-length", "compact", "every-check", "other-code", "two-codes", "after-another-tool", "before-another-tool"],
)
def test_line_length_ignore_needs_no_reason(comment: str, directives: list[str]) -> None:
    """Accept ``noqa: E501`` alone, because the code already says that the line is too long.

    Args:
        comment: Comment at the end of the line.
        directives: Ignores that still need a reason.

    Returns:
        None. Checks which directives are reported.
    """
    findings = IgnoreDirectiveReasonRule().analyse(make_unit(f"rows = load()  {comment}\n"), default_ctx())
    assert [finding.metadata["directive"] for finding in findings] == directives


def test_form_feed_does_not_shift_the_comment_above():
    """Read the comment above the reported line in a file that separates its sections with form feeds.

    Returns:
        None. Checks that the explanation is found and that an unrelated comment is not mistaken for it.
    """
    src = "import os\n\x0c\n# mypy cannot see that the rows are typed.\nrows = load()  # type: ignore[assignment]\n"
    assert IgnoreDirectiveReasonRule().analyse(make_unit(src), default_ctx()) == []
