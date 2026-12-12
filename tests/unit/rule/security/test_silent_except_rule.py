"""Unit tests for SilentExceptRule, which reports exception handlers that silently swallow errors with only ``pass``.

The rule checks every except handler in each analysed file and emits one finding per silent handler at its except line.
These tests pin which handlers are reported and when a comment inside the handler explaining the silence exempts it.
"""

import pytest

from gruffpy.rule.security.silent_except_rule import SilentExceptRule
from tests.unit.rule.security._helpers import default_ctx, make_unit


def test_bare_except_pass_emits():
    """Report one finding for a bare except whose body is only pass.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    src = "try:\n    x = 1\nexcept:\n    pass\n"
    findings = SilentExceptRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_except_exception_pass_emits():
    """Report one finding for except Exception whose body is only pass.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    src = "try:\n    x = 1\nexcept Exception:\n    pass\n"
    findings = SilentExceptRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_except_ellipsis_emits():
    """Report one finding for except Exception whose body is only an ellipsis.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    src = "try:\n    x = 1\nexcept Exception:\n    ...\n"
    findings = SilentExceptRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1


def test_specific_exception_skipped():
    """Report nothing for a specific exception handled with pass.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    src = "try:\n    x = 1\nexcept KeyError:\n    pass\n"
    assert SilentExceptRule().analyse(make_unit(src), default_ctx()) == []


def test_except_with_logging_skipped():
    """Report nothing when the handler logs the exception before pass.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    src = "import logging\nlogger = logging.getLogger(__name__)\ntry:\n    x = 1\nexcept Exception:\n    logger.exception('oops')\n    pass\n"
    # Note: body is not pass-only when logger.exception precedes pass, so rule doesn't fire.
    assert SilentExceptRule().analyse(make_unit(src), default_ctx()) == []


@pytest.mark.parametrize(
    "source",
    [
        "try:\n    value = loads(value)\nexcept Exception:\n    # Keep the value as a string if loading failed.\n    pass\n",
        (
            "try:\n    return_value = signing.loads(session_data)\nexcept Exception:\n"
            "    # ValueError, unpickling exceptions. If any of these happen, just\n"
            "    # return an empty dictionary (an empty session).\n    pass\n"
        ),
        (
            "try:\n    conn.close()\nexcept Exception:\n"
            "    # pysqlite won't even let you close a conn from a thread\n"
            "    # that didn't create it\n    pass\n"
        ),
    ],
    ids=["flask-string-fallback", "django-empty-session", "sqlalchemy-thread-cleanup"],
)
def test_documented_corpus_fallback_skipped(source):
    """Report nothing for a broad pass handler whose comment explains the fallback.

    Args:
        source: Handler from a real project whose comment gives the reason; the cases vary the project and wording.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    assert SilentExceptRule().analyse(make_unit(source), default_ctx()) == []


@pytest.mark.parametrize(
    "comment",
    [
        "ignore",
        "ignore if error",
        f"{''.join(('TO', 'DO'))}: Keep the value as a string if loading failed.",
        "value = loads(value) if loading_failed else value",
        "if loading_failed:",
    ],
    ids=["stock-phrase", "condition-without-reason", "unfinished-handling", "disabled-assignment", "disabled-compound-header"],
)
def test_comment_without_explanation_still_reports(comment):
    """Report one finding when the handler's comment is vague, marks unfinished work or is disabled code.

    Args:
        comment: Comment placed in the handler; the cases cover a stock phrase, a bare condition, an unfinished-work note and disabled code.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    source = f"try:\n    value = loads(value)\nexcept Exception:\n    # {comment}\n    pass\n"
    assert len(SilentExceptRule().analyse(make_unit(source), default_ctx())) == 1


def test_comment_text_inside_string_does_not_explain_handler():
    """Report one finding when the explaining text sits in a string literal, not a comment.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    source = 'reason = "# Keep the value as a string if loading failed."\ntry:\n    value = loads(value)\nexcept Exception:\n    pass\n'
    assert len(SilentExceptRule().analyse(make_unit(source), default_ctx())) == 1


def test_explanation_does_not_belong_to_later_handler():
    """Report one finding on the second handler when only the first of two broad pass handlers has an explaining comment.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    source = (
        "try:\n    value = loads(value)\nexcept Exception:\n"
        "    # Keep the value as a string if loading failed.\n    pass\n"
        "try:\n    value = loads(value)\nexcept Exception:\n    pass\n"
    )
    findings = SilentExceptRule().analyse(make_unit(source), default_ctx())
    assert len(findings) == 1
    assert findings[0].line == 8


def test_comment_too_deep_for_the_parser_is_read_as_prose():
    """Report a pass-only handler whose comment is too deeply nested for Python's parser, judging it by its wording.

    Returns:
        None; assertion failures report mismatches to the test runner.
    """
    # The comment is 100,000 minus signs before a 1: it looks like code but is too deep for Python's parser to read.
    src = "try:\n    x = 1\nexcept Exception:\n    pass  # " + "-" * 100_000 + "1\n"
    findings = SilentExceptRule().analyse(make_unit(src), default_ctx())
    assert len(findings) == 1
