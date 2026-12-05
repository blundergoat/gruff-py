# ADR-030: Function length counts code lines

**Status:** Accepted
**Date:** 2026-12-05

## Decision

`size.function-length` measures each definition's span with `code_line_numbers` and `lines_for_size`. Continuations in calls and literals count. Blank lines, comment-only lines, docstrings and decorators are free. A lambda on an excluded decorator line keeps its one-line minimum. This supersedes the function-length metric in [ADR-002](ADR-002-size-line-counting.md).

## Context

The operator chose code-line measurement for 0.7.0 in answer 20 on 2026-12-04. The family rule is recorded in FAMILY-CONTRACT.md §12 under `Function length in PHP and Python (0.7.0 M33)`. A fixture with a multiline return now reports 108 code lines at the default limit. The former statement count left it below that limit.

## Consequences

The threshold and band formula still apply to the new count. A longer measurement can change the report hash or move an advisory into the upper band. A stored baseline still matches by declaration identity. The average-function-length rule already uses the shared code-line counter.
