# Explain a rule

`gruff-py list-rules` without arguments prints the full rule catalogue as a table — useful for surveying what's available. With a rule id, it switches to **explain mode**: a deep view of one rule's defaults, options, escape hatches, and related rules.

```bash
gruff-py list-rules naming.short-variable
```

The output includes:

```text
Rule: naming.short-variable
  Name:      Short variable name
  Pillar:    naming
  Tier:      v0.1
  Severity:  advisory (default)
  Confidence: high
  Enabled by default: yes
...
Default options:
  acceptedShortNames  list  Single-character identifiers accepted as conventional (loop counters, math axes, exception variables).

Escape hatches:
  rules.naming.short-variable.options.acceptedShortNames  override one named option default
  rules.naming.short-variable.enabled                     set false to disable this rule entirely
...
Related rules:
  naming.abbreviation
  naming.identifier-quality
```

## Sections

Every detail view starts with a fixed header (id, name, pillar, tier, severity, confidence, enabled). After the header, sections appear when the rule has data to show:

- **Rationale, Fix guidance, Bad example, Good example** — sourced from the rule catalogue metadata. Most rules use generated text; selected rules (such as `docs.dataclass-attributes`) carry hand-written entries.
- **Default options** — appears only when the rule has per-rule options. Each row shows the option name, type, and one-line description.
- **Escape hatches** — every config key path you can set for this rule, plus `rules.<id>.enabled` to turn it off entirely.
- **Confidence** — why the rule has its configured confidence rating.
- **Common false-positive shapes** — documented false-positive patterns and mitigations. Always shown; `(none documented yet)` when empty.
- **Related rules** — siblings users tend to consult together. Always shown; `(none)` when empty.

## Pytest repairs

The fix guidance for most rules is general. These examples show the exact change for two warnings about tests. Both were checked with gruff-py `0.9.0` and pytest `9.2.0`.

### A test that only calls its mock

`deliver` should call `run` once. This test passes, but it never calls `deliver`, so `test-quality.mock-only-test` reports it:

```python
from unittest.mock import Mock


def deliver(service):
    service.stop()


def test_it():
    service = Mock()
    service.run()
    service.run.assert_called_once()
```

Call the real function, and keep the expectation:

```diff
     service = Mock()
-    service.run()
+    deliver(service)
     service.run.assert_called_once()
```

`assert_called_once()` was never the problem. It says what `deliver` must do. The warning is gone, and the test now fails because `deliver` calls `stop`. That is the bug the first version hid, so fix the function and leave the test alone:

```diff
 def deliver(service):
-    service.stop()
+    service.run()
```

### A test with no cases

pytest skips this test by default, so the assertion never runs. `test-quality.empty-parametrize` reports it:

```python
import pytest


@pytest.mark.parametrize("value, expected", [])
def test_upper(value, expected):
    assert value.upper() == expected
```

With `-rs`, pytest says why: `got empty parameter set for (value, expected)`. Your project's [`empty_parameter_set_mark`](https://docs.pytest.org/en/stable/reference/reference.html#confval-empty_parameter_set_mark) setting can change what happens.

Add a case with a result you know without running the code:

```diff
-@pytest.mark.parametrize("value, expected", [])
+@pytest.mark.parametrize("value, expected", [("a", "A")])
```

pytest now runs the test once and compares `"a".upper()` with `"A"`.

## JSON output

`--format json` emits the same data as a structured payload:

```bash
gruff-py list-rules naming.short-variable --format json | jq '.documentation.optionDescriptions'
```

```json
{
  "acceptedShortNames": "Single-character identifiers accepted as conventional (loop counters, math axes, exception variables)."
}
```

The single-rule JSON payload has `id`, `name`, `pillar`, `tier`, `defaultSeverity`, `confidence`, `defaultEnabled`, `options`, `documentation` and `relatedRules`. A rule with thresholds publishes the named `thresholds` map, as on `complexity.cyclomatic` or `test-quality.excessive-mocking`; a rule with none omits it. The `naming.short-variable` example above has no thresholds.

## Unknown rule ids

A typo prints suggestions and exits non-zero:

```
$ gruff-py list-rules naming.short-variabel
Error: Unknown rule: naming.short-variabel
Did you mean: naming.short-variable?
$ echo $?
1
```

## When to use it

- You're triaging a finding from `gruff-py analyse` and want to understand the rule before deciding whether to fix, configure, or suppress.
- You're configuring `.gruff-py.yaml` and need the exact escape-hatch path for one rule's options.
- You want to see what other rules cover adjacent concerns (the related-rules cluster).

For the rule-by-rule triage workflow that drives multiple of these lookups in a session, see [`docs/triage.md`](triage.md).
