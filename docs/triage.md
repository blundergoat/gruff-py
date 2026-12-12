# Triage

`gruff-py analyse` prints one line per finding, so on a large run you can't see which rule dominates without reading every line. `gruff-py summary --group-by=rule` is the triage view.

## Rule-grouped overview

```bash
gruff-py summary --group-by=rule --top 5 tests/
```

This excerpt from the Requests test suite shows three pillars and the five most common rules.

```
gruff-py 0.7.0 summary
Composite: B (81.21 / 100)
Findings: 734 total · 2 error · 66 warning · 666 advisory
Path: tests/
Files: 15 discovered, 15 parsed, 0 ignored, 0 missing, 0 parse errors
Elapsed: 0.502s

Pillars
  documentation   F  50.10 findings=714   advisory=659   warning=55    error=0
  naming          F  54.84 findings=7     advisory=0     warning=7     error=0
  test-quality    D  61.11 findings=7     advisory=7     warning=0     error=0
  ...

Grouped by rule (showing 5 of 16):
   345  docs.missing-return-doc          advisory                  medium
   304  docs.missing-function-docstring  33 warning, 271 advisory  high
    41  docs.missing-param-doc           advisory                  medium
    21  docs.missing-class-docstring     warning                   high
     7  naming.identifier-quality        warning                   low
```

Columns are count, rule id, severity, and confidence. When a rule reports at more than one severity, the table shows a breakdown such as `33 warning, 271 advisory`. Rows sort by count descending, then rule id. `--top N` caps the rows (default 10).

`--group-by=rule` changes the text summary only. `summary --format json` emits the
`gruff.summary.v3` document — the analysis envelope with only its top-level `findings` array
removed — and carries no `groupedRules` or `topRules` field.

## Recommended workflow

1. **Triage**: `gruff-py summary --group-by=rule src/` to see which rules are dominating.
2. **Decide per rule**: for each rule that matters, choose one action — fix, configure away (per-rule threshold/options), or suppress with a focused exception.
3. **Fix one rule at a time**: `gruff-py analyse src/ --include-rule <rule-id>` narrows the flat view to just that rule's findings so you can work through them without distraction.
4. **Re-run summary**: confirm the count dropped before moving to the next rule.

## Output-volume hint

`gruff-py analyse --format text` appends a one-line hint pointing at this command when the run produces a lot of findings. The threshold defaults to 50 and is configurable via the top-level `outputVolumeHintThreshold:` key in `.gruff-py.yaml` (or `[tool.gruff-py]` in `pyproject.toml`). Set it to `0` to suppress the hint entirely:

```yaml
schemaVersion: gruff-py.config.v0.1
outputVolumeHintThreshold: 200
```

The hint is only emitted from the `text` format. JSON, HTML, Markdown, GitHub annotations, hotspot, and SARIF outputs are never altered by the hint.
