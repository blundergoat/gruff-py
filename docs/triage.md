# Triage

`gruff-py analyse` prints one line per finding, so on a large run you can't see which rule dominates without reading every line. `gruff-py summary --group-by=rule` is the triage view.

## Rule-grouped overview

```bash
gruff-py summary --group-by=rule --top 5 tests/
```

Output from a real project's test suite, with the pillar list shortened:

```
gruff-py 0.6.0 summary
Composite: B (89.73 / 100)
Findings: 617 total · 0 error · 131 warning · 486 advisory
Path: tests/
Files: 38 discovered, 38 parsed, 0 ignored, 0 missing, 0 parse errors
Elapsed: 0.987s

Pillars
  documentation   F  50.19 findings=603   advisory=476   warning=127   error=0
  test-quality    D  63.03 findings=11    advisory=10    warning=1     error=0
  dead-code       D  63.50 findings=3     advisory=0     warning=3     error=0
  ...

Grouped by rule (showing 5 of 11):
   540  docs.missing-function-docstring                      68 warning, 472 advisory  high
    53  docs.ignore-directive-reason                         warning                   high
     7  test-quality.repeated-structure-missing-parametrize  advisory                  medium
     6  docs.missing-class-docstring                         warning                   high
     4  docs.missing-param-doc                               advisory                  medium
```

Columns are count, rule id, severity, and confidence. A rule that reports at more than one severity shows a breakdown, such as `68 warning, 472 advisory` above, instead of only its worst severity. Rows sort by count descending, then rule id. `--top N` caps the rows (default 10).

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
