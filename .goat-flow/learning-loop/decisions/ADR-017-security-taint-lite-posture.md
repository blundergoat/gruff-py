# ADR-017: Security taint-lite intra-procedural posture

**Status:** Accepted
**Date:** 2026-05-23
**Updated:** 2026-07-12 — approved a strict, sink-specific Markdown-link
sanitizer posture with bounded same-unit import binding recognition.
**Clarified:** 2026-07-12 — bounded request accessor calls preserve the finite
source vocabulary without changing the conservative unknown-call default.
**Updated:** 2026-12-10 — request cookies, uploaded files and the raw request body
became sources, `await` keeps its operand's taint, the standard base64 decoders
preserve a tainted first argument under any name a same-file `base64` import
gives them, and
`security.unsafe-pickle` and the explicit-loader check in
`security.unsafe-yaml-load` became consumers. The operator approved this change after the 0.7.0 precision
review found that request data in the same function was the only signal that
separated the rule's two right findings from fifteen cache, file and library loads.
The same review found that an uploaded file was the only request data among the
YAML rule's explicit unsafe loads, and its two wrong or unresolved loads read
repository config files. The review of that change added the raw body,
`request.get_data()`, an awaited `request.body()` and renamed decoders, because
the two rules otherwise missed the most direct unsafe loads of request data.
**Updated:** 2026-12-13 — `read` joined `get` and `getlist` as a call that keeps
its receiver's taint. The 0.7.0 release review ran
`pickle.loads(request.files["model"].read())` and got no finding, although
`pickle.load(request.files["model"])` reported. Reading an upload returns the
bytes the user sent. `open(<tainted path>).read()` stays untainted, because
`open` is an unknown call.
**Updated:** 2026-12-25 - a comparison with CodeQL's own Python test cases showed
request data that the helper lost and checks that it ignored. Joined paths,
`value or default`, unpacked arguments, loop names and names bound by `with` now
keep taint. A name counts as harmless where a check proved it, and a branch that
leaves the function takes no part in a join. The scope, the finite sources, the
unknown-call default and rule 6 stay as they were.
**Ticket/Context:** M35 ships `security.ssrf` and `security.path-traversal`,
the first gruff-py rules that require source-to-sink reasoning rather than
single-AST-node pattern matching. Without an explicit posture the helper
that powers those rules will accumulate interprocedural ambitions and
become an engine the project does not have the resources to maintain.

## Decision

gruff-py's security taint analysis is **intra-procedural only**. The
analysis lives in a single module - `src/gruffpy/rule/security/_security_taint_helper.py`
- and obeys these rules:

1. **Scope is one `FunctionDef` / `AsyncFunctionDef`.** A tainted-name set
   is built per-function. Entering a nested function resets the set.
   Module-scope code is analysed as if it were a single anonymous
   function.
2. **Sources are an explicit, finite set.** Today this is
   `request.json/form/args/GET/POST/COOKIES/cookies/FILES/files/body/data/query_params/values`, direct
   `request.get_json()` (reused from `security.extract-compact-user-input`),
   `request.get_data()` and `request.body()`, plus FastAPI parameter
   annotations (`Query`, `Body`, `Path`, `Form`, `Header`, `Cookie`, `File`). New sources require an explicit code change, not
   configuration.
3. **Sanitisers are an explicit allowlist per rule.** Today:
   `urllib.parse.urlparse(...).netloc` chains and `validators.url(...)` for
   SSRF; `werkzeug.utils.secure_filename` and `os.path.realpath` for
   path traversal. Unknown calls are treated as **untainted** (the
   conservative posture - see the trade-off table below).
4. **Taint propagates through:** `Name` references, `Subscript`,
   `Attribute`, `BinOp(Add | Mod)`, `JoinedStr` (f-string),
   `<tainted>.format(...)`, `get`/`getlist`/`read` only when their receiver is
   already tainted, `await` of a tainted value, and `base64.b64decode`,
   `base64.standard_b64decode` and `base64.urlsafe_b64decode` only when their
   first argument is tainted. A decoder counts under any name a same-file
   `import base64 as ...` or `from base64 import ...` gives it. Decoding
   changes the encoding, not who chose the bytes. A path joined with
   `os.path.join` or `/`, `value or default`, an unpacked argument, the names a
   loop takes from request data and a name that `with` binds to it also stay
   tainted. Generic mappings,
   caches, unrelated `.data` attributes, and other methods such as `pop`
   remain untainted.
5. **Reassignment and a proving check kill taint.** `x = request.json; x = "literal"`
   leaves `x` untainted at the sink. So does a condition that leaves no room for
   an attack, for as long as it holds: `x.isalnum()`, `re.fullmatch(..., x)`, a
   comparison with a value the request did not supply, or a comparison of the
   resolved path. `re.match` proves nothing, because it accepts any ending, and
   neither does a pattern with room for a slash, such as `.*`, or a written-out
   folder without its closing slash, because `/srv/uploads` also starts
   `/srv/uploads-backup`. A new value ends
   the check, also when only one branch or a later round of a loop assigns it.
   A whole host name needs a comparison with known values, because letters alone
   can spell `localhost`.
6. **Branch joins are conservative.** If `x` is tainted in one branch and
   untainted in another, the join is **untainted** - favouring low
   false-positive rate over completeness. A branch that returns, raises or
   aborts never reaches the join, so only the other one counts.
7. **No interprocedural analysis, no import-graph resolution, no symbolic
   execution.** Apart from the finite request-accessor and base64-decoder seams above, a
   call result is untainted; an attribute read on a non-tainted name is
   untainted; a comprehension is treated as a single expression.
8. **No fingerprint or schema change.** Optional `metadata.source` and
   `metadata.sink` labels per ADR-011 are carried on findings but are
   not fingerprint inputs.
9. **Markdown links use a separate strict proof.** The advisory
   `security.unsanitized-markdown-interpolation` rule does not reuse or change
   the shared taint helper's unknown-call posture. A label or URL is safe only
   when the rule proves a literal, a matching configured sanitizer call, or
   bounded same-function provenance from one of those values. Unknown calls,
   uncertain branch joins, overwrites, and wrong-slot sanitizers remain unsafe.
10. **Markdown sanitizer imports are resolved only from syntax in the scanned
    unit.** Exact `import` and `from ... import ...` bindings, including aliases,
    may map a lexical call target to a configured canonical target. For example,
    `from urllib.parse import quote as encode_url` lets `encode_url(value)` match
    the configured `urllib.parse.quote` target until `encode_url` is rebound.
    Parameters, assignments, definitions, and later imports that replace a
    root binding kill that trust at the lexical position. Nested functions
    start fresh. The analysis never imports code, follows an import graph, or
    resolves a symbol through another module.
11. **Markdown sanitizer configuration is slot-aware and exact.** Public options
    are `labelSanitizers` and `urlSanitizers`; entries are non-empty Python call
    targets such as `markdown_label` or `helpers.markdown_url`, never wildcard or
    word-pattern matches. Labels trust no call by default. URLs trust only
    `urllib.parse.quote` and `urllib.parse.quote_plus` by default, and those
    defaults stop being safe when a splat or a non-literal/delimiter-preserving
    `safe` argument could retain `]`, `(`, or `)`. An explicit empty list trusts
    no call for that slot.

## Context

The gruff-py vs Bandit/Semgrep coverage matrix (worked through in this
session) identified two Python-specific security gaps that genuinely
require source-to-sink reasoning: SSRF (`requests.get(user_input)`) and
path traversal (`open(user_input)`). Every other gap in M33 and M34 was
representable as a single-AST-node match.

CodeQL and Semgrep ship full taint engines. Bandit does not - its rules
are syntactic. gruff-py's posture is closer to Bandit's, but a tiny
bounded taint helper is a meaningful step up in precision without
becoming an engine.

The M17 milestone already introduced a same-scope literal-origin helper
(`verify = False; requests.get(url, verify=verify)`) for the
`security.disabled-ssl-verification` rule. This ADR generalises that
posture to identifier provenance, not just literal-false provenance.

## Failure Mode Comparison

| Option | What fails | Why rejected or accepted |
| --- | --- | --- |
| Full interprocedural taint with import-graph resolution | Maintenance cost dominates the rest of gruff-py; FP rate on plausible Python idioms exceeds 25% on the framework fixtures we already have. | Rejected - wrong tool for a complementary linter. |
| Intra-procedural with **strict** posture (unknown call = tainted) | High recall but FP rate explodes (`str(x)`, `len(x)`, `x.lower()` all preserve taint and feed sinks; framework helpers we have not yet allowlisted cause findings users will tune off). | Rejected - erodes trust in security findings; per `.goat-flow/learning-loop/footguns/compatibility.md`, FP cost is higher than FN cost. |
| Intra-procedural with **conservative** posture (unknown call = untainted) | Lower recall: `str(tainted_url)` is treated as safe even though it isn't sanitised. Genuine vulnerabilities can slip through when a project wraps sources in unrecognised calls. | **Accepted** - this is the explicit trade-off. We complement Bandit / Semgrep, not replace them; FP rate matters more than recall for default-on rules. |
| Reuse the conservative unknown-call posture for Markdown link slots | `str(raw)` and `identity(raw)` silence the one rule whose purpose is to prove delimiter removal. | Rejected for this sink only. The Markdown rule is advisory, has explicit configurable sanitizer targets, and keeps its proof separate from the shared helper. |
| Match Markdown sanitizers by pure lexical spelling only | The dominant `from urllib.parse import quote; quote(url)` spelling produces a false positive unless every project repeats a bare-name override. | Rejected. Same-unit import bindings are finite syntax and rebinding-safe; they do not require import-graph resolution. |
| Resolve Markdown sanitizer bindings across modules | Trust can depend on runtime exports, monkeypatching, and import order that the local AST cannot prove. | Rejected - outside the intra-procedural budget and a direct route to false negatives. |
| Add taint to every existing rule that "might benefit" | The visitor protocol expands beyond what we can document; per-rule cost grows. | Rejected - taint stays restricted to rules where it is essential. SSRF, path traversal, unsafe pickle and the explicit loaders in unsafe YAML load are the four today. |
| Keep unsafe pickle on every non-literal load | Cache, file, database and library loads outnumbered the right findings, which all read request data. Precision stayed below the security floor. | Rejected for unsafe pickle. It reports only request data, and loads whose writer the function cannot see stay quiet. |
| Keep every explicit unsafe YAML loader reporting | A docs script's unsafe loads of its own config files could not be told apart from an uploaded file's unsafe load in one function. | Rejected for explicit loaders. They report only request data; `yaml.load` without a loader still always reports. |
| Skip taint entirely; only ship single-node sinks | Cannot detect `requests.get(user_url)` or `open(user_path)` shapes - the most common SSRF / path-traversal patterns. | Rejected - leaves two of the highest-value Python security gaps uncovered. |

## Reversibility

**One-way for the conservative posture choice.** Switching from
"unknown call = untainted" to "unknown call = tainted" would change the
FP profile across every consumer rule; users would tune findings off
and trust would erode before a new ADR could restore the previous
behaviour. The decision is recorded so a future maintainer who is
tempted to flip the default knows what is being given up.

**Two-way for the source / sanitiser / sink lists.** These are
implementation lists in `_security_taint_helper.py` and the consumer
rule files; adding a source or sanitiser is a normal PR. Adding a sink
class typically also needs a new rule, but the helper does not need
amendment to support it.

**Two-way for the Markdown import-binding grammar and slot defaults.** A future
change may remove a default or narrow binding recognition when paired attack
and safety fixtures show a false-negative path. Broadening either surface still
requires exact targets, rebinding controls, and operator review because it can
silence a security finding. Numeric construction remains untrusted beyond
literal values: broad arithmetic can render complex values with parentheses,
and trusting `int(...)` or annotations would require proving that built-ins and
runtime types were not rebound.

**Revisit triggers:**

- FP rate on Django/Flask/FastAPI fixture apps exceeds 25% (kill
  criterion in M35).
- A meaningful fraction (>10%) of consumer-rule findings cite the same
  sanitiser missing from the allowlist - at that point, formalise an
  allowlist-extension PR template.
- Sibling gruff implementations adopt a different taint posture that
  causes cross-impl JSON byte-equivalence drift on shared fixtures.
