---
category: performance
last_reviewed: 2026-12-09
---

## Pattern: Measure performance changes with the shipped harness

**Created:** 2026-05-17
**Context:** Performance changes to rule traversal and source discovery can look locally obvious but still move costs between workloads. The project has a purpose-built harness at `scripts/test-performance.sh` (search: "workload matrix") that measures CLI startup, analysis, reporting, synthetic scaling, RSS, cProfile attribution, and import time.

**Approach:** Before keeping a performance patch, run `scripts/test-performance.sh --repeat 3 --json <path>` before and after the change, compare workload medians, and inspect the generated cProfile attribution. Keep optimizations that improve the target workloads, but remove experiments that only improve a narrow case while regressing source analysis or RSS.

**Evidence:** `src/gruffpy/source/gitignore.py` (`GitignoreMatcher._ensure_loaded`) improved analysis by avoiding eager `.gitignore` scans through ignored project directories. `src/gruffpy/parser/node_index.py` (`walk_nodes`), `src/gruffpy/rule/complexity/cyclomatic_complexity_rule.py` (`cyclomatic_for`), and `src/gruffpy/rule/complexity/_halstead.py` (`halstead_for`) show the kept AST-local caches where repeated rule calls reuse immutable parsed nodes. `src/gruffpy/rule/dead_code/unused_private_function_rule.py` at `4a6eb32` (`_collect_references`) showed the rule-local reference aggregation that replaced repeated candidate-scope walks, before the rule was retired in 0.6.0 (ADR-029).

**Non-example:** Do not keep a broad shared `ast.walk` materialization cache just because it reduces call counts in cProfile. In this project, that experiment increased memory and made source-analysis medians worse under the harness, so it was removed. The module node index in `src/gruffpy/parser/node_index.py` (`walk_nodes`) was kept on measurement instead: with the rules' whole-module walks reading it, the harness's analysis workloads ran 1.33 to 1.82 times faster with peak RSS within 3%, and SQLAlchemy's median scan fell from 62.0 to 41.8 seconds (measured 2026-12-06).

## Pattern: Gate expensive rule walks with necessary source tokens

**Created:** 2026-05-20
**Context:** Syntax-aware parsers and rules that inspect rare shapes can spend
most of their time traversing files that cannot match. A 2026-08-11
cryptography scan exposed the parser form of this problem: the suppression
parser tokenized a 5.9 MB JSON vector even though the source contained no
`gruff` marker.

**Approach:** Before walking an AST or tokenizing a complete source file, add a
conservative source-text gate only when the token is required by the existing
matcher. Examples: `src/gruffpy/rule/security/disabled_ssl_verification_rule.py`
(`_SOURCE_NEEDLES`) requires `verify`, `_create_unverified_context`, or
`disable_warnings`; `src/gruffpy/rule/security/unsafe_yaml_load_rule.py`
requires `yaml`; `src/gruffpy/rule/waste/unused_import_rule.py`
(`_collect_used_names`) keeps annotation parsing tied to the same walk that
collects direct import uses. `src/gruffpy/suppression/parser.py`
(`parse_suppressions`) requires a case-insensitive `gruff` marker before Python
tokenization. Do not gate on a token that is merely common in positive examples
if the structural matcher can fire without it.

**Evidence:** The marker gate reduced the 281-file cryptography scan from 621.07
seconds to 16.46 seconds while retaining all 3,889 findings; normalized
before/after findings were identical. Earlier source gates and unused-import
walk consolidation also passed `scripts/test-performance.sh` without
regressions: observed medians improved for `analyse-src-text` from 3.5779s to
3.1986s, `analyse-src-json` from 3.4860s to 3.0260s, and `synthetic-1000` from
5.2085s to 4.8498s.

## Pattern: Degrade deep source analysis and bind its performance baseline

**Created:** 2026-08-22

**Evidence:** ACTUAL_MEASURED

**Context:** The cryptography incident proved that expensive parsing can dominate a scan, but a generic text file and a Python source file do not have the same deep-analysis path. A cost bound must not skip raw-text security checks or apply to JSON/YAML/TOML inputs that are not Python source.

**Approach:** Apply the paired limits in `src/gruffpy/parser/python_parser.py` (search: `effective_budget`) only after `SourceFile.is_python` classification. On overflow, retain the source in the analysis unit, emit a non-fatal `bounded-deep-scan` diagnostic, and omit AST/token-derived state. `src/gruffpy/analysis/runner.py` (search: `_apply_deep_scan_budget_override`) owns the atomic CLI-over-config result so every command receives one effective `{enabled, max_lines, max_bytes, override}` value.

**Measurement integrity:** `scripts/test-performance.sh` records host, Python, Git, runtime-source, live-wrapper, and harness identities in the tracked `scripts/performance-baselines/linux-x86_64.json`. The 2026-08-22 full run replaced the stale 0.1.0-dev comparand with 0.5.0 and its runtime-source/wrapper digests match the source-bound M11 cohort run.

**Verification:** `tests/unit/parser/test_python_parser.py` (search: `bounded-deep-scan`) protects degradation and non-code behavior; `tests/integration/test_cli_smoke.py` (search: `test_cli_deep_scan_budget_overrides_config_atomically`) protects precedence; and `tests/unit/reporting/test_reporters.py` (search: `bounded-deep-scan`) protects supported output surfaces.

## Pattern: Fork rule workers only with a serial fallback and a parent-death signal

**Created:** 2026-12-06
**Context:** `ProcessPoolExecutor` with the `fork` context forks every worker inside the first `submit`, before its manager thread exists. A fork refused by a process or memory limit, or a pool that cannot create its semaphores, raised out of `RuleRegistry.analyse`. The workers already forked then waited forever, and the interpreter hung at exit. Workers also outlived a parent killed by SIGKILL, such as a timed-out `subprocess.run`, because each holds the call queue's write end and never sees EOF. Later reviews traced more stops in the CPython 3.11 and 3.12 sources: a worker killed partway through sending a result, which leaves the manager thread reading forever, a manager thread that could not start, and, on Python 3.11 only, a manager thread that died without failing any batch.

**Approach:** Build the pool and submit inside one `try`. On any failure, kill and reap the started workers and let the parent analyse every unit (`src/gruffpy/rule/registry.py`, search: `def _stop_workers`). Stop the workers on any BaseException as well, because they ignore SIGINT and would otherwise finish every queued batch. Call `shutdown` without waiting when the pool's manager thread never started, because joining it would raise. After the kills, close the parent's write end of the result pipe, or the manager thread waits forever for the rest of a half-sent result. Wait for each batch only while the manager thread and every worker are alive, watching the workers' sentinels so that the check does not reap them (search: `def _wait_while_pool_runs`). Have each worker set `PR_SET_PDEATHSIG` to SIGKILL in its initializer, and exit at once if its parent already died (search: `def _exit_with_parent`). Import `ctypes` there rather than at module level, so gruff-py still starts on an interpreter built without it.

**Startup and parent cleanup:** Defer SIGINT until the executor has registered every spawned worker. CPython calls `Process.start()` before recording the child, so an interrupt in between leaves the cleanup loop without a handle. When the parent freezes the collector for a fork, restore it after pool shutdown so it can reclaim parsed trees from earlier scans. Keep the multi-file guard at dispatch. `test_no_pool_starts_where_forking_is_unsafe_or_pointless` forces a higher worker count and still expects a one-file scan to stay serial.

**Evidence:** `tests/unit/rule/test_registry_workers.py` (search: `test_sigint_between_child_start_and_pool_registration`, `test_one_two_and_four_workers_give_the_same_report`, `test_a_pool_that_cannot_start_leaves_the_scan_to_this_process`, `test_an_interrupt_stops_busy_workers_at_once`, `test_an_interrupt_frees_a_pool_waiting_on_a_half_sent_result`, `test_an_interrupt_before_the_manager_thread_starts_stops_the_scan_cleanly`, `test_a_worker_killed_while_sending_a_result_leaves_its_files_to_this_process`, `test_workers_ask_to_be_killed_when_their_parent_dies`, `test_gruff_py_starts_without_ctypes_or_the_pool_modules`, `test_workers_run_without_ctypes`). Before the repair, a refused second fork printed a BlockingIOError traceback and hung until killed, and SIGKILL of a Django scan's parent left all 4 forked workers alive. After it, the scan with the refused fork completed, and no worker outlived the killed Django scan's parent. Removing the result-pipe close, the dead-worker check or the manager-thread check each made a test hang until killed, on Python 3.11 and 3.12 alike.
