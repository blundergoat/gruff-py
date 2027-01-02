"""Select and run the configured rules for an analysis.

On eligible Linux scans, workers run file rules while the parent runs project rules.
The registry retries files a worker could not return, then deduplicates and sorts the combined findings.
"""

import contextlib
import gc
import json
import os
import signal
import sys
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from gruffpy.config.analysis_config import AnalysisConfig
from gruffpy.finding.finding import Finding
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.node_index import release_worker_caches
from gruffpy.rule.context import RuleContext
from gruffpy.rule.project_rule import ProjectRuleProtocol
from gruffpy.rule.rule import Rule, SourceTextRule
from gruffpy.rule_ids import canonical_rule_id

if TYPE_CHECKING:
    from concurrent.futures import Future, ProcessPoolExecutor

RuleLike = Rule | ProjectRuleProtocol

MAX_RULE_WORKERS = 8
# Each worker takes several batches, so a worker that drew the slow files does not hold up the rest.
_BATCHES_PER_WORKER = 4
# The prctl option that asks Linux to signal a process when its parent dies (PR_SET_PDEATHSIG in linux/prctl.h).
_PR_SET_PDEATHSIG = 1


def rule_worker_count(unit_count: int) -> int:
    """Choose how many processes run the per-file rules: the CPUs this process may use, capped at eight and at the file count.

    Args:
        unit_count: Number of analysis units in the scan.

    Returns:
        1 for a scan of one file or none, which keeps the rules in this process; otherwise between 1 and ``MAX_RULE_WORKERS``.
    """
    if unit_count < 2:
        return 1
    return max(1, min(MAX_RULE_WORKERS, _available_cpu_count(), unit_count))


def _available_cpu_count() -> int:
    """Count the CPUs this process may run on.

    Returns:
        ``os.process_cpu_count()`` where Python provides it (3.13 and later), else the size of the scheduler affinity set,
        else ``os.cpu_count()``; 1 when the platform reports nothing.
    """
    process_cpu_count = getattr(os, "process_cpu_count", None)
    if process_cpu_count is not None:
        return int(process_cpu_count() or 1)
    if hasattr(os, "sched_getaffinity"):
        return len(os.sched_getaffinity(0))
    return os.cpu_count() or 1


def _can_fork_workers() -> bool:
    """Screen for fork support and threads that could leave a lock held in a child.

    Dashboard scans run inside a threaded server, so they keep the rules in the caller.

    Returns:
        True on Linux when fork is available and the thread checks find only the caller.
        If the kernel task list is unavailable, use Python's thread count alone.
    """
    # The process-pool modules are imported only when a scan may use them, because every gruff-py command imports this module.
    import multiprocessing

    if sys.platform != "linux" or "fork" not in multiprocessing.get_all_start_methods():
        return False
    if threading.active_count() > 1:
        return False
    try:
        return len(os.listdir("/proc/self/task")) == 1
    except OSError:
        # Some environments omit the kernel task list. The Python thread check has already passed.
        return True


@dataclass(frozen=True, slots=True)
class _WorkerInput:
    """What every rule worker inherits from the parent at fork time.

    Attributes:
        units: Every analysis unit of the scan, already parsed; a worker reads only the indices it is sent.
        context: Rule context passed unchanged to every rule.
        python_rules: Enabled per-file Python rules.
        text_rules: Enabled source-text rules.
        analyse_headroom: The parent's Python recursion headroom inside ``RuleRegistry.analyse``, as ``_recursion_headroom``
            counts it. On the serial path ``analyse`` calls the project rules and ``_analyse_units``, one level deeper, calls
            ``_analyse_unit``.
        recursion_limit: The parent's recursion limit when it forked.
    """

    units: list[AnalysisUnit]
    context: RuleContext
    python_rules: list[Rule]
    text_rules: list[SourceTextRule]
    analyse_headroom: int
    recursion_limit: int


# Set once in each worker process by _start_worker; the parent never sets it.
_worker_inputs: list[_WorkerInput] = []


class RuleRegistry:
    """Sorted in-memory registry for rule lookup and execution.

    Args:
        rule_like_items: File and project rules to register. Each must have a unique rule ID.
    """

    def __init__(self, rule_like_items: Iterable[RuleLike]) -> None:
        indexed: dict[str, RuleLike] = {}
        for rule in rule_like_items:
            rule_id = rule.definition().id
            if rule_id in indexed:
                raise ValueError(f'Duplicate rule id "{rule_id}".')
            indexed[rule_id] = rule
        self._rules: dict[str, RuleLike] = dict(sorted(indexed.items()))

    @classmethod
    def defaults(cls) -> "RuleRegistry":
        """Build a registry containing every built-in rule.

        Returns:
            Registry populated from the rule catalog.
        """
        from gruffpy.rule.catalog import default_rules

        return cls(default_rules())

    def all(self) -> list[RuleLike]:
        """Return every registered rule in deterministic id order.

        Returns:
            Registered rule instances sorted by rule id.
        """
        return list(self._rules.values())

    def has(self, rule_id: str) -> bool:
        """Check whether a current ID or an input alias resolves to a registered rule.

        Args:
            rule_id: Rule identifier to check.

        Returns:
            True when the registry contains the corresponding rule.
        """
        return canonical_rule_id(rule_id) in self._rules

    def get(self, rule_id: str) -> RuleLike:
        """Return a registered rule by id.

        Args:
            rule_id: Rule identifier to resolve.

        Returns:
            Registered rule instance for the id.

        Raises:
            KeyError: If the rule id is unknown.
        """
        current_id = canonical_rule_id(rule_id)
        if current_id not in self._rules:
            raise KeyError(f'Unknown rule id "{rule_id}".')
        return self._rules[current_id]

    def enabled_rules(self, config: AnalysisConfig) -> list[RuleLike]:
        """Return rules enabled by the current analysis configuration.

        Args:
            config: Analysis configuration with rule settings and selection.

        Returns:
            Registered rules allowed by both per-rule settings and profile filters.
        """
        result: list[RuleLike] = []
        for rule in self._rules.values():
            definition = rule.definition()
            settings = config.rule_settings(definition.id)
            if settings.enabled and config.rule_selection.is_allowed(definition):
                result.append(rule)
        return result

    def analyse(self, units: list[AnalysisUnit], context: RuleContext) -> list[Finding]:
        """Run enabled source and project rules over analysis units.

        Args:
            units: Parsed and source-text analysis units to inspect.
            context: Rule execution context containing configuration and paths.

        On Linux, a scan of several files from a single-threaded process runs the per-file rules in forked worker processes while
        this process runs the project rules. The findings are the same either way, except on Python 3.12 for text nested so deeply
        that a rule's own parse nearly exhausts CPython's C recursion bound, which a worker reaches a few levels sooner (see
        ``_analyse_batch``).

        Returns:
            Deduplicated findings sorted into deterministic output order.
        """
        enabled = self.enabled_rules(context.config)
        python_rules, text_rules, project_rules = self._partition_rules(enabled)
        project_units = self._project_units(units)
        worker_count = rule_worker_count(len(units))
        if worker_count > 1 and len(units) > 1 and (python_rules or text_rules) and _can_fork_workers():
            findings = _analyse_in_workers(
                _WorkerInput(units, context, python_rules, text_rules, _recursion_headroom(), sys.getrecursionlimit()),
                worker_count,
                project_units,
                project_rules,
            )
        else:
            findings = self._analyse_units(units, context, python_rules, text_rules)
            findings.extend(self._analyse_project_rules(project_units, context, project_rules))
        findings = self._deduplicate(findings)
        findings.sort(key=lambda f: (f.file_path, f.line if f.line is not None else 0, f.rule_id, f.message))
        return findings

    @staticmethod
    def _partition_rules(
        rules: list[RuleLike],
    ) -> tuple[list[Rule], list[SourceTextRule], list[ProjectRuleProtocol]]:
        """Split the enabled rules into Python rules, source-text rules and project rules so each rule runs through one analysis path.

        Args:
            rules: Enabled rules in registry id order, as returned by enabled_rules.

        Returns:
            A tuple of Python rules, source-text rules and project rules, each keeping the input order; a rule that is neither a project rule nor a
            SourceTextRule is placed in the Python rule list.
        """
        # A rule that also satisfies ProjectRuleProtocol must run only through analyse_project, avoiding duplicate analysis.
        python_rules: list[Rule] = []
        text_rules: list[SourceTextRule] = []
        project_rules: list[ProjectRuleProtocol] = []
        for rule in rules:
            if isinstance(rule, ProjectRuleProtocol):
                project_rules.append(rule)
            elif isinstance(rule, SourceTextRule):
                text_rules.append(rule)
            else:
                python_rules.append(rule)
        return python_rules, text_rules, project_rules

    @staticmethod
    def _project_units(units: list[AnalysisUnit]) -> list[AnalysisUnit]:
        """Select the Python units that parsed cleanly and carry a syntax tree, for project rules to inspect.

        Args:
            units: Every analysis unit discovered for the run, including non-Python files and units with parse errors.

        Returns:
            Units whose file is Python, which have no parse errors and whose tree is not None, in input order; empty when no unit qualifies.
        """
        return [unit for unit in units if not unit.has_parse_errors() and unit.file.is_python() and unit.tree is not None]

    @staticmethod
    def _analyse_units(
        units: list[AnalysisUnit],
        context: RuleContext,
        python_rules: list[Rule],
        text_rules: list[SourceTextRule],
    ) -> list[Finding]:
        """Run the per-file Python rules and source-text rules over every unit and collect their findings.

        Args:
            units: Every analysis unit discovered for the run; each is passed to _analyse_unit, which decides which rules apply to it.
            context: Rule context passed unchanged to every rule's analyse call.
            python_rules: Enabled per-file Python rules; _analyse_unit decides which of them run on each unit.
            text_rules: Enabled source-text rules, run on every unit, including non-Python files and units with parse errors.

        Returns:
            Findings grouped by unit in input order, with each unit's Python rule findings before its source-text rule findings; not yet deduplicated
            or sorted.
        """
        findings: list[Finding] = []
        for unit in units:
            findings.extend(RuleRegistry._analyse_unit(unit, context, python_rules, text_rules))
        return findings

    @staticmethod
    def _analyse_unit(
        unit: AnalysisUnit,
        context: RuleContext,
        python_rules: list[Rule],
        text_rules: list[SourceTextRule],
    ) -> list[Finding]:
        """Run only the rule families supported by this unit's parse state.

        Args:
            unit: Analysis unit being checked; its file type, parse errors and deep-scan bound decide which Python rules run.
            context: Rule context passed unchanged to every rule's analyse call.
            python_rules: Enabled Python rules; all run on a Python unit that parsed cleanly and is not deep-scan bounded, only size.file-length runs
                on a deep-scan-bounded Python unit, and none run on any other unit.
            text_rules: Enabled source-text rules, run on every unit, including non-Python files and units with parse errors.

        Returns:
            Findings from the applicable Python rules followed by those from the source-text rules, each in rule order; empty when no rule reports
            anything.
        """
        findings: list[Finding] = []
        # A broken Python file retains useful source text but has no AST that
        # Python rules can inspect honestly.
        if unit.file.is_python() and not unit.has_parse_errors() and not unit.is_deep_scan_bounded():
            for rule in python_rules:
                findings.extend(rule.analyse(unit, context))
        elif unit.file.is_python() and unit.is_deep_scan_bounded():
            for rule in python_rules:
                if rule.definition().id == "size.file-length":
                    findings.extend(rule.analyse(unit, context))
        # Every discovered unit keeps its original source, including parser failures.
        for rule in text_rules:
            findings.extend(rule.analyse(unit, context))
        return findings

    @staticmethod
    def _analyse_project_rules(
        units: list[AnalysisUnit],
        context: RuleContext,
        rules: list[ProjectRuleProtocol],
    ) -> list[Finding]:
        """Run each project rule once over the given unit list and collect the findings.

        Args:
            units: Units the project rules may inspect; analyse passes only the cleanly parsed Python units selected by _project_units.
            context: Rule context passed unchanged to every project rule's analyse_project call.
            rules: Enabled project rules.

        Returns:
            Findings from every project rule in rule order; empty when there are no project rules or none reports anything.
        """
        findings: list[Finding] = []
        for rule in rules:
            findings.extend(rule.analyse_project(units, context))
        return findings

    @staticmethod
    def _deduplicate(findings: list[Finding]) -> list[Finding]:
        """Drop repeated findings, keeping the first occurrence of each.

        Identity uses rule id, file path, line, end line, column, symbol, message and metadata as JSON with sorted keys.
        Missing line, end line and column values, and missing or empty symbols, compare as empty strings; other fields are ignored.

        Args:
            findings: Findings collected from the per-file and project rule passes, in collection order.

        Returns:
            A new list holding the first finding for each distinct key, in the original order.
        """
        # Metadata decides only between findings that agree on everything else, so write it out as text only for those.
        seen: dict[tuple[Any, ...], list[Finding]] = {}
        result: list[Finding] = []
        for finding in findings:
            key = (finding.rule_id, finding.file_path, finding.line, finding.end_line, finding.column, finding.symbol or "", finding.message)
            twins = seen.setdefault(key, [])
            if twins:
                metadata = json.dumps(finding.metadata, sort_keys=True)
                if any(json.dumps(twin.metadata, sort_keys=True) == metadata for twin in twins):
                    continue
            twins.append(finding)
            result.append(finding)
        return result


def _recursion_headroom() -> int:
    """Count the nested Python calls that still fit on this thread's stack before RecursionError.

    The interpreter's own count is used, so recursion counted without a Python frame, such as a call that passes through C code on
    Python 3.11, is included.

    Returns:
        How many nested calls fit below this function. Only the difference between two counts is meaningful.
    """
    depth = 0

    def descend() -> None:
        """Count one call and go one level deeper.

        Returns:
            None; it recurses until RecursionError.
        """
        nonlocal depth
        depth += 1
        descend()

    with contextlib.suppress(RecursionError):
        descend()
    return depth


def _analyse_in_workers(
    worker_input: _WorkerInput, worker_count: int, project_units: list[AnalysisUnit], project_rules: list[ProjectRuleProtocol]
) -> list[Finding]:
    """Run the per-file rules in forked workers and the project rules in this process at the same time, then join their findings.

    The findings come back in the serial path's order: each unit's findings in input order, then the project rules' findings. This
    process analyses every unit no worker returned, in input order, so a rule that raises surfaces here with its own exception type
    before any project-rule exception, as on the serial path. ``RuleRegistry.analyse`` calls this function where it would call
    ``_analyse_units``, so those units run at the serial loop's call depth.

    Args:
        worker_input: The scan's units, context and rules, which each worker inherits at fork time instead of receiving them pickled.
        worker_count: Number of worker processes to fork.
        project_units: Cleanly parsed Python units for the project rules.
        project_rules: Enabled project rules.

    Returns:
        The per-unit findings in input order followed by the project-rule findings; not yet deduplicated or sorted.

    Raises:
        Exception: Whatever a per-file rule raises for the first failing unit in input order, or else whatever a project rule raised.
    """
    per_unit, project_outcome = _collect_from_workers(worker_input, worker_count, project_units, project_rules)
    findings: list[Finding] = []
    for index, unit_findings in enumerate(per_unit):
        if unit_findings is None:
            unit_findings = RuleRegistry._analyse_unit(
                worker_input.units[index], worker_input.context, worker_input.python_rules, worker_input.text_rules
            )
        findings.extend(unit_findings)
    if isinstance(project_outcome, Exception):
        raise project_outcome
    findings.extend(project_outcome)
    return findings


def _collect_from_workers(
    worker_input: _WorkerInput, worker_count: int, project_units: list[AnalysisUnit], project_rules: list[ProjectRuleProtocol]
) -> tuple[list[list[Finding] | None], list[Finding] | Exception]:
    """Fork the workers, run the project rules while they work, and gather each unit's findings.

    Units are sorted largest first and dealt round-robin into batches, so the batches carry similar amounts of source.

    Args:
        worker_input: The scan's units, context and rules, inherited by each worker through fork.
        worker_count: Number of worker processes to fork.
        project_units: Cleanly parsed Python units for the project rules.
        project_rules: Enabled project rules.

    Returns:
        One entry per unit in input order, holding that unit's findings or None when no worker returned them, because the pool could
        not start, a rule raised, a worker died or a result could not be sent back; and the project rules' findings, or the exception
        a project rule raised.

    Raises:
        BaseException: Anything that interrupts this process, such as KeyboardInterrupt, raised again once the workers are stopped.
    """
    units = worker_input.units
    unit_indices_by_size = sorted(range(len(units)), key=lambda index: len(units[index].source), reverse=True)
    batch_count = min(len(units), worker_count * _BATCHES_PER_WORKER)
    batches = [tuple(unit_indices_by_size[start::batch_count]) for start in range(batch_count)]
    per_unit: list[list[Finding] | None] = [None] * len(units)
    project_outcome: list[Finding] | Exception
    executor: ProcessPoolExecutor | None = None
    futures: list[Future[list[tuple[int, list[Finding] | None]]]] = []
    # Workers inherit the frozen trees, so their collections leave the shared pages alone. The parent restores its collector
    # after the pool shuts down so future collections can reclaim the parsed modules.
    owns_freeze = gc.get_freeze_count() == 0
    if owns_freeze:
        gc.freeze()
    try:
        try:
            import concurrent.futures
            import multiprocessing

            executor = concurrent.futures.ProcessPoolExecutor(
                max_workers=worker_count,
                mp_context=multiprocessing.get_context("fork"),
                initializer=_start_worker,
                initargs=(worker_input,),
            )
            # CPython starts each child before it adds it to the executor's process table. Defer Ctrl+C until cleanup can find it.
            previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
            try:
                futures = [executor.submit(_analyse_batch, batch) for batch in batches]
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        except Exception:
            # Without usable POSIX semaphores, or when a process, thread or memory limit refuses a fork or the pool's own thread, any
            # worker already started is stopped and this process analyses every unit itself.
            _stop_workers(executor)
            futures = []
        # The project rules run deeper here than when RuleRegistry.analyse calls them, so the recursion limit rises by the difference.
        sys.setrecursionlimit(worker_input.recursion_limit + worker_input.analyse_headroom - _recursion_headroom())
        try:
            project_outcome = RuleRegistry._analyse_project_rules(project_units, worker_input.context, project_rules)
        except Exception as exc:
            # Held back until the units are joined, because a per-file rule's exception surfaces first on the serial path.
            project_outcome = exc
        finally:
            sys.setrecursionlimit(worker_input.recursion_limit)
        for future in futures:
            if not _wait_while_pool_runs(executor, future):
                # A lost worker or manager can leave futures pending. The parent retries files from unfinished batches.
                _stop_workers(executor)
                continue
            try:
                batch_findings = future.result()
            except Exception:
                # A dead worker or an unsendable result leaves this batch's units as None, so the parent analyses them itself.
                continue
            for index, findings in batch_findings:
                per_unit[index] = findings
    except BaseException:
        # Workers ignore Ctrl+C, so an interrupt stops them here instead of waiting while they finish every batch already queued.
        _stop_workers(executor)
        raise
    finally:
        try:
            if executor is not None:
                # Partial startup can leave a manager object whose thread cannot be joined.
                manager = _manager_thread(executor)
                executor.shutdown(wait=manager is not None and manager.ident is not None, cancel_futures=True)
        finally:
            if owns_freeze:
                gc.unfreeze()
    return per_unit, project_outcome


def _wait_while_pool_runs(executor: "ProcessPoolExecutor | None", future: "Future[list[tuple[int, list[Finding] | None]]]") -> bool:
    """Wait until a batch finishes, or until the pool's manager thread or one of its workers is gone.

    Either loss can leave a batch unfinished forever. A worker killed partway through sending a result, for example by the
    out-of-memory killer, leaves the manager thread waiting for the rest of the message. On Python 3.11 a manager thread that dies,
    for example because it could not start a thread, fails no future.

    Args:
        executor: The pool that runs the batch.
        future: The batch's future.

    Returns:
        True when the batch has finished, with a result or an exception; False when the manager thread or a worker is gone and the
        batch is not finished.
    """
    import concurrent.futures
    import multiprocessing.connection

    manager = _manager_thread(executor)
    # A process's sentinel becomes readable when it exits; waiting on it, unlike polling the process, does not reap it.
    sentinels = [process.sentinel for process in (executor._processes or {}).values()] if executor is not None else []
    while not future.done():
        if manager is None or not manager.is_alive() or multiprocessing.connection.wait(sentinels, timeout=0):
            return future.done()
        concurrent.futures.wait([future], timeout=1)
    return True


def _manager_thread(executor: "ProcessPoolExecutor | None") -> threading.Thread | None:
    """Return the pool's manager thread, which moves batches to the workers and their results back.

    Args:
        executor: The pool, or None when it could not be built.

    Returns:
        The thread, whether or not it has started; None when the pool never created one.
    """
    # The attribute is private, and typeshed declares it with the wrong type, so it is read untyped.
    manager: threading.Thread | None = getattr(executor, "_executor_manager_thread", None)
    return manager


def _stop_workers(executor: "ProcessPoolExecutor | None") -> None:
    """Kill and reap every worker the pool has started, then release the pool's manager thread if it waits on a killed worker.

    ``ProcessPoolExecutor`` has no public way to stop its workers before Python 3.14, so its process table and result pipe are read
    directly.

    Args:
        executor: The pool, or None when it could not be built.

    Returns:
        None; no worker of the pool is left running, so the interpreter does not wait for one at exit.
    """
    if executor is None:
        return
    for process in list((executor._processes or {}).values()):
        process.kill()
        process.join()
    # A worker killed partway through sending a result leaves the manager thread waiting for the rest of the message. This process
    # holds the pipe's only other write end, so closing it ends the wait, and the pool fails its futures and lets shutdown return.
    executor._result_queue._writer.close()  # type: ignore[attr-defined]  # private pipe end that typeshed omits


def _start_worker(worker_input: _WorkerInput) -> None:
    """Keep the inherited scan for this worker's batches and leave Ctrl+C to the parent.

    Args:
        worker_input: The parent's scan state, inherited through fork.

    Returns:
        None; the worker stores the input and ignores SIGINT, so an interrupted scan prints the parent's traceback alone.
    """
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    _exit_with_parent()
    _worker_inputs.append(worker_input)


def _exit_with_parent() -> None:
    """Request a Linux parent-death signal so a killed scan does not leave its workers running.

    Returns:
        None. The worker continues if ctypes or the C library call is unavailable.
        If the parent disappeared before registration finished, the worker exits immediately.
    """
    import multiprocessing

    try:
        # Imported here so that gruff-py still starts on an interpreter built without ctypes.
        import ctypes

        ctypes.CDLL(None, use_errno=True).prctl(_PR_SET_PDEATHSIG, int(signal.SIGKILL), 0, 0, 0)
    except (ImportError, OSError, AttributeError):
        return
    parent = multiprocessing.parent_process()
    if parent is not None and os.getppid() != parent.pid:
        os._exit(1)


def _analyse_batch(indices: tuple[int, ...]) -> list[tuple[int, list[Finding] | None]]:
    """Run the per-file rules for one batch of units inside a worker.

    A deeply nested expression can exhaust Python's recursion limit inside a rule. The worker's stack is deeper than the parent's
    serial loop, so the worker raises its limit until a rule has the serial path's Python recursion headroom, and the same expression
    meets the limit at the same nesting depth. On Python 3.12, recursion that CPython bounds in C, such as a rule's own ``ast.parse``
    call, is not covered: a worker reaches that bound a few levels sooner. Python 3.11 counts that recursion against the Python
    limit, so workers match there.

    Args:
        indices: Positions in the scan's unit list.

    Returns:
        Each index with its unit's findings, or with None when a rule raised; the parent then analyses that unit itself.
    """
    worker_input = _worker_inputs[0]
    sys.setrecursionlimit(sys.getrecursionlimit() + worker_input.analyse_headroom - 1 - _recursion_headroom())
    results: list[tuple[int, list[Finding] | None]] = []
    for index in indices:
        try:
            findings: list[Finding] | None = RuleRegistry._analyse_unit(
                worker_input.units[index], worker_input.context, worker_input.python_rules, worker_input.text_rules
            )
        except Exception:
            # The parent analyses this unit again, so the exception reaches the caller from the parent, in input order.
            findings = None
        # Each file belongs to one batch. Project rules and retries use the parent's separate copy.
        release_worker_caches(worker_input.units[index].tree)
        results.append((index, findings))
    return results
