"""Check that forked file rules preserve the serial scan's report, exit status, and error order.

The tests also exercise the conditions that keep the scan serial and the recursion headroom available to rules.

- Startup and result-delivery failures return unfinished files to the parent for analysis.
- Cancellation and parent death leave no workers running.
- Forked scans restore the parent's collector, and missing ctypes leaves scanning available.
"""

import ast
import concurrent.futures
import concurrent.futures.process
import contextlib
import ctypes
import errno
import gc
import json
import multiprocessing
import multiprocessing.queues
import os
import signal
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner, Result

from gruffpy.cli import main
from gruffpy.finding.finding import Finding
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.python_parser import MAX_SYNTAX_TREE_DEPTH, PythonFileParser
from gruffpy.rule import registry
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.design.single_implementor_protocol_rule import SingleImplementorProtocolRule
from gruffpy.rule.registry import RuleRegistry
from gruffpy.rule.rule import Rule
from gruffpy.rule.waste.unreachable_code_rule import UnreachableCodeRule
from gruffpy.source.source_file import SourceFile
from tests.unit.rule.docs._helpers import default_ctx

_MODULE_SOURCES = {
    "alpha.py": "def total(values):\n    result = 0\n    for value in values:\n        result += value\n    return result\n",
    "beta.py": "class Store:\n    def put(self, key, value):\n        self.items[key] = value\n        return\n        print(key)\n",
    "gamma.py": "import os\n\n\ndef run(command):\n    return os.system(command)\n",
    "delta.py": "def pick(flag):\n    if flag:\n        return 1\n    else:\n        return 2\n",
    "epsilon.py": "def load(path):\n    try:\n        return open(path).read()\n    except Exception:\n        pass\n",
    "zeta.py": "def many(a, b, c, d, e, f, g, h):\n    return a + b + c + d + e + f + g + h\n",
    "eta.py": "VALUE = 1\n",
    "theta.py": (
        "def nested(rows):\n    for row in rows:\n        for cell in row:\n"
        "            if cell:\n                while cell:\n                    cell -= 1\n    return rows\n"
    ),
    "contracts.py": "from typing import Protocol\n\nclass Renderer(Protocol):\n    def render(self, value: str) -> str: ...\n",
    "renderer.py": "from contracts import Renderer\n\nclass HtmlRenderer(Renderer):\n    def render(self, value):\n        return value\n",
    "broken.py": "def broken(:\n    return 1\n",
    "deep.py": "x = " + " + ".join(["1"] * (MAX_SYNTAX_TREE_DEPTH - 1)) + "\n",
}
# Captured once, so a second _use_workers call in one test wraps the real pool runner, not the first wrapper.
_REAL_COLLECT_FROM_WORKERS = registry._collect_from_workers
_REQUIRES_FORK = pytest.mark.skipif(
    sys.platform != "linux" or "fork" not in multiprocessing.get_all_start_methods(),
    reason="this test exercises Linux fork workers",
)


def _write_fixture(root: Path) -> None:
    """Write the mixed fixture: ordinary modules, a protocol with one implementor, and three files the rules cannot walk.

    The three fail to parse, hold a NUL byte or nest too deep for the rules.

    Args:
        root: Empty directory that receives the fixture files.

    Returns:
        None. Writes fourteen files under ``root``.
    """
    for name, source in _MODULE_SOURCES.items():
        (root / name).write_text(source, encoding="utf-8")
    (root / "nul.py").write_bytes(b"value = 1\n# raw: \x00\n")
    (root / "notes.txt").write_text("plain text\n", encoding="utf-8")


def _use_workers(monkeypatch: pytest.MonkeyPatch, count: int) -> list[tuple[int, int]]:
    """Fix the worker count and record every worker pool that starts.

    Args:
        monkeypatch: Replaces the worker policy and wraps the pool runner.
        count: Worker count the policy returns for every scan.

    Returns:
        A list that gains, for each pool, its worker count and how many files the workers did not return.
    """
    pools: list[tuple[int, int]] = []

    def recording(worker_input: Any, worker_count: int, project_units: Any, project_rules: Any) -> tuple[list[list[Finding] | None], Any]:
        """Run the real pool, then record how it went.

        Args:
            worker_input: The scan state handed to the workers.
            worker_count: Number of workers to fork.
            project_units: Units the project rules inspect while the workers work.
            project_rules: Project rules to run meanwhile.

        Returns:
            What the real pool returns: each unit's findings or None, and the project rules' outcome.
        """
        per_unit, project_outcome = _REAL_COLLECT_FROM_WORKERS(worker_input, worker_count, project_units, project_rules)
        pools.append((worker_count, per_unit.count(None)))
        return per_unit, project_outcome

    monkeypatch.setattr(registry, "rule_worker_count", lambda _unit_count: count)
    monkeypatch.setattr(registry, "_collect_from_workers", recording)
    return pools


def _scan(root: Path, monkeypatch: pytest.MonkeyPatch) -> Result:
    """Run ``analyse . --format json`` in ``root`` without config or baseline.

    Args:
        root: Directory to scan; it becomes the working directory.
        monkeypatch: Changes the working directory for the scan.

    Returns:
        The Click result, holding the JSON report, exit code and any exception.
    """
    monkeypatch.chdir(root)
    return CliRunner().invoke(main, ["analyse", ".", "--format", "json", "--no-config", "--no-baseline"])


@_REQUIRES_FORK
def test_one_two_and_four_workers_give_the_same_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Scan the mixed fixture in one process, with two workers and with four, and require the same report and exit code.

    Two workers deal the files into eight batches, so some batches hold two files; four workers give each file a batch of its own.

    Args:
        tmp_path: Holds the fourteen-file fixture.
        monkeypatch: Sets the worker count and changes the working directory.

    Returns:
        None. Checks the JSON reports and exit codes match, that the report holds a project-rule finding and the three file diagnostics,
        and that only the pooled scans started a pool, whose workers returned every file without leaving the parent frozen.
    """
    _write_fixture(tmp_path)
    serial_pools = _use_workers(monkeypatch, 1)
    serial = _scan(tmp_path, monkeypatch)
    frozen_before = gc.get_freeze_count()
    pooled = []
    for count in (2, 4):
        pools = _use_workers(monkeypatch, count)
        result = _scan(tmp_path, monkeypatch)
        pooled.append((pools, result.exit_code, result.stdout))

    assert serial.exception is None or isinstance(serial.exception, SystemExit), serial.output
    assert '"design.single-implementor-protocol"' in serial.stdout
    for name in ("broken.py", "deep.py", "nul.py"):
        assert f'"{name}"' in serial.stdout
    assert serial_pools == []
    assert pooled == [([(2, 0)], serial.exit_code, serial.stdout), ([(4, 0)], serial.exit_code, serial.stdout)]
    assert gc.get_freeze_count() == frozen_before


def _fail_project_rule(_units: list[AnalysisUnit], _context: RuleContext) -> list[Finding]:
    """Stand in for the single-implementor project rule and fail.

    Args:
        _units: Project units, unused.
        _context: Rule context, unused.

    Returns:
        Nothing; it always raises.

    Raises:
        RuntimeError: Always.
    """
    raise RuntimeError("project rule failed")


@pytest.mark.parametrize(
    ("file_rule_fails", "project_rule_fails", "expected", "missing"),
    [
        (True, False, (ValueError, "rule failed on boom.py"), 1),
        (False, True, (RuntimeError, "project rule failed"), 0),
        (True, True, (ValueError, "rule failed on boom.py"), 1),
    ],
    ids=["file-rule", "project-rule", "both-file-first"],
)
@_REQUIRES_FORK
def test_a_rule_that_raises_fails_the_scan_the_same_way_with_workers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    file_rule_fails: bool,
    project_rule_fails: bool,
    expected: tuple[type[Exception], str],
    missing: int,
) -> None:
    """Make a per-file rule, a project rule or both raise and require the same exception and exit code with one and four workers.

    Args:
        tmp_path: Holds the fixture plus the file the per-file rule fails on.
        monkeypatch: Makes the rules raise, sets the worker count and changes the working directory.
        file_rule_fails: Whether the unreachable-code rule raises on boom.py.
        project_rule_fails: Whether the single-implementor project rule raises.
        expected: Exception type and message both scans must end with; the per-file rule's exception wins, as on the serial path.
        missing: Number of files the workers must leave to this process.

    Returns:
        None. Checks both scans end with the expected exception and exit code 1, and how many files the workers left to this process.
    """
    _write_fixture(tmp_path)
    (tmp_path / "boom.py").write_text("def boom():\n    return 1\n", encoding="utf-8")
    original = UnreachableCodeRule.analyse

    def failing(self: UnreachableCodeRule, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Raise for boom.py and analyse every other file as usual.

        Args:
            unit: File being analysed.
            context: Rule context for the scan.

        Returns:
            The rule's real findings for any file other than boom.py.

        Raises:
            ValueError: The unit is boom.py.
        """
        if unit.file.display_path.endswith("boom.py"):
            raise ValueError("rule failed on boom.py")
        return original(self, unit, context)

    if file_rule_fails:
        monkeypatch.setattr(UnreachableCodeRule, "analyse", failing)
    if project_rule_fails:
        monkeypatch.setattr(SingleImplementorProtocolRule, "analyse_project", lambda _self, units, context: _fail_project_rule(units, context))
    _use_workers(monkeypatch, 1)
    serial = _scan(tmp_path, monkeypatch)
    pools = _use_workers(monkeypatch, 4)
    pooled = _scan(tmp_path, monkeypatch)

    assert pools == [(4, missing)]
    for result in (serial, pooled):
        assert (type(result.exception), str(result.exception)) == expected
        assert result.exit_code == 1


@pytest.mark.parametrize(
    ("unit_count", "cpus", "expected"),
    [(1, 24, 1), (0, 24, 1), (2, 24, 2), (12, 24, 8), (12, 4, 4), (12, 1, 1)],
    ids=["one-file", "no-files", "file-count-cap", "eight-cap", "cpu-cap", "one-cpu"],
)
def test_worker_policy_uses_the_cpus_capped_at_eight_and_the_file_count(
    monkeypatch: pytest.MonkeyPatch, unit_count: int, cpus: int, expected: int
) -> None:
    """Choose the available CPUs, capped at eight and at the file count, and one worker for a scan of one file or none.

    Args:
        monkeypatch: Sets the CPU count the policy sees.
        unit_count: Number of files in the scan.
        cpus: CPUs available to the process.
        expected: Worker count the policy must choose.

    Returns:
        None. Checks the chosen worker count.
    """
    monkeypatch.setattr(registry, "_available_cpu_count", lambda: cpus)

    assert registry.rule_worker_count(unit_count) == expected


def _message_finding(definition: RuleDefinition, file_path: str, message: str) -> Finding:
    """Build a finding of the given rule that carries a measurement as its message.

    Args:
        definition: Definition of the rule reporting the measurement.
        file_path: Path the finding names.
        message: The measurement, as text.

    Returns:
        A finding on line 1 of ``file_path``.
    """
    return Finding(
        rule_id=definition.id,
        message=message,
        file_path=file_path,
        line=1,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
    )


def _headroom_finding(definition: RuleDefinition, file_path: str) -> Finding:
    """Recurse until Python's recursion limit and report how many calls fit, as a finding.

    Args:
        definition: Definition of the rule reporting the headroom.
        file_path: Path the finding names.

    Returns:
        A finding whose message is the number of nested calls made before RecursionError.
    """
    calls = 0

    def descend() -> None:
        """Count one call and go one level deeper.

        Returns:
            None; it recurses until RecursionError.
        """
        nonlocal calls
        calls += 1
        descend()

    with contextlib.suppress(RecursionError):
        descend()
    return _message_finding(definition, file_path, str(calls))


class _HeadroomRule(Rule):
    """Per-file rule that reports the recursion headroom it ran with, under the unreachable-code rule's ID."""

    def definition(self) -> RuleDefinition:
        """Borrow the unreachable-code rule's definition so the default configuration enables this rule.

        Returns:
            The unreachable-code rule's definition.
        """
        return UnreachableCodeRule().definition()

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Report the headroom for this file.

        Args:
            unit: File being analysed.
            context: Rule context, unused.

        Returns:
            One finding holding the headroom.
        """
        return [_headroom_finding(self.definition(), unit.file.display_path)]


class _HeadroomProjectRule:
    """Project rule that reports the recursion headroom it ran with, under the single-implementor rule's ID."""

    def definition(self) -> RuleDefinition:
        """Borrow the single-implementor rule's definition so the default configuration enables this rule.

        Returns:
            The single-implementor rule's definition.
        """
        return SingleImplementorProtocolRule().definition()

    def analyse_project(self, units: list[AnalysisUnit], context: RuleContext) -> list[Finding]:
        """Report the headroom for the project pass.

        Args:
            units: Project units, unused.
            context: Rule context, unused.

        Returns:
            One finding holding the headroom.
        """
        return [_headroom_finding(self.definition(), "project")]


@pytest.mark.parametrize(("refuse_pool", "missing"), [(False, 0), (True, 3)], ids=["in-workers", "pool-not-built"])
@_REQUIRES_FORK
def test_rules_get_the_same_recursion_headroom_in_workers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, refuse_pool: bool, missing: int) -> None:
    """Give per-file and project rules the Python recursion headroom they have in one process, so a rule that recurses deeply fails at the same depth.

    Args:
        tmp_path: Holds the parsed modules.
        monkeypatch: Sets the worker count, records pools and can refuse the pool.
        refuse_pool: Whether the pool fails to build, so this process analyses every file after the project pass.
        missing: Number of files the workers must leave to this process.

    Returns:
        None. Checks that each file's headroom and the project pass's headroom match with one and four workers.
    """
    units = _parsed_units(tmp_path, 3)
    rules = RuleRegistry([_HeadroomRule(), _HeadroomProjectRule()])
    _use_workers(monkeypatch, 1)
    serial = rules.analyse(units, default_ctx())
    pools = _use_workers(monkeypatch, 4)
    if refuse_pool:
        _refuse_pool(monkeypatch)
    pooled = rules.analyse(units, default_ctx())

    assert pools == [(4, missing)]
    assert len(serial) == 4
    assert [(f.file_path, f.message) for f in pooled] == [(f.file_path, f.message) for f in serial]


def _parsed_units(root: Path, count: int) -> list[AnalysisUnit]:
    """Write and parse ``count`` small modules.

    Args:
        root: Directory that receives the modules.
        count: Number of modules.

    Returns:
        The parsed analysis units, in file order.
    """
    units = []
    for index in range(count):
        path = root / f"module_{index}.py"
        path.write_text(f"def function_{index}(value):\n    return value\n    print(value)\n", encoding="utf-8")
        units.append(PythonFileParser().parse(SourceFile(absolute_path=str(path), display_path=path.name)))
    return units


def _analyse_in_thread(units: list[AnalysisUnit]) -> list[Finding]:
    """Run the default registry from a second thread while this thread waits.

    Args:
        units: Units to analyse.

    Returns:
        The findings the second thread produced.
    """
    results: list[list[Finding]] = []
    thread = threading.Thread(target=lambda: results.append(RuleRegistry.defaults().analyse(units, default_ctx())))
    thread.start()
    thread.join()
    return results[0]


@pytest.mark.parametrize(
    ("unit_count", "setup", "run"),
    [
        (1, lambda _monkeypatch: None, lambda units: RuleRegistry.defaults().analyse(units, default_ctx())),
        (3, lambda monkeypatch: monkeypatch.setattr(sys, "platform", "darwin"), lambda units: RuleRegistry.defaults().analyse(units, default_ctx())),
        (3, lambda _monkeypatch: None, _analyse_in_thread),
    ],
    ids=["one-file", "not-linux", "second-thread"],
)
def test_no_pool_starts_where_forking_is_unsafe_or_pointless(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    unit_count: int,
    setup: Callable[[pytest.MonkeyPatch], None],
    run: Callable[[list[AnalysisUnit]], list[Finding]],
) -> None:
    """Keep the rules in this process for a one-file scan, on macOS, and for a scan started from a second thread, even with four workers allowed.

    Args:
        tmp_path: Holds the parsed modules.
        monkeypatch: Sets four workers, records pools and applies the case's setup.
        unit_count: Number of modules to scan.
        setup: Makes the case's condition true.
        run: Runs the scan.

    Returns:
        None. Checks no pool started and the scan still reported each module's unreachable statement.
    """
    units = _parsed_units(tmp_path, unit_count)
    pools = _use_workers(monkeypatch, 4)
    setup(monkeypatch)

    findings = run(units)

    assert pools == []
    assert sorted(f.file_path for f in findings if f.rule_id == "waste.unreachable-code") == [unit.file.display_path for unit in units]
    assert all(isinstance(unit.tree, ast.Module) for unit in units)


def _refuse_pool(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make building the pool fail as it does without usable POSIX semaphores.

    Args:
        monkeypatch: Replaces the pool class that ``concurrent.futures`` gives the registry.

    Returns:
        None.
    """

    def refuse(*_args: object, **_kwargs: object) -> ProcessPoolExecutor:
        """Fail like a Linux system without ``/dev/shm``.

        Returns:
            Nothing; it always raises.

        Raises:
            OSError: Always, with ``ENOSYS``.
        """
        raise OSError(errno.ENOSYS, "Function not implemented")

    monkeypatch.setattr(concurrent.futures, "ProcessPoolExecutor", refuse)


def _refuse_second_fork(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the pool's second worker fail to fork, as it does under a process-count limit.

    Args:
        monkeypatch: Wraps the pool's worker start.

    Returns:
        None.
    """
    real_spawn = ProcessPoolExecutor._spawn_process  # type: ignore[attr-defined]  # private stdlib method that typeshed omits
    spawned: list[int] = []

    def spawn_once(executor: ProcessPoolExecutor) -> None:
        """Start the first worker and refuse every later one.

        Args:
            executor: The pool starting a worker.

        Returns:
            None after the first worker starts.

        Raises:
            BlockingIOError: For every worker after the first, with ``EAGAIN``.
        """
        if spawned:
            raise BlockingIOError(errno.EAGAIN, "Resource temporarily unavailable")
        spawned.append(1)
        real_spawn(executor)

    monkeypatch.setattr(ProcessPoolExecutor, "_spawn_process", spawn_once)


def _refuse_manager_thread(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the pool's manager thread fail to start after the workers fork, as it does under a thread limit.

    Args:
        monkeypatch: Replaces the start method of the pool's manager thread.

    Returns:
        None.
    """

    def refuse(_thread: threading.Thread) -> None:
        """Fail like a process that may start no more threads.

        Args:
            _thread: The manager thread, unused.

        Returns:
            Nothing; it always raises.

        Raises:
            RuntimeError: Always.
        """
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(concurrent.futures.process._ExecutorManagerThread, "start", refuse)


def _refuse_feeder_thread(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the call queue's feeder thread fail to start inside the pool's manager thread, as it does under a thread limit.

    On Python 3.11 the manager thread dies without failing any batch, so the scan hangs unless the registry notices.

    Args:
        monkeypatch: Replaces the method that starts a queue's feeder thread.

    Returns:
        None.
    """

    def refuse(_queue: object) -> None:
        """Fail like a process that may start no more threads.

        Args:
            _queue: The call queue, unused.

        Returns:
            Nothing; it always raises.

        Raises:
            RuntimeError: Always.
        """
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(multiprocessing.queues.Queue, "_start_thread", refuse)


def _kill_manager_thread(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the pool's manager thread die as soon as it starts, without failing any batch.

    Args:
        monkeypatch: Replaces the manager thread's body.

    Returns:
        None.
    """

    def die(_thread: threading.Thread) -> None:
        """Fail at once, as a manager thread hit by an unexpected error does.

        Args:
            _thread: The manager thread, unused.

        Returns:
            Nothing; it always raises.

        Raises:
            RuntimeError: Always.
        """
        raise RuntimeError("manager thread failed")

    monkeypatch.setattr(concurrent.futures.process._ExecutorManagerThread, "run", die)


def _lose_parent(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make every worker see a parent process id other than the one that forked it, as after the parent died.

    Args:
        monkeypatch: Replaces ``os.getppid``, which the workers inherit.

    Returns:
        None.
    """
    monkeypatch.setattr(os, "getppid", lambda: 0)


@pytest.mark.parametrize(
    "break_pool",
    [
        pytest.param(_refuse_pool, id="pool-not-built"),
        pytest.param(_refuse_second_fork, id="second-fork-fails"),
        pytest.param(_refuse_manager_thread, id="manager-thread-fails"),
        # On Python 3.11 the refused thread kills the manager thread with an uncaught exception, which pytest reports as a warning.
        pytest.param(
            _refuse_feeder_thread,
            id="feeder-thread-fails",
            marks=pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning"),
        ),
        # The dead manager thread's uncaught exception is reported by pytest as a warning.
        pytest.param(
            _kill_manager_thread,
            id="manager-thread-dies",
            marks=pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning"),
        ),
        pytest.param(_lose_parent, id="parent-gone"),
    ],
)
@_REQUIRES_FORK
def test_a_pool_that_cannot_start_leaves_the_scan_to_this_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, break_pool: Callable[[pytest.MonkeyPatch], None]
) -> None:
    """Break the pool's start in six ways and require the serial report with no worker left running.

    Args:
        tmp_path: Holds the fourteen-file fixture.
        monkeypatch: Sets the worker count, breaks the pool and changes the working directory.
        break_pool: Makes the pool fail to start.

    Returns:
        None. Checks the report and exit code match the serial scan, that this process analysed every file, and that no worker is alive.
    """
    _write_fixture(tmp_path)
    _use_workers(monkeypatch, 1)
    serial = _scan(tmp_path, monkeypatch)
    pools = _use_workers(monkeypatch, 4)
    break_pool(monkeypatch)
    pooled = _scan(tmp_path, monkeypatch)

    assert (pooled.exit_code, pooled.stdout) == (serial.exit_code, serial.stdout)
    assert pools == [(4, json.loads(serial.stdout)["summary"]["discoveredFiles"])]
    assert multiprocessing.active_children() == []


def _sleep_instead_of_analysing(_rule: UnreachableCodeRule, _unit: AnalysisUnit, _context: RuleContext) -> list[Finding]:
    """Keep a worker busy for a minute.

    Args:
        _rule: Rule instance, unused.
        _unit: File being analysed, unused.
        _context: Rule context, unused.

    Returns:
        No findings, after sleeping.
    """
    time.sleep(60)
    return []


def _interrupt(_rule: SingleImplementorProtocolRule, _units: list[AnalysisUnit], _context: RuleContext) -> list[Finding]:
    """Stand in for the project rule and act as if the user pressed Ctrl+C.

    Args:
        _rule: Rule instance, unused.
        _units: Project units, unused.
        _context: Rule context, unused.

    Returns:
        Nothing; it always raises.

    Raises:
        KeyboardInterrupt: Always.
    """
    raise KeyboardInterrupt


@_REQUIRES_FORK
def test_an_interrupt_stops_busy_workers_at_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Interrupt the scan while each worker sleeps through a minute-long rule, and require the scan to stop without waiting for them.

    Args:
        tmp_path: Holds the parsed modules.
        monkeypatch: Makes the per-file rule sleep, makes the project rule raise KeyboardInterrupt and sets the worker count.

    Returns:
        None. Checks the interrupt reaches the caller within 30 seconds and that no worker is alive afterwards.
    """
    units = _parsed_units(tmp_path, 3)
    monkeypatch.setattr(UnreachableCodeRule, "analyse", _sleep_instead_of_analysing)
    monkeypatch.setattr(SingleImplementorProtocolRule, "analyse_project", _interrupt)
    _use_workers(monkeypatch, 3)
    started = time.monotonic()

    with pytest.raises(KeyboardInterrupt):
        RuleRegistry.defaults().analyse(units, default_ctx())

    assert time.monotonic() - started < 30
    assert multiprocessing.active_children() == []


class _DeathSignalRule(Rule):
    """Per-file rule that reports the parent-death signal of the process it runs in, under the unreachable-code rule's ID."""

    def definition(self) -> RuleDefinition:
        """Borrow the unreachable-code rule's definition so the default configuration enables this rule.

        Returns:
            The unreachable-code rule's definition.
        """
        return UnreachableCodeRule().definition()

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Report the signal Linux sends this process when its parent dies.

        Args:
            unit: File being analysed.
            context: Rule context, unused.

        Returns:
            One finding whose message is the signal number, or 0 when none was requested.
        """
        requested = ctypes.c_int()
        ctypes.CDLL(None).prctl(2, ctypes.byref(requested), 0, 0, 0)  # 2 is PR_GET_PDEATHSIG
        return [_message_finding(self.definition(), unit.file.display_path, str(requested.value))]


@_REQUIRES_FORK
def test_an_interrupt_before_the_manager_thread_starts_stops_the_scan_cleanly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Interrupt the scan after the workers fork but before the pool's manager thread starts, and require the interrupt itself.

    Args:
        tmp_path: Holds the parsed modules.
        monkeypatch: Makes starting the manager thread raise KeyboardInterrupt, and sets the worker count.

    Returns:
        None. Checks KeyboardInterrupt reaches the caller rather than an error from joining a thread that never started, and that no
        worker is alive afterwards.
    """

    def interrupt(_thread: threading.Thread) -> None:
        """Act as if the user pressed Ctrl+C just before the thread started.

        Args:
            _thread: The manager thread, unused.

        Returns:
            Nothing; it always raises.

        Raises:
            KeyboardInterrupt: Always.
        """
        raise KeyboardInterrupt

    monkeypatch.setattr(concurrent.futures.process._ExecutorManagerThread, "start", interrupt)
    _use_workers(monkeypatch, 2)

    with pytest.raises(KeyboardInterrupt):
        RuleRegistry.defaults().analyse(_parsed_units(tmp_path, 2), default_ctx())

    assert multiprocessing.active_children() == []


@_REQUIRES_FORK
def test_sigint_between_child_start_and_pool_registration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Interrupt startup after the OS starts a child but before the executor can register it.

    Args:
        tmp_path: Holds two parsed modules so the scan launches workers.
        monkeypatch: Sends SIGINT from the process-start boundary.

    Returns:
        None. The interrupt reaches the caller and the pool leaves no child behind.
    """
    process_class = multiprocessing.get_context("fork").Process
    start = process_class.start

    def start_then_interrupt(process: multiprocessing.Process) -> None:
        """Send the parent SIGINT as soon as a child has started.

        Args:
            process: Child that the executor is starting.

        Returns:
            None after raising or queuing the interrupt.
        """
        start(process)
        signal.raise_signal(signal.SIGINT)

    monkeypatch.setattr(process_class, "start", start_then_interrupt)
    _use_workers(monkeypatch, 2)
    try:
        with pytest.raises(KeyboardInterrupt):
            RuleRegistry.defaults().analyse(_parsed_units(tmp_path, 2), default_ctx())
        assert multiprocessing.active_children() == []
    finally:
        # Keep a regression from hanging pytest's own shutdown.
        for child in multiprocessing.active_children():
            child.kill()
            child.join()


def _stall_while_sending(marker: Path) -> Callable[..., None]:
    """Build a stand-in for the worker's result sender that stops partway through a large message.

    Args:
        marker: File the stand-in creates once the partial message is in the pipe.

    Returns:
        A replacement for ``concurrent.futures.process._sendback_result``.
    """

    def stall(result_queue: Any, *_args: object, **_kwargs: object) -> None:
        """Send the length header of a one-megabyte result, then wait as a worker interrupted mid-send would.

        Args:
            result_queue: The pool's result queue, whose pipe the parent's manager thread reads.

        Returns:
            None, after a minute.
        """
        result_queue._writer._send(struct.pack("!i", 1_000_000))
        marker.touch()
        time.sleep(60)

    return stall


def _die_while_sending(result_queue: Any, *_args: object, **_kwargs: object) -> None:
    """Stand in for the worker's result sender: send the length header of a one-megabyte result, then die as if killed.

    Args:
        result_queue: The pool's result queue, whose pipe the parent's manager thread reads.

    Returns:
        Nothing; the process ends with SIGKILL.
    """
    result_queue._writer._send(struct.pack("!i", 1_000_000))
    os.kill(os.getpid(), signal.SIGKILL)


@_REQUIRES_FORK
def test_a_worker_killed_while_sending_a_result_leaves_its_files_to_this_process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Kill each worker partway through sending its first result, and require the serial findings with no hang and no worker left.

    Args:
        tmp_path: Holds the parsed modules.
        monkeypatch: Sets the worker count, records pools and replaces the worker's result sender.

    Returns:
        None. Checks the findings match one process, that the workers returned no file, and that no worker is alive afterwards.
    """
    units = _parsed_units(tmp_path, 3)
    _use_workers(monkeypatch, 1)
    serial = RuleRegistry.defaults().analyse(units, default_ctx())
    pools = _use_workers(monkeypatch, 2)
    monkeypatch.setattr(concurrent.futures.process, "_sendback_result", _die_while_sending)

    pooled = RuleRegistry.defaults().analyse(units, default_ctx())

    assert pools == [(2, 3)]
    assert [f.to_dict() for f in pooled] == [f.to_dict() for f in serial]
    assert multiprocessing.active_children() == []


@_REQUIRES_FORK
def test_an_interrupt_frees_a_pool_waiting_on_a_half_sent_result(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Interrupt the scan once a worker has sent only the start of a result, and require the scan to stop rather than hang.

    Args:
        tmp_path: Holds the parsed modules and the marker the stalled worker creates.
        monkeypatch: Replaces the worker's result sender, makes the project rule wait for the marker and interrupt, and sets the
            worker count.

    Returns:
        None. Checks the interrupt reaches the caller within 30 seconds and that no worker is alive afterwards.
    """
    units = _parsed_units(tmp_path, 2)
    marker = tmp_path / "half-sent"
    monkeypatch.setattr(concurrent.futures.process, "_sendback_result", _stall_while_sending(marker))

    def interrupt_when_half_sent(_rule: SingleImplementorProtocolRule, _units: list[AnalysisUnit], _context: RuleContext) -> list[Finding]:
        """Wait until a worker has sent part of its result, then act as if the user pressed Ctrl+C.

        Args:
            _rule: Rule instance, unused.
            _units: Project units, unused.
            _context: Rule context, unused.

        Returns:
            Nothing; it always raises.

        Raises:
            KeyboardInterrupt: Always, once the marker exists or 30 seconds have passed.
        """
        deadline = time.monotonic() + 30
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        raise KeyboardInterrupt

    monkeypatch.setattr(SingleImplementorProtocolRule, "analyse_project", interrupt_when_half_sent)
    _use_workers(monkeypatch, 2)
    started = time.monotonic()

    with pytest.raises(KeyboardInterrupt):
        RuleRegistry.defaults().analyse(units, default_ctx())

    assert marker.exists()
    assert time.monotonic() - started < 45
    assert multiprocessing.active_children() == []


@_REQUIRES_FORK
def test_workers_ask_to_be_killed_when_their_parent_dies(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Run a rule that reads its process's parent-death signal in three workers, and require SIGKILL in each.

    Args:
        tmp_path: Holds the parsed modules.
        monkeypatch: Sets the worker count and records pools.

    Returns:
        None. Checks a pool started, its workers returned every file, and each file's finding names SIGKILL.
    """
    units = _parsed_units(tmp_path, 3)
    pools = _use_workers(monkeypatch, 3)

    findings = RuleRegistry([_DeathSignalRule()]).analyse(units, default_ctx())

    assert pools == [(3, 0)]
    assert [f.message for f in findings] == [str(int(signal.SIGKILL))] * 3


def test_gruff_py_starts_without_ctypes_or_the_pool_modules() -> None:
    """Import the command line with ctypes unavailable, as on an interpreter built without libffi, and require it to load alone.

    Returns:
        None. Checks the import exits 0 with neither ctypes nor a process-pool module loaded, which a module-level import in the
        registry would break.
    """
    source_root = Path(registry.__file__).resolve().parents[2]
    code = (
        f"import sys; sys.path.insert(0, {str(source_root)!r}); sys.modules['_ctypes'] = None; import gruffpy.cli; "
        "loaded = sorted(m for m in sys.modules if m.split('.')[0] in {'ctypes', 'multiprocessing', 'concurrent'}); "
        "sys.exit(f'loaded at startup: {loaded}' if loaded else 0)"
    )

    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)

    assert result.returncode == 0, result.stderr


@_REQUIRES_FORK
def test_workers_run_without_ctypes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Hide ctypes from the forked workers, as on an interpreter built without libffi, and require them to return every file.

    Args:
        tmp_path: Holds the parsed modules.
        monkeypatch: Hides ctypes, sets the worker count and records pools.

    Returns:
        None. Checks the workers returned every file and the findings match one process.
    """
    units = _parsed_units(tmp_path, 3)
    _use_workers(monkeypatch, 1)
    serial = RuleRegistry.defaults().analyse(units, default_ctx())
    pools = _use_workers(monkeypatch, 2)
    monkeypatch.setitem(sys.modules, "ctypes", None)

    pooled = RuleRegistry.defaults().analyse(units, default_ctx())

    assert pools == [(2, 0)]
    assert [f.to_dict() for f in pooled] == [f.to_dict() for f in serial]
