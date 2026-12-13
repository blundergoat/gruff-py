---
category: source
last_reviewed: 2026-12-13
---

## Footgun: Gitignore ignored-parent guard cannot be removed for re-includes

**Status:** active | **Created:** 2026-05-20 | **Evidence:** ACTUAL_MEASURED

`GitignoreMatcher` needs both the ignored-parent early return and the contents-glob directory special case. Evidence anchors: `src/gruffpy/source/gitignore.py` (search: `ancestor_is_ignored is True`), `src/gruffpy/source/gitignore.py` (search: `endswith("/**")`), and `tests/unit/source/test_gitignore_contract.py` (search: `_PathProbe("vendor/keep.py", False)`).

The non-obvious failure mode is that removing the ancestor guard to support patterns like `/foo/**` plus `!foo/bar.py` lets nested `.gitignore` files inside truly ignored directories, such as `vendor/`, re-include children that Git still treats as ignored. Keep `tests/unit/source/test_gitignore_contract.py` in focused verification whenever changing gitignore traversal or re-include behavior.

## Footgun: A package root can hide the worktree's Git ignores

**Status:** active | **Created:** 2026-12-13 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** Check the same directory from the repository and the package, including a hook comparison against an older tree.
**Trigger phase:** VERIFY

**Prevention:** Keep paths relative to the package while applying the worktree's ignore files in order. Start at the nearest `.git` directory or file. Check the no-gitignore fallback against the same ancestors. Test a directory operand because naming a file explicitly bypasses Git ignores.

At `9d70e32`, `analyse .` skipped `pkg/local.py` as the repository's `.gitignore` requested. With `pkg/pyproject.toml` present, `analyse pkg/` and `hook pkg/` parsed it and exited `2`. Fixing the syntax in the working file still left `hook --diff <ref>` failing on the ignored copy in the temporary base tree.

`src/gruffpy/source/discovery.py` (search: `def _gitignore_root`) selects the ignore boundary. `src/gruffpy/hook_contract.py` (search: `def stable_identities_from_git_base`) supplies the live package path for replay. The regressions are in `tests/integration/test_gitignore_e2e.py` (search: `def test_nested_package_keeps_ancestor_gitignore`) and `tests/integration/test_hook_contract.py` (search: `def test_nested_hook_base_honours_worktree_gitignore`).
