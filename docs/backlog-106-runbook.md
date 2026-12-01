# Backlog 106: deferred runbook review findings

Branch base: `main` at `8b0d76c` (2026-12-01, PR #110 merged). This checklist is
the restart anchor: after a restart, read this file and `git log` before doing
any work.

Verification commands: `deno task check`, `deno task lint`, the focused test
file below, and `deno task test` in the background at the end. No live Pi, VPS,
Oracle or Backblaze access is used.

## Findings

### 1. P2: Require a successful manager query before declaring unload

- Status: Not applicable.
- Commit: `1867732` (ancestor of base `8b0d76c`; verified reachable).
- Reason: the review line was fixed before this branch. The November 30 block
  now captures the query in a separate assignment and checks its status:
  `listed_unit=$(sudo -n systemctl list-units ...)` followed by
  `test -z "$listed_unit"` in `BACKUP-REPAIR-RUNBOOK.md`. The December 1 prune
  block does the same with `listed`. A failed manager query returns non-zero, so
  the assignment guard exits before the artifact checks. A successful empty
  result still means the exact unit is not loaded. No code or test change.

### 2. P2: Preserve the original admission time when replaying cutover

- Status: Fixed.
- Commit: `9044957` (candidate commit, reachable from base `8b0d76c`).
- Change: step 4 no longer assigns `b2_rearmed_at` from the replay clock. It
  reads `replacementRequestSha256` from the saved admission receipt, binds that
  digest to the same controller request, and derives `b2_rearmed_at` from the
  request's original `requestedAtUtc`.
- Tests: `runbook cutover replay binds acceptance to the admitted request time`
  and runtime
  `cutover replay keeps the original epoch when the admission was
  already published`.

### 3. P2: Allow resumed cutovers to validate later job phases

- Status: Fixed.
- Commit: `9044957` (candidate commit, reachable from base `8b0d76c`; the
  `VERIFY`/`PENDING` correction is in this checkout for Sentinel to commit).
- Change: step 5 keeps the active worker/custody check on the launch path, then
  requires phase-appropriate evidence: the worker result and `CLOUD_COMPLETE`
  for `WORKER_SETTLED`; a pending verifier gate only for `VERIFY_REQUESTED`; an
  `ACTIVE` verifier gate with non-null custody for `VERIFY`; and the
  seven-archive verified receipt for `VERIFY_SETTLED`/`COMPLETE`. A `PENDING`
  verifier gate in `VERIFY` is the ambiguous failed-launch state and now fails
  closed with a `jq -e` exit 4 instead of restoring the timer. Failed states
  still exit non-zero.
- Tests: `runbook cutover resume accepts later controller phases`, runtime
  `cutover resume verifies the phase it actually finds` (its PENDING-in-`VERIFY`
  false case printed `PHASE_OK` before the fix and fails correctly after it, and
  an `ACTIVE` gate without custody is also rejected), and runtime
  `cutover resume starts only a REQUESTED successor`.

## Notes

- Owned paths only: `BACKUP-REPAIR-RUNBOOK.md`, `tests/backlog_runbook_test.ts`,
  this file, and `DECISIONS.md` if a rule changes. No `DECISIONS.md` entry was
  needed; these are procedure corrections, not changed rules.
- Finding 1 is a documentation-only re-verification; no existing test is changed
  or skipped.
- Every commit ID recorded above resolves in this checkout with
  `git cat-file -t`; no separate temporary commit is used as the restart anchor.
- The runtime tests execute the exact runbook blocks under bash with local
  fakes. They are skipped by the permissionless default `deno task test` and run
  explicitly with `--allow-run=bash`.

## Verification

- `deno task check`: pass.
- `deno task lint`: pass.
- Focused runbook tests with
  `deno test --allow-read=tests/.backup-test-fixtures
  --allow-write=tests/.backup-test-fixtures --allow-run=bash
  tests/backlog_runbook_test.ts`:
  5 passed, 0 failed. The new PENDING-in-`VERIFY` case was run against the
  unfixed runbook first and failed with `PHASE_OK`; after the fix it exits
  non-zero as expected.
- Full `deno task test` exited 0: 1030 passed, 0 failed, 198 ignored, then the
  separate `backup_cli_test.ts` command passed 2 of 2.
- `deno fmt --check tests/backlog_runbook_test.ts docs/backlog-106-runbook.md`:
  pass. `BACKUP-REPAIR-RUNBOOK.md` keeps its existing prose and `~~~` fence
  formatting because the repository `fmt` task excludes it; the changed block
  matches the surrounding style and a whole-file format would rewrite unrelated
  sections.
- Working tree: only the three owned paths are modified.
