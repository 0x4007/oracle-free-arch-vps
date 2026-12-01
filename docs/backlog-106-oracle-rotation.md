# Backlog 106: oracle rotation review findings

Repository baseline: `main` at the 2026-12-01 merge of PR #110
(`8b0d76c947dc6247bf048c968d23159901635baa`). Only owned paths are changed.

## Checklist

### P1: Refresh eligibility after saving the OCI create intent — Fixed

- Commit: `81a48c7`.
- Re-verification: at `scripts/oci-backup-operations.ts:437-440`, one
  `verifyEligibility` result was reused by both `creationInventory()` calls.
- Reason: dynamic eligibility could cross the Object Storage ceiling after the
  create intent was saved while the second inventory still reused the earlier
  proof. The proof is now read inside each `creationInventory()` call, so the
  post-intent inventory refreshes Object Storage and subscription evidence. The
  second refusal runs inside the `intent.authorize` guard and withdraws the
  unsent intent.
- Test: `final creation eligibility is refreshed after the saved create intent`
  in `tests/backlog_oracle_rotation_test.ts`. It fails before the fix because
  CREATE is dispatched and passes after the fix with the intent withdrawn.

### P2: Preserve retry backoff history in the admission checkpoint — Fixed

- Commit: `806ef7d`.
- Re-verification: at `scripts/weekly-backup.ts:838-870,946-958`,
  `prepareResume` cleared `journal.retry`, and the attempt-start save persisted
  that cleared state before the first inventory read.
- Reason: a controller exit during that read made the next invocation treat the
  journal as already in progress, so another transient failure restarted the
  backoff at attempt one. The journal now carries `retryHistory` from the
  admission save until a failed or complete outcome is recorded. A resumed
  non-failed phase reuses it for the next attempt count, burst start and
  deadline; non-retryable or malformed history is refused.
- Test:
  `retry admission keeps burst history across a restart before the first
  inventory read`
  in `tests/backlog_oracle_rotation_test.ts`. It fails before the fix because
  the attempt count resets to 1 and the burst start/deadline move, and passes
  after the fix.

No documented rule changed, so `DECISIONS.md` was not edited.

## Verification

- `deno task check`: passed.
- `deno task lint`: passed (173 files).
- `deno task test` in the background: 1030 passed, 0 failed, 195 ignored, then 2
  passed, 0 failed for `tests/backup_cli_test.ts`.
- `deno fmt` was run on the changed scripts, test and this checklist only.
