# Backlog 106 — B2 file-backup deferred findings

This checklist is the restart record for the two deferred review findings owned
by this task. Read this file and `git log` first after any restart.

| Finding                                                                                | Status | Commit    | Test / reason                                                                                                                                                |
| -------------------------------------------------------------------------------------- | ------ | --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| P1-1: historical V1 checkpoints validated against the current 12-hour deadline         | Fixed  | `f974121` | `loaded V1 units admit their retained six-hour completed checkpoint`; `the historical six-hour allowance does not relax current validators`                  |
| P1-2: historical admission remains enabled when current controller state is unreadable | Fixed  | `a8d98cc` | `unreadable current controller state disables historical checkpoint admission`; `an absent current controller still admits a retained historical checkpoint` |

## Re-verification notes

- Work starts from `8b0d76c` (merge of PR #110) on 2026-12-01.
- P1-1 was real: `archivedLegacySourceEvidence` called
  `validateControllerState`, and `legacySourceIdleEvidence` reparsed saved
  statuses with the current request/status validators. Both required exactly the
  current 12-hour `GATE_DEADLINE_MS`. Archived checkpoints now use a read-only
  historical validator that accepts the retained six-hour V1 duration or the
  current duration, preserves the original bytes' deadline and request hash, and
  performs every other existing validation. Current controller validation is
  unchanged and still refuses a six-hour deadline.
- P1-2 was real: `proveBackupRetrySourceIdle` catches an unreadable or invalid
  current controller and forces `mayInitialize` false, but still calls
  `backupV2SourceIdleOptions(undefined, ...)`, whose archive callback is
  independent of current-state readability. The pre-fix real-path test for an
  unreadable current record, an existing loaded unit, and a matching archived
  checkpoint reached the second probe and was admitted.
- P1-2 fix: archived checkpoints are admitted only when the current options
  retain lock-initialization authority (the wrapper's proof that the current
  record is absent and settled) or name the current legacy job so its identity
  can be excluded. A read or validation failure forces that authority false, so
  the archive callback is never consulted. The absent-controller case still
  admits a retained checkpoint.

## Post-merge integration (2026-12-01)

The combined branch exposed one interaction with the v2-controller checkpoint
reader. The historical checkpoint is now read by
`readHistoricalBackupCheckpoint()`, which enforces root/job/file identity and a
2 MiB bound. It no longer reads through the injected `privateIO` fake used by
the P1-1/P1-2 tests, and the default `.private` root made the permissionless
test task fail with `NotCapable` for the process cwd. The stricter v2 reader is
kept, and the b2 admission gate is unchanged. `proveBackupRetrySourceIdle()`
now accepts an explicit `historicalCheckpointRoot`; these tests create a real
mode-0700/0600 checkpoint under the test fixture and assert the applied
worker/verifier terminal identities and invocation IDs, not a fake read count.
A relative root is bound to `PI_CONTROLLER_CWD` instead of resolving the process
cwd, because the weekly Oracle service runs with `--allow-read=.private` and a
cwd resolution required an unrelated read permission. The unreadable-current
test now supplies a valid archive and asserts the exact
`Remote backup custody is unproved` refusal with one probe, so any archive
consultation would be visible.

The stricter b2 P1-2 rule wins: historical archives are admitted only when the
current state retains lock-initialization authority or names its own legacy job.
The v2 checkpoint-reader tests now opt into that authority with
`initializeMissingLock: true`; no validation or assertion was relaxed.

Post-merge verification on the combined branch: `deno task test` 1066
passed, 0 failed, 198 ignored, then `backup_cli_test.ts` 2 passed, 0 failed;
`deno task check` and `deno task lint` passed. The runbook runtime suite was
also run separately with `--allow-run=bash`: 5 passed, 0 failed.
