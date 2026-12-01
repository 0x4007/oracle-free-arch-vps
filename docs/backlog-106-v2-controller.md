# Backlog 106: v2 controller deferred review findings

Baseline: `8b0d76c` (PR #110 merged). Full test baseline: `deno task test`
passes. Per-finding verification uses the current source and a test through the
public controller call path unless noted otherwise. Test names below refer to
`tests/backlog_v2_controller_test.ts`.

| # | Priority | Finding | Status | Commit | Evidence / reason |
|---|----------|---------|--------|--------|-------------------|
| 1 | P2 | Bound and validate the historical checkpoint read | fixed | c5c15d8 | `Historical recovery rejects a hard-linked controller checkpoint before reading`; `Historical recovery bounds a controller checkpoint before reading`; `Historical recovery rejects a non-regular controller checkpoint before reading`. Reads now enforce root/job directory identity, regular-file/no-symlink identity, single link, owner/mode, a 2 MiB bound, and stable dev/inode/size before parsing. |
| 2 | P2 | Preserve completed retirement across a source reboot | fixed | 8efbcb1 | `Completed failed-capture retirement survives a source reboot`. Gate release records a digest-bound failure-retirement receipt before removing the gate; `failure.proved()` accepts that receipt after a boot change, and `failure.retire()` is idempotent. The subsequent admission still performs the fresh source-idle check. |
| 3 | P2 | Retry bridge startup before requiring verifier progress | fixed | 164a97f | `First verifier PREFLIGHT retries a transient bridge startup refusal`; `A persisted bridge startup refusal retries on the next fresh PREFLIGHT reconciliation`. Recoverable bridge reasons are retried immediately and on later fresh PREFLIGHT observations; the verifier status is retained. This does not count a heartbeat as useful progress or bypass gate/custody checks. |
| 4 | P2 | Measure status freshness after the source observation | fixed | b688350 | `Status freshness is measured after the source observation`. The freshness sample is taken after `deps.observe()` so a status written during the remote census is not treated as future-dated. |
| 5 | P2 | Require the existing Pi lock inode during staged settlement | fixed | 1639d6d | `Staged failure settlement refuses a missing controller lock instead of recreating it`. The staged settlement now opens the existing lock without `create`, checks descriptor/path dev+inode identity before and after acquiring the exclusive lock, and refuses a missing or replaced pathname. |
| 6 | P2 | Compare the legacy journal digest during recovery preview | fixed | e0d4103 | `Historical failure preview compares the recorded native journal digest`. A pre-upgrade stop proof with `proof.nativeCustodySha256` is now compared with the loaded terminal failure before preview can report the binding proved. |
| 7 | P2 | Verify the raw status digest after retiring the unit | fixed | 74a29ef | `Retired-unit failure proof compares the raw status digest`. The pinned observation now returns `statusSha256` for the exact bytes read; failure matching compares it with the recorded digest as well as the validated status. The existing prune retirement fixture was extended with that required digest because the stricter call path now requires it; `ae7a1d5` also supplies the canonical raw digest in the cross-file November 30 integration fixture. |
| 8 | P2 | Defer retention after finishing an interrupted gate clear | fixed | 4566b80 | `An interrupted failed gate clear defers retention for that dispatch`. The cycle records that it began with an outstanding failed gate and verifies the gate is now absent, then skips retention for that dispatch even though the job phase was already `FAILED`. The November 30 integration fixture (`ae7a1d5`) now performs the second scheduled dispatch after the failed-gate clear before asserting maintenance. |
| 9 | P2 | Recheck the retry deadline after the source boot-ID read | fixed | 3f89da1 | `Request creation rechecks the weekly window after source creation`; `Request creation rechecks the burst cutoff after source creation`. A fresh time is sampled after `create()` returns and used for window, catch-up and retry-deadline checks before any request is persisted. |
| 10 | P2 | Reset the burst when the first replacement follows a full cooldown | not applicable | baseline | `failedCaptureBackoff()` applies `attempt.requestedAt >= postBurst` to the first replacement (`index === 1`), not only to later replacements. Existing test `a first replacement after the full quiet interval starts a fresh burst and keeps its weekly ordinal` passes at baseline. |
| 11 | P2 | Keep an oversized retry history from blocking future weeks | fixed | b8fd23e | `An oversized prior-week retry chain still admits a fresh weekly budget`. Once the prior week’s terminal custody is proved and the current period is later, the controller retires the old failed unit and admits with a fresh budget instead of walking the old chain to its 64-link bound. Same-week history remains bounded and enforced. |
| 12 | P2 | Preserve read-only catalog checks for historical failures | fixed | f71b553 | `Catalog verification does not require an unrelated failed upload to be retireable`. `verify-catalog` skips the failed-upload proof/retirement gate but still enters `startRetentionControl`, whose existing `proveRetentionIdle` source checks remain unchanged; catalog mode still discovers no failed generations and cannot delete objects. |
| 13 | P2 | Publish a retry time only for a proved terminal failure | fixed | 3d9fab0 | `An unproved failed capture publishes custody, not a retry time`. Retry metadata is derived only after `failure.proved()` succeeds; otherwise the report carries `B2_BACKUP_SOURCE_CUSTODY_UNPROVED` and no `captureRetry`. The existing `unproved-clear` integration assertion was updated (`ae7a1d5`) to require that custody report instead of a bare `FAILED` status. |
| 14 | P2 | Acquire the existing controller lock without recreating it | fixed | 65808a6 | `Cutover admission refuses a missing controller lock instead of recreating it`. Cutover admission now uses the same existing-inode/descriptor verification as staged settlement. The existing cutover fixture supplies its lock callback explicitly because the real path no longer calls the generic `create: true` lock. |
| 15 | P2 | Waive the retry delay without waiving predecessor chronology | fixed | ac7890a | `Retry admission waives delay but not predecessor chronology`. The shared request publication now refuses `requestedAtUtc < backoff.failedAt` for both ordinary and cutover admission; only the ordinary delay comparison remains cutover-exempt. |
| 16 | P2 | Compare the preview with the recorded native journal digest | fixed | aa5d46a | `Prune preview compares the historical native journal digest`. For a historical stop proof without `saved.failure`, preview now rejects `proof.nativeCustodySha256` differing from the loaded terminal journal before it can print `B2_FAILED_PRUNE_BINDING_PROVED`. |
| 17 | P2 | Bind prune recovery to the immutable source transaction | fixed | 668768c | `Prune recovery binds retirement to the immutable source transaction`. Preview and every blocked-prune retirement now read the bounded root-owned `prune-<gateId>-request.json` from the VPS and require its pending gate, stage and transaction ID to equal the Pi control before proving or retiring. Existing prune-cycle fakes were extended to serve that required source artifact. |

All findings are P2; there are no P1 findings.

## Final verification — 2026-12-01

- `deno task check`: pass.
- `deno task lint`: pass, 173 files checked.
- `deno task test`: pass. Main suite `1048 passed, 0 failed, 195 ignored`;
  `backup_cli_test.ts` `2 passed, 0 failed`.
- `deno fmt` was run on every changed TypeScript file.
- Changed files: `scripts/backup-v2-controller.ts`,
  `tests/backlog_v2_controller_test.ts`,
  `tests/backup_v2_controller_test.ts`,
  `tests/backblaze_file_backup_test.ts`, and this checklist.
- All seventeen findings are fixed or proved not applicable. No P1 finding was
  present. No finding required an unowned production-code change.

## Post-merge integration (2026-12-01)

- Finding 1's validated checkpoint reader replaced the old injected
  `privateIO.read` path. The b2 P1-1/P1-2 tests had relied on that fake, so they
  now use a real fixture checkpoint and `proveBackupRetrySourceIdle` carries an
  explicit `historicalCheckpointRoot`. The reader stays strict; the b2
  fail-closed admission gate wins. The three reader tests now pass
  `initializeMissingLock: true` because that gate requires current lock
  authority before consulting an archive. No assertion was weakened.
- Relative historical roots are resolved against `PI_CONTROLLER_CWD`, not the
  process cwd. This removes a read-`.` requirement from the weekly Oracle
  service while keeping the directory identity comparison fail-closed.
- Pre-existing test audit against `origin/main`: `tests/backblaze_file_backup_test.ts`
  changed only the `unproved-clear` status assertion (finding 13, now exact
  `B2_BACKUP_FAILED` plus custody reason and no retry time), the November 30
  observation fixture (finding 7, added the required raw `statusSha256`), and
  the interrupted-gate fixture (finding 8, second scheduled dispatch). The
  merged fix adds a direct assertion that the first dispatch did not create a
  retention control. `tests/backup_v2_controller_test.ts` changed only fixture
  wiring required by findings 7, 14 and 17 plus its lock generic; no assertion
  was removed or loosened.

Post-merge verification on the combined branch: `deno task test` 1066
passed, 0 failed, 198 ignored, then `backup_cli_test.ts` 2 passed, 0 failed;
`deno task check` and `deno task lint` passed.
