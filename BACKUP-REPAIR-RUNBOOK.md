# Deploy and verify the November 2026 backup repair

Run as the supervisor with the verified release archive and existing authenticated Pi and VPS access. Keep the Oracle instance, required services and unrelated work online. This procedure moves only revision-bound source and control metadata. Backup payloads take their existing direct VPS-to-cloud routes.

At the start of the November 17 repair, the deployed Pi controller was under `/home/pi/ops/weekly-backup-controller`. Its top-level `release.json` reported `66113e45` while a separate Pi Git checkout reported `1cd25c4`. The current installer receipt had 115 managed hashes and a 44-file source closure. Treat those counts as historical. The B2 controller recorded its previous cycle as complete on October 25, with an accepted verifier receipt and no gate listed in the captured Pi inventory. Fresh lock and remote custody evidence is required before deployment.

Follow standard deployment for a settled installation with a clear gate. The supervisor completed the November 18 job after stopping its residual Pi key agent. Use the historical recovery only while the exact blocked verifier and live gate still match. [Standard deployment](#standard-deployment-and-rollback)

## Recover the November 29 blocked weekly Oracle attempt

The Pi saved the first failure at 05:11:49.737 UTC in the planned phase, before any recorded OCI create intent or group ID. The saved error identifies the then-required `codex-remote-daemon.service` as inactive or missing a bound invocation. Later Oracle invocations reported `BACKUP_RETRY_BLOCKED` and Backblaze admission stayed fenced. The owner decided “Drop the requirement”. The new release checks the six remaining services, boot files, containers and served Guacamole application. Use the checked candidate for source preflight. The old Pi release still enforces the retired requirement.

1. **Stage the release and confirm the incident.** Apply [standard deployment step 1](#standard-deployment-and-rollback) with the approved archive, revision and SHA-256 on both hosts. As `pi` in the live controller directory, run the exact saved-error check below. Retain the real suffix and predecessor in the private stage. Stop if the record or reason differs.

   ~~~bash
   set -euo pipefail
   test "$(id -un)" = pi
   cd /home/pi/ops/weekly-backup-controller
   jq -e --slurpfile claims .private/backup-scheduled-window.json '
     .cycle as $c | $claims[0] as $w |
     select($c.mode == "online" and $c.phase == "failed" and
       $c.retry.disposition == "blocked" and $c.retry.resumePhase == "planned" and
       $c.retry.firstFailureAtUtc == "2026-11-29T05:11:49.737Z" and
       $c.failure == "Source service is not active with a bound invocation: user:codex-remote-daemon.service" and
       $c.volumeGroupBackupIntent == null and $c.volumeGroupBackupId == null and
       $c.captureIdentity == null and $c.bootId == null and $c.rootId == null and
       ($c.suffix | test("^[0-9]{8}T[0-9]{6}Z$")) and
       ($c.previousPair.suffix | test("^[0-9]{8}T[0-9]{6}Z$")) and
       $w.status == "failed" and $w.windowId == "2026-11-29@America/New_York" and
       $w.periodId == $w.windowId and $w.updatedAtUtc == "2026-11-29T05:11:49.840Z" and
       $w.previousCycleSuffix == $c.previousPair.suffix and $w.owner.journalSuffix == $w.previousCycleSuffix) |
     {suffix: $c.suffix, previousSuffix: $c.previousPair.suffix, period: $w.periodId}
   ' .private/backup-runtime.json | tee "$stage/nov29-binding.json"
   ~~~

2. **Pause, prove custody and cut over.** Use [standard deployment step 2](#standard-deployment-and-rollback) to pause the three existing timers and settle their services and queued jobs. Require a clear gate, settled exact B2 worker, verifier, keeper and pruner artifacts, and both existing lock inodes. Run the [dry source and guest preflight](#dry-source-and-guest-preflight) from the live Pi controller directory against the checked stage. Then run the separate inventory command. It writes its private reports on the Pi and prints a bounded read-only provider summary.

   ~~~bash
   set -euo pipefail
   cd "$controller"
   /usr/local/bin/safepi deno run --no-prompt --cached-only \
     --allow-read=.private,"$stage/tree" --allow-write=.private --allow-run \
     "$stage/tree/scripts/oci-backup-inventory.ts" 2>/dev/null | jq -e '
     select(.status == "INVENTORY_RECORDED" and .backupCreated == false and .sourceAttachmentsProved and .sourceVolumeGroupProved) |
     {observedAtUtc, homeRegion, instances: .totals.instances, ocpus: .totals.ocpus, memoryGb: .totals.memoryGb, liveVolumeGb: .totals.liveVolumeGb, publicIps: .totals.publicIps, backups: .totals.backups, groups: .totals.volumeGroupBackups}'
   ~~~

   Use standard steps 3–4 to verify the source closure, install the immutable VPS runtime, perform the locked Pi cutover and verify all three live revision records and receipt hashes. Keep all schedules paused. Preserve the failed runtime and claim for the candidate's conditional reconciliation. Check the existing notification route in step 5. The candidate must freshly bind the claim, source and prior FULL pair and verify OCI inventory, quota and custody before creating anything.

3. **Complete one Oracle capture.** Follow [standard step 6](#standard-deployment-and-rollback) to rearm Oracle only. Count a persistent catch-up as its single service start. If catch-up did not dispatch, start the service once. Require the same stored suffix in the completed Oracle runtime, a completed claim, and the exact fresh 50/150 GB FULL/AVAILABLE group with home-region inventory, source continuity and headroom. Compare the provider capture timestamp to the currently due weekly period. A refusal, ambiguous provider operation or changed approval stops this procedure. Keep the previous recovery pair until the controller validates the replacement.

   Verify the accepted cycle against the binding saved in step 1 before admitting Backblaze.

   ~~~bash
   set -euo pipefail
   cd "$controller"
   jq -e --slurpfile saved "$stage/nov29-binding.json" --slurpfile claim .private/backup-scheduled-window.json '
     .cycle as $c | $c.sourceContinuityBeforeCapture as $before | $c.sourceContinuityAfterCapture as $after |
     $c.phase == "complete" and $c.suffix == $saved[0].suffix and $c.previousPair.suffix == $saved[0].previousSuffix and
     $claim[0].status == "complete" and $c.captureIdentity.kind == "oci-volume-group" and
     ($c.volumeGroupBackupId | type == "string" and length > 0) and $c.captureIdentity.volumeGroupBackupId == $c.volumeGroupBackupId and
     ($before.bootId | type == "string" and length > 0) and $before.bootId == $after.bootId and
     ($before.serviceInvocations | keys) == ["system:caddy.service","system:docker.service","system:shadowsocksr.service","system:tailscaled.service","user:tailscaled.service","user:vncserver.service"] and
     $before.serviceInvocations == $after.serviceInvocations
   ' .private/backup-runtime.json
   ~~~

4. **Complete one Backblaze capture, then rearm the watchdog.** Record the Pi epoch immediately before rearming B2 with `b2_rearmed_at=$(date -u +%s)`. Follow [standard step 7](#standard-deployment-and-rollback) for Backblaze first, counting persistent catch-up as its one start. Let ordinary timer reconciliation, verification and retention settle. Require a clear gate and source and keeper settlement. From the Pi controller directory, run the check below with the full deployed revision and rearm epoch before rearming the watchdog. The last capture finish determines the due period, including a capture started before the weekly boundary.

   ~~~bash
   set -euo pipefail
   cd "$controller"
   [[ ! -e .private/backup-controller-gate.json && ! -L .private/backup-controller-gate.json ]]
   /usr/local/bin/safepi deno run --no-prompt --cached-only --allow-read=.private - "$revision" "$b2_rearmed_at" <<'DENO'
   import { isDeepStrictEqual } from "node:util";
   import { acceptedBackupRuntimeCapture, validateBackupV2ControllerState } from "./scripts/backup-v2-controller.ts";
   import { B2_REPORT_PATH, CONTROLLER_STATE_PATH, type BackblazeRunReport } from "./scripts/backblaze-file-backup.ts";
   import { readPrivateJson } from "./scripts/oci.ts";
   try {
     const [revision, rearmedAt] = Deno.args;
     const state = validateBackupV2ControllerState(await readPrivateJson(CONTROLLER_STATE_PATH));
     const report = await readPrivateJson<BackblazeRunReport>(B2_REPORT_PATH);
     const accepted = acceptedBackupRuntimeCapture(state, new Date());
     const current = accepted.current;
     const entry = current?.entry, job = state.job, verified = job?.verified;
     if (accepted.unknown || !current || entry?.schemaVersion !== 2 || job?.phase !== "COMPLETE" || !verified) throw new Error();
     const { request, requestSha256 } = entry.envelope;
     if (request.sourceRevision !== revision || entry.receipt.verifierRevision !== revision ||
         requestSha256 !== verified.envelope.requestSha256 || job.workerStatus?.phase !== "CLOUD_COMPLETE" || job.verifierStatus?.phase !== "ACCEPTED" ||
         !isDeepStrictEqual(entry.selectedRoot, verified.selectedRoot) || !isDeepStrictEqual(entry.receipt, verified.receipt) ||
         !isDeepStrictEqual(entry.receiptReference, verified.receiptReference) || entry.receipt.archives.length !== 7 ||
         !report.healthy || report.status !== "B2_BACKUP_CURRENT:" + request.jobId || report.jobId !== request.jobId || report.generation !== request.captureId ||
         ![request.requestedAtUtc, current.captureFinishedAtUtc, entry.acceptedAtUtc, report.observedAtUtc].every((time) => Date.parse(time) >= Number(rearmedAt) * 1000)) throw new Error();
     console.log("B2_CURRENT_SEVEN_ROLE_RECEIPT", request.captureId, current.captureFinishedAtUtc, entry.receipt.verifiedAtUtc);
   } catch { console.error("B2_CURRENT_RECEIPT_UNPROVED"); Deno.exitCode = 1; }
   DENO
   ~~~

   Finish standard step 7 with the watchdog once the gate and custody remain clear. Require the same settled watchdog invocation to report both streams current and healthy, and verify the three restored timer states. Report Oracle metadata proof and B2 archive verification with both receipt identities.

### Dry source and guest preflight

Run as `pi` from `/home/pi/ops/weekly-backup-controller` after verifying the staged archive in [standard deployment step 1](#standard-deployment-and-rollback). For this check alone the timers may stay armed. If the nonblocking lock refuses or a gate is present, retry after the existing invocation settles. Installation still requires pausing the three timers.

~~~bash
(
  set -euo pipefail
  test "$(id -un)" = pi
  cd /home/pi/ops/weekly-backup-controller
  [[ -f .private/backup-controller.lock && ! -L .private/backup-controller.lock ]]
  exec 9<.private/backup-controller.lock
  flock -n 9
  [[ /proc/self/fd/9 -ef .private/backup-controller.lock ]]
  [[ ! -e .private/backup-controller-gate.json && ! -L .private/backup-controller-gate.json ]]
  /usr/local/bin/safepi deno run --no-prompt --cached-only --no-config --no-lock --no-code-cache \
    --allow-run=ssh --allow-read=.private,"$stage/tree" \
    "$stage/tree/config/backup-repair/preflight-guest.ts"
)
~~~

Require exit zero and `SOURCE_IDLE_AND_GUEST_ACCEPTED`. On refusal retain the fixed `SOURCE_PREFLIGHT_CHECK_FAILED` stage. The check takes transient flocks on existing Pi and VPS inodes and checks boot files in a private VPS mount namespace using a transient `ro,norecovery` staging mount. The ordinary safepi/SSH execution can produce access logs and runtime cache activity. The check has no Deno write grant and disables source lock initialization. Run inventory separately when its private report writes are authorized.

### Evidence for an older loaded V1 unit

If an older `arch-vps-b2-worker-<uuid>.service` or `arch-vps-b2-verify-<uuid>.service` remains loaded, use its exact retained Pi V1 controller checkpoint from after that job reached `COMPLETE`. The checkpoint must include both saved invocation IDs, terminal worker and verifier records, completed cleanup, and the accepted catalog entry. The candidate requires matching root-owned VPS request, worker result, verifier status and receipt bytes, then checks the actual loaded invocation, process count and cgroup. It leaves the unit, current controller and catalog records in place.

Only use the block below when that checkpoint and its independently recorded SHA-256 are available. Run as `pi` with the three timers paused. Set `checkpoint` to the exact private archived V1 file, `checkpoint_sha256` to its independently retained digest, and `job_id` to the exact job associated with the loaded service. The command installs a byte-identical proof in the existing private job directory. A differing existing proof requires review.

~~~bash
(
  set -euo pipefail
  umask 077
  test "$(id -un)" = pi
  cd /home/pi/ops/weekly-backup-controller
  [[ -f .private/backup-controller.lock && ! -L .private/backup-controller.lock ]]
  exec 9<.private/backup-controller.lock
  flock -n 9
  [[ /proc/self/fd/9 -ef .private/backup-controller.lock ]]
  [[ ! -e .private/backup-controller-gate.json && ! -L .private/backup-controller-gate.json ]]
  [[ "$job_id" =~ ^job-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]]
  [[ "$checkpoint_sha256" =~ ^[0-9a-f]{64}$ ]]
  [[ -f "$checkpoint" && ! -L "$checkpoint" && $(stat -c '%u:%a:%h' -- "$checkpoint") == "$(id -u):600:1" ]]
  digest=$(sha256sum -- "$checkpoint" | cut -d ' ' -f1)
  [[ "$digest" = "$checkpoint_sha256" ]]
  jq -e --arg job "$job_id" '
    .schemaVersion == 1 and .job.envelope.request.jobId == $job and
    .job.phase == "COMPLETE" and .job.cleanup.status == "DONE"
  ' "$checkpoint" >/dev/null
  directory=".private/file-backup/jobs/$job_id"
  [[ $(realpath -e -- "$directory") == "$PWD/$directory" &&
     $(LC_ALL=C stat -c '%u:%a:%F' -- "$directory") == "$(id -u):700:directory" ]]
  evidence="$directory/settled-controller.json"
  if [[ -e "$evidence" || -L "$evidence" ]]; then
    [[ -f "$evidence" && ! -L "$evidence" &&
       $(stat -c '%u:%a:%h' -- "$evidence") == "$(id -u):600:1" ]]
    cmp -s -- "$checkpoint" "$evidence"
  else
    candidate=$(mktemp -- "$directory/.settled-controller.XXXXXX")
    trap 'rm -f -- "$candidate"' EXIT
    cp -- "$checkpoint" "$candidate"
    digest=$(sha256sum -- "$candidate" | cut -d ' ' -f1)
    [[ "$digest" = "$checkpoint_sha256" ]]
    ln -T -- "$candidate" "$evidence"
  fi
)
~~~

Rerun the dry source and guest preflight. If the exact saved invocation or source artifacts are missing, keep that unit fenced and have the supervisor reconcile its exact historical custody from independent retained evidence. A catalog entry alone contains no historical worker invocation ID. Discovery of historical identities is capped at 256 previously unrecognized loaded V1 units, matching the source gate census bound. An over-limit census requires exact operator reconciliation.

## Recover the November 18 blocked verifier

Use this sequence for `job-61d5c174-45ff-4d7d-baec-57d06da81e89`. The worker and verifier ran from immutable source `3e7966c1eb1ef690afe0ee89c6d83e1e7f32e1f2`. On the Pi their worker result lists all seven archive roles. The VPS verifier finished at 03:47:18 UTC with status and result files, and the Pi bridge recorded `CLOSED/TERMINAL` at 03:47:21.605 UTC. The deployed keeper requires a matching `ACCEPTED` status and result hash before recording that terminal reason. The Pi controller still had its last `VERIFYING` observation and lacked a catalog entry after the first blocked reconciliation. The previous settlement code could not read the non-dumpable key agent's `/proc/PID/exe` link as user `pi`. Recheck the exact live state before proceeding.

1. **Pause the three schedules on the Pi and let pending invocations settle.** Use the existing Pi supervisor login. Record the current states, then stop the timer activations. Inspect the three services. Continue only with zero main/control PIDs and no active service invocation or queued activation. Leave the job gate, exact verifier, keeper, and their evidence in place for the recovery call.

   ```bash
   systemctl --user is-enabled weekly-backup.timer backblaze-file-backup.timer weekly-backup-watchdog.timer || true
   systemctl --user list-timers --all
   systemctl --user disable --now weekly-backup.timer backblaze-file-backup.timer weekly-backup-watchdog.timer
   systemctl --user show weekly-backup.service backblaze-file-backup.service weekly-backup-watchdog.service \
     -p ActiveState -p SubState -p MainPID -p ControlPID -p Result
   systemctl --user list-jobs
   ```

2. **Check and stage the candidate on both hosts.** Use the archive verification in standard deployment step 1. Keep the original immutable job revision on the VPS and record the current Pi deployment before recovery. Use a separate protected operator stage. [Standard deployment](#standard-deployment-and-rollback)

3. **Bind the recovery and inspect the exact evidence.** On the Pi run the first command from the deployed controller directory. It matches the exact job, verifier gate, source revision, request hash and invocation, then retains the three safe binding values in the protected stage. Review the bound Pi keeper manager and its recorded cgroup. On the VPS use the checked archive and run the second command through the normal privileged boundary. It compares the exact worker and verifier status, result and native custody hashes, proves source lock availability, and emits only validated receipt fields and counts. Review the exact source manager identity and socket state on the host. The staged engine repeats fresh native and bridge proofs before acceptance.

   ```bash
   # Pi
   controller=/home/pi/ops/weekly-backup-controller
   cd "$controller"
   bash "$stage/tree/config/backup-repair/check-job.sh" bind "$stage"
   bash "$stage/tree/config/backup-repair/check-job.sh" keeper "$stage"

   # VPS
   sudo -n systemctl show \
     arch-vps-b2-v2-verify-61d5c174-45ff-4d7d-baec-57d06da81e89-b2e3863e-93cc-4148-9f55-968f52aebb33.service \
     -p InvocationID -p ActiveState -p SubState -p Result -p ExecMainStatus -p MainPID -p ControlPID -p ControlGroup -p TasksCurrent
   sudo -n /bin/bash "$stage/tree/config/backup-repair/check-job.sh" source /var/tmp/arch-vps-file-backup
   public_home=/home/codex/.local/share/arch-vps-verifier/generation-61d5c174-45ff-4d7d-baec-57d06da81e89
   verifier_socket=$(gpgconf --homedir "$public_home" --list-dirs agent-socket)
   default_socket=$(gpgconf --list-dirs agent-socket)
   [[ -n $verifier_socket && $verifier_socket != "$default_socket" &&
      ! -e $verifier_socket && ! -L $verifier_socket ]]
   ```

4. **Attempt guarded terminal reconciliation on the Pi.** Use the repaired candidate entry point in the checked archive and run from the deployed controller directory. The entry takes the controller flock and verifies the original immutable runtime and exact already-terminal verifier and bridge through normal catalog acceptance. In an interrupted `VERIFY_SETTLED` attempt, run the same command with the saved binding and retained stop proof. If the entry reports a non-`COMPLETE` outcome, keep the three services and timers paused. Review the bounded reason. Step 5 applies only to the exact historical blocked keeper. Retain the gate, saved job, and any `settlement-intent.json` or exact-stop evidence, resolve the fixed check, and retry the same staged command with the saved binding. Later attempts use the staged parser for any newly recorded `cancellationBlockedReason` until normal cutover.

   ```bash
   cd "$controller"
   IFS=$'\t' read -r job_id gate_id request_sha256 < "$stage/job-binding.tsv"
   /usr/local/bin/safepi deno run --no-prompt --cached-only \
     --allow-read=.,"$stage/tree" --allow-write=.private \
     --allow-run=ssh,/usr/bin/id,/usr/bin/env \
     "$stage/tree/config/backup-repair/reconcile-blocked.ts" "$job_id" "$gate_id" "$request_sha256"
   # Run after the staged command reports COMPLETE.
   bash "$stage/tree/config/backup-repair/check-job.sh" accepted "$stage"
   ```

   The accepted check compares the saved exact-stop and bridge settlement proofs. On the VPS repeat the source command in step 3 to confirm the source lock and terminal artifacts after gate clearance. The unit manager can unload a settled transient unit and drop its cgroup path. The saved stop proof binds the old invocation and boot. Success here is one catalog entry with the accepted current-period verifier receipt and a clear gate. Regular retention can resume through the existing manager after deployment.

5. **Use the manual fallback only for the documented legacy incident.** This is the scoped workaround confirmed on deployed Pi revision `0f53c957592d4c7783e951718f49a80f51a4e441` for the named November 18 job. Consider it only if step 4 remains blocked and the same `BRIDGE_TERMINAL_PROCESSES_UNPROVED` failure is independently established, the exact source verifier has its accepted result and no source children or custom socket remain. A new or unexplained refusal calls for evidence review before any agent shutdown. Confirm the Pi keeper is `active/exited`, `Result=success`, with zero main and control PIDs and the recorded boot, invocation and cgroup. Step 3 proves its terminal close record and zero pending bridge operations. Keep the three schedules paused and other clients of this backup keyring idle. If the keeper cgroup is already empty, proceed with the guarded reconciliation in step 4.

   ```bash
   (
     set -euo pipefail
     cd "$controller"
     test "$(id -un)" = pi
     lock=.private/backup-controller.lock
     test -f "$lock" && test ! -L "$lock"
     exec 9<"$lock"
     flock -n 9
     deployed=$(jq -er '.sourceRevision' .private/backblaze-deployment.json)
     test "$deployed" = 0f53c957592d4c7783e951718f49a80f51a4e441
     bash "$stage/tree/config/backup-repair/check-job.sh" bind "$stage"
     bash "$stage/tree/config/backup-repair/check-job.sh" keeper "$stage"
     IFS=$'\t' read -r job_id gate_id request_sha256 < "$stage/job-binding.tsv"
     status=.private/file-backup/jobs/$job_id/bridge-$gate_id/status.json
     unit=$(jq -er '.bridge.keeper.unitName' "$status")
     invocation=$(jq -er '.bridge.keeper.invocationId' "$status")
     group=$(jq -er '.bridge.keeper.cgroup' "$status")
     cgroup=/sys/fs/cgroup$group
     keeper_state() {
       local properties
       properties=$(systemctl --user show "$unit" \
         -p InvocationID -p ControlGroup -p ActiveState -p SubState -p Result -p MainPID -p ControlPID) || return 1
       for property in "InvocationID=$invocation" "ControlGroup=$group" ActiveState=active \
         SubState=exited Result=success MainPID=0 ControlPID=0; do
         grep -Fxq "$property" <<< "$properties" || return 1
       done
     }
     keeper_state
     grep -qx 'populated 1' "$cgroup/cgroup.events"
     grep -qx 'nr_descendants 0' "$cgroup/cgroup.stat"
     pid=$(cat "$cgroup/cgroup.procs")
     [[ $pid =~ ^[1-9][0-9]*$ ]]
     start_ticks() { awk '{ sub(/^.*\) /, ""); print $20 }' "/proc/$pid/stat"; }
     start=$(start_ticks)
     [[ $start =~ ^[1-9][0-9]*$ ]]
     test "$(cat "/proc/$pid/cgroup")" = "0::$group"
     keyring=/home/pi/ops/weekly-backup-controller/.private/file-backup/gnupg
     test "$(realpath -e -- "$keyring")" = "$keyring"
     agent_argv() {
       printf '%s\0' "$1" --homedir "$keyring" --use-standard-socket --daemon | cmp -s - "/proc/$pid/cmdline"
     }
     agent_argv gpg-agent || agent_argv /usr/bin/gpg-agent
     socket=$(gpgconf --homedir "$keyring" --list-dirs agent-socket)
     default_socket=$(env -u GNUPGHOME gpgconf --list-dirs agent-socket)
     [[ -S $socket && ! -L $socket && $socket != "$default_socket" ]]
     peer=$(/usr/bin/timeout 5 /usr/bin/gpg-connect-agent --homedir "$keyring" --no-autostart 'GETINFO pid' /bye | awk '/^D [1-9][0-9]*$/ { print $2 }')
     test "$peer" = "$pid"
     keeper_state
     test "$(cat "$cgroup/cgroup.procs")" = "$pid"
     test "$(cat "/proc/$pid/cgroup")" = "0::$group"
     test "$(start_ticks)" = "$start"
     gpgconf --homedir "$keyring" --kill gpg-agent
   )
   ```

   Check `keeperCgroupPresent=false` or `keeperCgroupPopulated=0` with `check-job.sh keeper` before continuing. If any identity, socket or custody check differs, leave the gate and evidence in place. This procedure uses only the absolute backup keyring home and preserves the default GPG agent. A successful GPG command establishes a shutdown request. The fresh cgroup check establishes exit. Retry step 4 with the saved binding and verify `COMPLETE` before proceeding.

6. **Continue with standard deployment once the gate is clear.** Use the same checked archive on both hosts. Verify the new VPS files and the three Pi release records, then restore the three existing schedules as described below. Preserve both immutable source revisions, the accepted catalog and the exact proofs.

The November 17 watchdog mapped a completed retention transaction with an October 25 recovery point outside the current period to `B2_RETENTION_BLOCKED`. A current accepted recovery point addresses that observation.

## Recover the November 30 failed Backblaze worker

Use this procedure for `job-410e8074-6064-44d7-8d5c-73351a012076`, its worker gate `06b0749c-c1ec-4e3e-9413-1bb166090d48` and VPS invocation `0ead44f72aea4cbba6bf405597265805`. The job ran from `892a524d1c2a1a40cba7973579b967e8a734fc7a`. Its last source status recorded failure at 19:03:51.529 UTC. The Pi first reported `SOURCE_STATUS_CANCELLATION_BLOCKED` at 19:04:19.178 UTC. Systemd reached the last renewable lease at 19:04:21 UTC and recorded `Result=timeout`. The old controller's next invocation saved an exact cancellation stop proof and reported `FAILED` at 19:20:09.663 UTC. That cleared the Pi gate but left the same failed unit loaded. The root upload reached ciphertext EOF and all 264 chunks passed readback. GNU tar had reported two SQLite sidecars removed during the live walk. The old classifier refused that warning at role finalization, before it could publish a seven-role result. On the old release the Pi still reported `FAILED` on the 19:35 recheck. [Size and exclusion measurements](#november-30-capture-size-and-exclusion-candidates)

1. **Verify the archive and check the failed binding.** Apply [standard step 1](#standard-deployment-and-rollback) on both hosts with the handback's candidate revision and SHA-256. Preserve the original source release. Use the following Pi supervisor commands from the live controller directory. The check reads Pi controller and gate metadata and compares the exact loaded failed manager invocation and artifact hashes on the VPS. It takes neither lock and writes no backup or controller state. The checks produce only a fixed result. SSH access logging can still occur.

   ~~~bash
   set -euo pipefail
   controller=/home/pi/ops/weekly-backup-controller
   test "$(id -un)" = pi
   cd "$controller"
   old_revision=892a524d1c2a1a40cba7973579b967e8a734fc7a
   job_id=job-410e8074-6064-44d7-8d5c-73351a012076
   gate_id=06b0749c-c1ec-4e3e-9413-1bb166090d48
   invocation_id=0ead44f72aea4cbba6bf405597265805
   request_sha256=491eebc7e22ca86f8d84f495114b1a91ac16e686e32479a174586f6791e35adb
   binding=("$job_id" "$gate_id" "$request_sha256" worker "$old_revision" "$invocation_id")
   jq -se --arg revision "$old_revision" 'length == 3 and all(.[]; .sourceRevision == $revision)' \
     release.json .private/backblaze-deployment.json .private/reports/pi-session-deployment.json
   DENO_DIR=/proc/self /usr/local/bin/safepi deno run --no-prompt --cached-only --no-config --no-lock --no-code-cache \
     --allow-read=.,"$stage/tree" --allow-run=ssh \
     "$stage/tree/config/backup-repair/reconcile-failed.ts" check "${binding[@]}"
   ~~~

   Require `B2_FAILURE_BINDING_PROVED`. With the unit still loaded, the preview verifies the failed manager and artifacts against the original gate or the exact retained cancellation receipt. Full settlement then runs in step 2. After the unit has been retired, the same preview also requires the strengthened exact receipt and a fresh pinned read-only census of unit absence, source processes, namespaces and lock custody. It reads kernel lock state without taking a flock. If an invocation is actively changing the observation, pause dispatch as in step 2 and repeat the check once settled. If the job, pin, invocation, terminal state or artifact bytes differ, retain the evidence and stop.

2. **Pause dispatch and settle the old source before changing releases.** Apply [standard step 2](#standard-deployment-and-rollback). Record the three timer states and wait for all three services and queued jobs to settle. The existing Pi and VPS lock inodes must still be present. Run the staged command as `pi`. It rechecks the binding under the real controller lock and uses the original pinned VPS kernel observer. It records the exact terminal proof before release. If the old controller already saved `FAILED`, it validates and preserves that cancellation proof before adding terminal evidence. The source gate and recorded status keep their original identities and phases. The staged command does not start a capture.

   ~~~bash
   set -euo pipefail
   cd "$controller"
   [[ -f .private/backup-controller.lock && ! -L .private/backup-controller.lock ]]
   before_catalog=$(jq -cS '.catalog' .private/file-backup/controller.json | sha256sum)
   /usr/local/bin/safepi deno run --no-prompt --cached-only --no-config --no-lock --no-code-cache \
     --allow-read=.,"$stage/tree" --allow-write=.private --allow-run=ssh,/usr/bin/id,/usr/bin/env \
     "$stage/tree/config/backup-repair/reconcile-failed.ts" settle "${binding[@]}"
   [[ ! -e .private/backup-controller-gate.json && ! -L .private/backup-controller-gate.json ]]
   test "$(jq -cS '.catalog' .private/file-backup/controller.json | sha256sum)" = "$before_catalog"
   proof=.private/file-backup/jobs/$job_id/v2-$gate_id-$invocation_id-cleared.json
   jq -e --arg i "$invocation_id" --arg g "$gate_id" --arg r "$request_sha256" '
     .gate.gateId == $g and .gate.envelope.requestSha256 == $r and
     .exactStop.invocationId == $i and .exactStop.completed == true and
     .exactStop.code == 0 and .failure.result == "timeout" and
     (.failure.statusSha256 | test("^[0-9a-f]{64}$")) and
     (.failure.nativeCustodySha256 | test("^[0-9a-f]{64}$"))
   ' "$proof" >/dev/null
   jq -e --arg job "$job_id" '
     .job.settings.envelope.request.jobId == $job and
     .job.phase == "FAILED" and .job.workerResult == null and .job.verified == null
   ' .private/file-backup/controller.json >/dev/null
   ~~~

   Require exit zero and `FAILED` from the staged command. It stops only the bound failed unit if an exact stop receipt is still needed. A manager entry still marked failed is cleared only after fresh evidence proves an empty cgroup, no escaped process, namespace reference, pipeline handle or pending operation, unchanged source artifacts and a free source lock. If the unit or proof differs, the command refuses. Keep the timers paused and inspect the exact refusal. The historical [blocked verifier command](#recover-the-november-18-blocked-verifier) requires a successful verifier result and is for a different recovery.

   From the normal VPS account, verify that the exact transient unit is unloaded and the original source artifacts still exist. Leave the job's generation directory, native journal, upload journal, status, and the job's immutable runtime in place. The new request uses a separate directory and its own unit IDs. Retention needs the old source gate and journal to attribute that generation and protect unresolved uploads. No manual scratch cleanup is needed for this cutover.

   ~~~bash
   unit=arch-vps-b2-v2-worker-410e8074-6064-44d7-8d5c-73351a012076-06b0749c-c1ec-4e3e-9413-1bb166090d48.service
   old_generation=/var/tmp/arch-vps-file-backup/generation-410e8074-6064-44d7-8d5c-73351a012076/v2-06b0749c-c1ec-4e3e-9413-1bb166090d48/0ead44f72aea4cbba6bf405597265805
   listed_unit=$(sudo -n systemctl list-units --all --type=service --plain --no-legend --no-pager -- "$unit") || exit "$?"
   test -z "$listed_unit" || exit 1
   for artifact in gate.json status.json failure.json native-custody.ndjson journal/upload-journal.ndjson; do
     sudo -n test -s "$old_generation/$artifact"
   done
   sudo -n test ! -e "$old_generation/result.json"
   ~~~

3. **Install the new immutable runtime and Pi selector.** With the three timers still paused, run the [dry source and guest preflight](#dry-source-and-guest-preflight), followed by [standard steps 3–5](#standard-deployment-and-rollback). The installer requires a clear gate and settled source custody. Verify the three installed revision records, checked VPS source closure and effective service invocations before dispatch. Keep the previous catalog and failure evidence available.

4. **Admit one fresh Backblaze capture.** Restore the previously armed Oracle timer as in [standard step 6](#standard-deployment-and-rollback) and confirm that the November 29 Oracle pair remains accepted in the current period. An already-satisfied-period recheck is sufficient. Record `b2_rearmed_at=$(date -u +%s)`, then use the Backblaze portion of [standard step 7](#standard-deployment-and-rollback). Count a persistent catch-up as the one start. Confirm the first eligible Backblaze invocation creates a new job, capture and worker/verifier gate IDs, pins `$revision` and records the old job as predecessor. The next scheduled invocation must reconcile that same new job. Require source progress and allow the normal timer to finish verification and retention.

   ~~~bash
   cd "$controller"
   jq -e --arg old "$job_id" --arg gate "$gate_id" --arg rev "$revision" '
     .job | .settings.envelope.request as $r |
     select($r.jobId != $old and $r.captureId == ($r.jobId | sub("^job-"; "generation-")) and .workerGate.gateId != $gate and
       .verifierGate.gateId != $gate and .predecessor.jobId == $old and
       $r.sourceRevision == $rev) |
     {jobId: $r.jobId, captureId: $r.captureId, period: $r.periodKey, phase, workerGateId: .workerGate.gateId, verifierGateId: .verifierGate.gateId}
   ' .private/file-backup/controller.json
   ~~~

5. **Verify acceptance and rearm the watchdog.** Use the current seven-role acceptance command in [November 29 recovery step 4](#recover-the-november-29-blocked-weekly-oracle-attempt) with `$revision` and `$b2_rearmed_at`. Require the new job's independent verifier receipt and current-period catalog entry, a clear gate, and source and keeper settlement. Review the normal retention result and its protected recovery IDs. The failed generation follows the existing orphan grace, execution setting and unresolved-upload protection. The retained journal has 306 unique PUT intent names, of which 264 were selected, verified and reclaimed. The other 42 names remain protected as unresolved by the existing scanner; the journal does not prove that a cloud version exists for them. Keep the journal intact. The old job remains unaccepted. Complete the watchdog portion of [standard step 7](#standard-deployment-and-rollback) only after both backup streams are current and the Backblaze capture finished.

   Read the completed capture size from the same verified receipt on the Pi.

   ~~~bash
   jq -e --arg revision "$revision" --arg failed "$job_id" '
     .job as $j | $j.settings.envelope.request as $r | $j.verified.receipt as $receipt |
     select($j.phase == "COMPLETE" and $r.jobId != $failed and $r.sourceRevision == $revision and
       $receipt.captureId == $r.captureId and $receipt.verifierRevision == $revision and ($receipt.archives | length) == 7) |
     {captureId: $r.captureId, ciphertextBytes: ($receipt.archives | map(.ciphertextBytes) | add),
      archives: ($receipt.archives | map({role, ciphertextBytes}))}
   ' .private/file-backup/controller.json
   ~~~

## Deploy after the November 30 kernel observation failure

Use this procedure for the settled `job-3d359976-1d47-45ed-9c18-305658fb070c` in period `2026-11-29`. The source recorded `CANCELLATION_BLOCKED` at 23:04:17.046 UTC and the Pi recorded `FAILED` at 23:05:16.119 UTC after the worker timed out. The saved Pi receipt binds the exact stop, status and native journal. The VPS worker was unloaded with zero main and control PIDs. The gate observed at 23:18 UTC belonged to retention transaction `bc1958e7-addf-4e2c-aab7-4b0333275502`. Its VPS PLAN finished `PLAN_PROVED` at 23:06:01.018 UTC and awaited Pi reconciliation. The 23:21:20.360 UTC Pi report recorded `B2_RETENTION_PLAN_ONLY` and the live gate was absent. The capture remained `FAILED`, with attempt 2 and a normal retry at December 1 23:05:16.119 UTC. Installing the new release or starting the ordinary service preserves that cooldown until due.

1. **Verify the archive and pause dispatch.** Apply [standard deployment steps 1–2](#standard-deployment-and-rollback). Record the three timer states, effective service locations and queued jobs. Keep the old selection while reconciling any existing prune. Run the following as `pi` in the deployed controller directory with the newly verified archive in `$stage/tree` and its revision in `$revision`.

   ~~~bash
   set -euo pipefail
   umask 077
   controller=/home/pi/ops/weekly-backup-controller
   test "$(id -un)" = pi
   cd "$controller"
   old_revision=1867732e52f0cfa7840e8c20838f37ef106383c6
   job_id=job-3d359976-1d47-45ed-9c18-305658fb070c
   gate_id=fee3be15-9a41-4646-ab37-97998a661f47
   request_sha256=8ac40c4494f92948765887574cdb2591acfe542dee1485100f1e9b3f02d12fac
   invocation_id=9297972e1a964643a18f7861785b920a
   period=2026-11-29
   binding=("$job_id" "$gate_id" "$request_sha256" worker "$old_revision" "$invocation_id")
   jq -se --arg revision "$old_revision" 'length == 3 and all(.[]; .sourceRevision == $revision)' \
     release.json .private/backblaze-deployment.json .private/reports/pi-session-deployment.json
   controller_gate=.private/backup-controller-gate.json
   prune_control=.private/file-backup/retention/controller-v2.json
   prune_transaction=bc1958e7-addf-4e2c-aab7-4b0333275502
   ~~~

2. **Let the old release finish any remaining prune.** Skip the service start if the gate is clear and the retention controller is already terminal. Otherwise verify the exact gate and transaction below before running the existing Backblaze service once with the timers paused. The old release reconciles the in-progress prune before ordinary capture admission. A service exit of 1 can still follow successful prune settlement because the capture remains failed. Inspect the fresh journal and controller phase. If PLAN moved into EXECUTE under the same transaction, let its exact source unit finish and run the same reconciliation. Keep the original policy and journal through that transition.

   ~~~bash
   prune_terminal() {
     jq -e '
       .phase as $p | ["PLAN_ONLY", "PLAN_BLOCKED", "COMPLETE"] | index($p) != null
     ' "$prune_control" >/dev/null
   }
   if [[ -e $controller_gate || -L $controller_gate ]] || ! prune_terminal; then
     jq -e --arg txn "$prune_transaction" '
       .gate.kind == "prune" and .input.transactionId == $txn
     ' "$prune_control" >/dev/null
     if [[ -e $controller_gate || -L $controller_gate ]]; then
       [[ -f $controller_gate && ! -L $controller_gate ]]
       jq -e --slurpfile live "$controller_gate" '.gate == $live[0]' "$prune_control" >/dev/null
     fi
     prune_since=$(date -u +%s)
     prune_service_exit=0
     systemctl --user start backblaze-file-backup.service || prune_service_exit=$?
     printf 'Backblaze reconciliation service exit %s\n' "$prune_service_exit"
     journalctl --user -u backblaze-file-backup.service --since "@$prune_since" --no-pager -o cat |
       jq -Rc 'fromjson? | {status, reason, retention: .maintenance.retention.status}'
   fi

   [[ ! -e $controller_gate && ! -L $controller_gate ]]
   prune_terminal
   systemctl --user show backblaze-file-backup.service -p ActiveState -p MainPID -p ControlPID -p Result
   systemctl --user list-jobs
   ~~~

   Require a clear gate and an idle service, with zero main and control PIDs and no queued backup activation. A terminal `PLAN_BLOCKED` records finished custody and a retention refusal. Keep that reason for review and require a fresh dry source check. If another gate or unmatched transaction appears, inspect its own controller evidence before proceeding.

3. **Prove the exact failed worker and dry source checks.** Use the candidate's checked `reconcile-failed.ts check` entry. On the already-settled job it verifies the retained proof and runs a fresh read-only kernel census from the original immutable release. Keep the failed controller record, journals, immutable source release and catalog. The expected evidence supports skipping manual settlement.

   ~~~bash
   proof=.private/file-backup/jobs/$job_id/v2-$gate_id-$invocation_id-cleared.json
   jq -e --arg g "$gate_id" --arg r "$request_sha256" --arg i "$invocation_id" '
     .gate.gateId == $g and .gate.envelope.requestSha256 == $r and
     .gate.custody.invocationId == $i and .exactStop.invocationId == $i and
     .cancellation == true and .exactStop.completed == true and .exactStop.code == 0 and
     .failure.result == "timeout"
   ' "$proof" >/dev/null
   DENO_DIR=/proc/self /usr/local/bin/safepi deno run --no-prompt --cached-only --no-config --no-lock --no-code-cache \
     --allow-read=.,"$stage/tree" --allow-run=ssh \
     "$stage/tree/config/backup-repair/reconcile-failed.ts" check "${binding[@]}"
   ~~~

   Require `B2_FAILURE_BINDING_PROVED`. Run [dry source and guest preflight](#dry-source-and-guest-preflight). Require exit zero and `SOURCE_IDLE_AND_GUEST_ACCEPTED` before using [standard deployment steps 3–5](#standard-deployment-and-rollback). The previous deployment's one-line `SOURCE_PREFLIGHT_REFUSED` and success seconds later are reported by the supervisor. That revision suppressed the exception for source custody, Pi guest config, guest observation and guest acceptance. The exact failed check and its relation to the worker's kernel error remain unknown. The VPS release installer writes and verifies its immutable release directory. Any causal link to the transient preflight result needs separate evidence. On the new revision retain the fixed failing stage and recheck the relevant evidence before proceeding.

4. **Admit one successor under the new revision.** Confirm the selector, top-level manifest and installer receipt all pin `$revision`, and complete the Oracle acceptance readback in [standard step 6](#standard-deployment-and-rollback). Keep the Backblaze timer paused during admission. The following entry uses the existing Pi controller lock, requires the current due period and exact failed predecessor, revalidates custody and the release on both hosts, and saves the normal controller request. It leaves existing retention controls and failed evidence in place. It permits waiving the time delay for the named replacement while the burst has capacity. At six failed attempts, wait for the normal cooldown. A repeated command with the same binding can return the existing receipt.

   ~~~bash
   cd "$controller"
   /usr/local/bin/safepi deno run --no-prompt --cached-only --no-config --no-lock --no-code-cache \
     --allow-read=.,.private --allow-write=.private --allow-run=ssh --allow-sys=uid \
     scripts/retry-backblaze-capture.ts "${binding[@]}" "$period" "$revision" |
     tee "$stage/cutover-retry-admission.json"
   jq -e --arg prior "$job_id" --arg rev "$revision" --arg period "$period" '
     (.status == "B2_CUTOVER_RETRY_ADMITTED" or .status == "B2_CUTOVER_RETRY_ALREADY_ADMITTED") and
     .binding.failure.jobId == $prior and .binding.replacementRevision == $rev and .binding.periodKey == $period
   ' "$stage/cutover-retry-admission.json" >/dev/null
   new_job=$(jq -er '.replacementJobId | select(test("^job-[0-9a-f-]{36}$"))' "$stage/cutover-retry-admission.json")
   replacement_request_sha256=$(jq -er '.replacementRequestSha256 | select(test("^[0-9a-f]{64}$"))' "$stage/cutover-retry-admission.json")
   jq -e --arg new "$new_job" --arg prior "$job_id" --arg rev "$revision" --arg digest "$replacement_request_sha256" '
     .job as $j | $j.settings.envelope.request as $r |
     $r.jobId == $new and $r.sourceRevision == $rev and $j.predecessor.jobId == $prior and
     $j.settings.envelope.requestSha256 == $digest
   ' .private/file-backup/controller.json >/dev/null
   # A replay returns the first admission. Keep that request's original epoch so
   # the seven-role acceptance check does not reject the successor as too old.
   b2_rearmed_at=$(jq -er --arg new "$new_job" --arg digest "$replacement_request_sha256" '
     .job | select(.settings.envelope.request.jobId == $new and .settings.envelope.requestSha256 == $digest) |
     (.settings.envelope.request.requestedAtUtc | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601)
   ' .private/file-backup/controller.json)
   ~~~

   The private evidence file `.private/file-backup/jobs/$new_job/cutover-retry.json` contains the non-secret binding, request digest and original next-attempt time. It is written before the request. Use the controller's saved successor and its archive hash to distinguish a published request from a preparation interrupted before publication. Rerun the same bound command after an interruption. A different current job, held gate, unsettled retention or changed revision requires new evidence before further action.

5. **Start the existing service and prove the captured result.** While the Backblaze timer is still paused, start `backblaze-file-backup.service` once if the admitted job is still `REQUESTED`. The existing service performs the worker launch; a job already in `WORKER` or a later phase follows ordinary reconciliation. Verify the exact new immutable request, bound worker invocation and growing useful progress. Restore the previously armed Backblaze timer using [standard step 7](#standard-deployment-and-rollback). Keep the successful start below as the sole manual launch and let the timer reconcile the same job through seven-role verification and ordinary retention. Use [November 29 recovery step 4](#recover-the-november-29-blocked-weekly-oracle-attempt) with `$revision` and `$b2_rearmed_at`. Require the current-period accepted catalog receipt, settled exact worker, verifier and keeper, and a clear gate. Keep the failed generations' artifacts and unresolved uploads under normal retention. Restore the watchdog according to its recorded state and verify both backup streams before cutover completion.

   ~~~bash
   phase=$(jq -er --arg new "$new_job" '
     .job | select(.settings.envelope.request.jobId == $new) | .phase
   ' .private/file-backup/controller.json)
   if [[ $phase == REQUESTED ]]; then
     systemctl --user start backblaze-file-backup.service
   fi
   systemctl --user show backblaze-file-backup.service -p Result -p ActiveState -p MainPID -p ControlPID
   jq -e --arg new "$new_job" '
     .job | select(.settings.envelope.request.jobId == $new) | . as $j |
     select(
       if $j.phase == "WORKER" then
         $j.workerGate.state == "ACTIVE" and $j.workerGate.custody.invocationId != null
       elif $j.phase == "WORKER_SETTLED" then
         $j.workerResult != null and $j.workerStatus.phase == "CLOUD_COMPLETE"
       elif $j.phase == "VERIFY_REQUESTED" then
         $j.workerResult != null and $j.verifierGate.state == "PENDING"
       elif $j.phase == "VERIFY" then
         $j.workerResult != null and $j.verifierGate.state == "ACTIVE" and
         $j.verifierGate.custody.invocationId != null
       elif $j.phase == "VERIFY_SETTLED" or $j.phase == "COMPLETE" then
         $j.verified != null and ($j.verified.receipt.archives | length) == 7
       else false end
     ) |
     {phase: $j.phase, workerGateId: $j.workerGate.gateId,
      verifierGateId: $j.verifierGate.gateId,
      workerInvocationId: $j.workerGate.custody.invocationId,
      verifierInvocationId: $j.verifierGate.custody.invocationId}
   ' .private/file-backup/controller.json
   ~~~

## Recover the December 1 blocked Backblaze prune

The Oracle pair and Backblaze capture `generation-1e3e32b8-4c3b-46cd-bc14-f2f78af5ab56` already satisfied period `2026-11-29`. Its retention controller recorded `PLAN_BLOCKED` with a clear gate while the exact failed VPS prune unit below remained loaded. At 05:37:50.033 UTC the regular service still reported `B2_RETENTION_CUSTODY_UNPROVED`. A new maintenance admission checks for unsettled source units, so the loaded unit fenced replacement. Keep the accepted receipts and failed prune evidence.

1. **Stage the checked release and prove the failed identity.** Apply standard step 1 on both hosts. On the VPS, read the exact unit's manager properties. On the Pi, use the protected stage from the verified archive and run the helper in `check` mode from the deployed controller. A live gate or a changed binding requires fresh reconciliation. The helper uses the original immutable source revision for the custody check.

   ~~~bash
   # VPS
   prune_unit=arch-vps-b2-v2-prune-bd65d31f-476e-43b1-8276-6216d33070e7-5df3c1e0-635c-4933-a17a-2cf6eb38e405.service
   sudo -n systemctl show "$prune_unit" \
     -p LoadState -p ActiveState -p SubState -p Result -p MainPID -p ControlPID -p InvocationID -p ControlGroup
   ~~~

   ~~~bash
   # Pi
   set -euo pipefail
   controller=/home/pi/ops/weekly-backup-controller
   test "$(id -un)" = pi
   cd "$controller"
   stage=$(realpath -e -- "$stage")
   prune_job=job-bd65d31f-476e-43b1-8276-6216d33070e7
   prune_gate=5df3c1e0-635c-4933-a17a-2cf6eb38e405
   prune_request=f4fa289d10c3a14b1ef243f66626aded98237f84b20181d6894f7ee5f8a8f8a9
   prune_revision=687177924b1cd8449d3f8d697c19b6e69ff3329d
   prune_invocation=c57345757a3646f48a1cda1cbcded107
   prune_transaction=294fc00f-42f5-4179-b6fb-421b7837c8c7
   recover_prune() {
     local mode=$1
     local -a write=()
     if [[ $mode == settle ]]; then write=(--allow-write=.private); fi
     /usr/local/bin/safepi deno run --no-prompt --cached-only --no-config --no-lock --no-code-cache \
       --allow-read=.,.private,"$stage/tree" --allow-run=ssh --allow-sys=uid "${write[@]}" \
       "$stage/tree/config/backup-repair/reconcile-failed.ts" "$mode" "$prune_job" "$prune_gate" \
       "$prune_request" prune "$prune_revision" "$prune_invocation" "$prune_transaction"
   }
   recover_prune check
   ~~~

   Require `B2_FAILED_PRUNE_BINDING_PROVED`. The Pi receipt is `.private/file-backup/jobs/$prune_job/v2-$prune_gate-$prune_invocation-cleared.json`. The dry check binds the failed invocation and saved cancellation to the original request, boot and source artifacts. It checks current cgroup and lock custody. A refusal reports `B2_EXACT_PRUNE_RECOVERY_REFUSED`.

2. **Pause and retire that exact unit.** Apply standard step 2 and wait for all three services and queued jobs to settle. From the same Pi directory and shell, run `recover_prune settle`. Require `B2_FAILED_PRUNE_RETIRED` and a clear gate. The command repeats the cold-state proof under the existing controller lock and retires the bound source unit. It retains the transaction plan, journal and terminal evidence. In the same VPS shell, verify that the old unit has unloaded. If a different invocation or gate appears, keep the repair paused for exact reconciliation.

   ~~~bash
   listed=$(sudo -n systemctl list-units --all --type=service --plain --no-legend --no-pager -- "$prune_unit") || exit "$?"
   test -z "$listed" || exit 1
   ~~~

3. **Install and verify normal dispatch.** Require `SOURCE_IDLE_AND_GUEST_ACCEPTED` from the [dry source and guest preflight](#dry-source-and-guest-preflight). Apply standard steps 3–5 and verify the selected revision on both hosts. Migrate and rearm Oracle using step 6. For this incident the existing current-period Oracle pair suffices. Restore Backblaze using step 7 and let the normal service run maintenance. Prove the existing current-period Backblaze capture is still `COMPLETE` with seven archive results and the accepted catalog receipt. Both current receipts were recorded before this cutover. The ordinary scheduled services can recheck the accepted period. After the new retention transaction settles, restore the watchdog and verify both backup streams and the timer dispatches.

4. **Verify retention and report the bill separately.** The old plan is `/var/tmp/arch-vps-file-backup-runtime/protection/transactions/294fc00f-42f5-4179-b6fb-421b7837c8c7/plan.json`. Its policy was execution enabled, keep two, 72 hours grace. It proposed retiring 377 versions totaling 23,760,769,328 bytes from `generation-61d5c174-45ff-4d7d-baec-57d06da81e89`, accepted on November 18. It kept the newest two recovery points and reported 468 younger unaccepted versions totaling 31,378,601,409 bytes with zero planned bytes in that category. The transaction recorded zero deletions.

   The failed jobs' `journal/upload-journal.ndjson` selected records match those 468 versions. The 264 selected entries in `generation-410e8074-6064-44d7-8d5c-73351a012076` meet the age cutoff from December 3 16:46:05.046 UTC through 19:03:37.415 UTC. The 204 selected entries in `generation-3d359976-1d47-45ed-9c18-305658fb070c` meet it from 21:16:46.577 UTC through 23:03:36.058 UTC. Per-version eligibility uses the provider upload time plus 72 hours. The two journals also have 42 and 12 unresolved PUT names. One unresolved name has a 67,108,864-byte provider version in the plan's protected category. Age alone does not authorize removal of protected names.

   When a completed same-anchor plan reports younger unaccepted objects, the service replans at its next eligible maintenance check after that plan's time plus the grace interval, or sooner if its anchor changes. A plan generated on December 1 can put the next automatic scan on December 4. Capture or retention custody and provider checks still govern execution. Require a fresh `B2_RETENTION_EXECUTE_COMPLETE`, review `summary.deletedObjects`, `summary.deletedBytes` and `summary.reconciledAbsentBytes`, and verify the two retained catalog points. For the failed-upload total, count the exact successful deletion receipts for those two capture IDs. Keep proposed, deleted and previously absent bytes distinct. The [retention rollout](#backblaze-retention-rollout) has the report and digest checks.

   From the Pi controller, verify the fresh terminal report and its two retained generations after EXECUTE. The journal supplies the individual confirmed deletion receipts.

   ~~~bash
   jq -e --arg failed "$prune_transaction" '
     select(.transactionId != $failed and .healthy == true and
       .status == "B2_RETENTION_EXECUTE_COMPLETE" and .policy.execute == true and
       .summary.damagedCaptureIds == [] and
       (.retainedCaptureIds | sort) == ([
         "generation-1e3e32b8-4c3b-46cd-bc14-f2f78af5ab56",
         "generation-d6974d8c-2640-4893-8fcb-710ddda94a39"
       ] | sort)) |
     {transactionId, observedAtUtc, retainedCaptureIds,
      deletedObjects: .summary.deletedObjects, deletedBytes: .summary.deletedBytes,
      reconciledAbsentBytes: .summary.reconciledAbsentBytes}
   ' .private/reports/backblaze-retention.json
   ~~~

## Recover a retention launch that failed before custody

A source prune unit can fail during START before the Pi binds the gate. The Pi control then stays `RUNNING` with a `PENDING` gate and `custody: null`, while the source has already written the exact `ACTIVE` gate, `CANCELLATION_BLOCKED` status, typed `FREE_SPACE` failure and terminal native custody under the invocation directory. The December 1 `prune` mode requires a bound custody and a `PLAN_BLOCKED` control, so it refuses this state. Use the fixed release's `prune-start` mode.

Apply standard deployment steps 1 through 4 on both hosts with the three Pi timers paused: build and stage the archive, derive the install list, install the new immutable VPS runtime and complete the Pi cutover. From the Pi controller directory and the protected stage, run the read-only check with the exact job, gate, request, source revision and transaction.

~~~bash
set -euo pipefail
controller=/home/pi/ops/weekly-backup-controller
test "$(id -un)" = pi
cd "$controller"
stage=$(realpath -e -- "$stage")
job=job-11bff469-d219-4a61-b77f-64829eb743d0
gate=22682ff1-9e31-46af-9a9c-2b9c1b92e82e
request=765e478680dd1686531414daadcf9cd557ff644d5e559447e2987564fb921754
revision=0d188bd9696e69d1500238497b67f468014e97e4
transaction=58bd89b2-0ad5-4cfb-9c17-29788128bb9b
run_prune_start() {
  local mode=$1
  local -a write=()
  if [[ $mode == settle ]]; then write=(--allow-write=.private); fi
  /usr/local/bin/safepi deno run --no-prompt --cached-only --no-config --no-lock --no-code-cache     --allow-read=.,.private,"$stage/tree" --allow-run=ssh --allow-sys=uid "${write[@]}"     "$stage/tree/config/backup-repair/reconcile-failed.ts" "$mode" "$job" "$gate"     "$request" prune-start "$revision" "$transaction"
}
run_prune_start check
~~~

Require `B2_FAILED_PRUNE_START_BINDING_PROVED`. The check proves the exact failed manager invocation, a source gate bound to the same invocation, a terminal `CANCELLATION_BLOCKED` or `FAILED` status with zero useful progress, a matching native custody hash, and a free source lock. It also accepts a never-started launch only when the exact manager entry and source artifact directory are both absent.

Run the settle mode under the existing controller lock.

~~~bash
run_prune_start settle
~~~

Require `B2_FAILED_PRUNE_START_SETTLED`. The command records the exact retirement, resets the failed unit, clears the Pi gate, writes `PLAN_BLOCKED` (or `PARTIAL` for EXECUTE) with `B2_RETENTION_SOURCE_FREE_SPACE` and the measured free/required bytes, and records a 15-minute retention backoff. A never-started launch records `B2_RETENTION_LAUNCH_FAILED`. Verify the unit is unloaded and the gate is absent, run the read-only source and guest preflight, then apply standard steps 6 and 7 in order: Oracle first, Backblaze second.

## Migrate the Oracle retry timer

The Pi has its locally generated timer at `/home/pi/.config/systemd/user/weekly-backup.timer`. The release installer receipt covers the service fragment but excludes the timer. The generator reads the local approved schedule when the supervisor runs this migration. The existing Sunday calendar remains due, but the old timer can lose intervening rechecks when its monotonic anchor is unavailable after rearm. The new timer uses an independent UTC calendar for the existing fifteen-minute recheck.

Run as `pi` after the checked controller files are installed and while the three timers are paused. Use `$controller`, `$unit_dir`, `$stage` and `$rollback` from standard deployment. The command refuses a locally changed timer fragment and leaves existing drop-ins in place. Reconcile any different effective schedule with the supervisor before enabling the timer.

~~~bash
(
  set -euo pipefail
  umask 077
  test "$(id -un)" = pi
  cd "$controller"
  timer="$unit_dir/weekly-backup.timer"
  before="$rollback/oracle-timer.before"
  after="$rollback/oracle-timer.after"
  [[ -f $timer && ! -L $timer && -O $timer && ! -L $before && ! -L $after ]]
  test "$(systemctl --user show weekly-backup.timer -p ActiveState --value)" = inactive
  test "$(systemctl --user show weekly-backup.timer -p FragmentPath --value)" = "$timer"
  generated=$(mktemp -d "$stage/oracle-timer.XXXXXX")
  candidate="$generated/weekly-backup.timer"
  /usr/local/bin/safepi deno run --no-prompt --cached-only --no-config --no-lock --no-code-cache \
    --allow-read=.private/backup-schedule.json - > "$candidate" <<'DENO'
import { backupTimer, type BackupSchedule } from "./scripts/backup-schedule.ts";
import { readPrivateJson } from "./scripts/oci.ts";
const schedule = await readPrivateJson<BackupSchedule>(".private/backup-schedule.json");
console.log(backupTimer(schedule, new Date()).trimEnd());
DENO
  grep -Fxq 'OnCalendar=*-*-* *:00/15:00 UTC' "$candidate"
  systemd-analyze --user verify "$candidate"
  if ! cmp -s -- "$candidate" "$timer"; then
    sed 's|^OnCalendar=\*-\*-\* \*:00/15:00 UTC$|OnUnitInactiveSec=15min|' "$candidate" | cmp -s -- - "$timer"
    if [[ -e $before ]]; then cmp -s -- "$timer" "$before"; else cp -p -- "$timer" "$before"; fi
    if [[ -e $after ]]; then cmp -s -- "$candidate" "$after"; else cp -p -- "$candidate" "$after"; fi
    temporary=$(mktemp -- "$timer.backup-repair.XXXXXX")
    trap 'rm -f -- "$temporary"' EXIT
    install -m "$(stat -c %a -- "$before")" -- "$after" "$temporary"
    cmp -s -- "$before" "$timer"
    mv -T -- "$temporary" "$timer"
    cmp -s -- "$after" "$timer"
    sha256sum -- "$before" "$after" "$timer"
  fi
  systemctl --user daemon-reload
  systemctl --user show weekly-backup.timer -p FragmentPath -p DropInPaths -p NeedDaemonReload \
    -p TimersCalendar -p TimersMonotonic
)
~~~

Require the exact approved weekly expression and `*-*-* *:00/15:00 UTC` in the loaded `TimersCalendar` property with the expected fragment and drop-ins. The migrated base has `OnBootSec` and `OnStartupSec` as its only monotonic settings. Rearm and verify a natural dispatch in step 6. An expired boot or startup time may leave `NextElapseUSecMonotonic=0`. The quarter-hour realtime deadline remains the relevant one.

If rolling back this migration, first pause the timer in standard step 8. Restore its prior bytes only when the fragment still matches the before or after snapshot. If neither snapshot exists, skip this block. Later edits require specific reconciliation.

~~~bash
(
  set -euo pipefail
  timer="$unit_dir/weekly-backup.timer"
  before="$rollback/oracle-timer.before"
  after="$rollback/oracle-timer.after"
  [[ -f $timer && ! -L $timer && -O $timer && -f $before && ! -L $before ]]
  test "$(systemctl --user show weekly-backup.timer -p ActiveState --value)" = inactive
  if cmp -s -- "$before" "$timer"; then exit 0; fi
  [[ -f $after && ! -L $after ]]
  cmp -s -- "$after" "$timer"
  temporary=$(mktemp -- "$timer.backup-repair.XXXXXX")
  trap 'rm -f -- "$temporary"' EXIT
  cp -p -- "$before" "$temporary"
  cmp -s -- "$after" "$timer"
  mv -T -- "$temporary" "$timer"
  cmp -s -- "$before" "$timer"
)
~~~

## Standard deployment and rollback

The old watchdog only queued a changed combined status and sent it to the Mac's `terminal-notifier` over SSH. The Pi ledger had 70 records with zero pending, most recently marked delivered on November 1, and subsequent unchanged failures produced no new sends. The SSH exit records establish the old publisher's result. Device notification receipt needs independent confirmation.

1. **Build and verify the exact archive on both hosts.** On the build host, bind `revision` to the full accepted commit from the handback. Archive only tracked runtime input from that commit and retain the SHA-256 separately. If the release handoff already supplies these files, use that archive and its authenticated digest. Use separate protected stages created with `stage=$(mktemp -d /var/tmp/backup-repair.XXXXXX)` on the Pi and VPS. Copy the two files using the existing authenticated, host-key-verified access profiles. Send the 64-character archive digest to the operator in the authenticated handback. The candidate runs from the Pi deployment and the immutable VPS runtime. Leave both Git checkouts, including the VPS main checkout and its private edits, in place.

   ```sh
   set -euo pipefail
   umask 077
   test "$(git rev-parse HEAD)" = "$revision"
   build=$(mktemp -d /var/tmp/backup-repair-build.XXXXXX)
   git archive --format=tar --output="$build/controller.tar" "$revision" -- \
     deno.json scripts config BACKBLAZE-DIRECT-BACKUP.md DECISIONS.md \
     ONLINE-BACKUP-CONTRACT.md RECOVERY-PROCEDURE.md BACKUP-REPAIR-RUNBOOK.md
   (cd "$build" && sha256sum controller.tar > controller.tar.sha256)
   ```

   On each host use its normal account and its own stage containing both archive files. Set `revision` and `expected_archive_sha256` to the identical authenticated handoff values on each host. Confirm the expected host and user before continuing.

   ```bash
   set -euo pipefail
   umask 077
   uname -nsmr
   cd "$stage"
   sha256sum --check --strict controller.tar.sha256
   test "$(sha256sum controller.tar | cut -d' ' -f1)" = "$expected_archive_sha256"
   case "$(id -un)" in
     pi) git_command=(/usr/local/bin/safepi git) ;;
     codex) git_command=(git) ;;
     *) exit 1 ;;
   esac
   test "$("${git_command[@]}" get-tar-commit-id < controller.tar)" = "$revision"
   mkdir -m 0700 tree
   tar --extract --file controller.tar --directory tree --no-same-owner
   ```

2. **Pause the three Pi schedules.** On the Pi set `controller=/home/pi/ops/weekly-backup-controller`, confirm `id -un` reports `pi`, and record enabled and active states of the three timers before stopping dispatch. Inspect service paths, `WorkingDirectory`, drop-ins and queued jobs. Wait for all users of the deployment to finish. Leave any active backup on its pinned release and settle its custody before cutover.

   ```sh
   set -euo pipefail
   umask 077
   controller=/home/pi/ops/weekly-backup-controller
   test "$(id -un)" = pi
   cd "$controller"
   uname -nsmr
   test -x /usr/bin/gpgconf
   test -x /usr/bin/timeout
   /usr/bin/python3 -IS -c 'import socket; assert hasattr(socket, "SO_PASSCRED") and hasattr(socket, "SCM_CREDENTIALS")'
   systemctl --user show weekly-backup.timer backblaze-file-backup.timer weekly-backup-watchdog.timer \
     -p Id -p UnitFileState -p ActiveState -p SubState | tee "$stage/timers-before.txt"
   systemctl --user list-timers --all
   systemctl --user disable --now weekly-backup.timer backblaze-file-backup.timer weekly-backup-watchdog.timer
   systemctl --user show weekly-backup.service backblaze-file-backup.service weekly-backup-watchdog.service \
     -p FragmentPath -p DropInPaths -p WorkingDirectory -p ActiveState -p SubState -p MainPID -p ControlPID -p Result
   systemctl --user list-jobs
   ```

3. **Derive the install list and manifests.** Compare the live `.private/reports/pi-session-deployment.json` and `.private/backblaze-deployment.json` `sourceRevision` values privately. Verify the installer receipt's managed files against the live tree. Verify the top-level release's `files` hashes against that revision's immutable source under `.private/file-backup/runtime/releases/<top-level-revision>/` or its independently retained, verified release archive. Compare live controller bytes to the installer receipt rather than assuming the top-level label selects the current Pi source. Independently record the top-level release revision, selector revision, receipt revision, any immutable active B2 job revision and the old unit fragments. Resolve any contradictions before installation. The B2 loader checks the selector and private receipt for the same revision, then rehashes the recursive source closure. Its immutable release is distinct from both the top-level manifest and the controller files.

   ```sh
   top_revision=$(jq -er '.sourceRevision | select(test("^[0-9a-f]{40}$"))' "$controller/release.json")
   top_source="$controller/.private/file-backup/runtime/releases/$top_revision"
   # Use the separately verified historical source root if this revision is archived elsewhere.
   jq -er '.files[] |
     if (.path | test("^scripts/[A-Za-z0-9_.-]+\\.ts$")) and (.sha256 | test("^[0-9a-f]{64}$"))
     then "\(.sha256)  \(.path)" else error("Invalid historical manifest entry") end
   ' "$controller/release.json" > "$stage/top-before.sha256"
   (cd "$top_source" && sha256sum --check --strict --status "$stage/top-before.sha256")
   ```

   The archive ships `config/backup-repair/derive.ts`. Run it from the extracted archive's staging directory. It derives the install paths, revision-bound manifest and hash map from the trusted staged source. It covers the functional entry points and their literal TypeScript import closures, and omits the live exclusions and runtime state.

   ```bash
   (
     cd "$stage"
     /usr/local/bin/safepi deno run --cached-only --allow-read=. --allow-write=. \
       "$stage/tree/config/backup-repair/derive.ts" "$revision"
   )
   ```

4. **Install the VPS runtime and cut over under the Pi controller lock.** On the Pi, confirm the live gate is absent and the B2 controller's current worker, verifier, bridge and pruner are settled. For any exact retained source job, check its current VPS boot and unit invocation against its terminal receipt, empty cgroup and escaped process inventory, zero open pipeline handles and pending operations, and free source lock at `/var/tmp/arch-vps-file-backup/source.lock`. An absent unit alone is incomplete evidence. Resolve any unsettled gate through its exact recorded recovery path before changing files or selectors.

   On the VPS, use the already checked archive in its own protected stage. Confirm the normal non-root account and VPS identity, the free source lock and settled backup custody, and the prior immutable release hashes. The installer validates the new revision's entire import closure against the derived manifest. It builds the new tree beside its final directory, verifies every file, flushes the staged files, and publishes the directory atomically without overwriting an existing revision. The runtime and release directories, including `scripts/`, are root:root mode 0700. Every release file, including the manifest, is root:root mode 0600. A rerun verifies identical bytes and modes. Preserve the prior immutable release and configuration selections for rollback.

   ```bash
   test "$(id -un)" = codex
   uname -nsmr
   (
     cd "$stage"
     nice -n 19 /usr/local/bin/deno run --cached-only --allow-read=. --allow-write=. \
       "$stage/tree/config/backup-repair/derive.ts" "$revision"
   )
   sudo -n /bin/bash "$stage/tree/config/backup-repair/install-vps-release.sh" \
     "$stage" "$revision" /var/tmp/arch-vps-file-backup-runtime/releases
   ```

   Continue on the Pi after the VPS helper confirms the exact revision. Create the rollback directory beneath the existing private controller directory and run the archive's `config/backup-repair/cutover.sh`. It holds the existing lock inode, checks the gate, saves the exact original files and receipt metadata, verifies staged and live hashes, publishes the marked candidate, and rechecks the installed manifests. Existing controller files retain their modes, new source is mode 0600, and the Pi user unit fragments use 0644. The helper keeps receipt fields including preserved exclusions and updates the B2 selector revision alone. Keep the rollback directory protected and accessible through acceptance.

   ```sh
   rollback=$(mktemp -d "$controller/.private/backup-repair-rollback.XXXXXX")
   unit_dir=/home/pi/.config/systemd/user
   bash "$stage/tree/config/backup-repair/cutover.sh" install "$stage" "$controller" "$unit_dir" "$rollback" "$revision"
   systemd-analyze --user verify \
     "$unit_dir/weekly-backup.service" "$unit_dir/backblaze-file-backup.service" \
     "$unit_dir/weekly-backup-watchdog.service"
   systemctl --user daemon-reload
   systemctl --user cat weekly-backup.service backblaze-file-backup.service weekly-backup-watchdog.service
   jq -se --arg revision "$revision" 'length == 3 and all(.[]; .sourceRevision == $revision)' \
     "$controller/release.json" "$controller/.private/backblaze-deployment.json" \
     "$controller/.private/reports/pi-session-deployment.json"
   ```

   A partial copy leaves the timers paused and the snapshot available. The B2 runner materializes the revision-specific Pi release under `.private/file-backup/runtime/releases/<revision>/` using its current installer. The source job installer verifies the published VPS release before creating its own immutable job artifacts. Keep previous immutable paths, source job bindings and the three old manifests. The guest configuration stays byte-for-byte intact. The candidate does not use `guest.activityScriptPath`, whether missing or still set to either historical path.

5. **Check the Oracle claim and notification route.** If a legacy Oracle claim is still `started`, read the claim at `.private/backup-scheduled-window.json`, current schedule at `.private/backup-schedule.json`, runtime journal at `.private/backup-runtime.json`, and controller policy at `.private/backup-controller.json` on the Pi using its private permissions. Confirm the old claim is a weekly claim and its recorded `approvedSchedule` matches the current approved fields, including any acceptance window. Its `windowId` and `periodId` must be the same approved civil period at its `updatedAtUtc` and that period must be at least 13 hours past its start. Confirm `claim.previousCycleSuffix === runtime.cycle.suffix`, `cycle.mode === "online"`, `cycle.phase === "complete"`, and the cycle was updated before the claim. Confirm the same source, group, and standing approval in the journal and configuration. Read the exact home-region group backup inventory and prove the old group's recorded FULL pair remains AVAILABLE, the source is RUNNING, and there is no newer or ambiguous group operation since the old journal checkpoint. Recheck gate, workers and locks. The new scheduler reconciles and archives the exact legacy claim under the shared lock before a fresh attempt. Leave the live claim and journal in place for that proof. If the run reports `SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE` or `SCHEDULED_CLAIM_CUSTODY_OVERDUE`, retain both records and inspect the `SCHEDULED_CLAIM_CHECK_FAILED` code in the originating service journal to identify the refused check. Use the separate documented procedure for an expired one-time acceptance claim. [Troubleshooting](06-TROUBLESHOOTING.md#scheduled-backup-requires-claim-reconciliation)

   The existing notification config stays at `.private/backup-notification.json`, mode 0600. Missing config and the valid legacy Mac config migrate to `https://ntfy.pavlovcik.com/alerts`. To override, set `{"destination":"https://ntfy.pavlovcik.com/alerts"}` with the intended HTTPS server/topic. The destination is one HTTPS topic URL without embedded credentials, query, or fragment. The existing ledger is `.private/backup-alerts.json`. A first refusal is queued immediately, repeated observations remain one incident per stream, and reminders are due every six hours while the streams remain unhealthy. Failed sends stay pending with a 15-minute retry interval through the existing timers. For an alert due during the watchdog invocation in step 7, inspect the report and ledger for its send receipt and confirm arrival on a device subscribed to that topic. An unhealthy watchdog can exit nonzero even when ntfy confirmed the alert.

   Before enabling any timer, use [Verify and migrate invocation arguments](#verify-and-migrate-invocation-arguments) to check every effective scheduled command and stop-post handler. The cutover replaces the unit fragments and keeps existing drop-ins, including older custom notification overrides.

6. **Rearm Oracle and verify the pair.** Migrate the Oracle timer with the [guarded fragment update](#migrate-the-oracle-retry-timer) before enabling it. For the normal three-timer rollout, enable and start the Oracle timer first. Restore any deliberately disabled timer to its recorded state. The persistent calendar can dispatch a catch-up. If an immediate readback is required and catch-up did not dispatch, start `weekly-backup.service` once. If a start reports failure, review the fresh service result and journal before continuing.

   ```bash
   systemctl --user enable --now weekly-backup.timer
   # If immediate readback is needed, start only when catch-up did not dispatch.
   systemctl --user start weekly-backup.service
   # Record the next realtime elapse and LAST after the invocation settles.
   journalctl --user -u weekly-backup.service --no-pager -n 40
   systemctl --user show weekly-backup.service -p Result -p ActiveState -p SubState
   systemctl --user show weekly-backup.timer -p ActiveState -p SubState -p TimersCalendar -p NextElapseUSecRealtime
   systemctl --user list-timers --all weekly-backup.timer
   ```

   Require the next deadline within the quarter-hour cadence and one-minute accuracy. After the next natural calendar dispatch, record the advanced `LAST` and its matching service journal event. A gate condition can defer that invocation. Review a later natural dispatch when the gate is clear to prove a real scheduler recheck.

   Wait for the invocation to settle before enabling Backblaze. Verify the current-period runtime and claim are complete. A satisfied period needs only a recheck. For a new capture, query the current home-region OCI inventory for the exact FULL/AVAILABLE volume group, both expected 50/150 GB source members, timestamps, home region and free slots. Confirm the instance stayed `RUNNING` and the saved `sourceContinuityBeforeCapture` and `sourceContinuityAfterCapture` match boot and required-service identities. This establishes `METADATA_PROVED`. A boot restore requires its separately approved drill.

7. **Rearm Backblaze, let retention settle, then start the watchdog once.** Repeat the capture timer sequence for Backblaze after Oracle acceptance. A persistent catch-up invocation counts as the Backblaze service's one start. The active fifteen-minute timer handles reconciliation while a genuine job is running. Let a regular retention operation settle through the normal controller if it holds the gate.

   ```bash
   systemctl --user enable --now backblaze-file-backup.timer
   # Run this start only if enabling the timer did not dispatch the service.
   systemctl --user start backblaze-file-backup.service
   # Read the journal and timestamps after the invocation has settled.
   journalctl --user -u backblaze-file-backup.service --no-pager -n 40
   systemctl --user show backblaze-file-backup.service -p Result -p ActiveState -p SubState -p InactiveEnterTimestampMonotonic
   systemctl --user show backblaze-file-backup.timer -p ActiveState -p SubState -p TimersMonotonic -p NextElapseUSecMonotonic -p NextElapseUSecRealtime
   ```

   Check the Backblaze timer has a fresh service inactivity timestamp and a monotonic deadline around 15 minutes later within its one-minute accuracy. `enable --now` activates the timer and `Persistent=true` covers calendar catch-up. A service entering inactivity supplies the new monotonic anchor. Prove that `LAST` advances on a natural dispatch and the service journal records that invocation. [systemd timer directives](https://www.freedesktop.org/software/systemd/man/252/systemd.timer.html)

   After Backblaze and retention settle, require a current-period verified receipt and clear gate before starting the watchdog. Its trigger is hourly. Read the two reports from the same settled watchdog invocation in the service journal. The scheduled Backblaze service can update its report file between checks. A persistent catch-up counts if its fresh journal result meets the same checks.

   ```bash
   cd "$controller"
   test ! -e .private/backup-controller-gate.json && test ! -L .private/backup-controller-gate.json
   since=$(date -u +%s)
   systemctl --user enable --now weekly-backup-watchdog.timer
   # Run this start only if enabling the timer did not dispatch the service.
   systemctl --user start weekly-backup-watchdog.service
   # Read the timer and report after the watchdog invocation has settled.
   systemctl --user show weekly-backup-watchdog.timer -p ActiveState -p SubState -p NextElapseUSecRealtime
   systemctl --user list-timers --all weekly-backup.timer backblaze-file-backup.timer weekly-backup-watchdog.timer
   journalctl --user -u weekly-backup-watchdog.service --since "@$since" --no-pager -o cat |
     jq -eRs --argjson since "$since" '
       def observed_since:
         (.observedAtUtc | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601) >= $since;
       [split("\n")[] | fromjson? | select(type == "object" and has("oracle") and has("b2"))] |
       length == 1 and (.[0] |
         .oracle.status == "ACCEPTED_BACKUP_CURRENT" and
         (.b2.status | startswith("B2_BACKUP_CURRENT:")) and
         all(.oracle, .b2; .healthy == true and observed_since))
     '
   ```

   An idle-arm service start before the next weekly window may only recheck the already accepted period. Verify the repair during the next naturally admitted Backblaze job and preserve its exact revision and request evidence. Require a complete independent cloud reconstruction and decryption, all seven verified archives, the exact accepted receipt and root in the catalog, controller phase `COMPLETE`, settled worker, verifier and keeper, and a clear gate after normal retention. Preserve runtime acceptance and the installer receipt hash together in the operator's protected evidence. The managed receipt remains byte-bound to the rollback snapshot. Archive verification supplies `decryptedRestoreProved`. An authorized boot drill supplies machine boot restoration evidence.

8. **Roll back from settled custody.** Pause the same three schedules and repeat the lock, gate, service and remote custody checks in steps 2 and 4. If an operation began on the candidate, reconcile its journal and immutable request on that revision first. Preserve accepted backups, journals, gates, catalog, notification ledger and private configuration.

   Restore any migrated notification drop-ins using the guarded rollback in [Verify and migrate invocation arguments](#verify-and-migrate-invocation-arguments). If the Oracle timer changed, restore its saved fragment using the [timer rollback](#migrate-the-oracle-retry-timer) before reloading the units.

   ```bash
   bash "$stage/tree/config/backup-repair/cutover.sh" rollback "$stage" "$controller" "$unit_dir" "$rollback" "$revision"
   systemctl --user daemon-reload
   systemctl --user cat weekly-backup.service backblaze-file-backup.service weekly-backup-watchdog.service
   ```

   The rollback checks each managed file against the saved snapshots, restores the former bytes and modes, and preserves candidate additions in the rollback directory. Verify the old receipt, selector, top-level manifest and effective unit paths. The command can restore the files even while the retired daemon is unavailable. The historical `bedf34d` configuration used `/home/codex/ops/weekly-backup-controller/backup-guest-activity.ts`. The historical `a376e94` configuration used `/home/codex/repos/0x4007/oracle-free-arch-vps/scripts/backup-guest-activity.ts`. Either private configuration remains valid for forward installation. If the restored release enforces that retired requirement, keep all three backup timers paused. To resume the schedules, install a checked release with the current six-service contract and apply steps 6 and 7. Preserve any new refusal evidence for exact-job diagnosis.

## Backblaze retention rollout

Use the standard deployment procedure above through step 4. Keep the Backblaze service and its timer paused during the key and policy changes. Preserve the existing controller lock inode, accepted catalog and all retirement journals. Only the supervisor runs these commands against the Pi and Backblaze.

1. **Install the owner's existing account master key.** Use the standard archive cutover on both hosts and verify the Pi install receipt before running the installer. On the Pi as `pi`, load `BACKBLAZE_MASTER_KEY_ID` and `BACKBLAZE_MASTER_KEY` from the owner's existing synced environment in a private shell with tracing off. Keep both values out of arguments, printed output and the transcript.

   ```bash
   cd /home/pi/ops/weekly-backup-controller
   test "$(id -un)" = pi
   command -v deno >/dev/null
   test ! -e .private/file-backup/retention-key.json && test ! -L .private/file-backup/retention-key.json
   bash config/backup-repair/install-b2-credential.sh install
   ```

   The deployment normally uses the one writer credential for capture, verification and retention. If an explicit `retention-key.json` exists, the controller still uses it for retention and reports an error if it cannot validate that file. To switch that prior installation to the master key for both roles, preserve the explicit key privately and move it out of the configured path only under the same settled-custody and controller lock checks. The installation command changes only `accessKeyId` and `secretAccessKey` in `.private/b2-file-backup.json`. It holds the existing lock, verifies settled local and source gates, proves the credential with bounded read-only authorization and bucket identity calls, and writes mode `0600` config and rollback evidence. A nonzero exit reports a fixed reason. Keep the service and timer paused while correcting it.

   The runtime validates the configured ID against the fixed `pavlovcik-arch-vps-backups` name and proves the pair with Backblaze. The master key grants account-wide authority. Keep the exact bucket and writer-prefix checks, upload-age grace, plan-first, exact object verification and accepted-catalog protection in force. A separate existing retention key still needs bucket-wide metadata scope, `listFiles` for version and unfinished-file listings, `writeFiles` for parts listing and cancellation, and `deleteFiles` for exact versions. [Application keys](https://www.backblaze.com/docs/cloud-storage-application-keys) [List buckets](https://www.backblaze.com/apidocs/b2-list-buckets)

   Complete the release install on the VPS with the standard deployment procedure. The normal Pi controller retains the pinned writer credential in private `job.settings.B2Settings`. The Pi copies each selected credential through the existing authenticated installer into root-owned mode-`0600` `settings.json` inside each new immutable VPS job under `/var/tmp/arch-vps-file-backup-runtime/jobs/<job-id>/`. Older job directories retain their pinned settings. Leave settled historical directories in place. Revoking their older scoped key has no effect on new jobs, and any old invocation still eligible for continuation must settle before revocation.

   Until the old key is revoked, use the exact saved config only if a rollback is required. Pause the services and settle custody again, then run `bash config/backup-repair/install-b2-credential.sh rollback` from the installed Pi controller directory before reverting its source files. The command verifies the current config still matches the installed snapshot and restores the previous private bytes. After revocation, a local rollback cannot restore server-side access for that scoped key.

2. **Verify the live catalog, then review a read-only plan before opting into deletion.** Keep execution disabled while doing the initial review. The controller defaults to the policy below when `.private/file-backup/retention-policy.json` is absent. Each property is optional. Upgraded controllers ignore the old deletion fraction. On the next scheduled retention run, a plan previously blocked by that limit is superseded by a fresh plan using the current execution setting. Existing deployed four-generation retention records and old receipts cannot opt into execution. The manual catalog command checks only exact catalog objects with matching provider IDs, names, lengths and applicable hash metadata. It leaves the bucket untouched even when the execution flag is enabled and does not launch a capture or clean source scratch. Verification does not download or decrypt archive payloads.

   ```json
   {
     "keepAccepted": 2,
     "orphanGraceHours": 72,
     "cleanLegacyOrphans": false,
     "execute": false
   }
   ```

   From the deployed Pi controller directory, use the same managed invocation for both commands. Each invocation reconciles one bounded slice. If it returns a running status, keep the exact transaction and rerun that command after its source unit progresses, or let the existing Backblaze service reconcile it. The commands print JSON. Exit 75 means an in-progress slice, exit 0 means the requested check finished, and exit 1 means a refusal or failure. Inspect `reason` and `message` on a refusal. Each command writes only its own report and supporting transaction evidence. The normal backup health file is `.private/reports/backblaze-file-backup.json`. Retention stays fenced while the exact source gate is held. A settled normal plan-only report allows the next due backup to start.

   ```bash
   set -euo pipefail
   umask 077
   cd /home/pi/ops/weekly-backup-controller
   verification=$(/usr/local/bin/safepi deno run --no-prompt --allow-read=.,.private \
     --allow-write=.private --allow-run --allow-sys=uid --allow-net \
     scripts/verify-backblaze-catalog.ts) || {
     status=$?
     printf '%s\n' "$verification"
     exit "$status"
   }
   printf '%s\n' "$verification"
   verification_txn=$(printf '%s\n' "$verification" | jq -erRs '
     [split("\n")[] | fromjson? | select(.status == "B2_RETENTION_CATALOG_VERIFIED") |
       .retentionTransactionId] | if length == 1 then .[0] else empty end
   ')

   november=generation-61d5c174-45ff-4d7d-baec-57d06da81e89
   october=generation-0846ac72-2994-4b1e-8629-9cab95462b3e
   jq -e --arg txn "$verification_txn" --arg november "$november" --arg october "$october" '
     .transactionId == $txn and .status == "B2_RETENTION_CATALOG_VERIFIED" and .healthy and
     .summary.damagedCaptureIds == [] and
     (.checkedCaptureIds | index($november) != null and index($october) != null)
   ' .private/reports/backblaze-catalog-verification.json

   planning=$(/usr/local/bin/safepi deno run --no-prompt --allow-read=.,.private \
     --allow-write=.private --allow-run --allow-sys=uid --allow-net \
     scripts/plan-backblaze-retention.ts) || {
     status=$?
     printf '%s\n' "$planning"
     exit "$status"
   }
   printf '%s\n' "$planning"
   planning_txn=$(printf '%s\n' "$planning" | jq -erRs '
     [split("\n")[] | fromjson? |
       select(.status == "B2_RETENTION_PLAN_ONLY" or .status == "B2_RETENTION_ORPHANS_PRESENT") |
       .retentionTransactionId] | if length == 1 then .[0] else empty end
   ')
   report=.private/reports/backblaze-retention.json
   jq '{transactionId,observedAtUtc,status,reason,message,policy,plan,retainedCaptureIds,summary}' "$report"
   plan=$(jq -er '.plan.path | select(test("^\\.private/file-backup/retention/[0-9a-f-]{36}/plan\\.json$"))' "$report")
   test "$(sha256sum "$plan" | cut -d' ' -f1)" = "$(jq -er '.plan.sha256' "$report")"
   jq -e --arg txn "$planning_txn" --arg november "$november" --arg october "$october" '
     .transactionId == $txn and .policy.execute == false and .summary.blockReason == null and
     .summary.damagedCaptureIds == [] and
     (.retainedCaptureIds | index($november) != null and index($october) != null)
   ' "$report"
   jq '{retainedCaptureIds,retiredCaptureIds,evidence,summary}' "$plan"
   ```

   Confirm both named IDs and the transaction time before enabling execution. The report points to a private mode-`0600` plan with each candidate's exact identity, category, counts, bytes and eligibility evidence. Review version and unfinished-part bytes and the totals for unclassified or foreign objects. A damaged accepted generation raises an urgent alert with its ID. Keep intact older fallback entries while damage exists. A separately approved boot restore is still required for machine boot proof.

   A plan-only report can flag orphans while deletion is disabled. Review a candidate individually with `jq '.candidates[] | select(.reason == "UNACCEPTED_V2")' "$plan"` on the Pi. Share only counts, categories and the allowed named generation IDs. The controller state contains credential-bearing job settings. Every report and operator command above uses an allowlisted projection.

   Check the installed policy before the first normal service start because a private policy can persist across a release rollback. Keep both gates settled and the timers paused. A valid absent policy or a valid policy with execution disabled permits the health check. On refusal, leave the service paused and inspect the private policy.

   ```bash
   /usr/local/bin/safepi deno run --no-prompt --cached-only --allow-read=.,.private - <<'DENO' || exit "$?"
   import { backupV2RetentionPolicy } from "./scripts/backup-v2-controller.ts";
   import { B2_RETENTION_POLICY_PATH } from "./scripts/backup-v2-retention-report.ts";
   import { realPrivateSeam } from "./scripts/backblaze-file-backup.ts";
   try {
     const info = await Deno.lstat(B2_RETENTION_POLICY_PATH).catch((error) => {
       if (error instanceof Deno.errors.NotFound) return undefined;
       throw error;
     });
     if (info && (!info.isFile || info.isSymlink)) throw new Error("Invalid policy file");
     const raw = await realPrivateSeam().read(B2_RETENTION_POLICY_PATH);
     if (backupV2RetentionPolicy(raw).policy.execute) throw new Error("Execution is enabled");
     console.log("B2_RETENTION_PLAN_ONLY_PROVED");
   } catch {
     console.error("B2_RETENTION_PLAN_ONLY_UNPROVED");
     Deno.exitCode = 1;
   }
   DENO
   ```

   Start the installed normal Backblaze service once to regenerate the report overwritten by the prior release. A fresh `B2_BACKUP_CURRENT` must match the actual current capture and its accepted receipt. For the November 18 rollout, the current accepted capture is the `november` generation checked above. If the weekly period already changed, wait for a genuinely accepted capture in the new period before claiming current health.

   ```bash
   observed_after=$(date -u +%s)
   systemctl --user start backblaze-file-backup.service
   jq -e --arg generation "$november" --argjson since "$observed_after" '
     .healthy == true and (.status | startswith("B2_BACKUP_CURRENT:")) and
     .generation == $generation and
     ((.observedAtUtc | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601) >= $since)
   ' .private/reports/backblaze-file-backup.json
   ```

   The watchdog reports catalog verification and retention separately under `.b2.maintenance`. An authorization, policy or plan failure remains visible there without changing the current accepted backup's health. Proven damage to the only current accepted capture makes backup health unhealthy. Keep both survivor generations protected while resolving a damage alert. Once the normal controller uses the master key and live verification and planning have passed with both survivors and settled custody, the owner can delete the exposed old scoped key in Backblaze.

3. **Enable execution only after reviewing the real plan and verifying both survivors.** Leave `cleanLegacyOrphans` off for the first execution. Enabling the flag starts a fresh transaction that builds and writes its own complete plan before any effect. In the Pi directory, run the following under the existing controller lock with the service and its timer paused.

   ```bash
   flock -n .private/backup-controller.lock bash -euo pipefail -c '
     umask 077
     gate=.private/backup-controller-gate.json
     test ! -e "$gate" && test ! -L "$gate"
     for file in .private/file-backup/retention/{controller-v2,catalog-controller-v2}.json; do
       if [[ -e $file ]]; then
         jq -e '\''(.phase == "PLAN_ONLY" or .phase == "COMPLETE")'\'' "$file" >/dev/null
       fi
     done
     policy=.private/file-backup/retention-policy.json
     candidate=$(mktemp "${policy}.XXXXXX")
     trap '\''rm -f -- "$candidate"'\'' EXIT
     if [[ -e $policy ]]; then
       jq '\''.execute = true'\'' "$policy" > "$candidate"
     else
       printf '\''%s\n'\'' '\''{"execute":true}'\'' > "$candidate"
     fi
     chmod 0600 "$candidate"
     mv -T -- "$candidate" "$policy"
   '
   systemctl --user start backblaze-file-backup.service
   journalctl --user -u backblaze-file-backup.service --no-pager -o cat -n 30
   jq '{status,reason,message,summary,retainedCaptureIds}' .private/reports/backblaze-retention.json
   ```

   Follow standard steps 5 through 7 to rearm existing schedules. A complete execution reports actual delete counts and bytes separately from prior removals reconciled as already absent. The transaction's private catalog retirement record preserves the preimage. A partial run retains the exact plan, mutation intent and source journal. To retry a transient failure, run the same existing service with that transaction, policy and credentials intact. After a catalog damage or identity mismatch, resolve the cause with the read-only verification command and retain all receipts. Avoid rerunning deletion with a new plan over an unsettled partial transaction. Verify both designated survivors again after the first execution. Before any rollback to a historical four-generation release, leave its Backblaze service paused until the supervisor explicitly reviews the retired legacy deletion path and catalog. That release predates the opt-in flag.

   For a later legacy cleanup review, put reviewed authority in the private policy. For a settled old direct-v1 capture outside the accepted catalog, `retiredLegacyCaptures` may list exact `captureId`, ISO UTC `retiredAtUtc` and SHA-256 `evidenceSha256` for the operator's ownership and retirement record. For an explicitly retired historic Restic repository, `retiredRestic` can identify its exact `prefix`, `retiredAtUtc` and `evidenceSha256`. Only recognized names under that reviewed path are eligible after the grace period. An active or unknown job or a live accepted reference still protects its data. Plan those changes and review before setting `cleanLegacyOrphans: true`.

### Native B2 lifecycle rules

Use the controller for the deployed shared backup namespaces. A native rule cannot verify catalog IDs, active custody, the upload-age grace for hidden data, or the private plan and delete journal. A retained exact version can have been hidden by a later upload or an explicit hide. A native one-day hidden rule can therefore remove a retained older version, and the one-day clock starts at hiding, not original upload. Backblaze applies lifecycle rules daily and uses the shortest value where matching prefixes overlap. Do not add a rule for `""`, `restic/`, `restic/backup-v2/`, or `restic/direct-v1/`.

A separately approved, isolated, retired prefix can use the exact rule below only after the operator verifies the prefix has no accepted references, active writers or ongoing uploads, all versions already satisfy the configured upload grace, and any overlapping rule leaves the same limits. Replace the placeholder with that exact verified prefix. The cancellation value is the configured upload grace rounded up to whole days (3 for the default 72 hours). The hidden rule removes hidden versions on a later daily pass once one day hidden. It does not age out current visible versions. Keep automatic hiding null. No native rule is required for the current active bucket paths. Only the supervisor can update a lifecycle rule with the appropriate separate bucket settings authority. [B2 lifecycle rules](https://www.backblaze.com/docs/cloud-storage-lifecycle-rules) [Update bucket](https://www.backblaze.com/apidocs/b2-update-bucket)

```json
[
  {
    "fileNamePrefix": "<reviewed-isolated-retired-prefix>/",
    "daysFromStartingToCancelingUnfinishedLargeFiles": 3,
    "daysFromHidingToDeleting": 1,
    "daysFromUploadingToHiding": null
  }
]
```

### Upload-size proposal

No exclusions change in this release. The following VPS numbers are allocated disk bytes from a bounded `nice -n 19 du -sx -B1` pass as `codex` on 2026-11-18. They are neither encrypted archive sizes nor bucket inventory.

| Candidate | Observed allocated bytes | Restore consequence |
| --- | ---: | --- |
| Worktree `.data` under seven accessible repo worktrees | 18,583,552 | `/home/codex/repos` already covers these paths. Build artifacts must be regenerated. Private app repos excluded from the observation were skipped. No further upload saving from a nested exclusion. |
| User cache, Codex cache and Codex downloaded packages | 2,884,886,528 + 85,565,440 + 1,954,066,432 | Existing exclusions already cover these. Restore repopulates download/cache data. Codex sessions and config remain covered. |
| Pacman package cache | 1,012,047,872 | Already excluded. Restore retains the package database and redownloads package archives as needed. |
| `/var/tmp/arch-vps-file-backup*` | Unmeasured with ordinary user access | `/var/tmp` already covers backup scratch and immutable source runtimes. Restore reinstalls the checked release and recreates task scratch. Live recovery does not depend on copied temporary directories. |
| `~/.bun/install/cache` and `~/.cargo/registry/cache` | 845,766,656 + 89,337,856 | Candidates for a later exclusion after reviewing package sources. Restore redownloads registries and package caches, so offline or retired packages lose the local copy. Keep credentials and non-cache toolchain state. |
| `~/.cargo/registry/src` and `~/.npm/_npx` | Cargo source timed out in the bounded pass; npm 8,192 | Registry source may contain local modifications. Review ownership before excluding. npm temporary packages can be reinstalled, with negligible observed saving. |
| Docker image/build layers and containerd overlay data | Unmeasured with ordinary user access | Keep writable layers, volumes and stateful container data. Exclude only confirmed reproducible image/build-cache subtrees after an operator measures them and proves image redeploy or pull by digest. A whole Docker/containerd exclusion would lose local container state. |


### November 30 capture size and exclusion candidates

The accepted November 17 verifier receipt totals 23,760,542,311 ciphertext bytes across seven archives. The main contributors were the live root (19,447,022,524 bytes), Oracle root (3,813,378,118 bytes) and staging boot (494,424,903 bytes). The November 30 worker recorded 54,410,567,680 source bytes and sealed EOF at 17,688,393,153 ciphertext bytes, all in the root role. That root was 1,758,629,371 bytes smaller (9.04%). The job stopped before the other six roles and produced no complete capture total. Both requests carried the same source configuration hash.

Metadata-only spot measurements on November 30 found 3,454,857,216 allocated bytes in Codex sessions and 266,706,944 in archived sessions. Keep both, the databases, and their WAL/SHM files in scope. A shallow count of Rust toolchain binaries and compiled libraries found 1,079,504,896 bytes, and two installed Claude executables occupied 625,541,120 bytes. Restore requires the installed tools or a working equivalent. The bounded search of `/home/codex/Documents/Codex` saw at least 547,086,336 bytes. The named `backup-r9/scratch` held about 20 MB of previous-round evidence and releases, excluding this investigation. Directory allocation and encrypted upload size measure different things. These figures cover the measured paths only.

| Proposed literal exclusion for supervisor approval | Measured allocated bytes | Restore consequence |
|---|---:|---|
| `/home/codex/.bun/install/cache` | At least 940,580,864 | Bun must redownload packages. Preserve any irreplaceable package version first. |
| `/home/codex/.cargo/registry/cache` | 89,653,248 | Cargo must redownload crate archives. Keep source trees and locally modified crates. |
| `/home/codex/.codex/plugins/cache` | 59,097,088 | Consider only after proving the pinned plugins can be reinstalled. Preserve private and retired plugin sources. |

The release makes no exclusion change. Keep handbacks and release archives that have no other recovery copy. The approved minimum already omits `/home/codex/repos` and `/var/tmp`, including the generation scratch. Leave the failed generation’s durable control and upload records available for reconciliation and ordinary retention.

## Use another ntfy hostname

The shipped Oracle and watchdog commands permit `ntfy.pavlovcik.com`. Editing only the private notification JSON is sufficient for a different topic at that host. For another host or port, use existing systemd user drop-ins with the exact corresponding permission. In these examples replace `alerts.example.net:443` with the permitted server including its port when nondefault. Preserve the archived source and manifest bytes.

For `systemctl --user edit weekly-backup.service`:

```ini
[Service]
ExecStart=
ExecStart=/bin/bash -c 'set -o pipefail; /usr/local/bin/safepi deno run --allow-read=.private --allow-write=.private --allow-run --allow-net=docs.oracle.com,alerts.example.net:443 scripts/alerting-backup-scheduled.ts "$$INVOCATION_ID" 2>&1 | cat'
ExecStopPost=
ExecStopPost=-/bin/bash -c 'set -o pipefail; [[ "$$SERVICE_RESULT" == success ]] || /usr/local/bin/safepi deno run --allow-read=.private --allow-write=.private --allow-net=alerts.example.net:443 scripts/backup-mac-alert.ts oracle-scheduled "$$INVOCATION_ID" 2>&1 | cat'
```

For `systemctl --user edit backblaze-file-backup.service`:

```ini
[Service]
ExecStopPost=
ExecStopPost=-/bin/bash -c 'set -o pipefail; [[ "$$SERVICE_RESULT" == success ]] || /usr/local/bin/safepi deno run --allow-read=.private --allow-write=.private --allow-net=alerts.example.net:443 scripts/backup-mac-alert.ts backblaze-scheduled "$$INVOCATION_ID" 2>&1 | cat'
```

For `systemctl --user edit weekly-backup-watchdog.service`:

```ini
[Service]
ExecStart=
ExecStart=/bin/bash -c 'set -o pipefail; /usr/local/bin/safepi deno run --allow-read=.private --allow-write=.private --allow-run=ssh --allow-net=alerts.example.net:443 scripts/backup-watchdog.ts "$$INVOCATION_ID" 2>&1 | cat'
```

Run `systemctl --user daemon-reload`, verify the effective invocation arguments below, then set the matching private HTTPS destination. Backblaze's main process retains the existing dynamic B2 endpoint permission.

### Verify and migrate invocation arguments

Run these checks as `pi` after the candidate daemon reload with the three timers paused. The default unit fragments already pass. If the effective check fails, use `cat` and `DropInPaths` to locate the existing directive that supplies each affected command. The `$$` in the unit passes a literal dollar sign through systemd so the Bash command can expand the service's invocation ID before starting safepi.

~~~bash
units=(weekly-backup.service backblaze-file-backup.service weekly-backup-watchdog.service)
systemctl --user show "${units[@]}" -p Id -p FragmentPath -p DropInPaths -p ExecStart -p ExecStopPost

check_backup_invocation() {
  local unit=$1 property=$2 effective command entry matched=0
  local argument='"$$INVOCATION_ID"'
  shift 2
  effective=$(systemctl --user show "$unit" -p "$property" --value) || return 1
  while IFS= read -r command; do
    for entry; do
      [[ $command == *"$entry "* ]] || continue
      if [[ $command != *"$entry $argument "* ]]; then
        printf '%s %s is missing the invocation argument\n' "$unit" "$property" >&2
        return 1
      fi
      matched=1
    done
  done < <(sed -E 's/\}[[:space:]]+\{/\}\n\{/g' <<< "$effective")
  if (( ! matched )); then
    printf '%s %s did not expose the backup command\n' "$unit" "$property" >&2
    return 1
  fi
}
verify_backup_invocations() {
  check_backup_invocation weekly-backup.service ExecStart \
    'deno task backup:scheduled' 'scripts/alerting-backup-scheduled.ts' &&
  check_backup_invocation weekly-backup.service ExecStopPost \
    'scripts/backup-mac-alert.ts oracle-scheduled' &&
  check_backup_invocation backblaze-file-backup.service ExecStart \
    'scripts/scheduled-backblaze-file-backup.ts' &&
  check_backup_invocation backblaze-file-backup.service ExecStopPost \
    'scripts/backup-mac-alert.ts backblaze-scheduled' &&
  check_backup_invocation weekly-backup-watchdog.service ExecStart \
    'deno task backup:watchdog' 'scripts/backup-watchdog.ts'
}
if verify_backup_invocations; then
  printf '%s\n' 'Invocation arguments verified'
else
  printf '%s\n' 'Keep the timers paused and inspect the effective overrides' >&2
  (exit 1)
fi
~~~

If migration is necessary, set `drop_in` to one exact existing Pi user drop-in identified above and run this block for each affected file. It adds the missing argument to the historical backup commands and preserves their flags, custom notification hostname and port, and other directives. For a differently formatted override, make the same single argument insertion in its existing effective command and use the same before and after snapshots. Keep the diff with the cutover evidence.

~~~bash
(
  set -euo pipefail
  umask 077
  : "${drop_in:?Set the existing drop-in path shown by systemctl}"
  relative=${drop_in#"$unit_dir/"}
  [[ "$relative" != "$drop_in" && "$relative" = *.conf &&
     -f "$drop_in" && ! -L "$drop_in" && $(realpath -e -- "$drop_in") == "$drop_in" ]]
  before=$rollback/ntfy-dropins-before/$relative
  after=$rollback/ntfy-dropins-after/$relative
  [[ ! -e "$before" && ! -L "$before" && ! -e "$after" && ! -L "$after" ]]
  candidate=$(mktemp -- "$drop_in.XXXXXX")
  trap 'rm -f -- "$candidate"' EXIT
  sed -E '
    /^ExecStart=/s@(deno task backup:(scheduled|watchdog)|scripts/(alerting-backup-scheduled|scheduled-backblaze-file-backup|backup-watchdog)\.ts)([[:space:]]+2>&1[[:space:]]*\|[[:space:]]*cat)@\1 "$$INVOCATION_ID"\4@
    /^ExecStopPost=/s@(scripts/backup-mac-alert\.ts (oracle-scheduled|backblaze-scheduled))([[:space:]]+2>&1[[:space:]]*\|[[:space:]]*cat)@\1 "$$INVOCATION_ID"\3@
  ' "$drop_in" > "$candidate"
  if cmp -s -- "$drop_in" "$candidate"; then exit 0; fi
  diff -u -- "$drop_in" "$candidate" || test "$?" -eq 1
  mkdir -p -- "$(dirname -- "$before")" "$(dirname -- "$after")"
  cp -p -- "$drop_in" "$before"
  chmod --reference="$before" -- "$candidate"
  cp -p -- "$candidate" "$after"
  cmp -s -- "$drop_in" "$before"
  mv -T -- "$candidate" "$drop_in"
)
~~~

After migrating every affected file, reload systemd and verify the effective arguments before proceeding to step 6.

~~~bash
systemctl --user daemon-reload
systemctl --user show "${units[@]}" -p Id -p DropInPaths -p ExecStart -p ExecStopPost
verify_backup_invocations
~~~

Keep the timers paused until the effective check passes and the allowed endpoint matches `.private/backup-notification.json`. During rollback, restore each touched drop-in only if its current bytes still match the saved migrated version. A later edit requires reconciling that exact file before rolling back. Apply this block to the same `drop_in` paths and then reload and inspect the restored effective commands as directed in step 8.

~~~bash
(
  set -euo pipefail
  relative=${drop_in#"$unit_dir/"}
  [[ "$relative" != "$drop_in" && "$relative" = *.conf &&
     -f "$drop_in" && ! -L "$drop_in" && $(realpath -e -- "$drop_in") == "$drop_in" ]]
  before=$rollback/ntfy-dropins-before/$relative
  after=$rollback/ntfy-dropins-after/$relative
  [[ -f "$before" && ! -L "$before" && -f "$after" && ! -L "$after" ]]
  cmp -s -- "$drop_in" "$after"
  candidate=$(mktemp -- "$drop_in.XXXXXX")
  trap 'rm -f -- "$candidate"' EXIT
  cp -p -- "$before" "$candidate"
  cmp -s -- "$drop_in" "$after"
  mv -T -- "$candidate" "$drop_in"
)
~~~
