# Online backups and tested independent recovery

Canonical lane: `weekly-backup-restore-cycle-g2f1e8856a4`, branch
`codex/weekly-backup-restore-cycle-g2f1e8856a4`. The controlling handoff is
`ONLINE-BACKUP-RECOVERY-HANDOFF-2026-09-06.md` in the repository root.

## Recovery evidence update, 2026-09-11

One clean unattended Backblaze reconstruction at runtime
`d462c6d159dc2103af3d94b703a61b530dfd051b` passed application acceptance on
September 11 at 11:43 UTC, followed by a separate visual desktop check. See
[the exact run and remaining limits](RECOVERY-ACCEPTANCE-2026-09-11.md).
Guest minute collection and the dated calendar observer are installed; complete
seven-day coverage, natural weekly accumulation and post-trial zero billing
remain pending. The following September 10 evidence remains historical.

The online Oracle group `arch-online-golden-20260908T061252Z` now has its own
accepted restore, eleven typed checks, visual desktop proof and completed
cleanup. Plan digest:
`fd665dbb9edc6ceff76313165c62d51b1763c50585225594f66a41ea1b3e350b`. This
supersedes the September 6 deferral and unproved status for that group only. It
does not transfer boot proof to later captures.

Independent Backblaze generation
`generation-a0f12b6f-6c4b-436a-b547-58090e39ae71` has direct cloud recovery
evidence: September 8 visual desktop proof and a separate September 9
application acceptance at runtime `6993583`. These are different boots, not one
combined acceptance run. Both recovery paths were operator-assisted. Use
[RECOVERY-PROCEDURE.md](RECOVERY-PROCEDURE.md) with a complete retained
revision; historical private operator scripts are not replay instructions.

Later cleanup proved three Oracle backup members and two free slots with
production unchanged. Runtime and kit deployment are revision-bound in their
receipts. Clean unchanged-bundle restoration, continued weekly history and
post-trial zero-bill observations remain unverified. The corrected audit proves
168 CPU hours, but unavailable guest memory/network telemetry prevents a full
idle-risk verdict. Dated observations below remain historical evidence, not
current missing-work claims.

## Running Oracle path

The Pi runs `backup-scheduled.ts` through the existing weekly service. Its normal
schedule remains Sunday 00:00 America/New_York. The shared controller lock also
serializes Backblaze work. The obsolete recovery timer is removed, with its
previous definition and runtime preserved privately. `backup-recovery.ts` only
reports legacy state; it cannot restart production.

The normal capture path has no guest stop, start, reboot, freeze or process-idle
operation. One FULL volume-group backup captures the existing 50 GB staging boot
and 150 GB Arch root volumes. Exact source, group and member identities establish
the recovery unit; matching display names do not. Provider-native capture is
crash-consistent, not proof of application transaction consistency.

Current continuity covers system Docker, Caddy, ShadowsocksR and Tailscale, and user VNC and Tailscale. Source acceptance also checks the boot files, required containers and served Guacamole application. [November 30 owner decision](DECISIONS.md#remove-the-remote-daemon-from-the-backup-contract--2026-11-30)

Creation intent and the returned group ID are saved before waiting. The waiter
allows `COMMITTED` while continuing to require `AVAILABLE` for acceptance. An
ambiguous create never authorizes a second request. Failed runs require explicit
reconciliation of the recorded object and journal. Complete legacy journals are
archived before conversion to online state, preserving the standing approval.

A separately approved one-time scheduler window permits live acceptance without
changing the weekly schedule or fabricating the clock. Its claim prevents a
second capture. Retention checks the accepted replacement before each deletion;
`retainPreviousPair` prohibits all previous-pair deletion.

## Live Oracle evidence, 2026-09-06

The approved scheduler capture completed at 17:07:41 UTC. The deployed runtime
files match source revision `63fe190e0b9d0d11742b3e3fca151cff9021c989`.
The service exited successfully and its scheduler claim is complete.

- One FULL group and its two members are AVAILABLE, totaling 200 GB.
- At capture acceptance, the free-backup counter reported five used and zero
  available. The wrapper does not consume a sixth slot. All three previous
  backups were preserved until the later approved retirement below.
- Production remains one instance, 2 OCPUs, 12 GB RAM, 200 GB live volumes and
  one public IP. Account and current official free-limit checks passed.
- Complete Object Storage accounting is 1,453,785,088 bytes, with
  18,546,214,912 bytes of headroom under the conservative 20 GB bound.
- All 186 SSH, served-page and VNC probes passed between 16:37:03 and 17:09:42
  UTC. The boot ID and seven monitored service invocation IDs stayed unchanged.
  An owned workload advanced throughout; the live desktop was inspected.

The first waiter stopped on the previously unhandled `COMMITTED` state. After a
focused correction and regression test, the same backup ID was resumed through
the scheduler. No second backup was created and no source recovery was needed.

Exact identifiers and receipts remain under `.private/reports/`, including
`online-complete-runtime.json`, `online-scheduler-acceptance.txt`,
`online-continuity-summary.json`, `online-post-capture-inventory.json`, and
`online-final-runtime-deployment.json`.

## Independent Backblaze boot proof

Generation `generation-681c4067-aec2-45d5-9afb-77ee530e3a97` was reconstructed
from exact B2 versions and the off-source recovery kit. The approved Mac download
was about 8.42 GB of encrypted data, plus disposable rescue tools. No production
filesystem path supplied recovery data and no private decryption key went to
the VPS.

Two initially empty sparse disks were rebuilt in an AArch64 QEMU guest: 50 GiB
staging and 150 GiB root, with 4 GiB guest RAM and two vCPUs. All six filesystem
archives, GPT layout, UUIDs, LVM metadata and fallback swap were restored.
Filesystem reconstruction ran from 16:53:24 to approximately 17:02:30 UTC.

The corrected disks booted the retained EFI/shim/GRUB staging chain into Arch
Linux ARM at 17:15:23 UTC. SSH, root and EFI mounts, staged kernel/initramfs
parity, fallback metadata/swap, preserved Codex configuration, Docker containers,
Guacamole markup and a visually inspected Xfce desktop passed. Restricted QEMU
networking and a guest firewall blocked Internet and cloud metadata access.
Copied agents and sync jobs were masked; the rescue share was absent.

Live testing found three reconstruction corrections now in the module:

- Read full SCSI hardware serials through udev when Alpine's lsblk omits them.
- Recreate excluded runtime directories and temporary-directory permissions.
- Explicitly select XFS features compatible with the retained GRUB 2.06 and
  Oracle fallback kernel. Current mkfs.xfs defaults were not boot-compatible.

The clone also needed a new X11 cookie after its hostname changed. This is an
isolation preparation step. The drill required these operator corrections; it
is not evidence of a zero-intervention restore. The dated proof is separate
from each generation's archive verification.

The guest shut down cleanly. Temporary disks, downloaded/decrypted payloads and
the drill SSH key were removed. Small reports, the desktop image, executed
procedure and hashed source files remain in the private recovery kit. B2 objects
and both accepted generations were preserved.

## Reproduction and remaining boundaries

Use `backblaze-machine-restore.ts` with the existing private JSON input convention:
selected index and digest, matching metadata, verified plaintext descriptors,
and an approved serial-bound target. It returns `FILESYSTEMS_REBUILT`, never a
boot claim. Before boot, set clone identities, mask outbound jobs, isolate the
network, test hostname-bound X11 authentication, and remove the rescue share.
Repair the X11 cookie only if the actual desktop authentication check fails;
retain and verify that intervention.
Then run the SSH, filesystem, data, application and desktop acceptance checks.
The private kit retains the exact tested host/rescue commands and library hashes.

The Oracle group members pass live identity and restore-validator checks, but the
new Oracle point has not been restored and booted. Historical stopped-pair boot
proof and the independent B2 boot proof do not establish that result. At 19:52 UTC
on September 6, the user explicitly deferred this separate Oracle boot test and
approved delivery as a system under active development. No clone is required for
this accepted scope; Oracle evidence remains METADATA_PROVED.

The user approved retirement of the previous 50/150 GB Oracle pair at 19:52 UTC.
Both old members were deleted after fresh source and replacement checks.
`retainPreviousPair` is false in the installed policy and journal. Three backup
members remain, leaving two slots for the next weekly capture. The new group,
unrelated historical backup and both B2 generations are preserved. No additional
capture or source stop/start occurred during retirement. Exact before-state,
deletion records and final inventory are saved in the private retirement reports.

This development acceptance proves one real online scheduler capture and the
retirement path. It does not claim a later unattended weekly rotation has run.

The three permitted local review rounds were used before live acceptance. The
live corrections received focused tests and actual runtime checks; no fourth
review was run. The user approved completion and merge of PR #9 under the
development scope above. This is not a production-readiness claim.
