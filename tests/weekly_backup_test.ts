import type { SourceContinuityEvidence } from "../scripts/online-backup-contract.ts";
import {
  BACKUP_SOURCE_SERVICES,
  ONLINE_RETRY_POLICY,
  RETIRED_BACKUP_SOURCE_SERVICE_KEY,
  SourceServiceContinuityError,
} from "../scripts/online-backup-contract.ts";
import {
  main as runtimeMain,
  type RuntimeConfig,
  type RuntimeState,
} from "../scripts/backup-runtime.ts";
import {
  assertBackblazeLaunchAllowed,
  BackblazeOracleCycleIncompleteError,
} from "../scripts/backblaze-controller-contract.ts";
import { backupGuestControl } from "../scripts/backup-guest.ts";
import {
  assessBackupWatchdog,
  type BackupSchedule,
} from "../scripts/backup-schedule.ts";
import {
  approvedScheduleOf,
  assertClaimInventorySettled,
  planScheduledClaim,
  runScheduledBackup,
  type WindowClaim,
} from "../scripts/backup-scheduled.ts";
import { ScheduledOracleRetryError } from "../scripts/backup-v2-report-reasons.ts";
import { CLAIM_PATH } from "../scripts/scheduled-claim-custody.ts";
import {
  type BackupJournal,
  type BackupOperations,
  type BackupPair,
  type BackupPolicy,
  type BackupPreCaptureInventory,
  type BackupSnapshot,
  newBackupJournal,
  OnlineBackupRetryableError,
  reconcileBackupGroupCreation,
  runBackupCycle,
  validateBackupPairForPolicy,
} from "../scripts/weekly-backup.ts";

function assert(value: unknown, message = "Assertion failed"): asserts value {
  if (!value) throw new Error(message);
}

const DATE = "2026-09-06T08:00:00.000Z";
const CAPTURE = "2026-09-06T08:00:01.000Z";
const source = {
  instanceId: "instance",
  bootVolumeId: "boot",
  rootVolumeId: "root",
  compartmentId: "tenancy",
  region: "us-ashburn-1",
};
const CONTINUITY: SourceContinuityEvidence = {
  bootId: "11111111-1111-1111-1111-111111111111",
  serviceInvocations: Object.fromEntries(BACKUP_SOURCE_SERVICES.map(
    ({ scope, unit }, i) => [`${scope}:${unit}`, i.toString(16).repeat(32)],
  )),
  observedAtUtc: DATE,
};

function preCaptureInventory(
  state: BackupSnapshot,
  observedAtUtc: string,
): BackupPreCaptureInventory {
  return {
    observedAtUtc,
    instance: { "lifecycle-state": state.instanceState },
    sourceAttachmentsProved: state.sourceAttachmentsProved,
    sourceVolumeGroupProved: state.sourceVolumeGroupProved === true,
    sourceVolumeGroup: state.volumeGroups?.[0],
    volumeGroupBackups: state.volumeGroupBackups ?? [],
    bootBackups: state.bootBackups,
    rootBackups: state.rootBackups,
    totals: { backups: state.allBackupCount },
  };
}

async function prepareFixtureCreate(
  prepare: Parameters<BackupOperations["createBackupGroup"]>[1],
  inventory: () => BackupPreCaptureInventory,
): Promise<void> {
  const intent = await prepare(inventory());
  try {
    await intent.authorize(inventory());
  } catch (error) {
    intent.withdrawUnsent();
    throw error;
  }
}

function backup(
  kind: "boot" | "root",
  id: string,
  groupBackupId: string | null = null,
  timeCreated = CAPTURE,
) {
  return {
    id,
    "compartment-id": source.compartmentId,
    "lifecycle-state": "AVAILABLE",
    "size-in-gbs": kind === "boot" ? 50 : 150,
    type: "FULL",
    "time-created": timeCreated,
    "volume-group-backup-id": groupBackupId,
    [kind === "boot" ? "boot-volume-id" : "volume-id"]: kind === "boot"
      ? source.bootVolumeId
      : source.rootVolumeId,
  };
}

function groupBackup(
  id: string,
  bootId: string,
  rootId: string,
  timeCreated = CAPTURE,
  displaySuffix = timeCreated === CAPTURE
    ? "20260906T080001Z"
    : "20260905T080000Z",
) {
  return {
    id,
    "compartment-id": source.compartmentId,
    "volume-group-id": "volume-group",
    "volume-backup-ids": [bootId, rootId],
    "lifecycle-state": "AVAILABLE",
    type: "FULL",
    "time-created": timeCreated,
    "time-request-received": timeCreated,
    "display-name": `arch-online-golden-${displaySuffix}`,
  };
}

function policy(grouped = false, retainPreviousPair = false): BackupPolicy {
  const acceptedPair: BackupPair = {
    suffix: "20260905T080000Z",
    bootId: "old-boot",
    rootId: "old-root",
  };
  if (grouped) acceptedPair.volumeGroupBackupId = "old-group";
  return {
    source: structuredClone(source),
    volumeGroupId: "volume-group",
    standingApproval: {
      source: structuredClone(source),
      approvedAtUtc: "2026-09-05T01:51:00Z",
      exactOperation: "weekly paired backup rotation",
    },
    acceptedPair,
    retainPreviousPair,
    allowFifthSlot: true,
  };
}

function fixture(
  groupedPrevious = false,
  retainPreviousPair = false,
): {
  policy: BackupPolicy;
  journal: BackupJournal;
  state: BackupSnapshot;
  ops: BackupOperations;
  calls: string[];
  saves: BackupJournal[];
} {
  const selectedPolicy = policy(groupedPrevious, retainPreviousPair);
  const state: BackupSnapshot = {
    source: structuredClone(source),
    instanceState: "RUNNING",
    bootBackups: [
      backup(
        "boot",
        "old-boot",
        groupedPrevious ? "old-group" : null,
        groupedPrevious ? "2026-09-05T08:00:00.000Z" : CAPTURE,
      ),
    ],
    rootBackups: [
      backup(
        "root",
        "old-root",
        groupedPrevious ? "old-group" : null,
        groupedPrevious ? "2026-09-05T08:00:00.000Z" : CAPTURE,
      ),
    ],
    allBackupCount: 2,
    allVolumeGroupBackupCount: groupedPrevious ? 1 : 0,
    freeBackupLimit: 5,
    volumeGroups: [{
      id: "volume-group",
      "compartment-id": source.compartmentId,
      "availability-domain": "ad",
      "lifecycle-state": "AVAILABLE",
      "volume-ids": [source.bootVolumeId, source.rootVolumeId],
    }],
    volumeGroupBackups: groupedPrevious
      ? [
        groupBackup(
          "old-group",
          "old-boot",
          "old-root",
          "2026-09-05T08:00:00.000Z",
        ),
      ]
      : [],
    sourceAttachmentsProved: true,
    sourceVolumeGroupProved: true,
    groupAccountingProved: true,
    freeEligibilityProved: true,
    writersAbsent: true,
  };
  const calls: string[] = [];
  const saves: BackupJournal[] = [];
  let afterCapture = false;
  const ops: BackupOperations = {
    now: () => new Date(DATE),
    snapshot: () => Promise.resolve(structuredClone(state)),
    save: (journal) => {
      saves.push(structuredClone(journal));
      return Promise.resolve();
    },
    observeSource: () => {
      calls.push("observe");
      return Promise.resolve(structuredClone(CONTINUITY));
    },
    acceptSource: () => {
      calls.push("accept");
      assert(state.instanceState === "RUNNING");
      return Promise.resolve();
    },
    createBackupGroup: async (suffix, prepare) => {
      await prepareFixtureCreate(
        prepare,
        () => preCaptureInventory(state, ops.now().toISOString()),
      );
      calls.push("create-group");
      assert(
        saves.at(-1)?.volumeGroupBackupIntent === true,
        "Group intent must be durable before create",
      );
      assert(suffix === journal.suffix);
      return "new-group";
    },
    waitBackupGroup: (id) => {
      calls.push("wait-group");
      assert(id === "new-group");
      const capturedAt = ops.now().toISOString();
      state.bootBackups.push(
        backup("boot", "new-boot", "new-group", capturedAt),
      );
      state.rootBackups.push(
        backup("root", "new-root", "new-group", capturedAt),
      );
      state.volumeGroupBackups!.push(
        groupBackup(
          "new-group",
          "new-boot",
          "new-root",
          capturedAt,
          journal.suffix,
        ),
      );
      state.allBackupCount = 4;
      state.allVolumeGroupBackupCount = (state.allVolumeGroupBackupCount ?? 0) +
        1;
      afterCapture = true;
      return Promise.resolve();
    },
    deleteBackupGroup: (id, members) => {
      calls.push("delete-group");
      assert(id === "old-group");
      assert(members.bootId === "old-boot" && members.rootId === "old-root");
      state.bootBackups = state.bootBackups.filter((item) =>
        item.id !== members.bootId
      );
      state.rootBackups = state.rootBackups.filter((item) =>
        item.id !== members.rootId
      );
      state.volumeGroupBackups = state.volumeGroupBackups!.filter((item) =>
        item.id !== id
      );
      state.allBackupCount -= 2;
      return Promise.resolve();
    },
    deleteBackup: (kind, id) => {
      calls.push(`delete-${kind}`);
      assert(id === (kind === "boot" ? "old-boot" : "old-root"));
      if (kind === "boot") {
        state.bootBackups = state.bootBackups.filter((item) => item.id !== id);
      } else {state.rootBackups = state.rootBackups.filter((item) =>
          item.id !== id
        );}
      state.allBackupCount--;
      return Promise.resolve();
    },
  };
  // Keep the flag referenced so the fixture documents the post-capture point.
  void afterCapture;
  const journal = newBackupJournal(selectedPolicy, new Date(DATE));
  return { policy: selectedPolicy, journal, state, ops, calls, saves };
}

async function rejects(run: () => Promise<unknown>, message: string) {
  let rejected = false;
  try {
    await run();
  } catch {
    rejected = true;
  }
  assert(rejected, message);
}

Deno.test("online group capture accepts source without outage operations", async () => {
  const f = fixture();
  await runBackupCycle(f.policy, f.journal, f.ops);
  assert(f.journal.mode === "online");
  assert(f.journal.phase === "complete");
  assert(f.journal.captureIdentity?.volumeGroupBackupId === "new-group");
  assert(f.journal.bootId === "new-boot" && f.journal.rootId === "new-root");
  assert(
    f.calls.join(",") ===
      "observe,create-group,wait-group,observe,observe,accept,observe,delete-boot,delete-root",
  );
  assert(
    !f.calls.some((call) => /stop|start|quiesc|reboot|freeze|kill/i.test(call)),
  );
});

Deno.test("typed transient inventory failure persists backoff and resumes", async () => {
  const f = fixture();
  let nowMs = Date.parse(DATE);
  let snapshotCalls = 0;
  const snapshot = f.ops.snapshot;
  f.ops.now = () => new Date(nowMs);
  f.ops.snapshot = async () => {
    snapshotCalls++;
    if (snapshotCalls === 1) {
      throw new OnlineBackupRetryableError(
        "inventory transport failed",
        undefined,
        "external-read",
      );
    }
    return await snapshot();
  };

  await rejects(
    () => runBackupCycle(f.policy, f.journal, f.ops),
    "the first transient failure must be reported",
  );
  assert(f.journal.phase === "failed");
  assert(f.journal.retry?.disposition === "retryable");
  assert(f.journal.retry?.resumePhase === "planned");
  assert(f.journal.retry?.attempts === 1);
  assert(
    Date.parse(f.journal.retry!.nextAttemptAtUtc) ===
      nowMs + ONLINE_RETRY_POLICY.initialDelayMs,
    "the first retry uses the durable initial delay",
  );
  const callsBeforeEarlyRetry = snapshotCalls;
  await rejects(
    () => runBackupCycle(f.policy, f.journal, f.ops),
    "a retry before its durable deadline must not run an operation",
  );
  assert(snapshotCalls === callsBeforeEarlyRetry);

  nowMs = Date.parse(f.journal.retry!.nextAttemptAtUtc);
  await runBackupCycle(f.policy, f.journal, f.ops);
  assert((f.journal as BackupJournal).phase === "complete");
  assert(f.journal.retry === undefined);
});

const requiredService = BACKUP_SOURCE_SERVICES[0];

Deno.test("mandatory service failure retries before create and blocks after create", async () => {
  for (const failureObservation of [1, 2]) {
    const f = fixture();
    let clock = new Date(DATE);
    f.ops.now = () => clock;
    let observations = 0;
    const observe = f.ops.observeSource;
    f.ops.observeSource = () => {
      if (++observations === failureObservation) {
        return Promise.reject(
          new SourceServiceContinuityError(requiredService),
        );
      }
      return observe();
    };
    await rejects(
      () => runBackupCycle(f.policy, f.journal, f.ops),
      "An unproved service must prevent acceptance",
    );
    if (failureObservation === 1) {
      assert(f.journal.retry?.disposition === "retryable");
      assert(f.journal.retry.resumePhase === "backing-up");
      assert(f.journal.volumeGroupBackupIntent === undefined);
      assert(!f.calls.includes("create-group"));
      assert(f.journal.requiresSourceIdleProof === true);
      clock = new Date(f.journal.retry.nextAttemptAtUtc);
      let proofs = 0;
      await runBackupCycle(f.policy, f.journal, f.ops, {
        proveRetrySourceIdle: () => {
          proofs++;
          return Promise.resolve();
        },
      });
      assert(f.journal.phase === "complete");
      assert(proofs === 2);
    } else {
      assert(f.journal.retry?.disposition === "blocked");
      assert(f.journal.volumeGroupBackupIntent === true);
      assert(f.journal.volumeGroupBackupId === "new-group");
      assert(f.journal.requiresSourceIdleProof === undefined);
    }
    assert(f.calls.filter((call) => call === "create-group").length === 1);
  }
});

Deno.test("ordinary service retries persist an admitted attempt after cooldown", async () => {
  const f = fixture();
  let now = new Date(DATE);
  let sourceActive = false;
  f.ops.now = () => now;
  f.ops.observeSource = () =>
    sourceActive
      ? Promise.resolve(CONTINUITY)
      : Promise.reject(new SourceServiceContinuityError(requiredService));
  const run = () =>
    runBackupCycle(f.policy, f.journal, f.ops, {
      proveRetrySourceIdle: () => Promise.resolve(),
    });
  for (
    let attempt = 1;
    attempt <= ONLINE_RETRY_POLICY.maximumAttempts;
    attempt++
  ) {
    await rejects(run, "The required service is still unavailable");
    const retry = f.journal.retry!;
    assert(retry.attempts === attempt && retry.disposition === "retryable");
    now = new Date(retry.nextAttemptAtUtc);
  }
  assert(!f.calls.includes("create-group"));
  const admittedAt = now;
  const beforeIdle = f.saves.length;
  now = new Date(admittedAt.getTime() - 1);
  await rejects(run, "The cooldown has not ended");
  assert(f.saves.length === beforeIdle);
  assert(f.journal.attemptStartedAtUtc !== admittedAt.toISOString());
  now = admittedAt;
  sourceActive = true;
  const wait = f.ops.waitBackupGroup;
  f.ops.waitBackupGroup = (id) => {
    const saved = f.saves.at(-1)!;
    assert(saved.phase === "backing-up" && saved.volumeGroupBackupId === id);
    assert(saved.attemptStartedAtUtc === admittedAt.toISOString());
    assert(saved.reopenedAttempt === undefined);
    assert(saved.createdAtUtc === DATE && saved.suffix === f.journal.suffix);
    assert(
      assessBackupWatchdog(saved, now, settledSchedule).status ===
        "BACKUP_IN_PROGRESS",
    );
    assert(
      assessBackupWatchdog(
        saved,
        new Date(now.getTime() + 4 * 3_600_000 + 1),
        settledSchedule,
      ).status === "BACKUP_STALLED",
    );
    return wait(id);
  };
  await run();
  assert(f.journal.phase === "complete");
  assert(f.calls.filter((call) => call === "create-group").length === 1);
});

const runtimePath = ".private/backup-runtime.json";
const schedulePath = ".private/backup-schedule.json";
const configPath = ".private/backup-controller.json";
const historicalFailure =
  "Source service is not active with a bound invocation: user:codex-remote-daemon.service";
const settledSchedule: BackupSchedule = {
  approvedAtUtc: "2026-09-05T01:51:00.000Z",
  timeZone: "America/New_York",
  weekday: 0,
  hour: 0,
  minute: 0,
  windowMinutes: 120,
};
const weeklyPeriod = "2026-09-06@America/New_York";

function scheduledRetryFixture(at: string, historic = false) {
  let clock = new Date(at);
  const f = fixture(true);
  const predecessorCapture = historic
    ? "2026-11-22T05:20:06.230Z"
    : "2026-09-05T08:00:00.000Z";
  const claimPeriod = historic ? "2026-11-29@America/New_York" : weeklyPeriod;
  if (historic) {
    f.journal.createdAtUtc = "2026-11-29T05:05:49.981Z";
    f.journal.suffix = "20261129T050549Z";
    f.policy.acceptedPair.suffix = "20261122T050002Z";
    f.journal.previousPair.suffix = f.policy.acceptedPair.suffix;
    const [previous] = f.state.volumeGroupBackups!;
    previous["display-name"] =
      `arch-online-golden-${f.policy.acceptedPair.suffix}`;
    for (
      const member of [previous, ...f.state.bootBackups, ...f.state.rootBackups]
    ) {
      member["time-created"] = predecessorCapture;
    }
  }
  const failedAt = historic
    ? "2026-11-29T05:11:49.737Z"
    : "2026-09-06T08:05:00.000Z";
  const runtime: RuntimeState = {
    policy: f.policy,
    lastSuccessfulCaptureAtUtc: predecessorCapture,
    cycle: {
      ...f.journal,
      phase: "failed",
      updatedAtUtc: historic
        ? "2026-11-29T05:11:49.739Z"
        : "2026-09-06T08:05:01.000Z",
      failure: historicalFailure,
      retry: {
        disposition: "blocked",
        resumePhase: "planned",
        attempts: 1,
        firstFailureAtUtc: failedAt,
        nextAttemptAtUtc: failedAt,
        deadlineAtUtc: new Date(
          Date.parse(failedAt) + ONLINE_RETRY_POLICY.burstDeadlineMs,
        ).toISOString(),
      },
    },
  };
  const owner = {
    machineId: "a".repeat(32),
    bootId: "11111111-1111-1111-1111-111111111111",
    pid: historic ? 706119 : 42,
    startTicks: "12345",
    journalSuffix: f.policy.acceptedPair.suffix,
    startedAtUtc: historic
      ? "2026-11-29T05:00:02.067Z"
      : "2026-09-06T07:59:58.000Z",
  };
  const claim: WindowClaim = {
    windowId: claimPeriod,
    periodId: claimPeriod,
    previousCycleSuffix: f.policy.acceptedPair.suffix,
    approvedSchedule: approvedScheduleOf(settledSchedule),
    status: "failed",
    updatedAtUtc: historic
      ? "2026-11-29T05:11:49.840Z"
      : "2026-09-06T08:05:02.000Z",
    owner,
  };
  const config: RuntimeConfig = {
    action: "cycle",
    source,
    policy: structuredClone(f.policy),
    volumeGroupId: f.policy.volumeGroupId,
    ociCliPath: "/fake/oci",
    ociProfile: "TEST",
    tenancyId: "tenancy",
    guest: {
      host: "codex@vps.pavlovcik.com",
      rootUuid: "aaaaaaaa-1111-1111-1111-111111111111",
      stagingUuid: "bbbbbbbb-2222-2222-2222-222222222222",
    },
  };
  const records = new Map<string, unknown>([
    [runtimePath, runtime],
    [CLAIM_PATH, claim],
    [schedulePath, settledSchedule],
    [configPath, config],
  ]);
  const reads = (path: string) => Promise.resolve(records.get(path));
  const read = <T>(path: string): Promise<T> => {
    if (path === configPath) behavior.beforeConfigRead();
    if (!records.has(path)) {
      return Promise.reject(new Deno.errors.NotFound(path));
    }
    return Promise.resolve(structuredClone(records.get(path)) as T);
  };
  const writes: string[] = [];
  const checks: string[] = [];
  const guestCommands: string[] = [];
  const guest = backupGuestControl(config.guest, (command, args) => {
    assert(command === "ssh");
    const shell = args.at(-1)!;
    guestCommands.push(shell);
    let stdout = "";
    if (
      shell.includes("codex-remote-daemon.service") ||
      shell.includes("app-server-control.sock")
    ) {
      return Promise.resolve({ code: 1, stdout, stderr: "" });
    }
    if (shell.includes("/proc/sys/kernel/random/boot_id")) {
      stdout = CONTINUITY.bootId;
    }
    if (shell.includes("InvocationID")) {
      stdout = `ActiveState=active\nInvocationID=${"a".repeat(32)}`;
    }
    if (shell.includes("docker inspect")) {
      stdout = ["guacamole", "guacd"].map((name) =>
        `"${
          "a".repeat(64)
        }" "/guacamole-trial-${name}-1" true 0 "unless-stopped"`
      ).join("\n");
    }
    return Promise.resolve({ code: 0, stdout, stderr: "" });
  });
  const behavior = {
    ownerState: "dead" as "dead" | "live" | "unknown",
    sourceActive: true,
    interruption: "",
    busyAtProof: 0,
    beforeFinalRead: () => {},
    afterIntentSave: () => {},
    beforeConfigRead: () => {},
  };
  let proofs = 0;
  const write = (path: string, value: unknown) => {
    const stage = path.endsWith(".pre-capture-retry.json")
      ? "archive"
      : path === runtimePath &&
          (value as RuntimeState).cycle.phase === "planned"
      ? "journal"
      : path === CLAIM_PATH && (value as WindowClaim).status === "started"
      ? "claim"
      : "";
    if (`${stage}-before` === behavior.interruption) {
      return Promise.reject(new Error("Interrupted before write"));
    }
    writes.push(path);
    records.set(path, structuredClone(value));
    return `${stage}-after` === behavior.interruption
      ? Promise.reject(new Error("Interrupted after write"))
      : Promise.resolve();
  };
  f.ops.now = () => clock;
  const create = f.ops.createBackupGroup;
  f.ops.createBackupGroup = (suffix, prepare) => {
    behavior.beforeFinalRead();
    return create(suffix, prepare);
  };
  const wait = f.ops.waitBackupGroup;
  f.ops.waitBackupGroup = async (id) => {
    await wait(id);
    for (
      const item of [
        f.state.bootBackups.at(-1)!,
        f.state.rootBackups.at(-1)!,
        f.state.volumeGroupBackups!.at(-1)!,
      ]
    ) item["time-created"] = clock.toISOString();
  };

  const runtimeOverrides: NonNullable<Parameters<typeof runtimeMain>[2]> = {
    lock: (_path, work) => work(),
    now: () => clock,
    read,
    write,
    gatePresent: () => Promise.resolve(false),
    readGate: () => Promise.resolve(null),
    owner: (startedAtUtc, journalSuffix) =>
      Promise.resolve({ ...owner, startedAtUtc, journalSuffix }),
    guest: () => guest,
    operations: (_config, _policy, _guest, _evidence, save) => ({
      ...f.ops,
      save: async (cycle) => {
        await f.ops.save(cycle);
        await save(cycle);
        if (cycle.volumeGroupBackupIntent && !cycle.volumeGroupBackupId) {
          behavior.afterIntentSave();
        }
      },
      ...(historic
        ? {
          observeSource: guest.observeSource,
          acceptSource: guest.acceptSource,
        }
        : {}),
    }),
    proveRetrySourceIdle: () => {
      checks.push("retry-source");
      return ++proofs === behavior.busyAtProof
        ? Promise.reject(new Error("Unproved source lock"))
        : Promise.resolve();
    },
  };
  const run = () =>
    runScheduledBackup({
      now: () => clock,
      read,
      write,
      owner: (startedAtUtc, journalSuffix) =>
        Promise.resolve({ ...owner, startedAtUtc, journalSuffix }),
      observeSource: () => {
        checks.push("source");
        return behavior.sourceActive
          ? historic ? guest.observeSource() : Promise.resolve(CONTINUITY)
          : Promise.reject(new SourceServiceContinuityError(requiredService));
      },
      recovery: () => ({
        read: reads,
        write,
        ownerState: () => {
          checks.push("owner");
          return Promise.resolve(behavior.ownerState);
        },
        proveIdle: (proof) => {
          checks.push("idle");
          assertClaimInventorySettled(
            preCaptureInventory(f.state, clock.toISOString()),
            config,
            proof,
          );
          return Promise.resolve();
        },
      }),
      runtime: (beforeCycle, options) =>
        runtimeMain(beforeCycle, options, runtimeOverrides),
    });
  return {
    run,
    runDirect: () => runtimeMain(undefined, {}, runtimeOverrides),
    setClock: (time: string) => clock = new Date(time),
    f,
    runtime,
    claim,
    config,
    records,
    writes,
    checks,
    behavior,
    guestCommands,
  };
}

Deno.test("a settled weekly service refusal resumes the same suffix without crediting two periods", async () => {
  for (
    const at of ["2026-09-07T08:00:00.000Z", "2026-09-14T08:00:00.000Z"]
  ) {
    const t = scheduledRetryFixture(at);
    const preserved = JSON.stringify({ claim: t.claim, state: t.runtime });
    assert(await t.run() === "HEALTHY");
    assert(
      t.checks.join(",") === "owner,source,idle,retry-source,retry-source",
    );
    assert(JSON.stringify(t.records.get(t.writes[0])) === preserved);
    assert(t.writes[0].endsWith(".pre-capture-retry.json"));
    assert(t.writes[1] === runtimePath && t.writes[2] === CLAIM_PATH);
    const accepted = t.records.get(runtimePath) as RuntimeState;
    const completed = t.records.get(CLAIM_PATH) as WindowClaim;
    assert(accepted.cycle.suffix === t.runtime.cycle.suffix);
    assert(accepted.cycle.captureIdentity?.captureTimeUtc === at);
    assert(
      completed.status === "complete" && completed.periodId === weeklyPeriod,
    );
    assert(await t.run() === "HEALTHY");
    assert(t.f.calls.filter((call) => call === "create-group").length === 1);
    assert(
      planScheduledClaim(
        settledSchedule,
        new Date(Date.parse(at) + 7 * 86_400_000),
        accepted,
        completed,
      ).action === "run",
    );
  }
});

Deno.test("pre-effect retry leaves unknown, live, and unexpected custody unchanged", async () => {
  for (
    const [refusal, reason] of [
      ["failure", "ORACLE_RETRY_CAUSE_UNCLASSIFIED"],
      ["intent", "ORACLE_RETRY_EFFECTS_RECORDED"],
      ["owner-live", "SCHEDULED_CLAIM_OWNER_LIVE"],
      ["owner-unknown", "ORACLE_RETRY_OWNER_UNPROVED"],
      ["source-unavailable", "ORACLE_SOURCE_DOCKER_UNPROVED"],
      ["approval", "ORACLE_RETRY_SCHEDULE_UNPROVED"],
      ["group", "ORACLE_RETRY_GROUP_PRESENT"],
      ["member", "ORACLE_RETRY_MEMBER_UNPROVED"],
      ["previous-pair", "ORACLE_RETRY_PAIR_UNPROVED"],
    ] as const
  ) {
    const t = scheduledRetryFixture("2026-09-07T08:00:00.000Z");
    if (refusal === "failure") t.runtime.cycle.failure += " unknown detail";
    if (refusal === "intent") t.runtime.cycle.volumeGroupBackupIntent = true;
    if (refusal === "owner-live") t.behavior.ownerState = "live";
    if (refusal === "owner-unknown") t.behavior.ownerState = "unknown";
    if (refusal === "source-unavailable") t.behavior.sourceActive = false;
    if (refusal === "approval") {
      t.records.set(schedulePath, { ...settledSchedule, hour: 1 });
    }
    if (refusal === "group") {
      t.f.state.volumeGroupBackups!.push(groupBackup(
        "unexpected-group",
        "unexpected-boot",
        "unexpected-root",
        CAPTURE,
        t.runtime.cycle.suffix,
      ));
    }
    if (refusal === "member") {
      t.f.state.bootBackups.push(backup("boot", "unbound"));
    }
    if (refusal === "previous-pair") t.f.state.bootBackups.length = 0;
    let error: unknown;
    try {
      await t.run();
    } catch (caught) {
      error = caught;
    }
    assert(error instanceof ScheduledOracleRetryError, refusal);
    assert(error.reason === reason, `${refusal}: ${error.reason}`);
    assert(t.writes.length === 0 && t.f.calls.length === 0, refusal);
    assert(t.records.get(runtimePath) === t.runtime, refusal);
    assert(t.records.get(CLAIM_PATH) === t.claim, refusal);
  }
});

Deno.test("pre-effect retry keeps an expired acceptance window operator-owned", async () => {
  const t = scheduledRetryFixture("2026-09-07T08:00:00.000Z");
  const acceptanceSchedule: BackupSchedule = {
    ...settledSchedule,
    acceptanceWindow: {
      approvedAtUtc: "2026-09-06T07:00:00.000Z",
      startsAtUtc: "2026-09-06T07:30:00.000Z",
      expiresAtUtc: "2026-09-06T10:00:00.000Z",
      exactOperation: "one online scheduler acceptance capture",
    },
  };
  t.records.set(schedulePath, acceptanceSchedule);
  t.claim.windowId = "acceptance@2026-09-06T07:30:00.000Z";
  t.claim.approvedSchedule = approvedScheduleOf(acceptanceSchedule);
  await rejects(t.run, "An expired approval must not authorize a retry");
  assert(t.writes.join(",") === CLAIM_PATH);
  assert(t.records.get(runtimePath) === t.runtime);
  assert(
    (t.records.get(CLAIM_PATH) as WindowClaim).status ===
      "reconciliation-required",
  );
  assert(t.checks.length === 0 && t.f.calls.length === 0);
});

Deno.test("pre-effect retry resumes after archive, journal, and claim write interruptions", async () => {
  for (const stage of ["archive", "journal", "claim"]) {
    for (const moment of ["before", "after"]) {
      const t = scheduledRetryFixture("2026-09-14T08:00:00.000Z");
      t.behavior.interruption = `${stage}-${moment}`;
      await rejects(t.run, `Expected interruption ${stage}-${moment}`);
      assert(!t.f.calls.includes("create-group"));
      t.behavior.interruption = "";
      assert(await t.run() === "HEALTHY");
      assert(t.f.calls.filter((call) => call === "create-group").length === 1);
      assert(
        t.writes.filter((path) => path.endsWith(".pre-capture-retry.json"))
          .length === 1,
      );
      assert(
        (t.records.get(CLAIM_PATH) as WindowClaim).periodId === weeklyPeriod,
      );
    }
  }
});

Deno.test("a due service retry must prove the source lock at both create boundaries", async () => {
  for (const busyAtProof of [1, 2]) {
    const t = scheduledRetryFixture("2026-09-07T08:00:00.000Z");
    t.runtime.cycle.retry!.disposition = "retryable";
    t.runtime.cycle.requiresSourceIdleProof = true;
    t.behavior.busyAtProof = busyAtProof;
    await rejects(t.run, "A busy source must fence the due retry");
    const saved = t.records.get(runtimePath) as RuntimeState;
    assert(saved.cycle.phase === "failed");
    assert(saved.cycle.retry?.disposition === "retryable");
    assert(
      saved.cycle.retry.resumePhase ===
        (busyAtProof === 1 ? "planned" : "backing-up"),
    );
    assert(saved.cycle.volumeGroupBackupIntent === undefined);
    assert(!t.f.calls.includes("create-group"));
  }
});

Deno.test("a crash after reopening requires fresh source custody on the next scheduler invocation", async () => {
  const t = scheduledRetryFixture("2026-09-14T08:00:00.000Z");
  t.behavior.interruption = "journal-after";
  await rejects(t.run, "Expected interruption after the journal write");
  const reopened = t.records.get(runtimePath) as RuntimeState;
  assert(reopened.cycle.phase === "planned");
  assert(reopened.cycle.requiresSourceIdleProof === true);
  t.behavior.interruption = "";
  t.behavior.busyAtProof = 1;
  await rejects(t.run, "New source custody must fence the reopened journal");
  const saved = t.records.get(runtimePath) as RuntimeState;
  assert(saved.cycle.phase === "failed");
  assert(saved.cycle.retry?.disposition === "retryable");
  assert(saved.cycle.volumeGroupBackupIntent === undefined);
  assert(!t.f.calls.includes("create-group"));
});

Deno.test("the November 29 claim completes once through the scheduler with the retired daemon unavailable", async () => {
  const now = "2026-11-30T07:31:10.000Z";
  const t = scheduledRetryFixture(now, true);
  const schedule: BackupSchedule = {
    ...settledSchedule,
    approvedAtUtc: "2026-09-05T04:18:07Z",
    acceptanceWindow: {
      approvedAtUtc: "2026-09-06T16:29:43Z",
      startsAtUtc: "2026-09-06T16:36:35.768Z",
      expiresAtUtc: "2026-09-06T20:29:43Z",
      exactOperation: "one online scheduler acceptance capture",
    },
  };
  const standingApproval = "2026-09-05T01:51:00.000Z";
  t.records.set(schedulePath, schedule);
  t.claim.approvedSchedule = approvedScheduleOf(schedule);
  t.runtime.policy.standingApproval.approvedAtUtc = standingApproval;
  t.config.policy.standingApproval.approvedAtUtc = standingApproval;
  let refusal: unknown;
  try {
    assertBackblazeLaunchAllowed(t.runtime, t.claim);
  } catch (error) {
    refusal = error;
  }
  assert(refusal instanceof BackblazeOracleCycleIncompleteError);
  const failedEvidence = JSON.stringify({ claim: t.claim, state: t.runtime });
  assert(await t.run() === "HEALTHY");
  assert(JSON.stringify(t.records.get(t.writes[0])) === failedEvidence);
  const saved = t.records.get(runtimePath) as RuntimeState;
  const claim = t.records.get(CLAIM_PATH) as WindowClaim;
  assert(saved.cycle.phase === "complete");
  assert(saved.cycle.createdAtUtc === "2026-11-29T05:05:49.981Z");
  assert(saved.cycle.suffix === "20261129T050549Z");
  assert(saved.cycle.reopenedAttempt?.startedAtUtc === now);
  assert(saved.cycle.captureIdentity?.captureTimeUtc === now);
  assert(claim.periodId === "2026-11-29@America/New_York");
  assert(claim.status === "complete");
  assertBackblazeLaunchAllowed(saved, claim);
  const commands = t.guestCommands.length;
  assert(commands > 0);
  assert(
    t.guestCommands.every((command) =>
      !/codex-remote-daemon|app-server-control/.test(command)
    ),
  );
  for (const { unit } of BACKUP_SOURCE_SERVICES) {
    assert(
      t.guestCommands.some((command) =>
        command.includes(unit) && command.includes("InvocationID")
      ),
    );
    assert(
      t.guestCommands.some((command) =>
        command.includes(unit) && command.includes("is-active")
      ),
    );
  }
  assert(await t.run() === "HEALTHY");
  assert(t.guestCommands.length === commands);
  assert(t.f.calls.filter((call) => call === "create-group").length === 1);
  assert(t.f.state.volumeGroupBackups?.length === 1);
});

Deno.test("reopen compares the predecessor and standing approval by value", async () => {
  const t = scheduledRetryFixture("2026-11-30T07:31:10.000Z", true);
  const reordered = Object.fromEntries(
    Object.entries(source).reverse(),
  ) as typeof source;
  t.runtime.cycle.source = reordered;
  t.config.source = reordered;
  t.config.policy.standingApproval = {
    exactOperation: "weekly paired backup rotation",
    source: reordered,
    approvedAtUtc: t.runtime.policy.standingApproval.approvedAtUtc.replace(
      /Z$/,
      ".000Z",
    ),
  };
  t.runtime.cycle.previousPair = Object.fromEntries(
    Object.entries(t.runtime.cycle.previousPair).reverse(),
  ) as unknown as BackupPair;
  assert(await t.run() === "HEALTHY");
  assert(t.f.calls.filter((call) => call === "create-group").length === 1);

  for (const change of ["source", "approval", "member"] as const) {
    const refused = scheduledRetryFixture("2026-11-30T07:31:10.000Z", true);
    if (change === "source") {
      refused.runtime.cycle.source.rootVolumeId = "other";
    }
    if (change === "approval") {
      refused.config.policy.standingApproval.approvedAtUtc =
        "2026-11-01T00:00:00Z";
    }
    if (change === "member") {
      refused.runtime.cycle.previousPair.rootId = "other";
    }
    await rejects(refused.run, change);
    assert(!refused.f.calls.includes("create-group"), change);
    assert(refused.writes.length === 0, change);
  }
});

Deno.test("an admitted reopened retry gets its own watchdog start after cooldown", async () => {
  const firstAttempt = "2026-11-30T07:31:10.000Z";
  const t = scheduledRetryFixture(firstAttempt, true);
  t.behavior.busyAtProof = 2;
  await rejects(t.run, "Retryable source error after reopening");
  const failed = t.records.get(runtimePath) as RuntimeState;
  assert(failed.cycle.reopenedAttempt?.startedAtUtc === firstAttempt);
  const nextAttempt = new Date(
    Date.parse(failed.cycle.retry!.deadlineAtUtc) + 24 * 3_600_000,
  ).toISOString();
  failed.cycle.retry!.nextAttemptAtUtc = nextAttempt;
  t.setClock(nextAttempt);
  t.behavior.beforeFinalRead = () => {
    const current = (t.records.get(runtimePath) as RuntimeState).cycle;
    assert(current.reopenedAttempt?.startedAtUtc === nextAttempt);
    assert(
      current.reopenedAttempt?.predecessorCaptureAtUtc ===
        failed.cycle.reopenedAttempt?.predecessorCaptureAtUtc,
    );
    assert(current.createdAtUtc === failed.cycle.createdAtUtc);
    assert(current.suffix === failed.cycle.suffix);
    assert(
      assessBackupWatchdog(
        current,
        new Date(nextAttempt),
        settledSchedule,
      ).status === "BACKUP_IN_PROGRESS",
    );
  };
  assert(await t.run() === "HEALTHY");
});

Deno.test("both orphaned reopen and final create refuse a new standalone source member", async () => {
  for (const interruption of [true, false]) {
    const t = scheduledRetryFixture("2026-09-07T08:00:00.000Z");
    const addMember = () => {
      t.f.state.bootBackups.push(backup("boot", "unexpected-standalone"));
      t.f.state.allBackupCount++;
    };
    if (interruption) {
      t.behavior.interruption = "journal-after";
      await rejects(t.run, "The reopened journal was interrupted");
      t.behavior.interruption = "";
      addMember();
    } else {
      t.behavior.beforeFinalRead = addMember;
    }
    await rejects(t.run, "A newer standalone source member must fence CREATE");
    const saved = t.records.get(runtimePath) as RuntimeState;
    assert(saved.cycle.failure === "OCI_PRECAPTURE_MEMBER_UNPROVED");
    assert(saved.cycle.volumeGroupBackupIntent === undefined);
    assert(!t.f.calls.includes("create-group"));
  }
});

Deno.test("reopening refuses changed backup limits on both sides of a journal interruption", async () => {
  for (const key of ["retainPreviousPair", "allowFifthSlot"] as const) {
    for (const interruption of [true, false]) {
      const t = scheduledRetryFixture("2026-09-07T08:00:00.000Z");
      if (interruption) {
        t.behavior.interruption = "journal-after";
        await rejects(t.run, "The reopened journal was interrupted");
        t.behavior.interruption = "";
      }
      t.config.policy[key] = !t.config.policy[key];
      await rejects(t.run, "A changed limit must fence CREATE");
      assert(!t.f.calls.includes("create-group"));
      assert(!t.f.calls.includes("delete-group"));
    }
  }
});

Deno.test("retry CREATE revalidates the current OCI approval, targets and limits", async () => {
  const changedSource = { ...source, rootVolumeId: "other-root" };
  const cases: [string, (config: RuntimeConfig) => unknown][] = [
    [
      "revoked approval",
      ({ policy, ...config }) => ({
        ...config,
        policy: { ...policy, standingApproval: undefined },
      }),
    ],
    [
      "replaced approval",
      (config) => {
        config.policy.standingApproval.approvedAtUtc =
          "2026-09-06T08:00:00.000Z";
        return config;
      },
    ],
    [
      "changed config source",
      (config) => ({ ...config, source: changedSource }),
    ],
    [
      "changed approved source",
      (config) => ({
        ...config,
        source: changedSource,
        policy: {
          ...config.policy,
          source: changedSource,
          standingApproval: {
            ...config.policy.standingApproval,
            source: changedSource,
          },
        },
      }),
    ],
    [
      "changed config group",
      (config) => ({ ...config, volumeGroupId: "other-group" }),
    ],
    [
      "changed approved group",
      (config) => ({
        ...config,
        volumeGroupId: "other-group",
        policy: { ...config.policy, volumeGroupId: "other-group" },
      }),
    ],
    [
      "changed OCI profile",
      (config) => ({ ...config, ociProfile: "OTHER" }),
    ],
    [
      "changed slot allowance",
      (config) => {
        config.policy.allowFifthSlot = !config.policy.allowFifthSlot;
        return config;
      },
    ],
  ];
  for (const [change, replace] of cases) {
    for (const afterIntent of [false, true]) {
      const t = scheduledRetryFixture("2026-09-07T08:00:00.000Z");
      // A transport failure has no service-specific source-idle requirement.
      t.runtime.cycle.retry!.disposition = "retryable";
      t.runtime.cycle.failure = "OCI inventory transport failed";
      const updateAuthority = () => {
        t.records.set(configPath, replace(structuredClone(t.config)));
      };
      if (afterIntent) t.behavior.afterIntentSave = updateAuthority;
      else t.behavior.beforeFinalRead = updateAuthority;
      await rejects(t.run, change);
      const saved = t.records.get(runtimePath) as RuntimeState;
      assert(saved.cycle.requiresSourceIdleProof === undefined, change);
      assert(saved.cycle.retry?.disposition === "blocked", change);
      assert(
        saved.cycle.failure ===
          (change === "changed slot allowance"
            ? "Current backup limits differ from the retry policy"
            : "Current OCI approval differs from the pending capture"),
        change,
      );
      assert(
        saved.cycle.volumeGroupBackupIntent ===
          (afterIntent ? false : undefined),
        change,
      );
      assert(!t.f.calls.some((call) => /^(create|delete)/.test(call)), change);
    }
  }
});

Deno.test("final OCI inventory preserves the verified provider slot ceiling", async () => {
  for (const afterIntent of [false, true]) {
    const t = scheduledRetryFixture("2026-09-07T08:00:00.000Z");
    t.f.state.freeBackupLimit = 4;
    const addBackup = () => {
      t.f.state.allBackupCount++;
      t.f.state.bootBackups.push({
        ...backup("boot", "unrelated-standalone"),
        "boot-volume-id": "unrelated-volume",
      });
    };
    if (afterIntent) t.behavior.afterIntentSave = addBackup;
    else t.behavior.beforeFinalRead = addBackup;
    await rejects(t.run, "The new member fills the last spare provider slot");
    assert(!t.f.calls.includes("create-group"));
    const saved = t.records.get(runtimePath) as RuntimeState;
    assert(
      saved.cycle.volumeGroupBackupIntent ===
        (afterIntent ? false : undefined),
    );
    assert(
      saved.cycle.failure === "Backup allowance changed before group creation",
    );
  }
});

Deno.test("initial creation distinguishes slot shortage, source state and unknown capacity", async () => {
  for (
    const [change, failure] of [
      [
        { allBackupCount: 4 },
        "Two free backup slots are unavailable at initial creation check",
      ],
      [
        { allBackupCount: 4, instanceState: "STOPPED" },
        "Source must remain RUNNING for an online capture",
      ],
      [{ freeBackupLimit: 3.5 }, "Current free backup allowance is not proved"],
      [{ allBackupCount: 2.5 }, "Current backup count is not proved"],
    ] as const
  ) {
    const f = fixture();
    Object.assign(f.state, change);
    await rejects(() => runBackupCycle(f.policy, f.journal, f.ops), failure);
    assert(f.journal.failure === failure);
    assert(f.journal.retry?.resumePhase === "planned");
    assert(f.journal.volumeGroupBackupIntent === undefined);
    assert(!f.calls.some((call) => /^(create|delete)/.test(call)));
  }
});

function oneTimeRetry(at: string) {
  const t = scheduledRetryFixture(at);
  t.runtime.cycle.retry!.disposition = "retryable";
  t.runtime.cycle.requiresSourceIdleProof = true;
  const schedule: BackupSchedule = {
    ...settledSchedule,
    acceptanceWindow: {
      approvedAtUtc: "2026-09-06T07:00:00.000Z",
      startsAtUtc: "2026-09-06T07:30:00.000Z",
      expiresAtUtc: "2026-09-06T10:00:00.000Z",
      exactOperation: "one online scheduler acceptance capture",
    },
  };
  t.claim.windowId = "acceptance@2026-09-06T07:30:00.000Z";
  t.claim.approvedSchedule = approvedScheduleOf(schedule);
  t.records.set(schedulePath, schedule);
  return t;
}

Deno.test("direct cycle reuses the original one-time approval and rechecks it before intent", async () => {
  const allowed = oneTimeRetry("2026-09-06T08:20:00.000Z");
  await allowed.runDirect();
  assert(
    allowed.f.calls.filter((call) => call === "create-group").length === 1,
  );
  assert(
    (allowed.records.get(CLAIM_PATH) as WindowClaim).status === "complete",
  );
  for (
    const point of [
      "expired",
      "reconciled",
      "final-read",
      "intent-sync",
      "last-authority-read",
      "claim-changed",
    ]
  ) {
    const t = oneTimeRetry(
      point === "expired" || point === "reconciled"
        ? "2026-09-06T10:00:00.000Z"
        : "2026-09-06T08:20:00.000Z",
    );
    if (point === "reconciled") {
      await rejects(t.run, "The scheduler marks the expired claim for review");
      assert(
        (t.records.get(CLAIM_PATH) as WindowClaim).status ===
          "reconciliation-required",
      );
    }
    if (point === "final-read") {
      t.behavior.beforeFinalRead = () => t.setClock("2026-09-06T10:00:00.000Z");
    }
    if (point === "intent-sync") {
      t.behavior.afterIntentSave = () => t.setClock("2026-09-06T10:00:00.000Z");
    }
    if (point === "last-authority-read") {
      t.behavior.beforeConfigRead = () => {
        if (
          (t.records.get(runtimePath) as RuntimeState).cycle
            .volumeGroupBackupIntent
        ) {
          t.setClock("2026-09-06T10:00:00.000Z");
        }
      };
    }
    if (point === "claim-changed") {
      t.behavior.beforeFinalRead = () => t.records.delete(CLAIM_PATH);
    }
    await rejects(t.runDirect, `Direct cycle must stop after ${point}`);
    assert(!t.f.calls.includes("create-group"));
    const saved = t.records.get(runtimePath) as RuntimeState;
    assert(
      saved.cycle.volumeGroupBackupIntent ===
        (point === "intent-sync" || point === "last-authority-read"
          ? false
          : undefined),
    );
    if (point === "claim-changed") assert(!t.records.has(CLAIM_PATH));
  }
});

Deno.test("direct catch-up preserves weekly authority and a replaced or missing claim cannot resume it", async () => {
  const allowed = scheduledRetryFixture("2026-09-14T08:00:00.000Z");
  allowed.runtime.cycle.retry!.disposition = "retryable";
  allowed.runtime.cycle.requiresSourceIdleProof = true;
  await allowed.runDirect();
  const claim = allowed.records.get(CLAIM_PATH) as WindowClaim;
  assert(claim.periodId === weeklyPeriod && claim.status === "complete");

  for (const change of ["removed", "replacement"]) {
    const t = oneTimeRetry("2026-09-06T08:20:00.000Z");
    t.behavior.busyAtProof = 2;
    await rejects(
      t.runDirect,
      "The original claim binding is saved before backoff",
    );
    const saved = t.records.get(runtimePath) as RuntimeState;
    assert(saved.cycle.scheduledClaim?.windowId === t.claim.windowId);
    if (change === "removed") {
      t.records.delete(CLAIM_PATH);
    } else {
      t.records.set(schedulePath, settledSchedule);
      t.records.set(CLAIM_PATH, {
        ...t.claim,
        windowId: weeklyPeriod,
        approvedSchedule: approvedScheduleOf(settledSchedule),
      });
    }
    t.setClock(saved.cycle.retry!.nextAttemptAtUtc);
    await rejects(t.runDirect, "The original claim must remain available");
    assert(!t.f.calls.includes("create-group"));
  }
});

Deno.test("an accepted one-time capture can finish retirement after its creation window closes", async () => {
  const t = oneTimeRetry("2026-09-06T08:20:00.000Z");
  const deleteGroup = t.f.ops.deleteBackupGroup;
  t.f.ops.deleteBackupGroup = () =>
    Promise.reject(
      new OnlineBackupRetryableError(
        "retirement read was unavailable",
        "retiring",
        "external-read",
      ),
    );
  await rejects(t.runDirect, "Retirement stopped after source acceptance");
  const saved = t.records.get(runtimePath) as RuntimeState;
  assert(saved.cycle.retry?.resumePhase === "retiring");
  assert(saved.cycle.sourceAcceptedAtUtc !== undefined);
  t.setClock("2026-09-06T10:00:00.000Z");
  t.f.ops.deleteBackupGroup = deleteGroup;
  await t.runDirect();
  assert(
    (t.records.get(runtimePath) as RuntimeState).cycle.phase === "complete",
  );
  assert(t.f.calls.filter((call) => call === "create-group").length === 1);
  assert(t.f.calls.filter((call) => call === "delete-group").length === 1);
});

Deno.test("an expired one-time claim cannot retire without its saved accepted capture", async () => {
  for (
    const corruption of ["missing", "group", "source-group", "boot", "root"]
  ) {
    const t = oneTimeRetry("2026-09-06T08:20:00.000Z");
    const deleteGroup = t.f.ops.deleteBackupGroup;
    t.f.ops.deleteBackupGroup = () =>
      Promise.reject(
        new OnlineBackupRetryableError(
          "retirement read was unavailable",
          "retiring",
          "external-read",
        ),
      );
    await rejects(t.runDirect, "Retirement stopped after source acceptance");
    const { cycle } = t.records.get(runtimePath) as RuntimeState;
    assert(cycle.retry?.resumePhase === "retiring", corruption);
    if (corruption === "missing") cycle.captureIdentity = undefined;
    if (corruption === "group") {
      cycle.captureIdentity!.volumeGroupBackupId = "other-backup";
    }
    if (corruption === "source-group") {
      cycle.captureIdentity!.volumeGroupId = "other-group";
    }
    if (corruption === "boot") {cycle.captureIdentity!.bootBackupId =
        "other-boot";}
    if (corruption === "root") {cycle.captureIdentity!.rootBackupId =
        "other-root";}
    t.setClock("2026-09-06T10:00:00.000Z");
    t.f.ops.deleteBackupGroup = deleteGroup;
    for (const run of [t.runDirect, t.run]) {
      let caught: unknown;
      try {
        await run();
      } catch (error) {
        caught = error;
      }
      assert(
        caught instanceof Error &&
          caught.message === "ACCEPTANCE_WINDOW_EXPIRED",
        corruption,
      );
    }
    assert(t.f.calls.filter((call) => call === "create-group").length === 1);
    assert(!t.f.calls.includes("delete-group"), corruption);
  }
});

Deno.test("direct standing approval starts an unscheduled cycle without any schedule record", async () => {
  const t = scheduledRetryFixture("2026-09-06T08:00:00.000Z");
  for (const path of [runtimePath, CLAIM_PATH, schedulePath]) {
    t.records.delete(path);
  }
  await t.runDirect();
  const saved = t.records.get(runtimePath) as RuntimeState;
  assert(saved.cycle.phase === "complete");
  assert(saved.cycle.scheduledClaim === null);
  assert(!t.records.has(CLAIM_PATH));
  assert(t.f.calls.filter((call) => call === "create-group").length === 1);
});

Deno.test("new rotations use current retention and preserve the old restore-drill lock", async () => {
  for (const wasRetained of [false, true]) {
    const t = scheduledRetryFixture(DATE);
    const { acceptedPair } = t.f.policy;
    t.records.delete(CLAIM_PATH);
    t.records.delete(schedulePath);
    const previousPolicy = {
      ...t.f.policy,
      acceptedPair: {
        suffix: "20260901T080000Z",
        bootId: "seed-boot",
        rootId: "seed-root",
      },
      retainPreviousPair: wasRetained,
    };
    t.records.set(
      runtimePath,
      {
        policy: previousPolicy,
        cycle: {
          ...newBackupJournal(previousPolicy, new Date(DATE)),
          ...acceptedPair,
          phase: "complete",
          sourceAcceptedAtUtc: "2026-09-05T08:01:00.000Z",
          captureIdentity: {
            kind: "oci-volume-group",
            consistency: "crash-consistent",
            volumeGroupId: previousPolicy.volumeGroupId,
            volumeGroupBackupId: acceptedPair.volumeGroupBackupId!,
            bootBackupId: acceptedPair.bootId,
            rootBackupId: acceptedPair.rootId,
            captureTimeUtc: "2026-09-05T08:00:00.000Z",
          },
        },
      } satisfies RuntimeState,
    );
    t.config.policy.retainPreviousPair = !wasRetained;
    if (wasRetained) {
      await rejects(t.runDirect, "The recorded restore-drill lock remains");
      assert(!t.f.calls.includes("create-group"));
    } else {
      await t.runDirect();
      assert(t.f.calls.filter((call) => call === "create-group").length === 1);
      const saved = t.records.get(runtimePath) as RuntimeState;
      assert(
        saved.policy.retainPreviousPair && saved.cycle.phase === "complete",
      );
      assert(saved.cycle.previousPair.volumeGroupBackupId === "old-group");
    }
    assert(!t.f.calls.includes("delete-group"));
  }
});

Deno.test("pre-create retry refreshes the saved guest baseline after idle backoff", async () => {
  for (const stillDown of [false, true]) {
    const f = fixture();
    let now = new Date(DATE);
    f.ops.now = () => now;
    f.journal.phase = "backing-up";
    f.journal.requiresSourceIdleProof = true;
    f.journal.sourceContinuityBeforeCapture = structuredClone(CONTINUITY);
    const nextServiceId = "e".repeat(32);
    await rejects(
      () =>
        runBackupCycle(f.policy, f.journal, f.ops, {
          proveRetrySourceIdle: () => Promise.reject(new Error("Source busy")),
        }),
      "The idle check is retryable",
    );
    now = new Date(f.journal.retry!.nextAttemptAtUtc);
    const checks: string[] = [];
    f.ops.observeSource = () => {
      checks.push("observe");
      if (stillDown) {
        return Promise.reject(
          new SourceServiceContinuityError(requiredService),
        );
      }
      const fresh = structuredClone(CONTINUITY);
      fresh.serviceInvocations["system:docker.service"] = nextServiceId;
      return Promise.resolve(fresh);
    };
    const resume = () =>
      runBackupCycle(f.policy, f.journal, f.ops, {
        proveRetrySourceIdle: () => {
          checks.push("idle");
          return Promise.resolve();
        },
      });
    if (stillDown) {
      await rejects(
        resume,
        "An unavailable required service must fence CREATE",
      );
      assert(!f.calls.includes("create-group"));
    } else {
      await resume();
      assert((f.journal as BackupJournal).phase === "complete");
      assert(
        f.journal.sourceContinuityBeforeCapture?.serviceInvocations[
          "system:docker.service"
        ] === nextServiceId,
      );
    }
    assert(checks.slice(0, 3).join(",") === "idle,idle,observe");
  }
});

Deno.test("a recorded create keeps the historic baseline and compares all remaining services", async () => {
  for (const drift of [false, true]) {
    const f = fixture();
    const historical = structuredClone(CONTINUITY);
    historical.serviceInvocations[RETIRED_BACKUP_SOURCE_SERVICE_KEY] = "f"
      .repeat(32);
    f.journal.phase = "backing-up";
    f.journal.volumeGroupBackupIntent = true;
    f.journal.volumeGroupBackupId = "new-group";
    f.journal.requiresSourceIdleProof = true;
    f.journal.sourceContinuityBeforeCapture = historical;
    await f.ops.waitBackupGroup("new-group");
    f.ops.waitBackupGroup = () => Promise.resolve();
    f.ops.observeSource = () => {
      const later = structuredClone(CONTINUITY);
      if (drift) {
        later.serviceInvocations["system:caddy.service"] = "e".repeat(32);
      }
      return Promise.resolve(later);
    };
    const resume = () =>
      runBackupCycle(f.policy, f.journal, f.ops, {
        proveRetrySourceIdle: () =>
          Promise.reject(
            new Error("Recorded operations cannot bootstrap locks"),
          ),
      });
    if (drift) {
      await rejects(resume, "A required service changed after recorded intent");
      assert(f.journal.retry?.disposition === "blocked");
      assert(!f.calls.some((call) => call.startsWith("delete")));
    } else {
      await resume();
      assert((f.journal as BackupJournal).phase === "complete");
    }
    assert(f.journal.sourceContinuityBeforeCapture === historical);
    assert(!f.calls.includes("create-group"));
  }
});

Deno.test("retry burst cools down after the bounded deadline", async () => {
  const f = fixture();
  let nowMs = Date.parse(DATE);
  f.ops.now = () => new Date(nowMs);
  f.ops.snapshot = () =>
    Promise.reject(
      new OnlineBackupRetryableError(
        "inventory transport failed",
        undefined,
        "external-read",
      ),
    );

  for (
    let attempt = 1;
    attempt <= ONLINE_RETRY_POLICY.maximumAttempts;
    attempt++
  ) {
    await rejects(
      () => runBackupCycle(f.policy, f.journal, f.ops),
      `bounded attempt ${attempt} must remain observable`,
    );
    assert(f.journal.retry?.attempts === attempt);
    if (attempt < ONLINE_RETRY_POLICY.maximumAttempts) {
      nowMs = Date.parse(f.journal.retry!.nextAttemptAtUtc);
    }
  }
  assert(f.journal.phase === "failed");
  assert(f.journal.retry?.disposition === "retryable");
  assert(
    Date.parse(f.journal.retry!.nextAttemptAtUtc) >=
      nowMs + ONLINE_RETRY_POLICY.cooldownMs,
    "an exhausted burst must wait for a cooldown",
  );
  assert(
    Date.parse(f.journal.retry!.deadlineAtUtc) ===
      Date.parse(DATE) + ONLINE_RETRY_POLICY.burstDeadlineMs,
    "the burst deadline remains durable",
  );
});

Deno.test("failed journal without resume metadata stays blocked", async () => {
  const f = fixture();
  f.journal.phase = "failed";
  await rejects(
    () => runBackupCycle(f.policy, f.journal, f.ops),
    "an old ambiguous failure must not be replayed",
  );
  assert(f.calls.length === 0);
  assert(f.journal.retry === undefined);
});

Deno.test("lost create response reconciles the same group without a duplicate", async () => {
  const f = fixture();
  let createCalls = 0;
  f.ops.createBackupGroup = async (suffix, prepare) => {
    createCalls++;
    assert(suffix === f.journal.suffix);
    await prepareFixtureCreate(
      prepare,
      () => preCaptureInventory(f.state, f.ops.now().toISOString()),
    );
    assert(f.journal.volumeGroupBackupIntent === true);
    if (createCalls === 1) {
      f.state.bootBackups.push(backup("boot", "new-boot", "new-group"));
      f.state.rootBackups.push(backup("root", "new-root", "new-group"));
      f.state.volumeGroupBackups!.push(
        groupBackup(
          "new-group",
          "new-boot",
          "new-root",
          CAPTURE,
          f.journal.suffix,
        ),
      );
      f.state.allBackupCount = 4;
      f.state.allVolumeGroupBackupCount = 1;
      throw new OnlineBackupRetryableError(
        "create response was lost",
        "backing-up",
        "recorded-operation",
      );
    }
    throw new Error("duplicate create was attempted");
  };
  f.ops.waitBackupGroup = (id) => {
    f.calls.push("wait-group");
    assert(id === "new-group");
    return Promise.resolve();
  };

  await rejects(
    () => runBackupCycle(f.policy, f.journal, f.ops),
    "lost create response must leave a retryable journal",
  );
  assert(f.journal.phase === "failed");
  assert(f.journal.retry?.resumePhase === "backing-up");
  const retryAt = f.journal.retry!.nextAttemptAtUtc;
  f.ops.now = () => new Date(retryAt);
  await runBackupCycle(f.policy, f.journal, f.ops);
  assert(createCalls === 1, "the reconciled group must be created once");
  assert((f.journal as BackupJournal).phase === "complete");
  assert(f.journal.volumeGroupBackupId === "new-group");
});

Deno.test("first online point keeps standalone previous pair until drill acceptance", async () => {
  const f = fixture(false, true);
  await runBackupCycle(f.policy, f.journal, f.ops);
  assert(f.journal.phase === "complete");
  assert(f.calls.filter((call) => call.startsWith("delete")).length === 0);
  assert(f.state.allBackupCount === 4);
});

Deno.test("grouped previous pair is retired through one cascading group delete", async () => {
  const f = fixture(true, false);
  await runBackupCycle(f.policy, f.journal, f.ops);
  assert(f.journal.phase === "complete");
  assert(f.calls.includes("delete-group"));
  assert(!f.calls.includes("delete-boot") && !f.calls.includes("delete-root"));
  assert(!f.state.volumeGroupBackups!.some((item) => item.id === "old-group"));
});

Deno.test("partial retention resumes from fresh evidence", async () => {
  const f = fixture(true, false);
  const deleteGroup = f.ops.deleteBackupGroup;
  let attempts = 0;
  f.ops.deleteBackupGroup = async (id, members, retirement) => {
    attempts++;
    if (attempts === 1) {
      f.calls.push("delete-group-started");
      f.state.volumeGroupBackups![0]["lifecycle-state"] = "TERMINATING";
      f.state.bootBackups[0]["lifecycle-state"] = "TERMINATING";
      f.state.rootBackups[0]["lifecycle-state"] = "TERMINATING";
      throw new OnlineBackupRetryableError(
        "retention response was lost",
        "retiring",
        "recorded-operation",
      );
    }
    await deleteGroup(id, members, retirement);
  };
  await rejects(
    () => runBackupCycle(f.policy, f.journal, f.ops),
    "partial retention must remain resumable",
  );
  assert(f.journal.phase === "failed");
  assert(f.journal.retry?.resumePhase === "retiring");
  const retryAt = f.journal.retry!.nextAttemptAtUtc;
  f.ops.now = () => new Date(retryAt);
  await runBackupCycle(f.policy, f.journal, f.ops);
  assert((f.journal as BackupJournal).phase === "complete");
  assert(attempts === 2, "the second retention attempt uses fresh evidence");
  assert(!f.state.volumeGroupBackups!.some((item) => item.id === "old-group"));
});

Deno.test("boot or service invocation drift fails capture and never retires old data", async () => {
  const f = fixture();
  let observations = 0;
  f.ops.observeSource = () => {
    observations++;
    return Promise.resolve(
      observations === 2
        ? {
          ...structuredClone(CONTINUITY),
          bootId: "22222222-2222-2222-2222-222222222222",
        }
        : structuredClone(CONTINUITY),
    );
  };
  await rejects(
    () => runBackupCycle(f.policy, f.journal, f.ops),
    "drift must fail",
  );
  assert(f.journal.phase === "failed");
  assert(f.journal.retry?.disposition === "blocked");
  assert(f.journal.retry?.attempts === 1);
  assert(!f.calls.some((call) => call.startsWith("delete")));
  assert(f.state.instanceState === "RUNNING");
});

Deno.test("legacy outage journal is rejected before any provider operation", async () => {
  const f = fixture();
  const legacy = { ...f.journal, mode: undefined } as unknown as BackupJournal;
  await rejects(
    () => runBackupCycle(f.policy, legacy, f.ops),
    "legacy mode must be rejected",
  );
  assert(f.calls.length === 0);
});

Deno.test("retention preserves the old root if replacement disappears during boot deletion", async () => {
  const f = fixture(false, false);
  const remove = f.ops.deleteBackup;
  f.ops.deleteBackup = async (kind, id, retirement) => {
    await remove(kind, id, retirement);
    if (kind === "boot") {
      f.state.rootBackups = f.state.rootBackups.filter((item) =>
        item.id !== "new-root"
      );
    }
  };
  await rejects(
    () => runBackupCycle(f.policy, f.journal, f.ops),
    "replacement loss must stop retention",
  );
  assert(f.calls.includes("delete-boot"));
  assert(!f.calls.includes("delete-root"));
  assert(f.state.rootBackups.some((item) => item.id === "old-root"));
});

Deno.test("intent with empty inventory never creates a duplicate group backup", async () => {
  const f = fixture();
  f.journal.phase = "backing-up";
  f.journal.volumeGroupBackupIntent = true;
  f.ops.snapshot = () =>
    Promise.resolve({ ...structuredClone(f.state), volumeGroupBackups: [] });
  await rejects(
    () => runBackupCycle(f.policy, f.journal, f.ops),
    "ambiguous intent must fail closed",
  );
  assert(!f.calls.includes("create-group"));
});

Deno.test("wrong recorded create identity becomes a visible block", async () => {
  const f = fixture();
  f.journal.phase = "failed";
  f.journal.volumeGroupBackupIntent = true;
  f.journal.volumeGroupBackupId = "wrong-group";
  f.journal.retry = {
    disposition: "retryable",
    resumePhase: "backing-up",
    attempts: 1,
    firstFailureAtUtc: DATE,
    nextAttemptAtUtc: DATE,
    deadlineAtUtc: new Date(
      Date.parse(DATE) + ONLINE_RETRY_POLICY.burstDeadlineMs,
    ).toISOString(),
  };
  await rejects(
    () => runBackupCycle(f.policy, f.journal, f.ops),
    "a wrong recorded identity must block",
  );
  assert(f.journal.phase === "failed");
  assert(f.journal.retry?.disposition === "blocked");
  assert(!f.calls.includes("create-group"));
});

Deno.test("returned group ID is required before waiting", async () => {
  const f = fixture();
  let intentSaveIndex = -1;
  f.ops.save = (journal) => {
    if (journal.volumeGroupBackupIntent && !journal.volumeGroupBackupId) {
      intentSaveIndex = f.saves.length;
    }
    f.saves.push(structuredClone(journal));
    return Promise.resolve();
  };
  await runBackupCycle(f.policy, f.journal, f.ops);
  const idSaveIndex = f.saves.findIndex((journal) =>
    journal.volumeGroupBackupId === "new-group"
  );
  const waitIndex = f.calls.indexOf("wait-group");
  assert(intentSaveIndex >= 0 && idSaveIndex >= 0 && waitIndex >= 0);
});

Deno.test("reconcile helper refuses an empty inventory after intent", () => {
  const f = fixture();
  f.journal.volumeGroupBackupIntent = true;
  let refused = false;
  try {
    reconcileBackupGroupCreation(f.policy, f.journal, {
      ...f.state,
      volumeGroupBackups: [],
    });
  } catch {
    refused = true;
  }
  assert(refused);
});

Deno.test("grouped pair validator uses IDs and source metadata, never member display names", () => {
  const f = fixture();
  f.state.bootBackups.push(backup("boot", "group-boot", "group", CAPTURE));
  f.state.rootBackups.push(backup("root", "group-root", "group", CAPTURE));
  f.state.volumeGroupBackups!.push(
    groupBackup("group", "group-boot", "group-root"),
  );
  validateBackupPairForPolicy(
    f.state,
    {
      suffix: "20260906T080001Z",
      bootId: "group-boot",
      rootId: "group-root",
      volumeGroupBackupId: "group",
    },
    source,
    f.policy,
  );
  f.state.bootBackups.at(-1)!["display-name"] = "provider-generated-name";
  f.state.rootBackups.at(-1)!["display-name"] = "another-provider-name";
  validateBackupPairForPolicy(
    f.state,
    {
      suffix: "20260906T080001Z",
      bootId: "group-boot",
      rootId: "group-root",
      volumeGroupBackupId: "group",
    },
    source,
    f.policy,
  );
});

Deno.test("a failed final pre-create read leaves no create intent", async () => {
  const f = fixture();
  const create = f.ops.createBackupGroup;
  let attempts = 0;
  let now = Date.parse(DATE);
  f.ops.now = () => new Date(now);
  f.ops.createBackupGroup = async (suffix, prepare) => {
    if (++attempts === 1) {
      throw new OnlineBackupRetryableError(
        "final inventory unavailable",
        "backing-up",
        "external-read",
      );
    }
    return await create(suffix, prepare);
  };
  await rejects(
    () => runBackupCycle(f.policy, f.journal, f.ops),
    "the failed read must remain visible",
  );
  assert(f.journal.volumeGroupBackupIntent === undefined);
  assert(f.journal.retry?.disposition === "retryable");
  now = Date.parse(f.journal.retry!.nextAttemptAtUtc);
  await runBackupCycle(f.policy, f.journal, f.ops);
  assert(f.journal.phase === "complete");
  assert(f.calls.filter((call) => call === "create-group").length === 1);
});

Deno.test("an attempt crossing the deadline waits a full cooldown before a new burst", async () => {
  const f = fixture();
  let nowMs = Date.parse(DATE);
  f.ops.now = () => new Date(nowMs);
  f.ops.snapshot = () =>
    Promise.reject(
      new OnlineBackupRetryableError("timeout", undefined, "external-read"),
    );
  await rejects(
    () => runBackupCycle(f.policy, f.journal, f.ops),
    "first failure",
  );
  const firstFailure = f.journal.retry!.firstFailureAtUtc;
  const deadline = Date.parse(f.journal.retry!.deadlineAtUtc);
  nowMs = Date.parse(f.journal.retry!.nextAttemptAtUtc);
  f.ops.snapshot = () => {
    nowMs = deadline + 60_000;
    return Promise.reject(
      new OnlineBackupRetryableError("timeout", undefined, "external-read"),
    );
  };
  await rejects(
    () => runBackupCycle(f.policy, f.journal, f.ops),
    "deadline-crossing failure",
  );
  assert(f.journal.retry!.firstFailureAtUtc === firstFailure);
  assert(f.journal.retry!.attempts === 2);
  assert(
    Date.parse(f.journal.retry!.nextAttemptAtUtc) ===
      nowMs + ONLINE_RETRY_POLICY.cooldownMs,
  );
  nowMs = Date.parse(f.journal.retry!.nextAttemptAtUtc);
  f.ops.snapshot = () =>
    Promise.reject(
      new OnlineBackupRetryableError("timeout", undefined, "external-read"),
    );
  await rejects(
    () => runBackupCycle(f.policy, f.journal, f.ops),
    "new burst failure",
  );
  assert(Number(f.journal.retry!.attempts) === 1);
  assert(Date.parse(f.journal.retry!.firstFailureAtUtc) === nowMs);
  assert(
    Date.parse(f.journal.retry!.nextAttemptAtUtc) ===
      nowMs + ONLINE_RETRY_POLICY.initialDelayMs,
  );
});
