import { withBackupLock } from "../scripts/backup-lock.ts";
import {
  proveBackupRetrySourceIdle,
  type RuntimeConfig,
  type RuntimeState,
  settleBackupPreparation,
} from "../scripts/backup-runtime.ts";
import { type BackupSchedule } from "../scripts/backup-schedule.ts";
import {
  approvedScheduleOf,
  assertClaimInventorySettled,
  planScheduledClaim,
  recoverScheduledClaim,
  runScheduledBackup,
  type WindowClaim,
} from "../scripts/backup-scheduled.ts";
import {
  BACKUP_BASE,
  buildRequestEnvelope,
  CONTROLLER_STATE_PATH,
  newJobState,
  proveBackblazeSourceIdle,
  SOURCE_LOCK_PATH,
  workerUnitNameOf,
} from "../scripts/backblaze-file-backup.ts";
import { canonicalRequestString } from "../scripts/backblaze-source-worker.ts";
import {
  B2_CATALOG_CONTROL_PATH,
  B2_RETENTION_CONTROL_PATH,
} from "../scripts/backup-v2-retention-report.ts";
import { GATE_BACKUP_CGROUP_ROOT } from "../scripts/backblaze-controller-contract.ts";
import {
  defaultRunner,
  readPrivateJson,
  writePrivateJson,
} from "../scripts/oci.ts";
import {
  CLAIM_PATH,
  currentClaimOwner,
  ScheduledClaimCustodyError,
  type ScheduledClaimCustodyStatus,
  scheduledClaimOwnerState,
} from "../scripts/scheduled-claim-custody.ts";
import { runAlertingScheduledBackup } from "../scripts/alerting-backup-scheduled.ts";
import type { BackupAlertObservation } from "../scripts/backup-mac-alert.ts";
import { type BackupPolicy } from "../scripts/weekly-backup.ts";
import {
  canUseBackupTestFixtures,
  withBackupTestFixture,
} from "./backup-test-fixtures.ts";

const schedule: BackupSchedule = {
  approvedAtUtc: "2026-09-05T01:51:00.000Z",
  timeZone: "America/New_York",
  weekday: 0,
  hour: 0,
  minute: 0,
  windowMinutes: 120,
};
const now = new Date("2026-11-17T21:00:00.000Z");
const startedAtUtc = "2026-11-17T20:51:03.274Z";
const cycleSuffix = "20261025T040557Z";
const source = {
  instanceId: "vps",
  bootVolumeId: "boot",
  rootVolumeId: "root",
  compartmentId: "tenancy",
  region: "home-region",
};
const policy: BackupPolicy = {
  source,
  volumeGroupId: "source-group",
  standingApproval: {
    approvedAtUtc: schedule.approvedAtUtc,
    exactOperation: "weekly paired backup rotation",
    source,
  },
  acceptedPair: { suffix: "20261018T040000Z", bootId: "b", rootId: "r" },
  retainPreviousPair: false,
  allowFifthSlot: false,
};
const predecessor: RuntimeState = {
  policy,
  cycle: {
    mode: "online",
    source,
    previousPair: policy.acceptedPair,
    suffix: cycleSuffix,
    phase: "complete",
    createdAtUtc: "2026-10-25T04:05:57.115Z",
    updatedAtUtc: "2026-10-25T05:05:08.576Z",
    sourceAcceptedAtUtc: "2026-10-25T04:45:49.960Z",
    volumeGroupBackupId: "prior-group-backup",
    volumeGroupBackupIntent: true,
  },
};
const legacy: WindowClaim = {
  windowId: "2026-11-15@America/New_York",
  periodId: "2026-11-15@America/New_York",
  previousCycleSuffix: cycleSuffix,
  status: "started",
  updatedAtUtc: startedAtUtc,
  approvedSchedule: approvedScheduleOf(schedule),
};
const owner = {
  machineId: "a".repeat(32),
  bootId: "12345678-1234-1234-1234-123456789abc",
  pid: 42,
  startTicks: "122333",
  startedAtUtc,
  journalSuffix: cycleSuffix,
};
const started = { ...legacy, owner };

const remoteDaemonFailure =
  "Source service is not active with a bound invocation: user:codex-remote-daemon.service";

function assert(value: unknown): asserts value {
  if (!value) throw new Error("Assertion failed");
}

async function rejects(
  run: () => Promise<unknown>,
  status?: ScheduledClaimCustodyStatus,
) {
  try {
    await run();
  } catch (error) {
    if (status !== undefined) {
      assert(
        error instanceof ScheduledClaimCustodyError && error.status === status,
      );
    }
    return;
  }
  throw new Error("Expected rejection");
}

type RecoveryDeps = Parameters<typeof recoverScheduledClaim>[4];

function fixture(claim: WindowClaim = started) {
  const records = new Map<string, WindowClaim>([[CLAIM_PATH, claim]]);
  const calls: string[] = [];
  const deps: RecoveryDeps = {
    ownerState: () => Promise.resolve("dead"),
    proveIdle: () => {
      calls.push("prove");
      return Promise.resolve();
    },
    read: (path) => Promise.resolve(records.get(path)),
    write: (path, value) => {
      records.set(path, value);
      calls.push(path === CLAIM_PATH ? "settle" : "archive");
      return Promise.resolve();
    },
  };
  return {
    records,
    calls,
    deps,
    recover: (state = predecessor, at = now) =>
      recoverScheduledClaim(records.get(CLAIM_PATH), state, schedule, at, deps),
  };
}

Deno.test("scheduled refusal exposes only the allowlisted durable retry cause", async () => {
  const failed = structuredClone(predecessor);
  failed.cycle.phase = "failed";
  failed.cycle.retry = {
    disposition: "blocked",
    resumePhase: "backing-up",
    attempts: 1,
    firstFailureAtUtc: startedAtUtc,
    nextAttemptAtUtc: startedAtUtc,
    deadlineAtUtc: "2026-11-18T00:51:03.274Z",
  };
  const claim = { ...started, status: "failed" };
  const config = { policy } as RuntimeConfig;

  for (
    const [failure, expected] of [
      [remoteDaemonFailure, "ORACLE_SOURCE_REMOTE_DAEMON_UNPROVED"],
      [
        "Two free backup slots are unavailable at initial creation check",
        "ORACLE_BACKUP_SLOTS_UNAVAILABLE",
      ],
      [
        "Backup allowance changed before group creation",
        "ORACLE_BACKUP_SLOTS_UNAVAILABLE",
      ],
      [
        "Two free backup slots are unavailable at final creation check",
        "ORACLE_BACKUP_SLOTS_UNAVAILABLE",
      ],
      [
        `${remoteDaemonFailure} private token`,
        "ORACLE_RETRY_CAUSE_UNCLASSIFIED",
      ],
    ] as const
  ) {
    failed.cycle.failure = failure;
    const before = JSON.stringify(failed);
    const observations: BackupAlertObservation[] = [];
    await rejects(() =>
      runAlertingScheduledBackup(
        () =>
          runScheduledBackup({
            now: () => now,
            read: <T>(path: string) =>
              Promise.resolve((path === CLAIM_PATH ? claim : schedule) as T),
            write: () => Promise.reject(new Error("Unexpected state write")),
            runtime: async (beforeCycle, options) => {
              assert(beforeCycle && options?.skipWhenOracleMutationBlocked);
              await beforeCycle(failed, config);
            },
          }),
        (events) => {
          observations.push(...events);
          return Promise.resolve({
            notificationConfigured: true,
            notificationSent: true,
            pendingAlerts: 0,
          });
        },
      )
    );
    assert(observations.length === 1);
    assert(observations[0].outcome === "BACKUP_RETRY_BLOCKED");
    assert(observations[0].reportReason === expected);
    assert(JSON.stringify(failed) === before);
  }
});

Deno.test("an exact live owner blocks and performs no recovery writes or probes", async () => {
  const f = fixture();
  f.deps.ownerState = () => Promise.resolve("live");
  await rejects(() => f.recover(), "SCHEDULED_CLAIM_OWNER_LIVE");
  await rejects(
    () => f.recover(predecessor, new Date("2026-11-19T00:00:00Z")),
    "SCHEDULED_CLAIM_OWNER_LIVE",
  );
  assert(f.records.get(CLAIM_PATH) === started && f.calls.length === 0);
});

Deno.test("a dead owner and unchanged predecessor settle before the next due claim", async () => {
  const f = fixture();
  const released = await f.recover();
  assert(
    released?.status === "failed" &&
      released.failure?.reason === "CONTROLLER_EXITED",
  );
  assert(f.calls.join(",") === "prove,archive,settle");
  assert(Array.from(f.records.values()).includes(started));
  assert(predecessor.cycle.phase === "complete");
  const next = planScheduledClaim(schedule, now, predecessor, released);
  assert(
    next.action === "run" && next.claim.owner === undefined &&
      next.claim.failure === undefined,
  );
  const changed = structuredClone(predecessor);
  changed.cycle.updatedAtUtc = now.toISOString();
  const inconsistent = fixture();
  await rejects(
    () => inconsistent.recover(changed),
    "SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE",
  );
  assert(inconsistent.calls.length === 0);
});

Deno.test("unknown ownership becomes a bounded incident and never authorizes cleanup", async () => {
  const f = fixture();
  f.deps.ownerState = () => Promise.resolve("unknown");
  await rejects(() => f.recover(), "SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE");
  await rejects(
    () => f.recover(predecessor, new Date("2026-11-18T20:51:03.274Z")),
    "SCHEDULED_CLAIM_CUSTODY_OVERDUE",
  );
  assert(f.records.get(CLAIM_PATH) === started && f.calls.length === 0);
});

Deno.test("legacy claim uses the approved period age and exact predecessor, including a refreshed timestamp", async () => {
  const f = fixture(legacy);
  f.deps.ownerState = () =>
    Promise.reject(new Error("A legacy claim has no PID to query"));
  const released = await f.recover();
  assert(released?.failure?.reason === "LEGACY_CONTROLLER_EXITED");

  const tooYoung = fixture({
    ...legacy,
    updatedAtUtc: "2026-11-15T05:01:00.000Z",
  });
  await rejects(
    () => tooYoung.recover(predecessor, new Date("2026-11-15T17:59:59.999Z")),
    "SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE",
  );
  assert(tooYoung.calls.length === 0);

  const wrongPredecessor = fixture({
    ...legacy,
    previousCycleSuffix: "20261018T040000Z",
  });
  await rejects(
    () => wrongPredecessor.recover(),
    "SCHEDULED_CLAIM_CUSTODY_OVERDUE",
  );
  assert(wrongPredecessor.calls.length === 0);
});

Deno.test("claim recovery journals the first failed check without external error text", async () => {
  const messages: unknown[][] = [];
  const original = console.error;
  console.error = (...args: unknown[]) => messages.push(args);
  try {
    const owner = fixture();
    owner.deps.ownerState = () =>
      Promise.reject(new Error("private owner probe text"));
    await rejects(() => owner.recover(), "SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE");

    const journal = fixture();
    const changed = structuredClone(predecessor);
    changed.cycle.updatedAtUtc = now.toISOString();
    await rejects(
      () => journal.recover(changed),
      "SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE",
    );

    const idle = fixture();
    idle.deps.proveIdle = () =>
      Promise.reject(new Error("private provider command output"));
    await rejects(
      () => idle.recover(predecessor, new Date("2026-11-19T00:00:00Z")),
      "SCHEDULED_CLAIM_CUSTODY_OVERDUE",
    );

    const archive = fixture();
    archive.deps.read = () =>
      Promise.reject(new Error("private archive read error"));
    await rejects(
      () => archive.recover(),
      "SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE",
    );

    const settlement = fixture();
    const write = settlement.deps.write;
    settlement.deps.write = (path, claim) =>
      path === CLAIM_PATH
        ? Promise.reject(new Error("private settlement write error"))
        : write(path, claim);
    await rejects(
      () => settlement.recover(),
      "SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE",
    );

    const checks = [
      "OWNER_OBSERVATION",
      "RUNTIME_PREDECESSOR_MISMATCH",
      "REMOTE_IDLE_PROOF",
      "CLAIM_ARCHIVE",
      "CLAIM_SETTLEMENT_WRITE",
    ];
    assert(
      JSON.stringify(messages) ===
        JSON.stringify(
          checks.map((check) => ["SCHEDULED_CLAIM_CHECK_FAILED", check]),
        ),
    );
  } finally {
    console.error = original;
  }
});

Deno.test("a committed runtime repairs claim completion without a fresh scheduled launch", async () => {
  const f = fixture();
  const completed = structuredClone(predecessor);
  completed.cycle = {
    ...completed.cycle,
    suffix: "20261117T205105Z",
    previousPair: { suffix: cycleSuffix, bootId: "b", rootId: "r" },
    createdAtUtc: "2026-11-17T20:51:05.000Z",
    updatedAtUtc: "2026-11-17T20:59:00.000Z",
    sourceAcceptedAtUtc: "2026-11-17T20:58:00.000Z",
  };
  const repaired = await f.recover(completed);
  assert(repaired?.status === "complete");
  assert(
    planScheduledClaim(schedule, now, completed, repaired).action === "skip",
  );
});

Deno.test("interruption at each custody transition retains the fence and retries idempotently", async () => {
  for (
    const point of [
      "proof",
      "archive-before",
      "archive-after",
      "settle-before",
      "settle-after",
    ]
  ) {
    const f = fixture();
    const write = f.deps.write;
    const prove = f.deps.proveIdle;
    f.deps.proveIdle = async (recovery) => {
      if (point === "proof") throw new Error("lost proof");
      await prove(recovery);
    };
    f.deps.write = async (path, value) => {
      const stage = path === CLAIM_PATH ? "settle" : "archive";
      if (point === stage + "-before") throw new Error("before durable write");
      await write(path, value);
      if (point === stage + "-after") throw new Error("after durable write");
    };
    await rejects(() => f.recover(), "SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE");
    assert(
      f.records.get(CLAIM_PATH)?.status ===
        (point === "settle-after" ? "failed" : "started"),
    );
    f.deps.write = write;
    f.deps.proveIdle = prove;
    assert((await f.recover())?.status === "failed");
    assert(f.calls.filter((call) => call === "archive").length === 1);
    assert(f.calls.filter((call) => call === "settle").length === 1);
  }
});

function group(suffix: string, id: string, at: string) {
  return {
    id,
    "volume-group-id": policy.volumeGroupId,
    "compartment-id": source.compartmentId,
    "display-name": `arch-online-golden-${suffix}`,
    "lifecycle-state": "AVAILABLE",
    "time-created": at,
    type: "FULL",
  };
}

Deno.test("ambiguous, unmatched, and live OCI captures keep the claim; exact settled intent preserves the journal", async () => {
  const resume = structuredClone(predecessor);
  resume.cycle = {
    ...resume.cycle,
    suffix: "20261117T205105Z",
    previousPair: { suffix: cycleSuffix, bootId: "b", rootId: "r" },
    phase: "backing-up",
    createdAtUtc: "2026-11-17T20:51:05.000Z",
    updatedAtUtc: "2026-11-17T20:51:12.000Z",
    volumeGroupBackupId: undefined,
    volumeGroupBackupIntent: true,
  };
  const f = fixture();
  const initialJournal = JSON.stringify(resume);
  const oldGroup = group(
    cycleSuffix,
    "prior-group-backup",
    predecessor.cycle.createdAtUtc,
  );
  const newGroup = group(
    resume.cycle.suffix,
    "accepted-intent",
    resume.cycle.updatedAtUtc,
  );
  let groups = [oldGroup];
  f.deps.proveIdle = (proof) => {
    const inventory = {
      observedAtUtc: now.toISOString(),
      instance: { "lifecycle-state": "RUNNING" },
      sourceAttachmentsProved: true,
      sourceVolumeGroupProved: true,
      sourceVolumeGroup: { id: policy.volumeGroupId },
      volumeGroupBackups: groups,
    };
    assertClaimInventorySettled(inventory, { source, policy }, proof);
    return Promise.resolve();
  };
  await rejects(() => f.recover(resume), "SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE");
  groups = [oldGroup, { ...newGroup, "lifecycle-state": "CREATING" }];
  await rejects(() => f.recover(resume), "SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE");
  groups = [oldGroup, newGroup, { ...newGroup, id: "duplicate" }];
  await rejects(() => f.recover(resume), "SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE");
  groups = [oldGroup, newGroup];
  await rejects(
    () => f.recover(predecessor),
    "SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE",
  );
  assert(f.records.get(CLAIM_PATH) === started && f.calls.length === 0);
  const released = await f.recover(resume);
  assert(
    released?.status === "failed" && JSON.stringify(resume) === initialJournal,
  );
  const next = planScheduledClaim(schedule, now, resume, released);
  assert(next.action === "run" && next.claim.windowId === started.windowId);
});

Deno.test("a caught pre-journal failure settles the started claim before releasing ownership", async () => {
  const f = fixture();
  const refused = new Error("predecessor account check failed");
  try {
    await settleBackupPreparation(
      () => Promise.reject(refused),
      () => f.deps.write(CLAIM_PATH, { ...started, status: "failed" }),
    );
  } catch (error) {
    assert(error === refused);
  }
  assert(f.records.get(CLAIM_PATH)?.status === "failed");
});

Deno.test("owner probe distinguishes PID reuse, reboot, zombie, different host and unreadable proc", async () => {
  const stat = (startTicks: string, state = "S") =>
    `42 (name with ) spaces) ${state} ${
      new Array(18).fill("0").join(" ")
    } ${startTicks}`;
  const probe = (
    entry: string,
    machine = owner.machineId,
    boot = owner.bootId,
    code = 0,
  ) =>
    scheduledClaimOwnerState(
      owner,
      () =>
        Promise.resolve({
          code,
          stderr: "",
          stdout: `${machine}\n${boot}\n${entry}\n`,
        }),
    );
  assert(await probe(stat(owner.startTicks)) === "live");
  assert(await probe(stat("223334")) === "dead");
  assert(await probe(stat(owner.startTicks, "Z")) === "dead");
  assert(await probe("absent") === "dead");
  assert(
    await probe(
      "absent",
      owner.machineId,
      "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
    ) === "dead",
  );
  assert(await probe("absent", "c".repeat(32)) === "unknown");
  assert(await probe("absent", owner.machineId, owner.bootId, 1) === "unknown");
  assert(await probe("invalid") === "unknown");
});

const nativeDir = "/tmp";
const nativeFiles =
  (await Deno.permissions.query({ name: "read", path: nativeDir })).state ===
    "granted" &&
  (await Deno.permissions.query({ name: "write", path: nativeDir })).state ===
    "granted";

Deno.test({
  name:
    "two controllers acquire the real kernel lock and fence an orphan after a failed claim write",
  ignore: !canUseBackupTestFixtures,
  fn: () =>
    withBackupTestFixture("claim-lock", async (dir) => {
      const claimPath = `${dir}/claim.json`;
      const lockPath = `${dir}/controller.lock`;
      const sourceIntent = `${dir}/source-intent.json`;
      await writePrivateJson(claimPath, started);
      const entered = Promise.withResolvers<void>();
      const secondArrived = Promise.withResolvers<void>();
      let launches = 0;
      let repairs = 0;
      let recoveryAttempts = 0;
      const deps: RecoveryDeps = {
        ownerState: () => Promise.resolve("dead"),
        proveIdle: () => {
          recoveryAttempts++;
          return Promise.resolve();
        },
        read: async (path) => {
          try {
            return await readPrivateJson(
              path === CLAIM_PATH ? claimPath : `${dir}/archive.json`,
            );
          } catch (error) {
            if (error instanceof Deno.errors.NotFound) return undefined;
            throw error;
          }
        },
        write: async (path, value) => {
          if (path === CLAIM_PATH && recoveryAttempts === 1) {
            throw new Error("first controller exited before settling");
          }
          if (path !== CLAIM_PATH) repairs++;
          await writePrivateJson(
            path === CLAIM_PATH ? claimPath : `${dir}/archive.json`,
            value,
          );
        },
      };
      const run = () =>
        withBackupLock(lockPath, async () => {
          if (recoveryAttempts === 0) {
            entered.resolve();
            await secondArrived.promise;
          }
          const result = await recoverScheduledClaim(
            await readPrivateJson(claimPath),
            predecessor,
            schedule,
            now,
            deps,
          );
          assert(result?.status === "failed");
          try {
            await Deno.stat(sourceIntent);
            return;
          } catch (error) {
            if (!(error instanceof Deno.errors.NotFound)) throw error;
          }
          await writePrivateJson(sourceIntent, { stage: "intent" });
          launches++;
        });
      const first = rejects(run, "SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE");
      await entered.promise;
      const second = run();
      secondArrived.resolve();
      await Promise.all([first, second]);
      await run();
      assert(recoveryAttempts === 2 && repairs === 1 && launches === 1);
    }),
});

Deno.test({
  name:
    "owner liveness observes the actual Linux process through the existing subprocess grant",
  ignore: (await Deno.permissions.query({ name: "run", command: "/bin/sh" }))
    .state !== "granted",
  async fn() {
    const identity = await currentClaimOwner(startedAtUtc, cycleSuffix);
    assert(identity.pid === Deno.pid);
    assert(await scheduledClaimOwnerState(identity) === "live");
  },
});

Deno.test({
  name:
    "source quiescence shell binds missing-lock recovery to exact terminal receipts and live custody",
  ignore: !nativeFiles ||
    (await Deno.permissions.query({ name: "run", command: "/bin/bash" }))
        .state !== "granted",
  async fn() {
    const dir = await Deno.makeTempDir({ prefix: "backup-source-idle-" });
    const cgroup = dir + "/sys";
    const slice = cgroup + GATE_BACKUP_CGROUP_ROOT;
    const source = `${dir}/source`;
    const lock = `${source}/lock`;
    await Deno.mkdir(slice, { recursive: true });
    await Deno.mkdir(source, { mode: 0o700 });
    await Deno.writeTextFile(lock, "");
    // Like a real cgroup v2 root: controllers file present, no cgroup.events.
    await Deno.writeTextFile(`${cgroup}/cgroup.controllers`, "cpu io memory\n");
    await Deno.writeTextFile(`${slice}/cgroup.events`, "populated 0\n");
    const processList = "1 systemd /usr/lib/systemd/systemd\n";
    const systemctl = `${dir}/systemctl`;
    const ps = `${dir}/ps`;
    const shellFile = (path: string, command: string) =>
      Deno.writeTextFile(path, "#!/bin/sh\n" + command + "\n", { mode: 0o700 });
    const root = (script: string) =>
      defaultRunner("/bin/bash", [
        "-c",
        `export PATH='${dir}:/usr/bin:/bin';\n` + script
          .replaceAll(SOURCE_LOCK_PATH, lock)
          .replaceAll(BACKUP_BASE, source)
          .replaceAll("0:700:directory", '"$(id -u):700:directory"')
          .replace("0:600:1", '"$(id -u):600:1"')
          .replace(
            "0:0:1777:directory",
            '"$(id -u):$(id -g):700:directory"',
          )
          .replaceAll("/proc/[0-9]+", `/proc/${Deno.pid}`)
          .replaceAll("/sys/fs/cgroup", cgroup),
      ]);
    const run = (initializeMissingLock = false, proveLoadedUnits = false) =>
      proveBackblazeSourceIdle({ root }, {
        initializeMissingLock,
        proveLoadedUnits,
      });
    try {
      await shellFile(systemctl, "exit 0");
      await shellFile(ps, `printf '%s' '${processList}'`);
      await run();
      await shellFile(
        ps,
        `printf '%s' '${processList}21 tar tar -C / --create\n'`,
      );
      await rejects(run);
      await shellFile(
        ps,
        `printf '%s' '${processList}22 zstd zstd -3 -T1 --check -c\n'`,
      );
      await rejects(run);
      await shellFile(ps, "exit 1");
      await rejects(run);
      await shellFile(ps, "exit 0");
      await rejects(run);
      await shellFile(ps, `printf '%s' '${processList}'`);
      await shellFile(
        systemctl,
        'if [ "$1" = list-jobs ]; then echo "7 arch-vps-b2-worker-queued.service start waiting"; fi',
      );
      await rejects(run);
      await shellFile(systemctl, "exit 0");
      await Deno.writeTextFile(`${slice}/cgroup.events`, "populated 1\n");
      await rejects(run);
      await Deno.writeTextFile(`${slice}/cgroup.events`, "populated 0\n");
      await Deno.remove(lock);
      await rejects(run);
      await rejects(() => Deno.stat(lock));
      await shellFile(
        systemctl,
        'if [ "$1" = list-jobs ]; then echo "7 arch-vps-b2-worker-queued.service start waiting"; fi',
      );
      await rejects(() => run(true));
      await rejects(() => Deno.stat(lock));
      await shellFile(
        systemctl,
        'if [ "$2" = --all ]; then echo "arch-vps-b2-worker-unknown.service loaded failed failed"; fi',
      );
      await rejects(() => run(true));
      await rejects(() => Deno.stat(lock));
      await shellFile(systemctl, "exit 0");
      assert(
        (await defaultRunner("/bin/bash", [
          "-c",
          'ln -s -- "$1" "$2"',
          "test",
          dir + "/missing",
          lock,
        ])).code === 0,
      );
      await rejects(() => run(true));
      await Deno.remove(lock);
      {
        using old = await Deno.open(lock, { createNew: true, write: true });
        await old.lock();
        await Deno.remove(lock);
        await rejects(() => run(true));
        await rejects(() => Deno.stat(lock));
      }
      await run(true);
      const created = await Deno.lstat(lock);
      assert(created.isFile && (created.mode! & 0o777) === 0o600);
      {
        using held = await Deno.open(lock);
        await held.lock();
        await rejects(() => run(true));
      }
      await run();
      assert((await Deno.lstat(lock)).ino === created.ino);
      {
        using deleted = await Deno.open(lock);
        await deleted.lock();
        await Deno.remove(lock);
        await Deno.writeTextFile(lock, "", { mode: 0o600 });
        await rejects(() => run(false, true));
      }
      const replacement = await Deno.lstat(lock);
      await run(false, true);
      const find = dir + "/find";
      for (const exit of [1, 124]) {
        await shellFile(find, "exit " + exit);
        await rejects(() => run(false, true));
      }
      await Deno.remove(find);
      assert((await Deno.lstat(lock)).ino === replacement.ino);
      await Deno.remove(lock);
      await Deno.remove(source);
      await rejects(run);
      await rejects(() => Deno.stat(source));
      await run(true);
      assert((await Deno.lstat(source)).isDirectory);
      assert(((await Deno.lstat(source)).mode! & 0o777) === 0o700);
      assert((await Deno.lstat(lock)).isFile);

      const envelope = buildRequestEnvelope({
        jobUuid: "826556d9-5b2a-4e63-8805-2142a0884279",
        periodKey: "2026-11-15",
        requestedAtUtc: "2026-11-15T05:30:00.000Z",
        sourceConfigSha256: "c".repeat(64),
        sourceRevision: "a".repeat(40),
        recipientSha256: "b".repeat(64),
        recipientFingerprint: "B".repeat(40),
      });
      const {
        jobId,
        generation,
        periodKey,
        requestedAtUtc,
        deadlineAtUtc,
      } = envelope.request;
      const unitName = workerUnitNameOf(generation);
      const invocationId = "e".repeat(32);
      const failedAt = "2026-11-15T06:30:00.000Z";
      const status = {
        schemaVersion: 1 as const,
        jobId,
        periodKey,
        generation,
        requestSha256: envelope.requestSha256,
        requestedAtUtc,
        deadlineAtUtc,
        invocationId,
        state: "FAILED" as const,
        startedAtUtc: requestedAtUtc,
        updatedAtUtc: failedAt,
        heartbeatAtUtc: failedAt,
        finishedAtUtc: failedAt,
        errorCode: "UPLOAD_FAILED" as const,
      };
      const failedJob = {
        ...newJobState(envelope, new Date(requestedAtUtc)),
        phase: "FAILED" as const,
        workerInvocationId: invocationId,
        workerStatus: status,
        failure: { code: "UPLOAD_FAILED", atUtc: failedAt },
      };
      const jobDirectory = `${source}/jobs/${jobId}`;
      const sourceStatus = `${jobDirectory}/status.json`;
      await Deno.mkdir(jobDirectory, { recursive: true, mode: 0o700 });
      await Deno.writeTextFile(
        `${jobDirectory}/request.json`,
        canonicalRequestString(envelope.request),
        { mode: 0o600 },
      );
      const terminalJson = JSON.stringify(status, null, 2) + "\n";
      await Deno.writeTextFile(sourceStatus, terminalJson, { mode: 0o600 });
      const proveRetry = (job = failedJob) =>
        proveBackupRetrySourceIdle({ initializeMissingLock: true }, {
          read: <T>(path: string) =>
            path === CONTROLLER_STATE_PATH
              ? Promise.resolve({
                schemaVersion: 2,
                format: "backup-v2-controller",
                job: null,
                legacy: { schemaVersion: 1, catalog: [], job },
                catalog: [],
              } as T)
              : Promise.reject(new Deno.errors.NotFound(path)),
          readGate: () => Promise.resolve(null),
          remote: { root },
        });
      await Deno.remove(lock);
      await shellFile(
        systemctl,
        `if [ "$2" = --all ]; then
  for staged in '${source}'/.source-lock.*; do
    if [ -f "$staged" ]; then
      echo "arch-vps-b2-new.service loaded active exited"
    fi
  done
fi`,
      );
      await rejects(proveRetry);
      await rejects(() => Deno.stat(lock));
      for await (const entry of Deno.readDir(source)) {
        assert(!entry.name.startsWith(".source-lock."));
      }
      await shellFile(systemctl, "exit 0");
      await proveRetry();
      assert((await Deno.lstat(lock)).isFile);
      await Deno.remove(lock);
      await Deno.writeTextFile(
        sourceStatus,
        terminalJson.replace(
          invocationId,
          "d".repeat(32),
        ),
      );
      await rejects(proveRetry);
      await rejects(() => Deno.stat(lock));
      await Deno.writeTextFile(sourceStatus, terminalJson);
      await rejects(() =>
        proveRetry({
          ...failedJob,
          failure: { code: "ORPHANED_TERMINAL_PROOF_MISSING", atUtc: failedAt },
        })
      );
      await rejects(() => Deno.stat(lock));

      const mockUnit = (props: string) =>
        shellFile(
          systemctl,
          `if [ "$1" = list-units ] && [ "$2" = --all ]; then
  echo "${unitName} loaded active exited"
elif [ "$1" = show ]; then
  printf '%s' '${props}'
fi`,
        );
      const exactProps = `Id=${unitName}
LoadState=loaded
InvocationID=${invocationId}
ActiveState=active
SubState=exited
RemainAfterExit=yes
Result=success
MainPID=0
ControlPID=0
ControlGroup=
TasksCurrent=[not set]
`;
      for (
        const changed of [
          exactProps.replace(invocationId, "d".repeat(32)),
          exactProps.replace("MainPID=0", "MainPID=11"),
          exactProps.replace("ControlPID=0", "ControlPID=12"),
          exactProps.replace("TasksCurrent=[not set]", "TasksCurrent=1"),
          exactProps.replace("ControlGroup=", "ControlGroup=/unknown"),
          exactProps.replace("SubState=exited", "SubState=running"),
          exactProps.replace("RemainAfterExit=yes", "RemainAfterExit=no"),
        ]
      ) {
        await mockUnit(changed);
        await rejects(proveRetry);
        await rejects(() => Deno.stat(lock));
      }
      await mockUnit(exactProps);
      await proveRetry();
      assert((await Deno.lstat(lock)).isFile);
      const retained = await Deno.lstat(lock);
      const historical = {
        ...failedJob,
        failure: { code: "ORPHANED_TERMINAL_PROOF_MISSING", atUtc: failedAt },
      };
      await rejects(() => proveRetry(historical));
      await shellFile(systemctl, "exit 0");
      await proveRetry(historical);
      assert((await Deno.lstat(lock)).ino === retained.ino);

      await Deno.remove(lock);
      const group = GATE_BACKUP_CGROUP_ROOT + "/" + unitName;
      const events = cgroup + group + "/cgroup.events";
      await Deno.mkdir(cgroup + group);
      await mockUnit(
        exactProps
          .replace("ControlGroup=", "ControlGroup=" + group)
          .replace("TasksCurrent=[not set]", "TasksCurrent=0"),
      );
      await rejects(proveRetry);
      await Deno.writeTextFile(events, "populated 1\n");
      await rejects(proveRetry);
      await Deno.writeTextFile(events, "populated 0\n");
      await proveRetry();
    } finally {
      await Deno.remove(dir, { recursive: true });
    }
  },
});

Deno.test("retry lock bootstrap needs a clear gate and proved B2 invocation state", async () => {
  for (
    const candidate of [
      { phase: "absent", allowed: true },
      { phase: "empty", allowed: true },
      { phase: "unsettled", allowed: false },
      { phase: "unreadable", allowed: false },
      { phase: "retention", allowed: false },
      { phase: "catalog", allowed: false },
      { phase: "strict", allowed: false },
      { phase: "gated", allowed: false },
    ]
  ) {
    let probes = 0;
    const proof = () =>
      proveBackupRetrySourceIdle({
        initializeMissingLock: candidate.phase !== "strict",
      }, {
        readGate: () =>
          Promise.resolve(candidate.phase === "gated" ? {} as never : null),
        read: <T>(path: string) => {
          if (
            path === B2_RETENTION_CONTROL_PATH &&
              candidate.phase === "retention" ||
            path === B2_CATALOG_CONTROL_PATH && candidate.phase === "catalog"
          ) {
            return Promise.resolve({
              schemaVersion: 3,
              format: "backup-v2-retention-controller",
              phase: "RUNNING",
            } as T);
          }
          if (path !== CONTROLLER_STATE_PATH) {
            return Promise.reject(new Deno.errors.NotFound(path));
          }
          if (candidate.phase === "absent") {
            return Promise.reject(new Deno.errors.NotFound(path));
          }
          if (candidate.phase === "unreadable") {
            return Promise.reject(new Error("Uncertain B2 state"));
          }
          const saved = {
            schemaVersion: 1,
            catalog: [],
            ...(candidate.phase === "unsettled"
              ? { job: { phase: "WORKER_RUNNING" } }
              : {}),
          };
          return Promise.resolve(saved as T);
        },
        remote: {
          root: (script) => {
            probes++;
            const publish = 'ln -T -- "$staged" "$lock"';
            const initializes = script.includes(publish);
            assert(initializes === candidate.allowed);
            if (initializes) {
              const initialCheck = script.indexOf("\n  prove_settled");
              assert(initialCheck >= 0);
              const provision = script.indexOf('mkdir -m 0700 -- "$base"');
              assert(provision > initialCheck);
              assert(script.includes("list-units --all --type=service"));
              assert(script.indexOf(publish) > provision);
              assert(script.includes("0:0:1777:directory"));
            }
            return Promise.resolve({
              code: initializes ? 0 : 1,
              stdout: initializes ? "SOURCE_IDLE\n" : "",
              stderr: "",
            });
          },
        },
      });
    if (candidate.allowed) await proof();
    else await rejects(proof);
    assert(probes === (candidate.phase === "gated" ? 0 : 1));
  }
});
