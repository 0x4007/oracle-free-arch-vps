import {
  type BackupGuestControl,
  ociBackupOperations,
} from "../scripts/oci-backup-operations.ts";
import type { BackupInventoryConfig } from "../scripts/oci-backup-inventory.ts";
import type {
  CommandResult,
  CommandRunner,
  JsonRecord,
} from "../scripts/oci.ts";
import {
  type BackupJournal,
  type BackupOperations,
  type BackupPair,
  type BackupPolicy,
  newBackupJournal,
  OnlineBackupBlockedError,
  OnlineBackupRetryableError,
  runBackupCycle,
} from "../scripts/weekly-backup.ts";
import { ONLINE_RETRY_POLICY } from "../scripts/online-backup-contract.ts";

function assert(value: unknown, message = "Assertion failed"): asserts value {
  if (!value) throw new Error(message);
}

const source = {
  instanceId: "instance",
  bootVolumeId: "boot",
  rootVolumeId: "root",
  compartmentId: "tenancy",
  region: "us-ashburn-1",
};
const suffix = "20260906T080000Z";

function instance(): JsonRecord {
  return {
    id: source.instanceId,
    "compartment-id": source.compartmentId,
    "availability-domain": "ad-1",
    "lifecycle-state": "RUNNING",
    shape: "VM.Standard.A1.Flex",
    "shape-config": { ocpus: 2, "memory-in-gbs": 12 },
  };
}

function volume(id: string, size: number): JsonRecord {
  return {
    id,
    "compartment-id": source.compartmentId,
    "availability-domain": "ad-1",
    "lifecycle-state": "AVAILABLE",
    "size-in-gbs": size,
    "vpus-per-gb": 10,
  };
}

function json(data: unknown, extra: JsonRecord = {}): CommandResult {
  return {
    code: 0,
    stderr: "",
    stdout: JSON.stringify({ ...extra, data }),
  };
}

function policy(acceptedPair: BackupPair = {
  suffix: "20260905T080000Z",
  bootId: "old-boot",
  rootId: "old-root",
}): BackupPolicy {
  return {
    source: structuredClone(source),
    volumeGroupId: "volume-group",
    standingApproval: {
      source: structuredClone(source),
      approvedAtUtc: "2026-09-05T01:51:00Z",
      exactOperation: "weekly paired backup rotation",
    },
    acceptedPair,
    retainPreviousPair: false,
    allowFifthSlot: true,
  };
}

function config(): BackupInventoryConfig {
  return {
    ociCliPath: "oci",
    ociProfile: "TEST",
    tenancyId: source.compartmentId,
    source: structuredClone(source),
    volumeGroupId: "volume-group",
    groupAccountingProved: true,
  };
}

function inventoryRunner(calls: string[][]): CommandRunner {
  // deno-lint-ignore require-await
  return async (_command, args) => {
    calls.push(args);

    if (args.includes("region-subscription")) {
      return json([{
        "is-home-region": true,
        "region-name": source.region,
      }]);
    }
    if (args.includes("iam") && args.includes("compartment")) return json([]);
    if (args.includes("iam") && args.includes("availability-domain")) {
      return json([{ name: "ad-1" }]);
    }
    if (
      args.includes("compute") && args.includes("instance") &&
      args.includes("get")
    ) {
      return json(instance(), { etag: "instance-etag" });
    }
    if (args.includes("boot-volume-attachment")) {
      return json([{
        "instance-id": source.instanceId,
        "boot-volume-id": source.bootVolumeId,
        "lifecycle-state": "ATTACHED",
      }]);
    }
    if (args.includes("volume-attachment")) {
      return json([{
        "instance-id": source.instanceId,
        "volume-id": source.rootVolumeId,
        "lifecycle-state": "ATTACHED",
        "attachment-type": "paravirtualized",
      }]);
    }
    if (
      args.includes("compute") && args.includes("instance") &&
      args.includes("list")
    ) return json([instance()]);
    if (
      args.includes("bv") && args.includes("boot-volume") &&
      args.includes("list")
    ) return json([volume(source.bootVolumeId, 50)]);
    if (
      args.includes("bv") && args.includes("volume-group") &&
      args.includes("list")
    ) {
      return json([{
        id: "volume-group",
        "compartment-id": source.compartmentId,
        "availability-domain": "ad-1",
        "lifecycle-state": "AVAILABLE",
        "volume-ids": [source.bootVolumeId, source.rootVolumeId],
      }]);
    }
    if (
      args.includes("bv") && args.includes("volume") &&
      args.includes("list")
    ) return json([volume(source.rootVolumeId, 150)]);
    if (
      args.includes("bv") && args.includes("boot-volume-backup") &&
      args.includes("list")
    ) return json([]);
    if (
      args.includes("bv") && args.includes("backup") &&
      args.includes("list")
    ) return json([]);
    if (
      args.includes("bv") && args.includes("volume-group-backup") &&
      args.includes("list")
    ) return json([]);
    if (args.includes("network") && args.includes("public-ip")) {
      return json([{ id: "public-ip", "lifecycle-state": "ASSIGNED" }]);
    }
    if (
      args.includes("bv") && args.includes("volume-group-backup") &&
      args.includes("create")
    ) return json({ id: "created-group" });
    throw new Error(`Unhandled OCI command: ${args.join(" ")}`);
  };
}

const guest: BackupGuestControl = {
  acceptSource: () => Promise.resolve(),
  observeSource: () => Promise.reject(new Error("unexpected guest read")),
};

Deno.test("final creation eligibility is refreshed after the saved create intent", async () => {
  const calls: string[][] = [];
  let intentSaved = false;
  let withdrawn = false;
  let verifications = 0;
  const ops = ociBackupOperations(
    config(),
    policy(),
    guest,
    {
      assertNoOtherController: () => Promise.resolve(),
      verify: () => {
        verifications++;
        return Promise.resolve({
          accountAndLimitsProved: true,
          backupLimit: 5,
          objectStorageComplete: true,
          objectStorageWithinLimit: !intentSaved,
          groupAccountingProved: true,
        });
      },
    },
    () => Promise.resolve(),
    inventoryRunner(calls),
    {
      now: () => new Date("2026-09-06T08:00:00.000Z"),
      sleep: () => Promise.resolve(),
    },
  );

  let failure: unknown;
  try {
    await ops.createBackupGroup(suffix, (inventory) => {
      assert(inventory.sourceAttachmentsProved);
      assert(inventory.sourceVolumeGroupProved);
      intentSaved = true;
      return Promise.resolve({
        authorize: () => Promise.resolve(),
        withdrawUnsent: () => {
          withdrawn = true;
        },
      });
    });
  } catch (error) {
    failure = error;
  }

  assert(
    failure instanceof OnlineBackupBlockedError,
    "eligibility crossing the free limit after intent must refuse CREATE",
  );
  assert(intentSaved, "the create intent must have been saved and rechecked");
  assert(
    verifications >= 2,
    "the adapter must reread dynamic eligibility for the final inventory",
  );
  assert(withdrawn, "a pre-dispatch refusal must withdraw the unsent intent");
  assert(
    !calls.some((args) => args.includes("create")),
    "CREATE must not be dispatched after the fresh eligibility refusal",
  );
});

async function rejects(run: () => Promise<unknown>, message: string) {
  let rejected = false;
  try {
    await run();
  } catch {
    rejected = true;
  }
  assert(rejected, message);
}

function failedRetryJournal(selected: BackupPolicy): BackupJournal {
  const failedAt = new Date("2026-09-06T06:00:00.000Z");
  const journal = newBackupJournal(selected, failedAt);
  journal.phase = "failed";
  journal.updatedAtUtc = failedAt.toISOString();
  journal.failure = "inventory transport failed";
  journal.retry = {
    disposition: "retryable",
    resumePhase: "planned",
    attempts: 2,
    firstFailureAtUtc: failedAt.toISOString(),
    nextAttemptAtUtc: "2026-09-06T08:00:00.000Z",
    deadlineAtUtc: new Date(
      failedAt.getTime() + ONLINE_RETRY_POLICY.burstDeadlineMs,
    ).toISOString(),
  };
  return journal;
}

function failingRetryOps(
  now: () => Date,
  onSave: (journal: BackupJournal) => void,
): BackupOperations {
  const unexpected = () => Promise.reject(new Error("unexpected mutation"));
  return {
    now,
    snapshot: () =>
      Promise.reject(
        new OnlineBackupRetryableError(
          "inventory transport failed",
          "planned",
          "external-read",
        ),
      ),
    save: (journal) => {
      onSave(structuredClone(journal));
      return Promise.resolve();
    },
    observeSource: unexpected,
    acceptSource: unexpected,
    createBackupGroup: unexpected,
    waitBackupGroup: unexpected,
    deleteBackupGroup: unexpected,
    deleteBackup: unexpected,
  };
}

Deno.test("retry admission keeps burst history across a restart before the first inventory read", async () => {
  const selected = policy();
  const journal = failedRetryJournal(selected);
  const firstFailure = journal.retry!.firstFailureAtUtc;
  const deadline = journal.retry!.deadlineAtUtc;
  let nowMs = Date.parse(journal.retry!.nextAttemptAtUtc);
  let admission: BackupJournal | undefined;
  const firstOps = failingRetryOps(
    () => new Date(nowMs),
    (saved) => {
      if (
        saved.phase === "planned" &&
        saved.attemptStartedAtUtc !== undefined &&
        saved.retry === undefined
      ) admission ??= structuredClone(saved);
    },
  );

  await rejects(
    () => runBackupCycle(selected, journal, firstOps),
    "the first inventory read must fail observably",
  );
  assert(admission, "the admitted attempt must be persisted before the read");

  const restarted = structuredClone(admission);
  nowMs = Date.parse(restarted.attemptStartedAtUtc!) + 1000;
  await rejects(
    () =>
      runBackupCycle(
        selected,
        restarted,
        failingRetryOps(() => new Date(nowMs), () => {}),
      ),
    "the restarted attempt must also fail observably",
  );

  assert(restarted.phase === "failed");
  assert(
    restarted.retry?.attempts === 3,
    "the restart must increment the prior attempt count instead of resetting",
  );
  assert(
    restarted.retry?.firstFailureAtUtc === firstFailure,
    "the restart must keep the original burst start",
  );
  assert(
    restarted.retry?.deadlineAtUtc === deadline,
    "the restart must keep the original burst deadline",
  );
});
