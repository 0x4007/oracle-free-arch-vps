import { ociBackupOperations } from "../scripts/oci-backup-operations.ts";
import {
  main as runtimeMain,
  type RuntimeConfig,
  type RuntimeState,
} from "../scripts/backup-runtime.ts";
import {
  newBackupJournal,
  OnlineBackupRetryableError,
  runBackupCycle,
} from "../scripts/weekly-backup.ts";
import { backupGuestControl } from "../scripts/backup-guest.ts";
import { BACKUP_SOURCE_SERVICES } from "../scripts/online-backup-contract.ts";
import type { BackupInventoryConfig } from "../scripts/oci-backup-inventory.ts";
import type {
  CommandResult,
  CommandRunner,
  JsonRecord,
} from "../scripts/oci.ts";
import type { BackupGuestControl } from "../scripts/oci-backup-operations.ts";
import type {
  BackupPair,
  BackupPolicy,
  BackupRetirement,
} from "../scripts/weekly-backup.ts";
import { oracleFailureReportReason } from "../scripts/backup-v2-report-reasons.ts";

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
const sourceBootId = "boot-1";
const sourceRootId = "root-1";
const sourceGroupBackupId = "group-1";
const successor = {
  suffix,
  bootId: "new-boot",
  rootId: "new-root",
  volumeGroupBackupId: "new-group",
} satisfies BackupPair;
const acceptedCycle: BackupRetirement["acceptedCycle"] = {
  ...successor,
  sourceAcceptedAtUtc: "2026-09-06T08:00:00.000Z",
  captureIdentity: {
    kind: "oci-volume-group",
    consistency: "crash-consistent",
    volumeGroupId: "volume-group",
    volumeGroupBackupId: successor.volumeGroupBackupId,
    bootBackupId: successor.bootId,
    rootBackupId: successor.rootId,
    captureTimeUtc: "2026-09-06T08:00:00.000Z",
  },
};
const createIntent = {
  authorize: () => Promise.resolve(),
  withdrawUnsent: () => {},
};
const continuation = {
  bootId: "11111111-1111-1111-1111-111111111111",
  serviceInvocations: Object.fromEntries(BACKUP_SOURCE_SERVICES.map(
    ({ scope, unit }) => [`${scope}:${unit}`, "a".repeat(32)],
  )),
  observedAtUtc: "2026-09-06T08:00:00.000Z",
};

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

function volume(
  id: string,
  size: number,
): JsonRecord {
  return {
    id,
    "compartment-id": source.compartmentId,
    "availability-domain": "ad-1",
    "lifecycle-state": "AVAILABLE",
    "size-in-gbs": size,
    "vpus-per-gb": 10,
  };
}

function member(
  kind: "boot" | "root",
  id: string,
  groupBackupId: string | null = sourceGroupBackupId,
): JsonRecord {
  return {
    id,
    "compartment-id": source.compartmentId,
    "lifecycle-state": "AVAILABLE",
    "size-in-gbs": kind === "boot" ? 50 : 150,
    type: "FULL",
    "time-created": "2026-09-06T08:00:01.000Z",
    "volume-group-backup-id": groupBackupId,
    [kind === "boot" ? "boot-volume-id" : "volume-id"]: kind === "boot"
      ? source.bootVolumeId
      : source.rootVolumeId,
  };
}

function groupBackup(
  id: string,
  bootId = sourceBootId,
  rootId = sourceRootId,
  lifecycleState = "AVAILABLE",
  volumeGroupId = "volume-group",
): JsonRecord {
  return {
    id,
    "compartment-id": source.compartmentId,
    "volume-group-id": volumeGroupId,
    "volume-backup-ids": [bootId, rootId],
    "lifecycle-state": lifecycleState,
    type: "FULL",
    "time-created": "2026-09-06T08:00:00.000Z",
    "display-name": `arch-online-golden-${suffix}`,
  };
}

interface MockState {
  calls: string[][];
  sourceVolumeIds: string[];
  bootBackups: JsonRecord[];
  rootBackups: JsonRecord[];
  group?: JsonRecord;
  successor?: JsonRecord;
  groupGetStates?: string[];
  groupGetIndex: number;
  extraLiveVolume?: JsonRecord;
  deleted: boolean;
}

function json(data: unknown, extra: JsonRecord = {}): CommandResult {
  return {
    code: 0,
    stderr: "",
    stdout: JSON.stringify({ ...extra, data }),
  };
}

function policy(
  acceptedPair: BackupPair = {
    suffix: "20260905T080000Z",
    bootId: "old-boot",
    rootId: "old-root",
  },
): BackupPolicy {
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

function createState(
  options: {
    grouped?: boolean;
    groupVolumeId?: string;
    sourceVolumeIds?: string[];
    groupGetStates?: string[];
  } = {},
): MockState {
  const grouped = options.grouped === true;
  return {
    calls: [],
    sourceVolumeIds: options.sourceVolumeIds ?? [
      source.bootVolumeId,
      source.rootVolumeId,
    ],
    bootBackups: grouped ? [member("boot", sourceBootId)] : [],
    rootBackups: grouped ? [member("root", sourceRootId)] : [],
    group: grouped
      ? groupBackup(
        sourceGroupBackupId,
        sourceBootId,
        sourceRootId,
        "AVAILABLE",
        options.groupVolumeId ?? "volume-group",
      )
      : undefined,
    groupGetStates: options.groupGetStates,
    groupGetIndex: 0,
    deleted: false,
  };
}

function runnerFor(state: MockState) {
  const removeGroup = () => {
    state.deleted = true;
    state.bootBackups = state.bootBackups.filter((item) =>
      item["volume-group-backup-id"] !== state.group?.id
    );
    state.rootBackups = state.rootBackups.filter((item) =>
      item["volume-group-backup-id"] !== state.group?.id
    );
  };
  // The synchronous fixture still implements the asynchronous command runner.
  // deno-lint-ignore require-await
  return async (_command: string, args: string[]): Promise<CommandResult> => {
    state.calls.push(args);

    if (args.includes("region-subscription")) {
      return json([{
        "is-home-region": true,
        "region-name": source.region,
      }]);
    }
    if (args.includes("compartment")) return json([]);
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
        "volume-ids": state.sourceVolumeIds,
      }]);
    }
    if (
      args.includes("bv") && args.includes("volume") &&
      args.includes("list")
    ) {
      const volumes = [volume(source.rootVolumeId, 150)];
      if (state.extraLiveVolume) volumes.push(state.extraLiveVolume);
      return json(volumes);
    }
    if (
      args.includes("bv") && args.includes("boot-volume-backup") &&
      args.includes("list")
    ) return json(state.bootBackups);
    if (
      args.includes("bv") && args.includes("backup") &&
      args.includes("list")
    ) return json(state.rootBackups);
    if (
      args.includes("bv") && args.includes("volume-group-backup") &&
      args.includes("list")
    ) {
      const result = state.deleted || !state.group ? [] : [{ ...state.group }];
      if (state.successor) result.push(state.successor);
      if (state.group?.["lifecycle-state"] === "TERMINATING") {
        removeGroup();
      }
      return json(result);
    }
    if (args.includes("network") && args.includes("public-ip")) {
      return json([{ id: "public-ip", "lifecycle-state": "ASSIGNED" }]);
    }
    if (
      args.includes("bv") && args.includes("volume-group-backup") &&
      args.includes("create")
    ) {
      const id = "created-group";
      state.group = groupBackup(id, "created-boot", "created-root");
      state.bootBackups.push(member("boot", "created-boot", id));
      state.rootBackups.push(member("root", "created-root", id));
      state.groupGetStates = ["CREATING", "AVAILABLE"];
      state.groupGetIndex = 0;
      return json({ id });
    }
    if (
      args.includes("bv") && args.includes("volume-group-backup") &&
      args.includes("get")
    ) {
      assert(state.group, "The mock group is absent");
      const next = state.groupGetStates?.[state.groupGetIndex++];
      if (next === "TERMINATED") {
        removeGroup();
      }
      return json({
        ...state.group,
        "lifecycle-state": next ?? state.group["lifecycle-state"],
      });
    }
    if (
      args.includes("bv") && args.includes("volume-group-backup") &&
      args.includes("delete")
    ) {
      assert(state.group, "The mock group is absent");
      // OCI can remove the object before GET can ever return TERMINATED.
      removeGroup();
      return json([]);
    }
    if (args.includes("delete") && args.includes("boot-volume-backup")) {
      const id = args[args.indexOf("--boot-volume-backup-id") + 1];
      state.bootBackups = state.bootBackups.filter((item) => item.id !== id);
      return json([]);
    }
    if (args.includes("delete") && args.includes("backup")) {
      const id = args[args.indexOf("--volume-backup-id") + 1];
      state.rootBackups = state.rootBackups.filter((item) => item.id !== id);
      return json([]);
    }
    throw new Error(`Unhandled OCI command: ${args.join(" ")}`);
  };
}

function operations(
  state: MockState,
  selectedPolicy = policy(),
  customRunner?: CommandRunner,
) {
  const guest: BackupGuestControl = {
    acceptSource: () => Promise.resolve(),
    observeSource: () => Promise.resolve(continuation),
  };
  const evidence = {
    assertNoOtherController: () => Promise.resolve(),
    verify: () =>
      Promise.resolve({
        accountAndLimitsProved: true,
        backupLimit: 5,
        objectStorageComplete: true,
        objectStorageWithinLimit: true,
        groupAccountingProved: true,
      }),
  };
  return ociBackupOperations(
    config(),
    selectedPolicy,
    guest,
    evidence,
    () => Promise.resolve(),
    customRunner ?? runnerFor(state),
    {
      now: () => new Date("2026-09-06T08:00:00.000Z"),
      sleep: () => Promise.resolve(),
    },
  );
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

Deno.test("group creation checks the live source and uses one OCI group request", async () => {
  const state = createState();
  const ops = operations(state);
  let callsAtAuthorization = 0;
  const id = await ops.createBackupGroup(suffix, (inventory) => {
    assert(
      inventory.sourceVolumeGroupProved && inventory.sourceAttachmentsProved,
    );
    assert(
      state.calls.some((args) =>
        args.includes("volume-group-backup") && args.includes("list")
      ),
    );
    return Promise.resolve({
      ...createIntent,
      authorize: () => {
        callsAtAuthorization = state.calls.length;
        return Promise.resolve();
      },
    });
  });
  assert(id === "created-group", "Provider group ID was not returned");
  const create = state.calls.find((args) =>
    args.includes("volume-group-backup") && args.includes("create")
  );
  assert(create, "Group creation was not issued");
  assert(
    create[create.indexOf("--volume-group-id") + 1] === "volume-group" &&
      create[create.indexOf("--type") + 1] === "FULL" &&
      create[create.indexOf("--display-name") + 1] ===
        `arch-online-golden-${suffix}`,
    "Group request did not bind the approved source and display name",
  );
  assert(
    state.calls.filter((args) =>
      args.includes("volume-group-backup") && args.includes("create")
    ).length === 1,
    "The adapter issued more than one group create",
  );
  assert(state.calls[callsAtAuthorization] === create);
});

Deno.test("final capture authorization can refuse after OCI reads without dispatching CREATE", async () => {
  const state = createState();
  let authorized = false;
  await rejects(
    () =>
      operations(state).createBackupGroup(suffix, (inventory) => {
        authorized = inventory.sourceVolumeGroupProved;
        return Promise.reject(new Error("One-time approval closed"));
      }),
    "Refused authorization must stop CREATE",
  );
  assert(authorized);
  assert(
    !state.calls.some((args) =>
      args.includes("volume-group-backup") && args.includes("create")
    ),
  );
});

Deno.test("a first online cycle with the OCI adapter accepts and retains the predecessor", async () => {
  const selected = { ...policy(), retainPreviousPair: true };
  const state = createState();
  state.bootBackups = [member("boot", selected.acceptedPair.bootId, null)];
  state.rootBackups = [member("root", selected.acceptedPair.rootId, null)];
  const ops = operations(state, selected);
  const journal = newBackupJournal(selected, ops.now());
  await runBackupCycle(selected, journal, ops);
  assert(journal.phase === "complete");
  assert(journal.captureIdentity?.volumeGroupBackupId === "created-group");
  assert(state.calls.filter((args) => args.includes("create")).length === 1);
  assert(!state.calls.some((args) => args.includes("delete")));
  assert(state.bootBackups[0].id === selected.acceptedPair.bootId);
  assert(state.rootBackups[0].id === selected.acceptedPair.rootId);
});

Deno.test("create transport loss is typed as recorded-operation retry", async () => {
  const state = createState();
  const base = runnerFor(state);
  const runner: CommandRunner = async (command, args) => {
    if (
      args.includes("bv") && args.includes("volume-group-backup") &&
      args.includes("create")
    ) throw new Error("transport unavailable");
    return await base(command, args);
  };
  const ops = operations(state, policy(), runner);
  let caught: unknown;
  try {
    await ops.createBackupGroup(suffix, () => Promise.resolve(createIntent));
  } catch (error) {
    caught = error;
  }
  assert(caught instanceof OnlineBackupRetryableError);
  assert(caught.kind === "recorded-operation");
  assert(caught.resumePhase === "backing-up");
  assert(
    !state.calls.some((args) =>
      args.includes("volume-group-backup") && args.includes("create")
    ),
    "the failed runner did not prove a provider mutation",
  );
});

Deno.test("source volume-group drift refuses creation before the provider mutation", async () => {
  const state = createState({
    sourceVolumeIds: [source.bootVolumeId, "other"],
  });
  const ops = operations(state);
  await rejects(
    () => ops.createBackupGroup(suffix, () => Promise.resolve(createIntent)),
    "Source group drift must fail closed",
  );
  assert(
    !state.calls.some((args) =>
      args.includes("volume-group-backup") && args.includes("create")
    ),
    "Group creation ran after source group drift",
  );
});

Deno.test("recorded group identity drift refuses cascading deletion", async () => {
  const state = createState({
    grouped: true,
    groupVolumeId: "different-group",
  });
  const ops = operations(state, retirementPolicy(true));
  await rejects(
    () =>
      ops.deleteBackupGroup(sourceGroupBackupId, {
        bootId: sourceBootId,
        rootId: sourceRootId,
      }, { acceptedCycle }),
    "Recorded group drift must fail closed",
  );
  assert(
    !state.calls.some((args) =>
      args.includes("volume-group-backup") && args.includes("delete")
    ),
    "Group deletion ran after identity drift",
  );
});

Deno.test("group waiter waits through COMMITTED until AVAILABLE", async () => {
  const state = createState({
    grouped: true,
    groupGetStates: ["CREATING", "COMMITTED", "AVAILABLE"],
  });
  const ops = operations(state);
  await ops.waitBackupGroup(sourceGroupBackupId);
  assert(state.groupGetIndex === 3, "Waiter did not observe the final state");
  assert(
    state.calls.filter((args) =>
      args.includes("volume-group-backup") && args.includes("get")
    ).length === 3,
    "Waiter did not poll the group backup",
  );
});

Deno.test("grouped retention deletes one wrapper and proves member cascade", async () => {
  const state = createState({ grouped: true });
  addSuccessor(state);
  const ops = operations(state, retirementPolicy(true));
  await ops.deleteBackupGroup(sourceGroupBackupId, {
    bootId: sourceBootId,
    rootId: sourceRootId,
  }, { acceptedCycle, authorize: () => Promise.resolve() });
  assert(state.deleted, "Group termination was not observed");
  assert(state.bootBackups.map((item) => item.id).join() === successor.bootId);
  assert(state.rootBackups.map((item) => item.id).join() === successor.rootId);
  assert(
    state.calls.some((args) =>
      args.includes("volume-group-backup") && args.includes("delete") &&
      args.includes("--force")
    ),
    "Grouped retention did not delete the wrapper",
  );
  assert(
    !state.calls.some((args) =>
      args.includes("boot-volume-backup") && args.includes("delete")
    ) && !state.calls.some((args) =>
      args.includes("bv") && args.includes("backup") && args.includes("delete")
    ),
    "Grouped retention issued standalone member deletion",
  );
  const inventoryLists = state.calls.filter((args) =>
    args.includes("volume-group-backup") && args.includes("list")
  );
  assert(
    inventoryLists.length >= 2,
    "Cascade was not checked with a later inventory",
  );
});

Deno.test("group deletion resumes with a missing member and never repeats DELETE", async () => {
  const state = createState({ grouped: true });
  state.group!["lifecycle-state"] = "TERMINATING";
  state.bootBackups = [];
  state.rootBackups[0]["lifecycle-state"] = "TERMINATING";
  const selected = retirementPolicy(true);
  await operations(state, selected).deleteBackupGroup(sourceGroupBackupId, {
    bootId: sourceBootId,
    rootId: sourceRootId,
  }, { acceptedCycle });
  assert(!state.calls.some((args) => args.includes("delete")));
  assert(state.deleted);
});

Deno.test("online operations expose no outage or recovery methods", () => {
  const state = createState();
  const ops = operations(state) as unknown as Record<string, unknown>;
  for (
    const method of [
      "assertNoActiveWork",
      "quiesce",
      "verifyQuiesced",
      "softStop",
      "waitStopped",
      "createBackup",
      "waitBackup",
      "start",
      "recoverySnapshot",
    ]
  ) {
    assert(!(method in ops), `Legacy method remains exposed: ${method}`);
  }
});

Deno.test("final creation inventory refuses exhausted replacement headroom", async () => {
  const state = createState();
  state.bootBackups = [0, 1, 2, 3].map((n) =>
    member("boot", `unrelated-${n}`, null)
  );
  state.rootBackups = [];
  await rejects(
    () =>
      operations(state).createBackupGroup(
        suffix,
        () => Promise.resolve(createIntent),
      ),
    "Four retained members leave only one free slot",
  );
  assert(
    !state.calls.some((args) =>
      args.includes("volume-group-backup") && args.includes("create")
    ),
  );
});

function retirementPolicy(grouped: boolean): BackupPolicy {
  return grouped
    ? policy({
      suffix: "20260905T080000Z",
      bootId: sourceBootId,
      rootId: sourceRootId,
      volumeGroupBackupId: sourceGroupBackupId,
    })
    : policy();
}

function addSuccessor(state: MockState): void {
  const id = successor.volumeGroupBackupId;
  state.successor = groupBackup(id, successor.bootId, successor.rootId);
  state.bootBackups.push(member("boot", successor.bootId, id));
  state.rootBackups.push(member("root", successor.rootId, id));
}

Deno.test("alternate Oracle DELETE callers must supply the exact saved acceptance", async () => {
  for (const grouped of [false, true]) {
    for (
      const evidence of [
        "missing",
        "group",
        "source-group",
        "boot",
        "root",
        "capture-time",
        "acceptance-time",
      ]
    ) {
      const pending = retirementPolicy(grouped);
      const state = createState({ grouped });
      if (!grouped) {
        state.bootBackups = [member("boot", pending.acceptedPair.bootId, null)];
        state.rootBackups = [member("root", pending.acceptedPair.rootId, null)];
      }
      addSuccessor(state);
      const saved = structuredClone(acceptedCycle);
      if (evidence === "missing") saved.captureIdentity = undefined;
      if (evidence === "group") {
        saved.captureIdentity!.volumeGroupBackupId = "other-backup";
      }
      if (evidence === "source-group") {
        saved.captureIdentity!.volumeGroupId = "other-group";
      }
      if (evidence === "boot") {
        saved.captureIdentity!.bootBackupId = "other-boot";
      }
      if (evidence === "root") {
        saved.captureIdentity!.rootBackupId = "other-root";
      }
      if (evidence === "capture-time") {
        saved.captureIdentity!.captureTimeUtc = "2026-09-06T07:59:59.000Z";
      }
      if (evidence === "acceptance-time") {
        saved.sourceAcceptedAtUtc = "2026-09-06T07:59:59.000Z";
      }
      const ops = operations(state, pending);
      const retirement = {
        acceptedCycle: saved,
        authorize: () => Promise.resolve(),
      };
      await rejects(
        () =>
          grouped
            ? ops.deleteBackupGroup(
              sourceGroupBackupId,
              pending.acceptedPair,
              retirement,
            )
            : ops.deleteBackup("boot", pending.acceptedPair.bootId, retirement),
        evidence,
      );
      assert(!state.calls.some((args) => args.includes("delete")), evidence);
    }
  }
});

Deno.test("actual Oracle DELETE revalidates the accepted successor and current standing authority", async () => {
  const cases = [
    ["grouped rotation", true, "none", 1],
    ["vanished successor", true, "successor-missing", 0],
    ["invalid successor member", true, "successor-wrong", 0],
    ["successor time changed at DELETE", true, "successor-time", 0],
    ["saved acceptance refers to another member", true, "saved-identity", 0],
    ["retention enabled before group DELETE", true, "retain", 0],
    ["standing approval revoked before group DELETE", true, "approval", 0],
    ["standalone rotation", false, "none", 2],
    ["retention enabled between standalone DELETEs", false, "retain", 1],
    [
      "vanished successor between standalone DELETEs",
      false,
      "successor-missing",
      1,
    ],
  ] as const;
  const configPath = ".private/backup-controller.json";
  const runtimePath = ".private/backup-runtime.json";
  const now = () => new Date("2026-09-06T08:00:00.000Z");
  for (const [name, grouped, drift, expectedDeletes] of cases) {
    const pending = retirementPolicy(grouped);
    const state = createState({ grouped });
    if (!grouped) {
      state.bootBackups = [member("boot", pending.acceptedPair.bootId, null)];
      state.rootBackups = [member("root", pending.acceptedPair.rootId, null)];
    }
    addSuccessor(state);
    const initial = config();
    const controller: RuntimeConfig = {
      ...initial,
      action: "cycle",
      guest: {
        host: "codex@vps.pavlovcik.com",
        rootUuid: "11111111-1111-1111-1111-111111111111",
        stagingUuid: "22222222-2222-2222-2222-222222222222",
      },
      policy: {
        ...structuredClone(pending),
        // The configuration still names the seed, not the rotated pair.
        acceptedPair: {
          suffix: "20260901T080000Z",
          bootId: "seed-b",
          rootId: "seed-r",
        },
      },
    };
    const records = new Map<string, unknown>([
      [configPath, controller],
      [runtimePath, {
        policy: pending,
        cycle: {
          ...newBackupJournal(pending, now()),
          ...acceptedCycle,
          phase: "retiring",
          captureIdentity: drift === "saved-identity"
            ? { ...acceptedCycle.captureIdentity, rootBackupId: "other-root" }
            : acceptedCycle.captureIdentity,
        },
      }],
    ]);
    let inventory = 0;
    let configReads = 0;
    // The engine first proves retirement, then the adapter reads again.
    // Standalone retirement does the same for each exact member.
    const finalInventory = grouped ? 2 : 6;
    const base = runnerFor(state);
    const runner: CommandRunner = (command, args) => {
      if (args.includes("region-subscription")) inventory++;
      if (inventory === finalInventory) {
        if (args.includes("volume-group-backup") && args.includes("list")) {
          if (drift === "successor-missing") state.successor = undefined;
          if (drift === "successor-time") {
            state.successor!["time-created"] = "2026-09-06T07:59:59.000Z";
          }
        }
        if (args.includes("backup") && args.includes("list")) {
          if (drift === "successor-wrong") {
            state.rootBackups.find((item) => item.id === successor.rootId)!
              .type = "INCREMENTAL";
          }
        }
        if (args.includes("volume-attachment")) {
          if (drift === "retain") controller.policy.retainPreviousPair = true;
          if (drift === "approval") {
            controller.policy.standingApproval.approvedAtUtc =
              "2026-09-06T09:00:00Z";
          }
        }
      }
      return base(command, args);
    };
    let failure: unknown;
    try {
      await runtimeMain(undefined, {}, {
        lock: (_path, work) => work(),
        now,
        readGate: () => Promise.resolve(null),
        read: <T>(path: string): Promise<T> => {
          if (path === configPath) configReads++;
          return records.has(path)
            ? Promise.resolve(structuredClone(records.get(path)) as T)
            : Promise.reject(new Deno.errors.NotFound(path));
        },
        write: (path, value) => {
          records.set(path, structuredClone(value));
          return Promise.resolve();
        },
        operations: (_config, selected, _guest, _evidence, save) => ({
          ...operations(state, selected, runner),
          save,
        }),
      });
    } catch (error) {
      failure = error;
    }
    const saved = records.get(runtimePath) as RuntimeState;
    const deletes = state.calls.filter((args) => args.includes("delete"));
    assert(deletes.length === expectedDeletes, name);
    assert(
      inventory >= (drift === "saved-identity" ? 1 : finalInventory),
      name,
    );
    if (drift === "none") {
      assert(!failure && saved.cycle.phase === "complete", name);
      assert(configReads === 1 + expectedDeletes, name);
    } else {
      assert(failure instanceof Error && saved.cycle.phase === "failed", name);
      const reason = drift === "retain" || drift === "approval"
        ? "ORACLE_RETIREMENT_APPROVAL_UNPROVED"
        : "ORACLE_RETIREMENT_SUCCESSOR_UNPROVED";
      assert(saved.cycle.failure === reason, name);
      assert(oracleFailureReportReason(saved.cycle.failure) === reason, name);
      assert(
        state.rootBackups.some((item) =>
          item.id === pending.acceptedPair.rootId
        ),
        name,
      );
      if (expectedDeletes === 1) {
        assert(deletes[0].includes(pending.acceptedPair.bootId), name);
      }
    }
  }
});

Deno.test("final OCI creation inventory follows retry custody and the six guest service reads", async () => {
  for (
    const [drift, expected] of [
      [
        "slots",
        "Two free backup slots are unavailable at final creation check",
      ],
      [
        "group",
        "Source volume group does not bind exactly both source volumes",
      ],
      ["extra-volume", "Source, group, eligibility or writer preflight failed"],
      ["predecessor", "OCI_PRECAPTURE_PAIR_UNPROVED"],
    ] as const
  ) {
    const state = createState();
    state.bootBackups = [member("boot", "old-boot", null)];
    state.rootBackups = [member("root", "old-root", null)];
    const selected = policy();
    const trace: string[] = [];
    const base = runnerFor(state);
    const ops = operations(state, selected, (command, args) => {
      if (args.includes("region-subscription")) trace.push("OCI inventory");
      return base(command, args);
    });
    const guestProbes: string[] = [];
    ops.observeSource = backupGuestControl(
      {
        host: "codex@vps.pavlovcik.com",
        rootUuid: "11111111-1111-1111-1111-111111111111",
        stagingUuid: "22222222-2222-2222-2222-222222222222",
      },
      (command, args) => {
        assert(command === "ssh");
        const probe = args.at(-1)!;
        trace.push("guest");
        guestProbes.push(probe);
        if (drift === "group" && guestProbes.length === 7) {
          state.sourceVolumeIds[1] = "changed-root";
        }
        if (drift === "extra-volume" && guestProbes.length === 7) {
          state.extraLiveVolume = volume("other-volume", 50);
        }
        if (drift === "predecessor" && guestProbes.length === 7) {
          state.rootBackups[0]["lifecycle-state"] = "TERMINATING";
        }
        const stdout = probe.includes("boot_id")
          ? "11111111-1111-1111-1111-111111111111"
          : `ActiveState=active\nInvocationID=${"a".repeat(32)}`;
        return Promise.resolve({ code: 0, stdout, stderr: "" });
      },
    ).observeSource;
    const journal = newBackupJournal(selected, ops.now());
    journal.requiresSourceIdleProof = true;
    let custodyChecks = 0;
    let caught: unknown;
    try {
      await runBackupCycle(selected, journal, ops, {
        proveRetrySourceIdle: () => {
          trace.push("source custody");
          if (++custodyChecks === 2 && drift === "slots") {
            state.bootBackups.push(
              member("boot", "other-backup-1", null),
              member("boot", "other-backup-2", null),
            );
          }
          return Promise.resolve();
        },
      });
    } catch (error) {
      caught = error;
    }
    assert(caught instanceof Error, drift);
    assert(caught.message === expected, caught.message);
    assert(
      trace.join(",") === [
        "OCI inventory",
        "source custody",
        "OCI inventory",
        "source custody",
        ...Array(7).fill("guest"),
        "OCI inventory",
      ].join(","),
      trace.join(","),
    );
    assert(
      BACKUP_SOURCE_SERVICES.every(({ unit }) =>
        guestProbes.some((probe) =>
          probe.includes(unit) && probe.includes("InvocationID")
        )
      ),
    );
    assert(journal.volumeGroupBackupIntent === undefined, drift);
    assert(
      !state.calls.some((args) =>
        args.includes("create") || args.includes("delete")
      ),
      drift,
    );
  }
});

Deno.test("the OCI adapter refreshes final inventory after intent and preserves sent intents", async () => {
  for (
    const drift of [
      "slots",
      "group",
      "candidate",
      "extra-volume",
      "predecessor",
      "read-failure",
      "send-loss",
    ] as const
  ) {
    const state = createState();
    const selected = policy();
    state.bootBackups = [member("boot", selected.acceptedPair.bootId, null)];
    state.rootBackups = [member("root", selected.acceptedPair.rootId, null)];
    const base = runnerFor(state);
    let intentSaved = false;
    let readAfterIntent = false;
    let sends = 0;
    const ops = operations(state, selected, async (command, args) => {
      if (intentSaved && args.includes("region-subscription")) {
        readAfterIntent = true;
        if (drift === "read-failure") throw new Error("inventory transport");
      }
      if (args.includes("create")) {
        assert(readAfterIntent, "A new provider read must follow intent");
        sends++;
        if (drift === "send-loss") {
          await base(command, args);
          throw new Error("provider response lost");
        }
      }
      return await base(command, args);
    });
    const snapshot = ops.snapshot;
    ops.snapshot = async () => ({
      ...await snapshot(),
      freeBackupLimit: 4,
    });
    ops.save = (saved) => {
      if (!intentSaved && saved.volumeGroupBackupIntent) {
        intentSaved = true;
        if (drift === "slots") {
          state.bootBackups.push(member("boot", "extra", null));
        }
        if (drift === "group") state.sourceVolumeIds[1] = "other-root";
        if (drift === "candidate") state.successor = groupBackup("candidate");
        if (drift === "extra-volume") {
          state.extraLiveVolume = volume("other-volume", 50);
        }
        if (drift === "predecessor") {
          state.rootBackups[0]["lifecycle-state"] = "TERMINATING";
        }
      }
      return Promise.resolve();
    };
    const journal = newBackupJournal(selected, ops.now());
    await rejects(
      () => runBackupCycle(selected, journal, ops),
      drift,
    );
    assert(intentSaved && readAfterIntent, drift);
    assert(sends === (drift === "send-loss" ? 1 : 0), drift);
    assert(journal.volumeGroupBackupIntent === (drift === "send-loss"), drift);
    if (drift === "extra-volume") {
      assert(
        journal.failure ===
          "Source, group, eligibility or writer preflight failed",
      );
    }
    if (drift === "predecessor") {
      assert(journal.failure === "OCI_PRECAPTURE_PAIR_UNPROVED");
    }
    assert(
      journal.retry?.disposition ===
        (drift === "read-failure" || drift === "send-loss"
          ? "retryable"
          : "blocked"),
      drift,
    );
    assert(!state.calls.some((args) => args.includes("delete")), drift);
  }
});
