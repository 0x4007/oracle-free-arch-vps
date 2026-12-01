import {
  type BackupV2BridgeRuntimeInput,
  backupV2BridgeRuntimePaths,
  realBackupV2BridgeRuntime,
} from "../scripts/backup-v2-bridge-runtime.ts";
import type { BackupV2BridgeReason } from "../scripts/backup-v2-bridge.ts";
import {
  type BackupV2Gate,
  type BackupV2Request,
  backupV2RequestSha256,
  type BackupV2Status,
} from "../scripts/backup-v2-runtime-contract.ts";
import { BACKUP_V2_PROFILE_ID } from "../scripts/backup-v2-profile.ts";
import {
  type CaptureSettings,
  REQUIRED_EXCLUSIONS,
  ROLE_ORDER,
} from "../scripts/backblaze-capture.ts";
import { backupV2SourceConfigSha256 } from "../scripts/backup-v2-metadata.ts";
import {
  GATE_BACKUP_CGROUP_ROOT,
  GATE_OWNER,
  GATE_REMOTE_HOST,
  GATE_SOURCE_LOCK_PATH,
} from "../scripts/backblaze-controller-contract.ts";
import type { PiDeps, RemoteRunner } from "../scripts/backblaze-file-backup.ts";
import { shellQuote } from "../scripts/backup-guest.ts";

function assert(value: unknown): asserts value {
  if (!value) throw Error("Assertion failed");
}
function equal(a: unknown, b: unknown) {
  const observed = JSON.stringify(a), expected = JSON.stringify(b);
  if (observed !== expected) {
    throw Error(`Expected ${expected}, received ${observed}`);
  }
}

const ID = "11111111-1111-1111-1111-111111111111",
  GATE = "22222222-2222-2222-2222-222222222222";
const captureSettings: CaptureSettings = {
  generation: `generation-${ID}`,
  recipientFile: "/fixture/recipient.asc",
  recipientSha256: "c".repeat(64),
  recipientFingerprint: "D".repeat(40),
  exclusionsText: REQUIRED_EXCLUSIONS.join("\n") + "\n",
  sources: ROLE_ORDER.map((name, i) => ({
    name,
    uuid: `aaaaaaa${i}-1111-2222-3333-444444444444`,
    filesystem: name === "root"
      ? "ext4"
      : name.includes("efi")
      ? "vfat"
      : "xfs",
    size: 1024 * (i + 1),
    ...(name === "root"
      ? { livePath: "/" as const }
      : name === "efi"
      ? { livePath: "/efi" as const }
      : {}),
  })),
};
const request: BackupV2Request = {
  schemaVersion: 2,
  format: "backup-v2",
  profile: BACKUP_V2_PROFILE_ID,
  jobId: `job-${ID}`,
  captureId: `generation-${ID}`,
  periodKey: "2026-10-18",
  requestedAtUtc: "2026-10-18T15:00:00.000Z",
  sourceRevision: "a".repeat(40),
  sourceConfigSha256: backupV2SourceConfigSha256(captureSettings),
  recipientSha256: captureSettings.recipientSha256,
  recipientFingerprint: captureSettings.recipientFingerprint,
};
const sourceName = `arch-vps-b2-v2-verify-${ID}-${GATE}.service`;
const gate: BackupV2Gate = {
  schemaVersion: 2,
  format: "backup-v2",
  owner: GATE_OWNER,
  envelope: { request, requestSha256: backupV2RequestSha256(request) },
  gateId: GATE,
  sourceBootId: ID,
  kind: "verify",
  unitName: sourceName,
  custody: {
    unitName: sourceName,
    invocationId: "a".repeat(32),
    mainPid: 123,
    mainStartTicks: "456",
    cgroup: `${GATE_BACKUP_CGROUP_ROOT}/${sourceName}`,
  },
  state: "ACTIVE",
  remoteHost: GATE_REMOTE_HOST,
  sourceLockPath: GATE_SOURCE_LOCK_PATH,
  createdAtUtc: request.requestedAtUtc,
  updatedAtUtc: request.requestedAtUtc,
};
const input: BackupV2BridgeRuntimeInput = {
  schemaVersion: 1,
  format: "backup-v2-bridge-runtime",
  gate,
  binding: {
    jobId: request.jobId,
    captureId: request.captureId,
    gateId: gate.gateId,
    requestSha256: gate.envelope.requestSha256,
    source: { ...gate.custody!, sourceBootId: ID },
    publicHome:
      `/home/codex/.local/share/arch-vps-verifier/${request.captureId}`,
    remoteSocket: "/run/user/1002/gnupg/d.fixture/S.gpg-agent",
    defaultSocket: "/run/user/1002/gnupg/S.gpg-agent",
  },
  sourceDirectory:
    `/var/tmp/arch-vps-file-backup/${request.captureId}/v2-${GATE}/${
      gate.custody!.invocationId
    }`,
  defaultSocketIdentity: "ABSENT",
};
const now = new Date("2026-10-18T15:01:00.000Z");

function sourceStatus(phase: "VERIFYING" | "FAILED"): BackupV2Status {
  const failed = phase === "FAILED";
  return {
    schemaVersion: 2,
    format: "backup-v2",
    envelope: gate.envelope,
    gateId: gate.gateId,
    sourceBootId: ID,
    custody: gate.custody!,
    kind: "verify",
    phase,
    activeRoleAttempt: null,
    startedAtUtc: request.requestedAtUtc,
    updatedAtUtc: now.toISOString(),
    finishedAtUtc: failed ? now.toISOString() : null,
    progress: {
      phase,
      observedMonotonicMs: 1000,
      sourceBytes: 0,
      compressionInputBytes: 0,
      verifiedChunks: 1,
      decryptedBytes: 99,
      inventoryMembers: 1,
    },
    lease: {
      observedMonotonicMs: 1000,
      usefulProgressAtMs: 900,
      usefulProgressExpiresAtMs: 120900,
      retryEpisode: null,
    },
    resultSha256: null,
  };
}

function observation(value: BackupV2Status): string {
  return `__PROPS__\nLoadState=loaded\nResult=timeout\nActiveState=failed\nSubState=failed\nMainPID=0\nControlPID=0\nInvocationID=${
    gate.custody!.invocationId
  }\nControlGroup=${
    gate.custody!.cgroup
  }\n__PROCESS__\n__CGROUP__\nABSENT\n__STATUS__\n${
    JSON.stringify(value)
  }\n__RESULT__\nMISSING\n__SOCKETS__\nCUSTOM_ABSENT\nABSENT\n`;
}

async function inputSha256(): Promise<string> {
  const digest = new Uint8Array(
    await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(JSON.stringify(input) + "\n"),
    ),
  );
  return Array.from(
    digest,
    (byte) => byte.toString(16).padStart(2, "0"),
  ).join("");
}

type SavedBridgeStatus = {
  schemaVersion: 1;
  inputSha256: string;
  keeperBootId: string;
  updatedAtUtc: string;
  bridge: {
    state: "CLOSED" | "ACTIVE";
    keeper: {
      unitName: string;
      invocationId: string;
      mainPid: number;
      mainStartTicks: string;
      cgroup: string;
    };
    binding: BackupV2BridgeRuntimeInput["binding"];
    reason: BackupV2BridgeReason | null;
    lease: {
      observedMonotonicMs: number;
      usefulProgressAtMs: number;
      usefulProgressExpiresAtMs: number;
      retryEpisode: null;
    };
    pendingOperations: number;
  };
};

async function closeFixture(options: {
  savedStatus: SavedBridgeStatus | null;
  settingsPresent: boolean;
  entryPresent: boolean;
  managerAbsent?: boolean;
  remote?: "source" | "unused";
}) {
  const paths = backupV2BridgeRuntimePaths(gate),
    records = new Map<string, unknown>();
  const keeper = {
    unitName: paths.unitName,
    invocationId: "d".repeat(32),
    mainPid: 777,
    mainStartTicks: "888",
    cgroup:
      `/user.slice/user-1000.slice/user@1000.service/app.slice/${paths.unitName}`,
  };
  const status: SavedBridgeStatus = options.savedStatus ?? {
    schemaVersion: 1,
    inputSha256: await inputSha256(),
    keeperBootId: ID,
    updatedAtUtc: now.toISOString(),
    bridge: {
      state: "CLOSED",
      keeper,
      binding: input.binding,
      reason: "TUNNEL_LOST",
      lease: {
        observedMonotonicMs: 0,
        usefulProgressAtMs: 0,
        usefulProgressExpiresAtMs: 0,
        retryEpisode: null,
      },
      pendingOperations: 0,
    },
  };
  if (options.settingsPresent) records.set(paths.settings, input);
  if (options.savedStatus) records.set(paths.status, status);
  if (options.entryPresent) {
    records.set(paths.entry, new TextEncoder().encode("entry\n"));
  }
  const managerEvents: string[] = [];
  let stopped = false,
    stops = 0,
    resets = 0,
    remoteCalls = 0;
  const managerAbsent = options.managerAbsent ?? false;
  const runner: RemoteRunner = (command, args) => {
    if (command === "/usr/bin/env") {
      command = args[2];
      args = args.slice(3);
    }
    const unloaded = managerAbsent || stopped && resets > 0;
    let stdout = "";
    if (command === "/usr/bin/id") stdout = "1000\n";
    else if (command === "/usr/bin/cat") {
      assert(args[0] === "/proc/sys/kernel/random/boot_id");
      stdout = ID + "\n";
    } else if (command === "/usr/bin/systemctl") {
      const props = {
        LoadState: unloaded ? "not-found" : "loaded",
        ActiveState: unloaded ? "inactive" : "failed",
        SubState: unloaded ? "dead" : "failed",
        Result: unloaded ? "success" : "exit-code",
        MainPID: "0",
        ControlPID: "0",
        InvocationID: unloaded ? "" : keeper.invocationId,
        ControlGroup: "",
      };
      managerEvents.push(`show:${props.ActiveState}/${props.SubState}`);
      stdout = Object.entries(props).map(([key, value]) => `${key}=${value}\n`)
        .join("");
    } else if (command === "/bin/sh") {
      const program = args[1];
      if (program.includes("systemctl --user stop")) {
        assert(program.includes(keeper.invocationId));
        assert(program.includes(paths.unitName));
        assert(program.includes("cgroup.procs"));
        assert(program.includes("SubState=failed"));
        managerEvents.push("stop");
        stopped = true;
        stops++;
      } else if (program.includes("systemctl --user reset-failed")) {
        assert(stopped);
        for (
          const expected of [
            "ActiveState=failed",
            "SubState=failed",
            "Result=exit-code",
            "MainPID=0",
            "ControlPID=0",
            "InvocationID=" + keeper.invocationId,
            "/proc/sys/kernel/random/boot_id",
            ID,
            "cgroup.events",
            "systemctl --user reset-failed " + shellQuote(paths.unitName),
          ]
        ) assert(program.includes(expected));
        managerEvents.push("reset-failed");
        resets++;
      } else if (program.includes("cgroup.procs")) {
        assert(program.includes("--homedir"));
        assert(program.includes("/usr/bin/gpg-agent"));
      } else stdout = "ABSENT\n";
    } else throw Error(`Unexpected native boundary: ${command}`);
    return Promise.resolve({ code: 0, stdout, stderr: "" });
  };
  const deps = {
    now: () => now,
    private: {
      read: (path: string) => Promise.resolve(records.get(path)),
      readBytes: (path: string) =>
        Promise.resolve(
          records.get(path) as Uint8Array | undefined,
        ),
      write: (path: string, value: unknown) => {
        records.set(path, value);
        return Promise.resolve();
      },
    },
    remote: {
      root: (program: string) => {
        remoteCalls++;
        if (options.remote === "unused") {
          assert(program.includes("B2_UNUSED_BRIDGE"));
          return Promise.resolve({
            code: 0,
            stdout: "B2_UNUSED_BRIDGE\n",
            stderr: "",
          });
        }
        return Promise.resolve({
          code: 0,
          stdout: observation(sourceStatus("FAILED")),
          stderr: "",
        });
      },
    },
  } as unknown as Pick<PiDeps, "private" | "remote" | "now">;
  const runtime = realBackupV2BridgeRuntime(deps, runner);
  return {
    runtime,
    paths,
    records,
    keeper,
    stops: () => stops,
    managerEvents,
    remoteCalls: () => remoteCalls,
  };
}

function closedStatus(
  reason: BackupV2BridgeReason,
  pendingOperations = 0,
): SavedBridgeStatus["bridge"] {
  return {
    state: "CLOSED",
    keeper: {
      unitName: backupV2BridgeRuntimePaths(gate).unitName,
      invocationId: "d".repeat(32),
      mainPid: 777,
      mainStartTicks: "888",
      cgroup: `/user.slice/user-1000.slice/user@1000.service/app.slice/${
        backupV2BridgeRuntimePaths(gate).unitName
      }`,
    },
    binding: input.binding,
    reason,
    lease: {
      observedMonotonicMs: 0,
      usefulProgressAtMs: 0,
      usefulProgressExpiresAtMs: 0,
      retryEpisode: null,
    },
    pendingOperations,
  };
}

async function terminalFailureStatus(
  reason: "TUNNEL_LOST" | "LEASE_EXPIRED",
  pendingOperations = 0,
): Promise<SavedBridgeStatus> {
  return {
    schemaVersion: 1,
    inputSha256: await inputSha256(),
    keeperBootId: ID,
    updatedAtUtc: now.toISOString(),
    bridge: closedStatus(reason, pendingOperations),
  };
}

Deno.test("proved tunnel-loss and lease-expiry keeper closures stop and reset the exact failed unit", async () => {
  for (const reason of ["TUNNEL_LOST", "LEASE_EXPIRED"] as const) {
    const f = await closeFixture({
      savedStatus: await terminalFailureStatus(reason),
      settingsPresent: true,
      entryPresent: true,
    });
    equal(await f.runtime.close(gate, "cancel"), "CLOSED");
    assert(
      f.records.has(f.paths.settlementIntent) && f.records.has(f.paths.settled),
    );
    equal(f.managerEvents, [
      "show:failed/failed",
      "stop",
      "show:failed/failed",
      "reset-failed",
      "show:inactive/dead",
    ]);
    equal(f.stops(), 1);
    equal(f.remoteCalls(), 1);
  }
});

Deno.test("proved failed keeper closure with pending work stays fenced", async () => {
  const f = await closeFixture({
    savedStatus: await terminalFailureStatus("TUNNEL_LOST", 1),
    settingsPresent: true,
    entryPresent: true,
  });
  equal(await f.runtime.close(gate, "cancel"), {
    state: "CANCELLATION_BLOCKED",
    reason: "BRIDGE_TERMINAL_PROCESSES_UNPROVED",
  });
  assert(!f.records.has(f.paths.settled));
  equal(f.stops(), 0);
});

Deno.test("bridge cancellation clears settings-only setup interrupted before keeper launch", async () => {
  const f = await closeFixture({
    savedStatus: null,
    settingsPresent: true,
    entryPresent: false,
    managerAbsent: true,
    remote: "unused",
  });
  equal(await f.runtime.close(gate, "cancel"), "CLOSED");
  equal(f.stops(), 0);
  assert(!f.records.has(f.paths.settled));
  assert(!f.records.has(f.paths.settlementIntent));
});

Deno.test("bridge cancellation keeps setup fenced when an entry point may have been launched", async () => {
  const f = await closeFixture({
    savedStatus: null,
    settingsPresent: true,
    entryPresent: true,
    managerAbsent: true,
    remote: "unused",
  });
  equal(await f.runtime.close(gate, "cancel"), {
    state: "CANCELLATION_BLOCKED",
    reason: "BRIDGE_STATUS_UNPROVED",
  });
  equal(f.stops(), 0);
});
