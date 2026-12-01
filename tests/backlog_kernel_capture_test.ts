import {
  backupV2DeletedHandleBytes,
  type BackupV2KernelCommand,
  type BackupV2KernelCommandResult,
  BackupV2KernelEvidenceError,
} from "../scripts/backup-v2-kernel.ts";
import { createBackupV2NativeProcessStarter } from "../scripts/backup-v2-native-process.ts";
import {
  type BackupV2CapacityIO,
  observeBackupV2Capacity,
} from "../scripts/backup-v2-worker.ts";
import { BACKUP_V2_RUNTIME_LEASE_BYTES } from "../scripts/backup-v2-runtime-lease.ts";
import {
  GATE_BACKUP_CGROUP_ROOT,
  GATE_OWNER,
  GATE_REMOTE_HOST,
  GATE_SOURCE_LOCK_PATH,
} from "../scripts/backblaze-controller-contract.ts";
import {
  type BackupV2Gate,
  type BackupV2Request,
  backupV2RequestSha256,
  validateBackupV2Gate,
} from "../scripts/backup-v2-runtime-contract.ts";
import { BACKUP_V2_PROFILE_ID } from "../scripts/backup-v2-profile.ts";
import {
  readBackupV2TarDiagnostics,
  trackBackupV2CaptureNamespace,
} from "../scripts/backup-v2-capture.ts";
import { classifyBackupV2Failure } from "../scripts/backup-v2-supervisor.ts";

function assert(value: unknown): asserts value {
  if (!value) throw Error("Assertion failed");
}
function equal(actual: unknown, expected: unknown) {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw Error(
      `Mismatch: ${JSON.stringify(actual)} / ${JSON.stringify(expected)}`,
    );
  }
}
const CAPTURE_ID = "11111111-1111-1111-1111-111111111111";
const GATE_ID = "22222222-2222-2222-2222-222222222222";
const UNIT = `arch-vps-b2-v2-worker-${CAPTURE_ID}-${GATE_ID}.service`;
const CGROUP = `${GATE_BACKUP_CGROUP_ROOT}/${UNIT}`;
const DIRECTORY =
  `/var/tmp/arch-vps-file-backup/generation-${CAPTURE_ID}/v2-${GATE_ID}/${
    "a".repeat(32)
  }`;
const request: BackupV2Request = {
  schemaVersion: 2,
  format: "backup-v2",
  profile: BACKUP_V2_PROFILE_ID,
  jobId: `job-${CAPTURE_ID}`,
  captureId: `generation-${CAPTURE_ID}`,
  periodKey: "2026-11-29",
  requestedAtUtc: "2026-11-29T00:00:00.000Z",
  sourceRevision: "a".repeat(40),
  sourceConfigSha256: "b".repeat(64),
  recipientSha256: "c".repeat(64),
  recipientFingerprint: "D".repeat(40),
};
const GATE: BackupV2Gate = validateBackupV2Gate({
  schemaVersion: 2,
  format: "backup-v2",
  owner: GATE_OWNER,
  envelope: { request, requestSha256: backupV2RequestSha256(request) },
  gateId: GATE_ID,
  sourceBootId: CAPTURE_ID,
  kind: "worker",
  unitName: UNIT,
  custody: {
    unitName: UNIT,
    invocationId: "a".repeat(32),
    mainPid: 123,
    mainStartTicks: "456",
    cgroup: CGROUP,
  },
  state: "ACTIVE",
  remoteHost: GATE_REMOTE_HOST,
  sourceLockPath: GATE_SOURCE_LOCK_PATH,
  createdAtUtc: request.requestedAtUtc,
  updatedAtUtc: request.requestedAtUtc,
});
const ok = (stdout: string): BackupV2KernelCommandResult => ({
  code: 0,
  stdout,
  stderr: "",
});
const missing = (): BackupV2KernelCommandResult => ({
  code: 1,
  stdout: "",
  stderr: "No such file or directory\n",
});
function stat(pid: number, start = "456", state = "S") {
  const fields = Array(20).fill("0");
  fields[0] = state;
  fields[1] = "1";
  fields[19] = start;
  return `${pid} (backlog fixture) ${fields.join(" ")}\n`;
}

Deno.test("capacity retries a shrinking deleted handle and reports its current allocation", async () => {
  let deletedStats = 0, clock = 0;
  const run: BackupV2KernelCommand = (command, args) => {
    const path = args.at(-1)!;
    if (command === "/usr/bin/find" && args[0] !== "-L") {
      return Promise.resolve(ok("\0"));
    }
    if (command === "/usr/bin/find" && args[0] === "-L") {
      equal(args[1], "/proc/123/fd");
      return Promise.resolve(ok("3\0"));
    }
    if (command === "/usr/bin/cat" && path.endsWith("/cgroup.procs")) {
      return Promise.resolve(ok("123\n"));
    }
    if (command === "/usr/bin/cat" && path === "/proc/123/stat") {
      return Promise.resolve(ok(stat(123)));
    }
    if (command === "/usr/bin/cat" && path === "/proc/123/cgroup") {
      return Promise.resolve(ok(`0::${CGROUP}\n`));
    }
    if (command === "/usr/bin/stat" && args.includes("-L")) {
      deletedStats++;
      const blocks = deletedStats === 1 ? "8" : "2";
      return Promise.resolve(ok(`1:5:${blocks}:0:regular file\0`));
    }
    if (command === "/usr/bin/readlink") {
      return Promise.resolve(ok(`${DIRECTORY}/spool/shrinking (deleted)\0`));
    }
    throw Error(`Unexpected kernel boundary: ${command} ${args.join(" ")}`);
  };
  const io: BackupV2CapacityIO = {
    now: () => clock,
    lstat: () =>
      Promise.resolve({
        blocks: 8n,
        dev: 1n,
        ino: 1n,
        isSymbolicLink: () => false,
        isDirectory: () => true,
      }),
    async *entries() {
      yield* [];
    },
    statfs: () => Promise.resolve({ bavail: 1000n, bsize: 4096n, ffree: 100n }),
    deleted(directory, cgroup, _command, _clock, expectedMain) {
      return backupV2DeletedHandleBytes(
        directory,
        cgroup,
        run,
        {
          now: () => clock,
          sleep: (ms) => {
            clock += ms;
            return Promise.resolve();
          },
        },
        expectedMain,
      );
    },
  };
  const observed = await observeBackupV2Capacity(
    DIRECTORY,
    CGROUP,
    [],
    io,
  );
  equal(
    { workspace: observed.workspaceHeldDeletedBytes, deletedStats },
    { workspace: 1024, deletedStats: 4 },
  );
  equal(observed.sourceHeldDeletedBytes, 0);
  equal(
    observed.allocatedWorkspaceBytes,
    4096 + 1024 + BACKUP_V2_RUNTIME_LEASE_BYTES,
  );
  assert(observed.availableBytes === 1000 * 4096);
});

Deno.test("native child registration refuses a start-time change while sampling its identity", async () => {
  let statReads = 0, cgroupReads = 0;
  const records: unknown[] = [];
  const run: BackupV2KernelCommand = (command, args) => {
    const path = args.at(-1)!;
    if (
      command === "/usr/bin/cat" && path === "/proc/sys/kernel/random/boot_id"
    ) {
      return Promise.resolve(ok(`${CAPTURE_ID}\n`));
    }
    if (command === "/usr/bin/cat" && path === "/proc/102/stat") {
      statReads++;
      return Promise.resolve(ok(stat(102, statReads === 1 ? "124" : "125")));
    }
    if (command === "/usr/bin/cat" && path === "/proc/102/cgroup") {
      cgroupReads++;
      return Promise.resolve(
        cgroupReads === 1
          ? { code: 1, stdout: "", stderr: "Permission denied\n" }
          : ok(`0::${CGROUP}\n`),
      );
    }
    throw Error(
      `Unexpected registration boundary: ${command} ${args.join(" ")}`,
    );
  };
  const starter = createBackupV2NativeProcessStarter({
    gate: GATE,
    append(record) {
      records.push(record);
      return Promise.resolve();
    },
    cancel: () => Promise.resolve(),
    run,
  });
  let observed: unknown;
  try {
    await starter.registerChild(102, "curl");
  } catch (error) {
    observed = error;
  }
  assert(observed instanceof BackupV2KernelEvidenceError);
  equal(observed.kind, "ABSENT");
  equal(records, []);
  assert(statReads >= 2 && cgroupReads === 1);
});

Deno.test("deleted accounting rechecks surviving holders when a departing sample saw shared unlinked blocks", async () => {
  let processLists = 0, parentFdScans = 0, clock = 0;
  const run: BackupV2KernelCommand = (command, args) => {
    const path = args.at(-1)!;
    if (command === "/usr/bin/find" && args[0] !== "-L") {
      return Promise.resolve(ok("\0"));
    }
    if (command === "/usr/bin/cat" && path.endsWith("/cgroup.procs")) {
      processLists++;
      return Promise.resolve(ok(processLists === 1 ? "123\n124\n" : "123\n"));
    }
    if (command === "/usr/bin/cat" && path === "/proc/123/stat") {
      return Promise.resolve(ok(stat(123)));
    }
    if (command === "/usr/bin/cat" && path === "/proc/124/stat") {
      return Promise.resolve(
        processLists === 1 ? ok(stat(124, "789")) : missing(),
      );
    }
    if (command === "/usr/bin/cat" && path === "/proc/123/cgroup") {
      return Promise.resolve(ok(`0::${CGROUP}\n`));
    }
    if (command === "/usr/bin/cat" && path === "/proc/124/cgroup") {
      return Promise.resolve(ok(`0::${CGROUP}\n`));
    }
    if (command === "/usr/bin/find" && args[0] === "-L") {
      if (args[1] === "/proc/123/fd") {
        parentFdScans++;
        return Promise.resolve(ok(parentFdScans === 1 ? "" : "3\0"));
      }
      equal(args[1], "/proc/124/fd");
      return Promise.resolve(ok("4\0"));
    }
    if (command === "/usr/bin/stat" && args.includes("-L")) {
      return Promise.resolve(ok("1:5:8:0:regular file\0"));
    }
    if (command === "/usr/bin/readlink") {
      return Promise.resolve(ok(`${DIRECTORY}/spool/shared (deleted)\0`));
    }
    throw Error(
      `Unexpected shared-holder boundary: ${command} ${args.join(" ")}`,
    );
  };
  const observed = await backupV2DeletedHandleBytes(
    DIRECTORY,
    CGROUP,
    run,
    {
      now: () => clock,
      sleep: (ms) => {
        clock += ms;
        return Promise.resolve();
      },
    },
    { mainPid: 123, mainStartTicks: "456" },
  );
  equal(observed, {
    workspaceHeldDeletedBytes: 4096,
    sourceHeldDeletedBytes: 0,
  });
  equal(processLists, 2);
  equal(parentFdScans, 2);
});

Deno.test("oversized tar diagnostic reader retains TAR_DIAGNOSTIC_BOUND", async () => {
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new Uint8Array(1024 * 1024));
      controller.enqueue(Uint8Array.of(1));
      controller.close();
    },
  });
  let observed: unknown;
  try {
    await readBackupV2TarDiagnostics(stream);
  } catch (error) {
    observed = error;
  }
  assert(observed instanceof Error);
  equal(classifyBackupV2Failure(observed), {
    errorClass: "BackupV2TarDiagnosticError",
    kind: "TAR_DIAGNOSTIC_BOUND",
  });
});

Deno.test("tracked namespace oversized tar line retains TAR_DIAGNOSTIC_BOUND", async () => {
  const child = {
    pid: 111,
    stdin: new WritableStream<Uint8Array>({ write() {} }),
    stdout: new ReadableStream<Uint8Array>({
      start(controller) {
        controller.close();
      },
    }),
    stderr: new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(1024 * 1024 + 1));
        controller.close();
      },
    }),
    status: Promise.resolve({ code: 0 }),
  };
  const tracked = trackBackupV2CaptureNamespace(child, {
    assertManaged: () => Promise.resolve(),
    cancel: () => Promise.resolve(),
  });
  const ready = tracked.ready.catch((error) => error);
  const observed = await new Response(tracked.stderr).text().catch((error) =>
    error
  );
  assert(observed instanceof Error);
  assert(await ready instanceof Error);
  equal(classifyBackupV2Failure(observed), {
    errorClass: "BackupV2TarDiagnosticError",
    kind: "TAR_DIAGNOSTIC_BOUND",
  });
});
