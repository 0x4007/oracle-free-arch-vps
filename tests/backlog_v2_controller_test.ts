// Deferred review regressions for the backup v2 controller (issue #106).
// deno-lint-ignore-file require-await
import {
  admitBackupV2CutoverRetry,
  type BackupV2ControllerCapabilities,
  type BackupV2ControllerObservation,
  type BackupV2ControllerState,
  type BackupV2RetentionControl,
  backupV2SourceIdleOptions,
  previewBackupV2Failure,
  realBackupV2ControllerCapabilities,
  reconcileBackupV2PrunePlan,
  recoverBackupV2Failure,
  runBackupV2ControllerCycle,
  runBackupV2RetentionCycle,
  stepBackupV2Controller,
  validateBackupV2ControllerState,
} from "../scripts/backup-v2-controller.ts";
import {
  type CaptureSettings,
  REQUIRED_EXCLUSIONS,
  ROLE_ORDER,
} from "../scripts/backblaze-capture.ts";
import {
  buildRequestEnvelope,
  type ControllerState,
  GATE_PATH,
  newJobState,
  PI_CONTROLLER_CWD,
  type PiDeps,
  PIP_JOB_EVIDENCE_PATH,
  proveBackblazeSourceIdle,
} from "../scripts/backblaze-file-backup.ts";
import {
  BACKUP_V2_BOOT_SAMPLES,
  BACKUP_V2_ROLES,
  type BackupV2ManifestRef,
  backupV2ObjectName,
  type BackupV2Receipt,
} from "../scripts/backup-v2-contract.ts";
import {
  type BackupV2Gate,
  type BackupV2Request,
  backupV2RequestSha256,
  type BackupV2Result,
  type BackupV2Status,
  validateBackupV2Status,
} from "../scripts/backup-v2-runtime-contract.ts";
import {
  backupV2ArtifactBytes,
  backupV2ArtifactSha256,
  type BackupV2VerifiedResult,
  type BackupV2WorkerSettings,
  validateBackupV2WorkerSettings,
} from "../scripts/backup-v2-worker.ts";
import { BACKUP_V2_PROFILE_ID } from "../scripts/backup-v2-profile.ts";
import { backupV2SourceConfigSha256 } from "../scripts/backup-v2-metadata.ts";
import {
  GATE_BACKUP_CGROUP_ROOT,
  GATE_OWNER,
  GATE_REMOTE_HOST,
  GATE_SOURCE_LOCK_PATH,
} from "../scripts/backblaze-controller-contract.ts";
import { BACKUP_V2_LIMITS } from "../scripts/backup-v2-profile.ts";
import { createBackupV2InventorySummary } from "../scripts/backup-v2-inventory.ts";
import { buildBackupV2Protection } from "../scripts/backup-v2-protection.ts";
import { B2_RETENTION_CONTROL_PATH } from "../scripts/backup-v2-retention-report.ts";
import { DEFAULT_BACKUP_V2_RETENTION_POLICY } from "../scripts/backup-v2-retention.ts";
import { withBackupTestFixture } from "./backup-test-fixtures.ts";

function assert(value: unknown, message = "Assertion failed"): asserts value {
  if (!value) throw new Error(message);
}

async function rejectsWith(
  run: () => Promise<unknown>,
  pattern: RegExp,
): Promise<void> {
  try {
    await run();
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    assert(
      pattern.test(message),
      `Expected ${pattern} but received: ${message}`,
    );
    return;
  }
  throw new Error(`Expected rejection matching ${pattern}`);
}

const uuid = (n: number) =>
  `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const START = "2026-10-18T10:00:00.000Z";
const FAILED_AT = "2026-10-18T10:01:00.000Z";
const SHA = "a".repeat(64);

function settings(
  requestedAtUtc = START,
  {
    jobUuid = uuid(1),
    periodKey = "2026-10-18",
    sourceRevision = "a".repeat(40),
    gateIndex = 2,
  } = {},
): BackupV2WorkerSettings {
  const captureSettings: CaptureSettings = {
    generation: `generation-${jobUuid}`,
    recipientFile: "/fixture/recipient.asc",
    recipientSha256: SHA,
    recipientFingerprint: "A".repeat(40),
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
    jobId: `job-${jobUuid}`,
    captureId: captureSettings.generation,
    periodKey,
    requestedAtUtc,
    sourceRevision,
    sourceConfigSha256: backupV2SourceConfigSha256(settingsCaptureConfig()),
    recipientSha256: SHA,
    recipientFingerprint: "A".repeat(40),
  };
  const envelope = { request, requestSha256: backupV2RequestSha256(request) };
  const gate = (kind: "worker" | "verify", n: number): BackupV2Gate => ({
    schemaVersion: 2,
    format: "backup-v2",
    owner: GATE_OWNER,
    envelope,
    gateId: uuid(n),
    sourceBootId: uuid(5),
    kind,
    unitName: `arch-vps-b2-v2-${kind}-${jobUuid}-${uuid(n)}.service`,
    custody: null,
    state: "PENDING",
    remoteHost: GATE_REMOTE_HOST,
    sourceLockPath: GATE_SOURCE_LOCK_PATH,
    createdAtUtc: requestedAtUtc,
    updatedAtUtc: requestedAtUtc,
  });
  return validateBackupV2WorkerSettings({
    schemaVersion: 2,
    format: "backup-v2",
    envelope,
    captureSettings,
    B2Settings: {
      accessKeyId: "fixture",
      secretAccessKey: "fixture",
      bucketId: "fixture",
      bucketName: "pavlovcik-arch-vps-backups",
    },
    workerGate: gate("worker", gateIndex),
    verifierGate: gate("verify", gateIndex + 1),
    publicationAttemptId: uuid(gateIndex + 2),
  });
}

function bound(gate: BackupV2Gate): BackupV2Gate {
  return {
    ...gate,
    state: "ACTIVE",
    updatedAtUtc: gate.updatedAtUtc > FAILED_AT ? gate.updatedAtUtc : FAILED_AT,
    custody: {
      unitName: gate.unitName,
      invocationId: (gate.kind === "worker" ? "1" : "2").repeat(32),
      mainPid: gate.kind === "worker" ? 101 : 102,
      mainStartTicks: "123",
      cgroup: `${GATE_BACKUP_CGROUP_ROOT}/${gate.unitName}`,
    },
  };
}

function status(
  gate: BackupV2Gate,
  phase: BackupV2Status["phase"],
  bytes: Uint8Array | null = null,
  updatedAtUtc = FAILED_AT,
): BackupV2Status {
  return {
    schemaVersion: 2,
    format: "backup-v2",
    envelope: gate.envelope,
    gateId: gate.gateId,
    sourceBootId: gate.sourceBootId,
    custody: gate.custody!,
    kind: gate.kind,
    phase,
    activeRoleAttempt: null,
    startedAtUtc: gate.createdAtUtc,
    updatedAtUtc,
    finishedAtUtc: bytes || phase === "FAILED" ? updatedAtUtc : null,
    progress: {
      phase,
      observedMonotonicMs: 10,
      sourceBytes: 0,
      compressionInputBytes: 0,
      verifiedChunks: 0,
      decryptedBytes: 0,
      inventoryMembers: 0,
    },
    lease: {
      observedMonotonicMs: 10,
      usefulProgressAtMs: 10,
      usefulProgressExpiresAtMs: 120010,
      retryEpisode: null,
    },
    resultSha256: bytes ? backupV2ArtifactSha256(bytes) : null,
  };
}

function observation(gate: BackupV2Gate): BackupV2ControllerObservation {
  const active = bound(gate);
  return {
    sourceBootId: gate.sourceBootId,
    unit: "RUNNING",
    identity: active.custody,
    status: status(active, "PREFLIGHT"),
    resultBytes: null,
    nativeCustodySha256: SHA,
    managerNamespaceReferences: 0,
    tree: {
      identity: active.custody!,
      observedMonotonicMs: 10,
      mainPid: active.custody!.mainPid,
      controlPid: 0,
      cgroupPopulated: true,
      descendants: 1,
      escapedProcesses: 0,
      namespaceReferences: 0,
      openPipelineHandles: 0,
      pendingOperations: 0,
      sourceLockFree: false,
    },
  };
}

function legacy(): ControllerState {
  const r = settings().envelope.request;
  const envelope = buildRequestEnvelope({
    jobUuid: uuid(99),
    periodKey: r.periodKey,
    requestedAtUtc: r.requestedAtUtc,
    recipientSha256: r.recipientSha256,
    recipientFingerprint: r.recipientFingerprint,
    sourceRevision: r.sourceRevision,
    sourceConfigSha256: setupSourceConfigSha256(),
  });
  const invocationId = "9".repeat(32);
  return {
    schemaVersion: 1,
    catalog: [],
    job: {
      ...newJobState(envelope, new Date(START)),
      phase: "FAILED",
      workerInvocationId: invocationId,
      workerStatus: {
        schemaVersion: 1,
        jobId: envelope.request.jobId,
        periodKey: envelope.request.periodKey,
        generation: envelope.request.generation,
        requestSha256: envelope.requestSha256,
        requestedAtUtc: envelope.request.requestedAtUtc,
        deadlineAtUtc: envelope.request.deadlineAtUtc,
        invocationId,
        state: "FAILED",
        startedAtUtc: START,
        updatedAtUtc: START,
        heartbeatAtUtc: START,
        finishedAtUtc: START,
        errorCode: "CAPTURE_FAILED",
      },
      failure: { code: "CAPTURE_FAILED", atUtc: START },
    },
  };
}

function setupSourceConfigSha256(): string {
  return backupV2SourceConfigSha256(settingsCaptureConfig());
}

function settingsCaptureConfig(): CaptureSettings {
  return {
    generation: `generation-${uuid(1)}`,
    recipientFile: "/fixture/recipient.asc",
    recipientSha256: SHA,
    recipientFingerprint: "A".repeat(40),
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
}

function reference(
  kind: "manifest" | "receipt" = "manifest",
  n = 0,
): BackupV2ManifestRef {
  return {
    object: {
      fileId: `file-${kind}-${n}`,
      fileName: backupV2ObjectName(
        settings().envelope.request.captureId,
        uuid(4),
        kind,
        n,
        uuid(20 + n),
      ),
      contentLength: 17,
      contentSha1: "1".repeat(40),
      sha256: SHA,
      uploadTimestamp: 1,
      action: "upload",
    },
    plaintextSha256: SHA,
  };
}

function workerResult(gate: BackupV2Gate): BackupV2Result {
  const request = gate.envelope.request;
  return {
    schemaVersion: 2,
    format: "backup-v2",
    envelope: gate.envelope,
    gateId: gate.gateId,
    sourceBootId: gate.sourceBootId,
    custody: gate.custody!,
    finishedAtUtc: FAILED_AT,
    nativeCustodySha256: SHA,
    selectedRoot: {
      reference: reference(),
      root: {
        schemaVersion: 2,
        format: "backup-v2",
        profile: request.profile,
        captureId: request.captureId,
        periodKey: request.periodKey,
        sourceRevision: request.sourceRevision,
        sourceConfigSha256: request.sourceConfigSha256,
        recipientSha256: request.recipientSha256,
        recipientFingerprint: request.recipientFingerprint,
        roles: BACKUP_V2_ROLES.map((role, i) => ({
          role,
          attemptId: uuid(4),
          manifest: reference("manifest", i),
          captureStartedAtUtc: START,
          captureFinishedAtUtc: FAILED_AT,
        })),
        metadata: [],
      },
    },
  };
}

function receipt(result: BackupV2Result): BackupV2Receipt {
  const summary = createBackupV2InventorySummary();
  summary.add({ path: new TextEncoder().encode("./etc/os-release") });
  const inventory = summary.finish(), request = result.envelope.request;
  return {
    schemaVersion: 2,
    format: "backup-v2",
    captureId: request.captureId,
    root: result.selectedRoot.reference,
    verifiedAtUtc: FAILED_AT,
    recipientSha256: request.recipientSha256,
    recipientFingerprint: request.recipientFingerprint,
    verifierRevision: request.sourceRevision,
    configurationSha256: request.sourceConfigSha256,
    tools: { tar: "1.35", zstd: "1.5.7", gpg: "2.4.9" },
    archives: BACKUP_V2_ROLES.map((role) => ({
      role,
      format: role === "recovery" ? "json.zst.gpg" : "tar.zst.gpg",
      ciphertextBytes: 17,
      ciphertextSha256: SHA,
      compressedBytes: 1,
      compressedSha256: SHA,
      inventory: role === "recovery" ? null : inventory,
      inputComplete: true,
      integrityChecked: true,
      decompressionComplete: true,
      gpgExitCode: 0,
      zstdExitCode: 0,
      tarExitCode: 0,
    })),
    bootSamples: BACKUP_V2_BOOT_SAMPLES.map((sample) => ({
      ...sample,
      bytes: 1,
      sha256: SHA,
    })),
    metadataSha256: SHA,
    sourceIndependent: true,
    decryptedRestoreProved: true,
    machineBootRestoreProved: false,
  };
}

function verifiedResult(
  state: BackupV2ControllerState,
): BackupV2VerifiedResult {
  const job = state.job!, gate = job.verifierGate, worker = job.workerResult!;
  return {
    schemaVersion: 2,
    format: "backup-v2-verified",
    envelope: gate.envelope,
    gateId: gate.gateId,
    sourceBootId: gate.sourceBootId,
    custody: gate.custody!,
    workerResultSha256: backupV2ArtifactSha256(
      new Uint8Array(job.workerResultBytes!),
    ),
    selectedRoot: worker.selectedRoot,
    receipt: receipt(worker),
    receiptReference: reference("receipt"),
    finishedAtUtc: FAILED_AT,
    nativeCustodySha256: SHA,
    protectedGraph: buildBackupV2Protection(worker.selectedRoot.reference, [
      reference("receipt").object,
      ...worker.selectedRoot.root.roles.map((role) => role.manifest.object),
    ]).descriptor,
  };
}

function completeObservation(
  gate: BackupV2Gate,
  value: unknown,
  phase: BackupV2Status["phase"],
): BackupV2ControllerObservation {
  const bytes = backupV2ArtifactBytes(value), result = observation(gate);
  result.unit = "EXITED";
  result.status = status(gate, phase, bytes);
  result.resultBytes = bytes;
  result.tree = {
    ...result.tree!,
    mainPid: 0,
    cgroupPopulated: false,
    descendants: 0,
    sourceLockFree: true,
  };
  return result;
}

function controllerFixture() {
  let live: BackupV2Gate | null = null,
    current = observation(settings().workerGate),
    close: Awaited<
      ReturnType<BackupV2ControllerCapabilities["bridge"]["close"]>
    > = "CLOSED",
    bridge: Awaited<
      ReturnType<BackupV2ControllerCapabilities["bridge"]["ensure"]>
    > = "READY";
  const calls: string[] = [],
    cleared = new Set<string>(),
    archives = new Map<string, unknown>(),
    saved: BackupV2ControllerState[] = [];
  const deps: BackupV2ControllerCapabilities = {
    now: () => new Date(FAILED_AT),
    log: () => {},
    persist: async (state) => {
      saved.push(structuredClone(state));
    },
    archive: async (state) => {
      calls.push("archive");
      archives.set(
        backupV2ArtifactSha256(backupV2ArtifactBytes(state)),
        structuredClone(state),
      );
    },
    predecessor: async (sha256) => structuredClone(archives.get(sha256)),
    gate: {
      read: async () => live,
      replace: async (expected, next) => {
        if (JSON.stringify(live) !== JSON.stringify(expected)) {
          throw new Error("Gate replacement differs");
        }
        live = next;
        if (!next) cleared.add(expected!.gateId);
        calls.push(next ? "gate" : "clear");
      },
      cleared: async (gate) => cleared.has(gate.gateId),
      abandon: async () => {},
    },
    create: async () => settings(),
    admit: async () => {
      calls.push("admit");
    },
    install: async () => {
      calls.push("install");
    },
    launch: async (_settings, kind) => {
      calls.push(`launch:${kind}`);
    },
    observe: async () => structuredClone(current),
    acknowledge: async () => {
      calls.push("ack");
    },
    verifierInput: async () => {
      calls.push("verifier-input");
    },
    preserveProtection: async () => {
      calls.push("protect");
    },
    stop: async () => {
      calls.push("stop");
    },
    cancel: async () => {
      calls.push("cancel");
      return {
        state: "CANCELLATION_BLOCKED",
        reason: "SOURCE_CANCELLATION_UNSETTLED",
      };
    },
    failure: {
      capacity: async () => null,
      adopt: async () => false,
      inspect: async () => null,
      absent: async () => true,
      settle: async () => {},
      proved: async () => false,
      retire: async () => {},
    },
    bridge: { ensure: async () => bridge, close: async () => close },
  };
  return {
    deps,
    calls,
    saved,
    archives,
    set live(value: BackupV2Gate | null) {
      live = value;
    },
    get live() {
      return live;
    },
    set observation(value: BackupV2ControllerObservation) {
      current = value;
    },
    get observation() {
      return current;
    },
    set bridge(value: typeof bridge) {
      bridge = value;
    },
    set close(value: typeof close) {
      close = value;
    },
  };
}

async function launched(f = controllerFixture()) {
  let state = await stepBackupV2Controller(legacy(), f.deps);
  state = await stepBackupV2Controller(state, f.deps);
  state = await stepBackupV2Controller(state, f.deps);
  return { f, state };
}

async function workerDone(
  f: ReturnType<typeof controllerFixture>,
  state: BackupV2ControllerState,
) {
  const gate = state.job!.workerGate;
  f.observation = completeObservation(
    gate,
    workerResult(gate),
    "CLOUD_COMPLETE",
  );
  state = await stepBackupV2Controller(state, f.deps);
  return await stepBackupV2Controller(state, f.deps);
}

async function verifying() {
  let { f, state } = await launched();
  state = await workerDone(f, state);
  state = await stepBackupV2Controller(state, f.deps);
  f.observation = observation(state.job!.verifierGate);
  state = await stepBackupV2Controller(state, f.deps);
  return { f, state, gate: state.job!.verifierGate };
}

function failedState(
  workerGate: BackupV2Gate,
  workerStatus: BackupV2Status,
  workerSettings = settings(),
  catalog: BackupV2ControllerState["catalog"] = [],
): BackupV2ControllerState {
  return validateBackupV2ControllerState({
    schemaVersion: 2,
    format: "backup-v2-controller",
    legacy: legacy(),
    job: {
      settings: workerSettings,
      phase: "FAILED",
      activeKind: "worker",
      predecessor: { format: "backup-v1", jobId: null, sha256: SHA },
      workerGate,
      verifierGate: workerSettings.verifierGate,
      workerStatus,
      verifierStatus: null,
      workerResult: null,
      workerResultBytes: null,
      verified: null,
      updatedAtUtc: workerStatus.updatedAtUtc,
    },
    catalog,
  });
}

function stopProof(
  gate: BackupV2Gate,
  terminalStatus: BackupV2Status,
) {
  const settled = observation(gate);
  settled.unit = "FAILED";
  settled.status = terminalStatus;
  settled.resultBytes = null;
  settled.nativeCustodySha256 = SHA;
  settled.statusSha256 = backupV2ArtifactSha256(
    backupV2ArtifactBytes(validateBackupV2Status(terminalStatus)),
  );
  settled.tree = {
    ...settled.tree!,
    mainPid: 0,
    controlPid: 0,
    cgroupPopulated: false,
    descendants: 0,
    sourceLockFree: true,
  };
  return {
    gate,
    proof: { ...settled, resultBytes: null },
    cancellation: true,
    failure: {
      result: "exit-code" as const,
      statusSha256: backupV2ArtifactSha256(
        backupV2ArtifactBytes(validateBackupV2Status(terminalStatus)),
      ),
      nativeCustodySha256: SHA,
    },
    recordedAtUtc: FAILED_AT,
    exactStop: {
      unitName: gate.unitName,
      invocationId: gate.custody!.invocationId,
      sourceBootId: gate.sourceBootId,
      completed: true as const,
      code: 0 as const,
    },
  };
}

function retentionControl(
  controlSettings = settings(),
): BackupV2RetentionControl {
  const pending = {
    ...controlSettings.workerGate,
    kind: "prune" as const,
    unitName: controlSettings.workerGate.unitName.replace(
      "-worker-",
      "-prune-",
    ),
  };
  const { B2Settings: _key, ...safeSettings } = controlSettings;
  return {
    schemaVersion: 3,
    format: "backup-v2-retention-controller",
    anchor: "a".repeat(64),
    settings: safeSettings,
    phase: "REQUESTED",
    gate: pending,
    result: null,
    input: {
      schemaVersion: 2,
      format: "backup-v2-prune",
      gate: pending,
      transactionId: uuid(18),
      stage: "PLAN",
      plan: null,
      scratchCleanupRequestSha256: null,
      graphs: [],
      snapshot: {
        catalog: [],
        jobs: [],
        plannedAtUtc: FAILED_AT,
        policy: DEFAULT_BACKUP_V2_RETENTION_POLICY,
        custody: {
          lockId: GATE_SOURCE_LOCK_PATH,
          sourceBootId: pending.sourceBootId,
          sourceSettled: true,
        },
        receipts: [],
        protection: {
          acceptedRoots: [],
          activeObjects: [],
          sealedRoleManifests: [],
          unresolvedPuts: [],
        },
      },
    },
  };
}

const JOB_ID = "job-00000000-0000-4000-8000-000000000001";

async function historicalCheckpointFixture(
  create: (path: string, root: string) => Promise<void>,
): Promise<void> {
  await withBackupTestFixture("backlog106-checkpoint", async (directory) => {
    const root = `${directory}/file-backup/jobs`;
    const jobDirectory = `${root}/${JOB_ID}`;
    await Deno.mkdir(jobDirectory, { recursive: true, mode: 0o700 });
    for (
      const path of [
        `${directory}/file-backup`,
        root,
        jobDirectory,
      ]
    ) {
      await Deno.chmod(path, 0o700);
    }
    await create(`${jobDirectory}/settled-controller.json`, root);
  });
}

function historicalProbe() {
  return {
    root: () =>
      Promise.resolve({
        code: 75,
        stdout: `LEGACY_UNIT_EVIDENCE_REQUIRED arch-vps-b2-worker-${
          JOB_ID.slice(4)
        }.service\n`,
        stderr: "",
      }),
  };
}

Deno.test("historical recovery rejects a hard-linked controller checkpoint before reading", async () => {
  await historicalCheckpointFixture(async (path, root) => {
    const target = `${root}/${JOB_ID}/checkpoint-source.json`;
    await Deno.writeTextFile(target, "{}\n", { mode: 0o600 });
    await Deno.chmod(target, 0o600);
    await Deno.link(target, path);
    const options = await backupV2SourceIdleOptions(undefined, {
      read: () => Promise.resolve(undefined),
    }, { initializeMissingLock: true, historicalCheckpointRoot: root });
    await rejectsWith(
      () => proveBackblazeSourceIdle(historicalProbe(), options),
      /Historical checkpoint file identity is unproved/,
    );
  });
});

Deno.test("historical recovery bounds a controller checkpoint before reading", async () => {
  await historicalCheckpointFixture(async (path, root) => {
    await Deno.writeFile(
      path,
      new Uint8Array(BACKUP_V2_LIMITS.controlResponseBytes + 1),
      { mode: 0o600 },
    );
    await Deno.chmod(path, 0o600);
    const options = await backupV2SourceIdleOptions(undefined, {
      read: () => Promise.resolve(undefined),
    }, { initializeMissingLock: true, historicalCheckpointRoot: root });
    await rejectsWith(
      () => proveBackblazeSourceIdle(historicalProbe(), options),
      /Historical checkpoint.*read bound/,
    );
  });
});

Deno.test("historical recovery rejects a non-regular controller checkpoint before reading", async () => {
  await historicalCheckpointFixture(async (path, root) => {
    await Deno.mkdir(path, { mode: 0o700 });
    await Deno.chmod(path, 0o700);
    const options = await backupV2SourceIdleOptions(undefined, {
      read: () => Promise.resolve(undefined),
    }, { initializeMissingLock: true, historicalCheckpointRoot: root });
    await rejectsWith(
      () => proveBackblazeSourceIdle(historicalProbe(), options),
      /Historical checkpoint must be a regular file/,
    );
  });
});

Deno.test("completed failed-capture retirement survives a source reboot", async () => {
  const workerSettings = settings();
  const gate = bound(workerSettings.workerGate);
  const terminalStatus = status(gate, "FAILED");
  const state = failedState(gate, terminalStatus);
  const files = new Map<string, unknown>([[GATE_PATH, gate]]);
  const proofPath =
    `${PIP_JOB_EVIDENCE_PATH}/${gate.envelope.request.jobId}/v2-${gate.gateId}-${
      gate.custody!.invocationId
    }-cleared.json`;
  const proof = stopProof(gate, terminalStatus);
  files.set(proofPath, proof);
  let retired = false;
  const pi = {
    now: () => new Date("2026-10-18T10:02:00.000Z"),
    logger: () => {},
    private: {
      read: async (path: string) => structuredClone(files.get(path)),
      write: async (path: string, value: unknown) => {
        files.set(path, structuredClone(value));
      },
    },
    remote: {
      root: async (script: string) => {
        if (script.includes("observeBackupV2Kernel")) {
          return {
            code: 0,
            stdout: JSON.stringify({
              ...proof.proof,
              unit: "ABSENT",
              resultBytes: null,
            }),
            stderr: "",
          };
        }
        if (script.includes("removeBackupV2RuntimeLease")) {
          return { code: 0, stdout: "", stderr: "" };
        }
        if (script.includes("reset-failed --")) {
          retired = true;
          return { code: 0, stdout: "", stderr: "" };
        }
        throw new Error(`Unexpected remote program: ${script}`);
      },
    },
  } as unknown as Parameters<typeof realBackupV2ControllerCapabilities>[0];
  const caps = realBackupV2ControllerCapabilities(pi, {
    ensure: async () => "READY",
    close: async () => "CLOSED",
  }, async (path) => {
    assert(path === GATE_PATH);
    files.delete(path);
  });
  await caps.gate.replace(gate, null);
  assert(retired && !files.has(GATE_PATH));

  // The retired source is gone. A later boot cannot re-prove its old
  // invocation, so the completed retirement receipt must remain usable.
  pi.remote.root = async () => {
    throw new Error("The old source boot must not be observed again");
  };
  assert(await caps.failure.proved(gate, terminalStatus));

  let admissions = 0;
  const replacement = settings("2026-10-18T11:00:00.000Z", {
    jobUuid: uuid(60),
    gateIndex: 61,
  });
  const stepCaps: BackupV2ControllerCapabilities = {
    ...caps,
    now: () => new Date("2026-10-18T11:00:00.000Z"),
    persist: async () => {},
    archive: async () => {},
    predecessor: async () => undefined,
    gate: {
      read: async () => null,
      replace: async () => {},
      cleared: async () => false,
      abandon: async () => {},
    },
    create: async () => replacement,
    admit: async () => {
      admissions++;
    },
    install: async () => {},
    launch: async () => {},
    observe: async () => {
      throw new Error("No failed source may be re-observed");
    },
    acknowledge: async () => {},
    verifierInput: async () => {},
    preserveProtection: async () => {},
    stop: async () => {},
    cancel: async () => ({
      state: "CANCELLATION_BLOCKED",
      reason: "SOURCE_CLEAR_PROOF_MISSING",
    }),
  };
  const admitted = await stepBackupV2Controller(state, stepCaps);
  assert(admitted.job?.phase === "REQUESTED");
  assert(admissions === 1);
});

Deno.test("first verifier PREFLIGHT retries a transient bridge startup refusal", async () => {
  const { f, state, gate } = await verifying();
  state.job!.verifierStatus = null;
  f.observation = observation(gate);
  let attempts = 0;
  f.deps.bridge.ensure = async () => {
    attempts++;
    return attempts === 1
      ? {
        state: "CANCELLATION_BLOCKED" as const,
        reason: "BRIDGE_STATUS_UNPROVED" as const,
      }
      : "READY" as const;
  };
  const acks = f.calls.filter((call) => call === "ack").length;
  const next = await stepBackupV2Controller(state, f.deps);
  assert(attempts === 2);
  assert(next.job?.phase === "VERIFY");
  assert(next.job?.verifierStatus?.phase === "PREFLIGHT");
  assert(f.calls.filter((call) => call === "ack").length === acks + 1);
});

Deno.test("a persisted bridge startup refusal retries on the next fresh PREFLIGHT reconciliation", async () => {
  const { f, state, gate } = await verifying();
  state.job!.verifierStatus = null;
  let now = new Date(FAILED_AT);
  f.deps.now = () => now;
  f.observation = observation(gate);
  f.deps.bridge.ensure = async () => ({
    state: "CANCELLATION_BLOCKED",
    reason: "BRIDGE_STATUS_UNPROVED",
  });
  const blocked = await stepBackupV2Controller(state, f.deps);
  assert(blocked.job?.phase === "CANCELLATION_BLOCKED");
  assert(blocked.job?.verifierStatus?.phase === "PREFLIGHT");

  now = new Date(now.getTime() + 15 * 60_000);
  const fresh = status(gate, "PREFLIGHT");
  fresh.updatedAtUtc = now.toISOString();
  f.observation = { ...observation(gate), status: fresh };
  let retried = false;
  f.deps.bridge.ensure = async () => {
    retried = true;
    return "READY";
  };
  const acks = f.calls.filter((call) => call === "ack").length;
  const recovered = await stepBackupV2Controller(blocked, f.deps);
  assert(retried);
  assert(recovered.job?.phase === "VERIFY");
  assert(recovered.job?.verifierStatus?.phase === "PREFLIGHT");
  assert(f.calls.filter((call) => call === "ack").length === acks + 1);
});

Deno.test("status freshness is measured after the source observation", async () => {
  const { f, state, gate } = await verifying();
  const late = new Date(Date.parse(FAILED_AT) + 10_000);
  let calls = 0;
  f.deps.now = () => new Date(calls++ === 0 ? FAILED_AT : late.toISOString());
  state.job!.phase = "CANCELLATION_BLOCKED";
  state.job!.cancellationBlockedReason = "BRIDGE_KEEPER_PROGRESS_REGRESSED";
  const prior = status(gate, "VERIFYING");
  state.job!.verifierStatus = prior;
  const advancing = status(gate, "VERIFYING");
  advancing.updatedAtUtc = late.toISOString();
  advancing.progress.decryptedBytes = 100;
  advancing.progress.observedMonotonicMs = 20;
  advancing.lease = {
    ...advancing.lease,
    observedMonotonicMs: 20,
    usefulProgressAtMs: 20,
    usefulProgressExpiresAtMs: 120020,
  };
  f.observation = { ...observation(gate), status: advancing };
  const acks = f.calls.filter((call) => call === "ack").length;
  const next = await stepBackupV2Controller(state, f.deps);
  assert(next.job?.phase === "VERIFY");
  assert(f.calls.filter((call) => call === "ack").length === acks + 1);
});

Deno.test("staged failure settlement refuses a missing controller lock instead of recreating it", async () => {
  await withBackupTestFixture("backlog106-lock", async (directory) => {
    const lockPath = `${directory}/backup-controller.lock`;
    let entered = false;
    const deps = {
      lock: async (_path: string, run: () => Promise<unknown>) => {
        entered = true;
        return await run();
      },
    } as unknown as PiDeps;
    await rejectsWith(
      () =>
        recoverBackupV2Failure(
          {
            kind: "worker",
            jobId: JOB_ID,
            gateId: uuid(70),
            requestSha256: SHA,
            sourceRevision: "a".repeat(40),
            invocationId: "9".repeat(32),
          },
          true,
          {
            deps,
            controllerDir: async () => PI_CONTROLLER_CWD,
            lockPath,
          },
        ),
      /NotFound|does not exist|os error 2/,
    );
    assert(!entered);
    let exists = true;
    try {
      await Deno.lstat(lockPath);
    } catch (error) {
      if (error instanceof Deno.errors.NotFound) exists = false;
      else throw error;
    }
    assert(!exists);
  });
});

Deno.test("historical failure preview compares the recorded native journal digest", async () => {
  const workerSettings = settings();
  const gate = bound(workerSettings.workerGate);
  const terminalStatus = status(gate, "FAILED");
  const state = failedState(gate, terminalStatus);
  const proofPath =
    `${PIP_JOB_EVIDENCE_PATH}/${gate.envelope.request.jobId}/v2-${gate.gateId}-${
      gate.custody!.invocationId
    }-cleared.json`;
  const saved = {
    gate,
    proof: {
      ...observation(gate),
      unit: "FAILED",
      status: terminalStatus,
      nativeCustodySha256: "b".repeat(64),
    },
    cancellation: true,
    recordedAtUtc: FAILED_AT,
  };
  const files = new Map<string, unknown>([
    [GATE_PATH, gate],
    [proofPath, saved],
  ]);
  const deps = {
    private: {
      read: async (path: string) => structuredClone(files.get(path)),
    },
    remote: {
      root: async () => ({
        code: 0,
        stdout: `exit-code ${SHA}\n`,
        stderr: "",
      }),
    },
  } as unknown as Parameters<typeof previewBackupV2Failure>[1];
  await rejectsWith(
    () =>
      previewBackupV2Failure(state, deps, {
        kind: "worker",
        jobId: gate.envelope.request.jobId,
        gateId: gate.gateId,
        requestSha256: gate.envelope.requestSha256,
        sourceRevision: gate.envelope.request.sourceRevision,
        invocationId: gate.custody!.invocationId,
      }),
    /Backup v2 controller state or custody invalid/,
  );
});

Deno.test("retired-unit failure proof compares the raw status digest", async () => {
  const workerSettings = settings();
  const gate = bound(workerSettings.workerGate);
  const terminalStatus = status(gate, "FAILED");
  const state = failedState(gate, terminalStatus);
  const proofPath =
    `${PIP_JOB_EVIDENCE_PATH}/${gate.envelope.request.jobId}/v2-${gate.gateId}-${
      gate.custody!.invocationId
    }-cleared.json`;
  const proof = stopProof(gate, terminalStatus);
  const files = new Map<string, unknown>([[proofPath, proof]]);
  const pi = {
    now: () => new Date(FAILED_AT),
    logger: () => {},
    private: {
      read: async (path: string) => structuredClone(files.get(path)),
      write: async (path: string, value: unknown) => {
        files.set(path, structuredClone(value));
      },
    },
    remote: {
      root: async () => ({
        code: 0,
        stdout: JSON.stringify({
          ...proof.proof,
          unit: "ABSENT",
          statusSha256: "b".repeat(64),
          resultBytes: null,
        }),
        stderr: "",
      }),
    },
  } as unknown as PiDeps;
  const caps = realBackupV2ControllerCapabilities(pi, {
    ensure: async () => "READY",
    close: async () => "CLOSED",
  });
  let gateReplaced = false;
  await rejectsWith(
    () =>
      stepBackupV2Controller(state, {
        ...caps,
        gate: {
          read: async () => gate,
          replace: async () => {
            gateReplaced = true;
          },
          cleared: async () => false,
          abandon: async () => {},
        },
      }),
    /Backup v2 controller state or custody invalid/,
  );
  assert(!gateReplaced);
});

Deno.test("an interrupted failed gate clear defers retention for that dispatch", async () => {
  let { f: acceptedFixture, state: accepted, gate: acceptedGate } =
    await verifying();
  acceptedFixture.observation = completeObservation(
    acceptedGate,
    verifiedResult(accepted),
    "ACCEPTED",
  );
  accepted = await stepBackupV2Controller(accepted, acceptedFixture.deps);
  accepted = await stepBackupV2Controller(accepted, acceptedFixture.deps);
  assert(accepted.job?.phase === "COMPLETE");
  assert(accepted.catalog.length === 1);

  const failedSettings = settings(START, {
    jobUuid: uuid(80),
    gateIndex: 81,
  });
  const failedGate = bound(failedSettings.workerGate);
  const failed = failedState(
    failedGate,
    status(failedGate, "FAILED"),
    failedSettings,
    accepted.catalog,
  );
  const f = controllerFixture();
  f.live = failedGate;
  f.deps.failure.proved = async () => true;
  let retires = 0;
  f.deps.failure.retire = async () => {
    retires++;
  };
  const reports = new Map<string, unknown>();
  const pi = {
    now: () => new Date(FAILED_AT),
    sleep: async () => {},
    private: {
      read: async (path: string) => {
        if (path === ".private/file-backup/controller.json") {
          return structuredClone(failed);
        }
        if (path === GATE_PATH) return structuredClone(f.live);
        return structuredClone(reports.get(path));
      },
      write: async (path: string, value: unknown) => {
        reports.set(path, structuredClone(value));
      },
    },
  } as unknown as PiDeps;
  const report = await runBackupV2ControllerCycle(
    pi,
    f.deps.bridge,
    "scheduled",
    f.deps,
  );
  assert(f.live === null);
  assert(retires === 0);
  assert(report.status === "B2_BACKUP_FAILED");
});

Deno.test("request creation rechecks the weekly window after source creation", async () => {
  const f = controllerFixture();
  const beforeEnd = "2026-10-25T04:04:59.000Z";
  const afterEnd = "2026-10-25T04:05:01.000Z";
  f.deps.now = () => new Date(beforeEnd);
  f.deps.create = async (periodKey) => {
    f.deps.now = () => new Date(afterEnd);
    return settings(beforeEnd, {
      jobUuid: uuid(90),
      periodKey,
      gateIndex: 91,
    });
  };
  const state = await stepBackupV2Controller(legacy(), f.deps);
  assert(state.job === null);
  assert(f.saved.length === 0);
});

Deno.test("request creation rechecks the burst cutoff after source creation", async () => {
  const firstSettings = settings(START, {
    jobUuid: uuid(92),
    gateIndex: 93,
  });
  const firstGate = bound(firstSettings.workerGate);
  const first = failedState(
    firstGate,
    status(firstGate, "FAILED", null, "2026-10-18T10:05:00.000Z"),
    firstSettings,
  );
  const secondSettings = settings("2026-10-18T10:16:00.000Z", {
    jobUuid: uuid(94),
    gateIndex: 95,
  });
  const secondGate = bound(secondSettings.workerGate);
  const second = failedState(
    secondGate,
    status(secondGate, "FAILED", null, "2026-10-18T10:20:00.000Z"),
    secondSettings,
  );
  second.job!.predecessor = {
    format: "backup-v2",
    jobId: firstSettings.envelope.request.jobId,
    sha256: backupV2ArtifactSha256(backupV2ArtifactBytes(first)),
  };
  const f = controllerFixture();
  f.archives.set(second.job!.predecessor.sha256, first);
  const beforeCutoff = "2026-10-18T13:59:00.000Z";
  const afterCutoff = "2026-10-18T14:05:00.000Z";
  f.deps.now = () => new Date(beforeCutoff);
  f.deps.failure.proved = async () => true;
  f.deps.create = async (periodKey) => {
    f.deps.now = () => new Date(afterCutoff);
    return settings(beforeCutoff, {
      jobUuid: uuid(96),
      periodKey,
      gateIndex: 97,
    });
  };
  const state = await stepBackupV2Controller(second, f.deps);
  assert(
    state.job?.settings.envelope.request.jobId ===
      secondSettings.envelope.request.jobId,
  );
  assert(f.saved.length === 0);
});

Deno.test("an oversized prior-week retry chain still admits a fresh weekly budget", async () => {
  const f = controllerFixture();
  let previous: BackupV2ControllerState | undefined;
  for (let index = 0; index < 66; index++) {
    const requested = new Date(
      Date.parse(START) + index * 60_000,
    ).toISOString();
    const failedAt = new Date(
      Date.parse(requested) + 30_000,
    ).toISOString();
    const jobSettings = settings(requested, {
      jobUuid: uuid(200 + index),
      gateIndex: 400 + index * 3,
    });
    const gate = bound(jobSettings.workerGate);
    const next = failedState(
      gate,
      status(gate, "FAILED", null, failedAt),
      jobSettings,
    );
    if (previous) {
      next.job!.predecessor = {
        format: "backup-v2",
        jobId: previous.job!.settings.envelope.request.jobId,
        sha256: backupV2ArtifactSha256(backupV2ArtifactBytes(previous)),
      };
      f.archives.set(next.job!.predecessor.sha256, previous);
    }
    previous = next;
  }
  const current = previous!;
  let retires = 0;
  f.deps.now = () => new Date("2026-10-25T05:00:00.000Z");
  f.deps.failure.proved = async () => true;
  f.deps.failure.retire = async () => {
    retires++;
  };
  f.deps.create = async (periodKey) => {
    assert(periodKey === "2026-10-25");
    return settings("2026-10-25T05:00:00.000Z", {
      jobUuid: uuid(500),
      periodKey,
      gateIndex: 501,
    });
  };
  const next = await stepBackupV2Controller(current, f.deps);
  assert(next.job?.phase === "REQUESTED");
  assert(next.job?.settings.envelope.request.periodKey === "2026-10-25");
  assert(retires === 1);
});

Deno.test("catalog verification does not require an unrelated failed upload to be retireable", async () => {
  const workerSettings = settings();
  const gate = bound(workerSettings.workerGate);
  const state = failedState(gate, status(gate, "FAILED"));
  let proved = 0;
  const deps = {
    private: {
      read: async () => undefined,
    },
  } as unknown as PiDeps;
  const caps = {
    now: () => new Date(FAILED_AT),
    gate: { read: async () => null },
    failure: {
      proved: async () => {
        proved++;
        return false;
      },
    },
  } as unknown as BackupV2ControllerCapabilities;
  await rejectsWith(
    () => runBackupV2RetentionCycle(state, deps, caps, "verify-catalog"),
    /private Backblaze writer configuration/,
  );
  assert(proved === 0);
});

Deno.test("an unproved failed capture publishes custody, not a retry time", async () => {
  const workerSettings = settings();
  const gate = bound(workerSettings.workerGate);
  const state = failedState(gate, status(gate, "FAILED"));
  const f = controllerFixture();
  f.live = gate;
  f.deps.failure.proved = async () => false;
  const reports = new Map<string, unknown>();
  const pi = {
    now: () => new Date(FAILED_AT),
    sleep: async () => {},
    private: {
      read: async (path: string) => {
        if (path === ".private/file-backup/controller.json") {
          return structuredClone(state);
        }
        if (path === GATE_PATH) return structuredClone(f.live);
        return structuredClone(reports.get(path));
      },
      write: async (path: string, value: unknown) => {
        reports.set(path, structuredClone(value));
      },
    },
  } as unknown as PiDeps;
  const report = await runBackupV2ControllerCycle(
    pi,
    f.deps.bridge,
    "scheduled",
    f.deps,
  );
  assert(report.captureRetry === undefined);
  assert(report.reason === "B2_BACKUP_SOURCE_CUSTODY_UNPROVED");
});

Deno.test("cutover admission refuses a missing controller lock instead of recreating it", async () => {
  await withBackupTestFixture("backlog106-cutover-lock", async (directory) => {
    let entered = false;
    const deps = {
      lock: async (_path: string, run: () => Promise<unknown>) => {
        entered = true;
        return await run();
      },
    } as unknown as PiDeps;
    let rejected = false;
    try {
      await admitBackupV2CutoverRetry({
        failure: {
          kind: "worker",
          jobId: JOB_ID,
          gateId: uuid(70),
          requestSha256: SHA,
          sourceRevision: "a".repeat(40),
          invocationId: "9".repeat(32),
        },
        periodKey: "2026-10-18",
        replacementRevision: "b".repeat(40),
      }, {
        deps,
        controllerDir: async () => PI_CONTROLLER_CWD,
        lockPath: `${directory}/backup-controller.lock`,
      });
    } catch {
      rejected = true;
    }
    assert(rejected);
    assert(!entered);
  });
});

Deno.test("retry admission waives delay but not predecessor chronology", async () => {
  const firstSettings = settings(START, {
    jobUuid: uuid(102),
    gateIndex: 103,
  });
  const firstGate = bound(firstSettings.workerGate);
  const first = failedState(
    firstGate,
    status(firstGate, "FAILED", null, "2026-10-18T10:05:00.000Z"),
    firstSettings,
  );
  const secondSettings = settings("2026-10-18T10:16:00.000Z", {
    jobUuid: uuid(104),
    gateIndex: 105,
  });
  const secondGate = bound(secondSettings.workerGate);
  const second = failedState(
    secondGate,
    status(secondGate, "FAILED", null, "2026-10-18T10:20:00.000Z"),
    secondSettings,
  );
  second.job!.predecessor = {
    format: "backup-v2",
    jobId: firstSettings.envelope.request.jobId,
    sha256: backupV2ArtifactSha256(backupV2ArtifactBytes(first)),
  };
  const f = controllerFixture();
  f.archives.set(second.job!.predecessor.sha256, first);
  f.deps.now = () => new Date("2026-10-18T10:51:00.000Z");
  f.deps.failure.proved = async () => true;
  f.deps.create = async (periodKey) => {
    f.deps.now = () => new Date("2026-10-18T10:55:00.000Z");
    return settings("2026-10-18T10:19:00.000Z", {
      jobUuid: uuid(106),
      periodKey,
      gateIndex: 107,
    });
  };
  const next = await stepBackupV2Controller(second, f.deps);
  assert(
    next.job?.settings.envelope.request.jobId ===
      secondSettings.envelope.request.jobId,
  );
  assert(f.saved.length === 0);
});

Deno.test("prune preview compares the historical native journal digest", async () => {
  const controlSettings = settings();
  const pending = retentionControl(controlSettings);
  const gate = bound(pending.gate);
  const terminalStatus = status(gate, "CANCELLATION_BLOCKED");
  const proofPath =
    `${PIP_JOB_EVIDENCE_PATH}/${gate.envelope.request.jobId}/v2-${gate.gateId}-${
      gate.custody!.invocationId
    }-cleared.json`;
  const saved = {
    gate,
    proof: {
      ...observation(gate),
      unit: "FAILED",
      status: terminalStatus,
      statusSha256: backupV2ArtifactSha256(
        backupV2ArtifactBytes(terminalStatus),
      ),
      nativeCustodySha256: "b".repeat(64),
      tree: {
        ...observation(gate).tree!,
        mainPid: 0,
        controlPid: 0,
        cgroupPopulated: false,
        descendants: 0,
        sourceLockFree: true,
      },
    },
    cancellation: true,
    recordedAtUtc: FAILED_AT,
    exactStop: {
      unitName: gate.unitName,
      invocationId: gate.custody!.invocationId,
      sourceBootId: gate.sourceBootId,
      completed: true,
      code: 0,
    },
  };
  const files = new Map<string, unknown>([
    [B2_RETENTION_CONTROL_PATH, {
      ...pending,
      gate,
      phase: "PLAN_BLOCKED",
      cancellationBlockedReason: "SOURCE_STATUS_CANCELLATION_BLOCKED",
    }],
    [proofPath, saved],
  ]);
  const current = {
    ...saved.proof,
    unit: "ABSENT",
    nativeCustodySha256: SHA,
  };
  const deps = {
    private: {
      read: async (path: string) => structuredClone(files.get(path)),
    },
    remote: {
      root: async (script: string) => {
        if (script.includes("-request.json")) {
          return {
            code: 0,
            stdout: JSON.stringify(pending.input),
            stderr: "",
          };
        }
        if (script.includes('printf "%s %s\\n" "$result" "$native"')) {
          return { code: 0, stdout: `timeout ${SHA}\n`, stderr: "" };
        }
        if (script.includes("observeBackupV2Kernel")) {
          return { code: 0, stdout: JSON.stringify(current), stderr: "" };
        }
        throw new Error(`Unexpected remote program: ${script}`);
      },
    },
    lock: <T>(_path: string, run: () => Promise<T>) => run(),
  } as unknown as Parameters<typeof reconcileBackupV2PrunePlan>[1];
  await rejectsWith(
    () =>
      reconcileBackupV2PrunePlan({
        jobId: gate.envelope.request.jobId,
        gateId: gate.gateId,
        requestSha256: gate.envelope.requestSha256,
        sourceRevision: gate.envelope.request.sourceRevision,
        invocationId: gate.custody!.invocationId,
        transactionId: pending.input.transactionId,
      }, deps),
    /Backup v2 controller state or custody invalid/,
  );
});

Deno.test("prune recovery binds retirement to the immutable source transaction", async () => {
  const controlSettings = settings();
  const pending = retentionControl(controlSettings);
  const gate = bound(pending.gate);
  const terminalStatus = status(gate, "CANCELLATION_BLOCKED");
  const proofPath =
    `${PIP_JOB_EVIDENCE_PATH}/${gate.envelope.request.jobId}/v2-${gate.gateId}-${
      gate.custody!.invocationId
    }-cleared.json`;
  const settledTree = {
    ...observation(gate).tree!,
    mainPid: 0,
    controlPid: 0,
    cgroupPopulated: false,
    descendants: 0,
    sourceLockFree: true,
  };
  const saved = {
    gate,
    proof: {
      ...observation(gate),
      unit: "FAILED",
      status: terminalStatus,
      statusSha256: backupV2ArtifactSha256(
        backupV2ArtifactBytes(terminalStatus),
      ),
      nativeCustodySha256: SHA,
      tree: settledTree,
    },
    cancellation: true,
    recordedAtUtc: FAILED_AT,
    exactStop: {
      unitName: gate.unitName,
      invocationId: gate.custody!.invocationId,
      sourceBootId: gate.sourceBootId,
      completed: true,
      code: 0,
    },
  };
  const files = new Map<string, unknown>([
    [B2_RETENTION_CONTROL_PATH, {
      ...pending,
      gate,
      phase: "PLAN_BLOCKED",
      cancellationBlockedReason: "SOURCE_STATUS_CANCELLATION_BLOCKED",
    }],
    [proofPath, saved],
  ]);
  const current = {
    ...saved.proof,
    unit: "ABSENT",
  };
  const deps = {
    private: {
      read: async (path: string) => structuredClone(files.get(path)),
    },
    remote: {
      root: async (script: string) => {
        if (script.includes("-request.json")) {
          return {
            code: 0,
            stdout: JSON.stringify({
              ...pending.input,
              transactionId: uuid(19),
            }),
            stderr: "",
          };
        }
        if (script.includes('printf "%s %s\\n" "$result" "$native"')) {
          return { code: 0, stdout: `timeout ${SHA}\n`, stderr: "" };
        }
        if (script.includes("observeBackupV2Kernel")) {
          return { code: 0, stdout: JSON.stringify(current), stderr: "" };
        }
        throw new Error(`Unexpected remote program: ${script}`);
      },
    },
    lock: <T>(_path: string, run: () => Promise<T>) => run(),
  } as unknown as Parameters<typeof reconcileBackupV2PrunePlan>[1];
  await rejectsWith(
    () =>
      reconcileBackupV2PrunePlan({
        jobId: gate.envelope.request.jobId,
        gateId: gate.gateId,
        requestSha256: gate.envelope.requestSha256,
        sourceRevision: gate.envelope.request.sourceRevision,
        invocationId: gate.custody!.invocationId,
        transactionId: pending.input.transactionId,
      }, deps),
    /Backup v2 controller state or custody invalid/,
  );
});
