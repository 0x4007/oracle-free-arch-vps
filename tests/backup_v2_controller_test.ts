// Capability fakes settle synchronously; no cloud, process or filesystem IO.
// deno-lint-ignore-file require-await
import {
  type CaptureSettings,
  REQUIRED_EXCLUSIONS,
  ROLE_ORDER,
} from "../scripts/backblaze-capture.ts";
import {
  B2_CONFIG_PATH,
  B2_REPORT_PATH,
  buildRequestEnvelope,
  CONTROLLER_STATE_PATH,
  type ControllerState,
  DEPLOYMENT_PATH,
  GATE_PATH,
  newJobState,
  PI_CONTROLLER_CWD,
  type PiDeps,
  PIP_JOB_EVIDENCE_PATH,
  proveBackblazeSourceIdle,
  RECIPIENT_PATH,
} from "../scripts/backblaze-file-backup.ts";
import {
  BACKUP_V2_BOOT_SAMPLES,
  BACKUP_V2_ROLES,
  type BackupV2ManifestRef,
  backupV2ObjectName,
  type BackupV2Receipt,
} from "../scripts/backup-v2-contract.ts";
import { backupV2SourceConfigSha256 } from "../scripts/backup-v2-metadata.ts";
import {
  type BackupV2BridgeRuntimeInput,
  backupV2BridgeRuntimePaths,
  realBackupV2BridgeRuntime,
} from "../scripts/backup-v2-bridge-runtime.ts";
import { BACKUP_V2_PROFILE_ID } from "../scripts/backup-v2-profile.ts";
import {
  type BackupV2Gate,
  type BackupV2Request,
  backupV2RequestSha256,
  type BackupV2Result,
  type BackupV2Status,
  validateBackupV2Gate,
} from "../scripts/backup-v2-runtime-contract.ts";
import {
  assertBackblazeLaunchAllowed,
  GATE_BACKUP_CGROUP_ROOT,
  GATE_OWNER,
  GATE_REMOTE_HOST,
  GATE_SOURCE_LOCK_PATH,
} from "../scripts/backblaze-controller-contract.ts";
import {
  backupV2ArtifactBytes,
  backupV2ArtifactSha256,
  backupV2ControlCacheDirectory,
  backupV2GateDirectory,
  type BackupV2VerifiedResult,
  BackupV2WorkerProgress,
  type BackupV2WorkerSettings,
  validateBackupV2WorkerSettings,
} from "../scripts/backup-v2-worker.ts";
import {
  admitBackupV2CutoverRetry,
  backupRuntimeCatalog,
  type BackupV2ControllerCapabilities,
  type BackupV2ControllerObservation,
  backupV2ControllerReport,
  type BackupV2ControllerState,
  backupV2LaunchArguments,
  backupV2ObservationProgram,
  backupV2PeriodSatisfied,
  backupV2PiReleaseRoot,
  backupV2PruneStarting,
  backupV2RemoteProgram,
  type BackupV2RetentionControl,
  backupV2RetentionPolicy,
  backupV2RuntimeLeaseCleanupProgram,
  BackupV2SourceObservationError,
  collectBackupV2Release,
  copyBackupV2Protection,
  observeBackupV2Source,
  realBackupV2ControllerCapabilities,
  reconcileBackupV2Failure,
  reconcileBackupV2PrunePlan,
  recoverBackupV2PruneStart,
  resumeBackupV2ControllerJob,
  runBackupV2ControllerCycle,
  runBackupV2RetentionCycle,
  stepBackupV2Controller,
  validateBackupV2ControllerState,
} from "../scripts/backup-v2-controller.ts";
import { ONLINE_RETRY_POLICY } from "../scripts/online-backup-contract.ts";
import { BackblazeReportError } from "../scripts/backup-v2-report-reasons.ts";
import { runScheduledBackblaze } from "../scripts/scheduled-backblaze-file-backup.ts";
import { runReconcileFailed } from "../config/backup-repair/reconcile-failed.ts";
import {
  backupRetentionAlert,
  notifyBackupAlerts,
} from "../scripts/backup-mac-alert.ts";
import { proveBackupRetrySourceIdle } from "../scripts/backup-runtime.ts";
import { createBackupV2InventorySummary } from "../scripts/backup-v2-inventory.ts";
import {
  backupV2ProtectionPageName,
  buildBackupV2Protection,
} from "../scripts/backup-v2-protection.ts";

import {
  B2_RETENTION_BACKOFF_PATH,
  B2_RETENTION_CATEGORIES,
  B2_RETENTION_CONTROL_PATH,
  B2_RETENTION_PAGE_BYTES,
  B2_RETENTION_POLICY_PATH,
  persistPrivateRetentionPlan,
} from "../scripts/backup-v2-retention-report.ts";
import {
  type BackupV2RetentionSummary,
  DEFAULT_BACKUP_V2_RETENTION_POLICY,
} from "../scripts/backup-v2-retention.ts";

import {
  canUseBackupTestFixtures,
  withBackupTestFixture,
} from "./backup-test-fixtures.ts";

function assert(value: unknown, message = "Assertion failed"): asserts value {
  if (!value) throw new Error(message);
}
function equal(a: unknown, b: unknown): void {
  assert(JSON.stringify(a) === JSON.stringify(b));
}
async function rejects(run: () => unknown) {
  let failed = false;
  try {
    await run();
  } catch {
    failed = true;
  }
  assert(failed);
}
const uuid = (n: number) =>
  `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const START = "2026-10-18T10:00:00.000Z",
  END = "2026-10-18T10:01:00.000Z",
  SHA = "a".repeat(64);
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
    sourceConfigSha256: backupV2SourceConfigSha256(captureSettings),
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
    updatedAtUtc: gate.updatedAtUtc > END ? gate.updatedAtUtc : END,
    custody: {
      unitName: gate.unitName,
      invocationId: (gate.kind === "worker" ? "1" : "2").repeat(32),
      mainPid: gate.kind === "worker" ? 101 : 102,
      mainStartTicks: "123",
      cgroup: `${GATE_BACKUP_CGROUP_ROOT}/${gate.unitName}`,
    },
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
function status(
  gate: BackupV2Gate,
  phase: BackupV2Status["phase"],
  bytes: Uint8Array | null = null,
): BackupV2Status {
  const startedAtUtc = gate.createdAtUtc;
  const updatedAtUtc = gate.updatedAtUtc > END ? gate.updatedAtUtc : END;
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
    startedAtUtc,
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
  const r = gate.envelope.request;
  return {
    schemaVersion: 2,
    format: "backup-v2",
    envelope: gate.envelope,
    gateId: gate.gateId,
    sourceBootId: gate.sourceBootId,
    custody: gate.custody!,
    finishedAtUtc: END,
    nativeCustodySha256: SHA,
    selectedRoot: {
      reference: reference(),
      root: {
        schemaVersion: 2,
        format: "backup-v2",
        profile: r.profile,
        captureId: r.captureId,
        periodKey: r.periodKey,
        sourceRevision: r.sourceRevision,
        sourceConfigSha256: r.sourceConfigSha256,
        recipientSha256: r.recipientSha256,
        recipientFingerprint: r.recipientFingerprint,
        roles: BACKUP_V2_ROLES.map((role, i) => ({
          role,
          attemptId: uuid(4),
          manifest: reference("manifest", i),
          captureStartedAtUtc: START,
          captureFinishedAtUtc: END,
        })),
        metadata: [],
      },
    },
  };
}
function receipt(result: BackupV2Result): BackupV2Receipt {
  const summary = createBackupV2InventorySummary();
  summary.add({ path: new TextEncoder().encode("./etc/os-release") });
  const inventory = summary.finish(), r = result.envelope.request;
  return {
    schemaVersion: 2,
    format: "backup-v2",
    captureId: r.captureId,
    root: result.selectedRoot.reference,
    verifiedAtUtc: END,
    recipientSha256: r.recipientSha256,
    recipientFingerprint: r.recipientFingerprint,
    verifierRevision: r.sourceRevision,
    configurationSha256: r.sourceConfigSha256,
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
    bootSamples: BACKUP_V2_BOOT_SAMPLES.map((s) => ({
      ...s,
      bytes: 1,
      sha256: SHA,
    })),
    metadataSha256: SHA,
    sourceIndependent: true,
    decryptedRestoreProved: true,
    machineBootRestoreProved: false,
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
    sourceConfigSha256: r.sourceConfigSha256,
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
function fixture() {
  let live: BackupV2Gate | null = null,
    current = observation(settings().workerGate),
    close: Awaited<
      ReturnType<BackupV2ControllerCapabilities["bridge"]["close"]>
    > = "CLOSED",
    bridge: Awaited<
      ReturnType<BackupV2ControllerCapabilities["bridge"]["ensure"]>
    > = "READY";
  const calls: string[] = [],
    journal: string[] = [],
    cleared = new Set<string>(),
    archives = new Map<string, unknown>(),
    saved: BackupV2ControllerState[] = [];
  const deps: BackupV2ControllerCapabilities = {
    now: () => new Date(END),
    log: (line) => journal.push(line),
    persist: async (s) => {
      saved.push(structuredClone(s));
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
        equal(live, expected);
        live = next;
        if (!next) cleared.add(expected!.gateId);
        calls.push(next ? "gate" : "clear");
      },
      cleared: async (g) => cleared.has(g.gateId),
      abandon: async (expected) => {
        equal(live, expected);
        live = null;
        cleared.add(expected.gateId);
        calls.push("abandon");
      },
    },
    create: async () => settings(),
    admit: async () => {
      calls.push("admit");
    },
    install: async () => {
      calls.push("install");
    },
    launch: async (_s, k) => {
      calls.push(`launch:${k}`);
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
    journal,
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
    set close(value: typeof close) {
      close = value;
    },
    set bridge(value: typeof bridge) {
      bridge = value;
    },
  };
}
async function launched(f = fixture()) {
  let state = await stepBackupV2Controller(legacy(), f.deps);
  state = await stepBackupV2Controller(state, f.deps);
  state = await stepBackupV2Controller(state, f.deps);
  return { f, state };
}
function completeObservation(
  gate: BackupV2Gate,
  value: unknown,
  phase: BackupV2Status["phase"],
): BackupV2ControllerObservation {
  const bytes = backupV2ArtifactBytes(value), o = observation(gate);
  o.unit = "EXITED";
  o.status = status(gate, phase, bytes);
  o.resultBytes = bytes;
  o.tree = {
    ...o.tree!,
    mainPid: 0,
    cgroupPopulated: false,
    descendants: 0,
    sourceLockFree: true,
  };
  return o;
}
async function workerDone(
  f: ReturnType<typeof fixture>,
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
    finishedAtUtc: END,
    nativeCustodySha256: SHA,
    protectedGraph: buildBackupV2Protection(worker.selectedRoot.reference, [
      reference("receipt").object,
      ...worker.selectedRoot.root.roles.map((role) => role.manifest.object),
    ]).descriptor,
  };
}

async function verifying() {
  let { f, state } = await launched();
  state = await workerDone(f, state);
  state = await stepBackupV2Controller(state, f.deps);
  f.observation = observation(state.job!.verifierGate);
  state = await stepBackupV2Controller(state, f.deps);
  return { f, state, gate: state.job!.verifierGate };
}

Deno.test("bounded controller preserves FAILED v1 and snapshots predecessor before one new due request", async () => {
  const f = fixture(), old = legacy(), bytes = backupV2ArtifactBytes(old);
  const state = await stepBackupV2Controller(old, f.deps);
  equal(backupV2ArtifactBytes(state.legacy), bytes);
  equal(f.calls, ["admit", "archive"]);
  equal(state.job!.predecessor.sha256, backupV2ArtifactSha256(bytes));
  assert(!("deadlineAtUtc" in state.job!.settings.envelope.request));
  equal(backupRuntimeCatalog(state), []);
  equal(backupRuntimeCatalog(old), []);
  await rejects(() =>
    validateBackupV2ControllerState({ ...state, unexpected: true })
  );
});
Deno.test("a queued v2 request rechecks Oracle admission before it can fence and launch", async () => {
  const f = fixture();
  const pending = await stepBackupV2Controller(legacy(), f.deps);
  equal(pending.job!.phase, "REQUESTED");
  const admit = f.deps.admit;
  f.deps.admit = async () => {
    throw new Error("An Oracle capture now owns the pending journal");
  };
  await rejects(() => stepBackupV2Controller(pending, f.deps));
  assert(f.live === null);
  equal(f.calls, ["admit", "archive"]);
  f.deps.admit = admit;
  const launched = await stepBackupV2Controller(pending, f.deps);
  equal(launched.job!.phase, "WORKER");
  equal(f.calls, [
    "admit",
    "archive",
    "admit",
    "gate",
    "install",
    "launch:worker",
  ]);
});
Deno.test("controller binds external invocation and recovers crash after gate binding before state write", async () => {
  const f = fixture();
  let state = await stepBackupV2Controller(legacy(), f.deps);
  state = await stepBackupV2Controller(state, f.deps);
  f.live = bound(state.job!.workerGate);
  state = await stepBackupV2Controller(state, f.deps);
  equal(state.job!.workerGate, f.live);
  assert(f.calls.includes("ack"));
  assert(!f.calls.includes("launch:verify"));
});
Deno.test("missing unit and zero counters cannot clear gate or start a replacement", async () => {
  const { f, state } = await launched();
  f.observation = {
    ...f.observation,
    unit: "ABSENT",
    identity: null,
    tree: null,
  };
  const blocked = await stepBackupV2Controller(state, f.deps);
  equal(blocked.job!.phase, "CANCELLATION_BLOCKED");
  equal(blocked.job!.cancellationBlockedReason, "SOURCE_UNIT_ABSENT");
  assert(f.journal.at(-1)?.endsWith("reason=SOURCE_UNIT_ABSENT"));
  assert(f.live !== null);
  equal(f.calls.filter((c) => c.startsWith("launch:")), ["launch:worker"]);
});
Deno.test("wrong custody status rejects before acceptance and leaves gate", async () => {
  const { f, state } = await launched();
  const bad = status(state.job!.workerGate, "PREFLIGHT");
  bad.custody = { ...bad.custody, invocationId: "e".repeat(32) };
  f.observation = { ...f.observation, status: bad };
  await rejects(() => stepBackupV2Controller(state, f.deps));
  assert(f.live !== null);
  equal(state.catalog.length, 0);
});
Deno.test("terminal status waits for actual process exit; result hash and tree must agree", async () => {
  const { f, state } = await launched();
  const gate = state.job!.workerGate,
    result = workerResult(gate),
    o = completeObservation(gate, result, "CLOUD_COMPLETE");
  o.unit = "RUNNING";
  o.tree!.mainPid = gate.custody!.mainPid;
  f.observation = o;
  let next = await stepBackupV2Controller(state, f.deps);
  equal(next.job!.phase, "WORKER");
  o.unit = "EXITED";
  o.tree!.mainPid = 0;
  o.resultBytes = backupV2ArtifactBytes({ ...result, extra: true });
  f.observation = o;
  next = await stepBackupV2Controller(next, f.deps);
  equal(next.job!.phase, "CANCELLATION_BLOCKED");
  equal(
    next.job!.cancellationBlockedReason,
    "SOURCE_TERMINAL_RESULT_HASH_MISMATCH",
  );
  assert(f.live !== null);
});
Deno.test("complete cloud receipt waits for bridge closure and accepted period never duplicates", async () => {
  let { f, state } = await launched();
  state = await workerDone(f, state);
  equal(state.job!.phase, "VERIFY_REQUESTED");
  state = await stepBackupV2Controller(state, f.deps);
  f.observation = observation(state.job!.verifierGate);
  f.bridge = "PENDING";
  const before = f.calls.filter((c) => c === "ack").length;
  state = await stepBackupV2Controller(state, f.deps);
  equal(f.calls.filter((c) => c === "ack").length, before);
  f.bridge = "READY";
  state = await stepBackupV2Controller(state, f.deps);
  f.observation = completeObservation(
    state.job!.verifierGate,
    verifiedResult(state),
    "ACCEPTED",
  );
  state = await stepBackupV2Controller(state, f.deps);
  equal(state.catalog.length, 0);
  state = await stepBackupV2Controller(state, f.deps);
  equal(state.job!.phase, "COMPLETE");
  equal(state.catalog.length, 1);
  assert(f.calls.includes("protect"));
  const accepted = state.catalog[0];
  assert(backupV2PeriodSatisfied(state, new Date(END)));
  state = await stepBackupV2Controller(state, f.deps);
  equal(state.catalog[0], accepted);
  equal(f.calls.filter((c) => c === "launch:worker").length, 1);
  equal(state.legacy, legacy());
  await proveBackupRetrySourceIdle({ initializeMissingLock: true }, {
    read: <T>(path: string) =>
      path === CONTROLLER_STATE_PATH
        ? Promise.resolve(state as T)
        : Promise.reject(new Deno.errors.NotFound(path)),
    readGate: () => Promise.resolve(null),
    remote: {
      root: (script) => {
        assert(script.includes('ln -T -- "$staged" "$lock"'));
        assert(script.includes(state.legacy.job!.workerInvocationId!));
        assert(script.includes(state.legacy.job!.envelope.requestSha256));
        return Promise.resolve({
          code: 0,
          stdout: "SOURCE_IDLE\n",
          stderr: "",
        });
      },
    },
  });
  equal(state.catalog[0], accepted);
  equal(state.legacy, legacy());
});
Deno.test("bridge closure failure keeps verifier gate and no accepted catalog", async () => {
  let { f, state, gate } = await verifying();
  f.observation = completeObservation(gate, verifiedResult(state), "ACCEPTED");
  state = await stepBackupV2Controller(state, f.deps);
  f.close = {
    state: "CANCELLATION_BLOCKED",
    reason: "BRIDGE_TERMINAL_PROCESSES_UNPROVED",
  };
  state = await stepBackupV2Controller(state, f.deps);
  equal(state.job!.phase, "CANCELLATION_BLOCKED");
  equal(
    state.job!.cancellationBlockedReason,
    "BRIDGE_TERMINAL_PROCESSES_UNPROVED",
  );
  assert(
    f.journal.at(-1)?.endsWith("reason=BRIDGE_TERMINAL_PROCESSES_UNPROVED"),
  );
  equal(state.catalog.length, 0);
  assert(f.live !== null);
});

Deno.test("bridge snapshot crossing clean verifier exit is recoverable on a later reconciliation", async () => {
  let { f, state, gate } = await verifying();
  const accepted = completeObservation(gate, verifiedResult(state), "ACCEPTED");
  f.observation = { ...f.observation, status: status(gate, "VERIFYING") };
  f.deps.bridge.ensure = async () => {
    // The controller saw a running verifier but the bridge's next snapshot
    // finds it exiting. Even an inconclusive bridge observation cannot cancel
    // the successful source job when its terminal proof becomes observable.
    f.observation = accepted;
    return { state: "CANCELLATION_BLOCKED", reason: "BRIDGE_MANAGER_UNPROVED" };
  };
  state = await stepBackupV2Controller(state, f.deps);
  equal(state.job!.phase, "CANCELLATION_BLOCKED");
  equal(state.job!.verifierStatus!.phase, "PREFLIGHT");
  equal(state.job!.cancellationBlockedReason, "BRIDGE_MANAGER_UNPROVED");
  equal(f.live, gate);
  state = await stepBackupV2Controller(state, f.deps);
  equal(state.job!.phase, "VERIFY_SETTLED");
  f.close = "PENDING";
  state = await stepBackupV2Controller(state, f.deps);
  equal(state.job!.phase, "VERIFY_SETTLED");
  equal(f.live, gate);
  f.close = "CLOSED";
  state = await stepBackupV2Controller(state, f.deps);
  equal(state.job!.phase, "COMPLETE");
  equal(state.catalog.length, 1);
  assert(!f.calls.includes("cancel"));
  equal(f.live, null);
});

Deno.test("fresh advancing verifier custody recovers the same invocation after a transient bridge refusal", async () => {
  let { f, state, gate } = await verifying();
  f.observation = { ...f.observation, status: status(gate, "VERIFYING") };
  f.bridge = {
    state: "CANCELLATION_BLOCKED",
    reason: "BRIDGE_MANAGER_UNPROVED",
  };
  state = await stepBackupV2Controller(state, f.deps);
  equal(state.job!.phase, "CANCELLATION_BLOCKED");
  f.bridge = "READY";
  state = await stepBackupV2Controller(state, f.deps);
  equal(state.job!.phase, "CANCELLATION_BLOCKED");
  const advancing = status(gate, "VERIFYING");
  advancing.progress.decryptedBytes = 100;
  advancing.progress.observedMonotonicMs = 20;
  advancing.lease = {
    ...advancing.lease,
    observedMonotonicMs: 20,
    usefulProgressAtMs: 20,
    usefulProgressExpiresAtMs: 120020,
  };
  f.observation = { ...f.observation, status: advancing };
  const priorAcks = f.calls.filter((call) => call === "ack").length;
  state = await stepBackupV2Controller(state, f.deps);
  equal(state.job!.phase, "VERIFY");
  equal(state.job!.verifierGate, gate);
  equal(f.live, gate);
  assert(f.calls.filter((call) => call === "ack").length === priorAcks + 1);
  assert(!f.calls.includes("cancel"));
  assert(f.calls.filter((call) => call === "launch:verify").length === 1);
});

Deno.test("a verified receipt reaches COMPLETE through real terminal bridge reconciliation", async () => {
  let { f, state, gate } = await verifying();
  const result = verifiedResult(state);
  f.observation = completeObservation(gate, result, "ACCEPTED");
  const accepted = status(gate, "ACCEPTED", backupV2ArtifactBytes(result)),
    paths = backupV2BridgeRuntimePaths(gate);
  const keeper = {
    unitName: paths.unitName,
    invocationId: "d".repeat(32),
    mainPid: 777,
    mainStartTicks: "888",
    cgroup: `/user.slice/user-1000.slice/${paths.unitName}`,
  };
  const input: BackupV2BridgeRuntimeInput = {
    schemaVersion: 1,
    format: "backup-v2-bridge-runtime",
    gate,
    binding: {
      jobId: gate.envelope.request.jobId,
      captureId: gate.envelope.request.captureId,
      requestSha256: gate.envelope.requestSha256,
      gateId: gate.gateId,
      source: { ...gate.custody!, sourceBootId: gate.sourceBootId },
      publicHome: "/fixture/public",
      remoteSocket: "/run/user/1002/gnupg/d.fixture/S.gpg-agent",
      defaultSocket: "/run/user/1002/gnupg/S.gpg-agent",
    },
    sourceDirectory: backupV2GateDirectory(gate),
    defaultSocketIdentity: "ABSENT",
  };
  const inputBytes = new TextEncoder().encode(JSON.stringify(input) + "\n");
  const records = new Map<string, unknown>([
    [paths.settings, input],
    [paths.status, {
      schemaVersion: 1,
      inputSha256: backupV2ArtifactSha256(inputBytes),
      keeperBootId: gate.sourceBootId,
      updatedAtUtc: END,
      bridge: {
        state: "CLOSED",
        keeper,
        binding: input.binding,
        reason: "TERMINAL",
        pendingOperations: 0,
      },
    }],
  ]);
  let stopped = false, published = false;
  const bridge = realBackupV2BridgeRuntime(
    {
      now: f.deps.now,
      private: {
        read: async (path: string) => records.get(path),
        write: async (path: string, value: unknown) => records.set(path, value),
      },
      remote: {
        root: async () => ({
          code: 0,
          stderr: "",
          stdout: [
            "__PROPS__",
            `LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nMainPID=0\nControlPID=0\nInvocationID=${
              gate.custody!.invocationId
            }\nControlGroup=${gate.custody!.cgroup}`,
            "__PROCESS__\n__CGROUP__\nABSENT\n__STATUS__",
            JSON.stringify(published ? accepted : status(gate, "VERIFYING")),
            `__RESULT__\n${published ? accepted.resultSha256 : "MISSING"}`,
            "__SOCKETS__\nCUSTOM_ABSENT\nABSENT",
          ].join("\n"),
        }),
      },
    } as unknown as Pick<PiDeps, "now" | "private" | "remote">,
    async (tool, args) => {
      const command = tool === "/usr/bin/env" ? args[2] : tool;
      const program = args[4];
      let stdout = "";
      if (command === "/usr/bin/id") stdout = "1000\n";
      else if (command === "/usr/bin/cat") stdout = gate.sourceBootId;
      else if (command === "/usr/bin/systemctl") {
        stdout = [
          `LoadState=${stopped ? "not-found" : "loaded"}`,
          `ActiveState=${stopped ? "inactive" : "active"}`,
          `SubState=${stopped ? "dead" : "exited"}`,
          "Result=success\nMainPID=0\nControlPID=0",
          `InvocationID=${stopped ? "" : keeper.invocationId}`,
          "ControlGroup=",
        ].join("\n");
      } else if (program?.includes("systemctl --user stop")) stopped = true;
      else if (program?.includes("SO_PASSCRED")) stdout = "999:1111\n";
      else stdout = stopped ? "ABSENT\n" : "populated 1\n";
      return { code: 0, stdout, stderr: "" };
    },
  );
  f.deps.bridge.close = bridge.close;
  state = await stepBackupV2Controller(state, f.deps);
  equal(state.job!.phase, "VERIFY_SETTLED");
  state = await stepBackupV2Controller(state, f.deps);
  equal(state.job!.phase, "VERIFY_SETTLED");
  equal(f.live, gate);
  published = true;
  state = await stepBackupV2Controller(state, f.deps);
  equal(state.job!.phase, "COMPLETE");
  assert(records.has(paths.settled));
  assert(stopped);
  equal(state.catalog.length, 1);
  equal(f.live, null);
  assert(!f.calls.includes("cancel"));
});

Deno.test("exact blocked verifier accepts only after fresh native proof and retries after gate removal", async () => {
  let { f, state, gate } = await verifying();
  const accepted = completeObservation(gate, verifiedResult(state), "ACCEPTED");
  state.job!.phase = "CANCELLATION_BLOCKED";
  const binding = {
    jobId: gate.envelope.request.jobId,
    gateId: gate.gateId,
    requestSha256: gate.envelope.requestSha256,
  };
  const before = [...f.calls];
  await rejects(() =>
    stepBackupV2Controller(state, f.deps, { ...binding, gateId: uuid(98) })
  );
  f.observation = {
    ...accepted,
    nativeCustodySha256: "f".repeat(64),
  };
  state = await stepBackupV2Controller(state, f.deps, binding);
  equal(state.job!.phase, "CANCELLATION_BLOCKED");
  equal(
    state.job!.cancellationBlockedReason,
    "SOURCE_TERMINAL_NATIVE_CUSTODY_MISMATCH",
  );
  equal(f.calls, before);
  equal(f.live, gate);
  equal(state.catalog, []);

  f.observation = accepted;
  state = await stepBackupV2Controller(state, f.deps, binding);
  equal(state.job!.phase, "VERIFY_SETTLED");
  const preserveProtection = f.deps.preserveProtection;
  f.deps.preserveProtection = async () => {
    throw new Error("Interrupted after gate removal");
  };
  await rejects(() => stepBackupV2Controller(state, f.deps, binding));
  equal(f.live, null);
  f.deps.preserveProtection = preserveProtection;
  const complete = await stepBackupV2Controller(state, f.deps, binding);
  equal(complete.job!.phase, "COMPLETE");
  equal(complete.catalog.length, 1);
  await rejects(() => stepBackupV2Controller(complete, f.deps, binding));
  equal(f.calls.slice(before.length), ["archive", "stop", "clear", "protect"]);
});
Deno.test("controller keeps healthy capture and verification across long v2 runtime", async () => {
  for (const kind of ["worker", "verify"] as const) {
    const { f, state: initial } = kind === "worker"
      ? await launched()
      : await verifying();
    let state = initial;
    const phase = kind === "worker" ? "WORKER" : "VERIFY",
      gate = kind === "worker"
        ? state.job!.workerGate
        : state.job!.verifierGate;
    for (const hours of [3, 13, 25]) {
      const elapsedMs = hours * 3_600_000;
      const now = new Date(Date.parse(START) + elapsedMs);
      f.deps.now = () => now;
      const source = status(
        gate,
        kind === "worker" ? "CAPTURING_AND_UPLOADING" : "VERIFYING",
      );
      if (kind === "worker") {
        source.activeRoleAttempt = { role: "root", attemptId: uuid(4) };
        source.progress.sourceBytes = elapsedMs;
        source.progress.compressionInputBytes = elapsedMs;
      } else {
        source.progress.decodedBytes = elapsedMs;
      }
      source.updatedAtUtc = now.toISOString();
      source.progress.observedMonotonicMs = elapsedMs;
      source.lease.observedMonotonicMs = elapsedMs;
      source.lease.usefulProgressAtMs = elapsedMs;
      source.lease.usefulProgressExpiresAtMs = elapsedMs + 300_000;
      f.observation = { ...f.observation, status: source };
      state = await stepBackupV2Controller(state, f.deps);
      equal(state.job?.phase, phase);
      equal(f.live, gate);
      assert(backupV2ControllerReport(state, now).healthy);
      assert(
        !backupV2ControllerReport(state, new Date(now.getTime() + 61_000))
          .healthy,
      );
    }
    assert(!f.calls.includes("cancel"));
  }
});

Deno.test("actual generated source launch is finite notify custody with pinned scoped FFI", () => {
  const s = settings(), argv = backupV2LaunchArguments(s, "worker");
  for (const kind of ["worker", "verify"] as const) {
    const launch = backupV2LaunchArguments(s, kind);
    equal(
      launch.filter((arg) => arg.startsWith("--property=Memory")),
      [
        "--property=MemoryHigh=infinity",
        "--property=MemoryMax=6255601664",
        "--property=MemorySwapMax=0",
      ],
    );
    equal(
      launch.filter((arg) => arg.startsWith("--allow-sys")),
      ["--allow-sys=statfs"],
    );
    for (
      const part of [
        "--property=Type=notify",
        "--property=NotifyAccess=main",
        "--property=RuntimeMaxSec=30000ms",
        "--property=RuntimeRandomizedExtraSec=0",
        "--property=TimeoutStartSec=30000ms",
        "--property=TimeoutStopSec=30s",
        "--property=KillMode=control-group",
        "--property=SendSIGKILL=yes",
        "--allow-ffi=/usr/lib/libsystemd.so.0",
      ]
    ) assert(launch.includes(part));
  }
  for (
    const part of [
      "--property=RemainAfterExit=yes",
      "--property=LimitCORE=0",
      `--property=Environment=DENO_DIR=/var/tmp/arch-vps-file-backup-runtime/jobs/${s.envelope.request.jobId}/deno-cache`,
      "--no-code-cache",
    ]
  ) assert(argv.includes(part));
  const runGrant = argv.find((arg) => arg.startsWith("--allow-run="))!;
  for (
    const tool of [
      "/bin/sh",
      "/usr/bin/flock",
      "/usr/bin/systemctl",
      "/usr/bin/sha256sum",
    ]
  ) assert(runGrant.split(/[=,]/).includes(tool));
  assert(
    argv.find((arg) => arg.startsWith("--allow-read="))!.split(/[=,]/).includes(
      "/var/tmp/arch-vps-file-backup-runtime",
    ),
  );
  assert(
    !argv.includes("-A") && !argv.includes("--allow-env") &&
      !argv.includes("--allow-ffi"),
  );
  const active = bound(s.workerGate);
  assert(backupV2GateDirectory(active).endsWith(active.custody!.invocationId));
  const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor;
  const program = backupV2ObservationProgram(active);
  new AsyncFunction(program);
  assert(program.includes("observeBackupV2Kernel(gate,undefined,options)"));
  assert(program.includes('e.message==="Changed artifact"'));
  assert(
    program.includes(
      `${s.envelope.request.sourceRevision}/scripts/backup-v2-kernel.ts`,
    ),
  );
  assert(
    !program.includes('Deno.readTextFile("/proc') &&
      !program.includes('Deno.readDir("/proc'),
  );
  assert(
    !argv.find((arg) => arg.startsWith("--allow-read="))!.includes("/proc"),
  );
  for (const permission of ["read", "write"]) {
    const grant = argv.find((arg) => arg.startsWith(`--allow-${permission}=`))!;
    equal(grant.split(/[=,]/).filter((path) => path.startsWith("/run")), [
      `/run/systemd/system/${s.workerGate.unitName}.d`,
    ]);
  }
});
Deno.test("settled lease cleanup grants only its exact unit directory and bound invocation", async () => {
  const gate = bound(settings().workerGate),
    script = backupV2RuntimeLeaseCleanupProgram(gate);
  assert(
    script.includes(`--allow-write=/run/systemd/system/${gate.unitName}.d -`),
  );
  assert(script.includes("removeBackupV2RuntimeLease"));
  assert(script.includes(gate.custody!.invocationId));
  assert(!script.includes("--allow-run") && !script.includes("daemon-reload"));
  await rejects(() =>
    backupV2RuntimeLeaseCleanupProgram(settings().workerGate)
  );
});
Deno.test("root control helpers use each exact job cache with unchanged read-only script grants", async () => {
  const s = settings(), jobId = s.envelope.request.jobId;
  const cache = backupV2ControlCacheDirectory(jobId);
  const program = backupV2RemoteProgram(jobId, "console.log('control')");
  assert(program.includes(`DENO_DIR='${cache}' /usr/local/bin/deno run`));
  assert(
    program.includes("--no-code-cache") && program.includes("--cached-only"),
  );
  assert(
    !program.includes("--allow-write") && !program.includes("/root") &&
      !program.includes("HOME="),
  );
  assert(
    backupV2RemoteProgram(jobId.replace(/.$/, "9"), "").includes(
      "/control-cache-" + jobId.replace(/.$/, "9"),
    ),
  );
  await rejects(() => backupV2RemoteProgram("../another-job", ""));
  const scripts: string[] = [];
  const deps = {
    remote: {
      root: async (script: string) => {
        scripts.push(script);
        return { code: 0, stdout: "", stderr: "" };
      },
    },
  } as unknown as PiDeps;
  await realBackupV2ControllerCapabilities(deps, fixture().deps.bridge)
    .acknowledge(bound(s.workerGate));
  equal(scripts.length, 1);
  assert(scripts[0].includes(`DENO_DIR='${cache}' /usr/local/bin/deno run`));
  assert(scripts[0].includes("--no-code-cache"));
});
Deno.test("worker progress rejects reused counters and invocation paths retain old attempts", async () => {
  const p = new BackupV2WorkerProgress(),
    active = { role: "root" as const, attemptId: uuid(9) };
  p.capture({ role: "root", kind: "source", bytes: 100, members: 0 }, active);
  p.capture({ role: "root", kind: "source", bytes: 150, members: 0 }, active);
  equal(p.snapshot(1).sourceBytes, 150);
  await rejects(() =>
    p.capture({ role: "root", kind: "source", bytes: 149, members: 0 }, active)
  );
  const a = bound(settings().workerGate),
    b = { ...a, custody: { ...a.custody!, invocationId: "3".repeat(32) } };
  assert(backupV2GateDirectory(a) !== backupV2GateDirectory(b));
});

Deno.test("verification exports decompression work after compressed input ends", () => {
  const progress = new BackupV2WorkerProgress();
  progress.verification({
    role: "root",
    pass: 1,
    kind: "compressedPlaintext",
    bytes: 50,
  });
  progress.verification({
    role: "root",
    pass: 1,
    kind: "decoded",
    bytes: 100000,
  });
  const before = progress.snapshot(1);
  progress.verification({
    role: "root",
    pass: 1,
    kind: "decoded",
    bytes: 200000,
  });
  const after = progress.snapshot(2);
  equal(after.decryptedBytes, before.decryptedBytes);
  equal(after.decodedBytes! - before.decodedBytes!, 100000);
});

Deno.test("immutable release closure includes dynamic/type-only imports and refuses unpinned modules", async () => {
  const files = new Map(
    [
      [
        "scripts/entry.ts",
        'import type { X } from "./types.ts";\nawait import("./leaf.ts");',
      ],
      ["scripts/types.ts", "export interface X {}"],
      ["scripts/leaf.ts", 'import "./types.ts";\nexport {};'],
    ].map(([path, text]) => [path, new TextEncoder().encode(text)]),
  );
  const hashes = Object.fromEntries(
      [...files].map(([path, bytes]) => [path, backupV2ArtifactSha256(bytes)]),
    ),
    read = async (path: string) => {
      assert(files.has(path));
      return files.get(path)!;
    };
  const value = await collectBackupV2Release(
    "a".repeat(40),
    ["scripts/entry.ts"],
    read,
    hashes,
  );
  equal(value.files.map((f) => f.path), [
    "scripts/entry.ts",
    "scripts/leaf.ts",
    "scripts/types.ts",
  ]);
  assert(
    backupV2PiReleaseRoot("a".repeat(40)).endsWith(
      "/.private/file-backup/runtime/releases/" + "a".repeat(40),
    ),
  );
  await rejects(() =>
    collectBackupV2Release("a".repeat(40), ["scripts/entry.ts"], read, {
      ...hashes,
      "scripts/leaf.ts": "0".repeat(64),
    })
  );
  files.set(
    "scripts/entry.ts",
    new TextEncoder().encode('import "../outside.ts";'),
  );
  await rejects(() =>
    collectBackupV2Release("a".repeat(40), ["scripts/entry.ts"], read, {
      ...hashes,
      "scripts/entry.ts": backupV2ArtifactSha256(
        files.get("scripts/entry.ts")!,
      ),
    })
  );
});
Deno.test("real stop adapter retains terminal proof before unload and clears exact gate after fresh kernel settlement", async () => {
  const g = bound(settings().workerGate),
    files = new Map<string, unknown>([[GATE_PATH, g]]),
    events: string[] = [];
  let current = completeObservation(g, workerResult(g), "CLOUD_COMPLETE");
  current.tree!.namespaceReferences = 1;
  current.managerNamespaceReferences = 1;
  const pi = {
    now: () => new Date(END),
    private: {
      read: async (path: string) => files.get(path),
      write: async (path: string, value: unknown) => {
        files.set(path, structuredClone(value));
        events.push("proof");
      },
    },
    remote: {
      root: async (script: string) => {
        if (script.includes("\nsystemctl stop ")) {
          events.push("stop");
          current = {
            ...current,
            unit: "ABSENT",
            managerNamespaceReferences: 0,
            tree: { ...current.tree!, namespaceReferences: 0 },
          };
          return { code: 0, stdout: "", stderr: "" };
        }
        return {
          code: 0,
          stdout: JSON.stringify({
            ...current,
            resultBytes: current.resultBytes ? [...current.resultBytes] : null,
          }),
          stderr: "",
        };
      },
    },
  } as unknown as PiDeps;
  const bridge = fixture().deps.bridge,
    cap = realBackupV2ControllerCapabilities(pi, bridge, async (path) => {
      events.push("remove");
      files.delete(path);
    });
  await cap.stop(g);
  equal(events, ["proof", "stop", "proof"]);
  await cap.gate.replace(g, null);
  equal(events, ["proof", "stop", "proof", "remove"]);
  assert(await cap.gate.cleared(g));
  files.clear();
  await rejects(() => cap.stop(g));
});

Deno.test("a CLOUD_COMPLETE worker resumes exact settlement after stop succeeds and gate clear fails", async () => {
  const { f, state: running } = await launched();
  const gate = running.job!.workerGate,
    leaseCleanup = backupV2RuntimeLeaseCleanupProgram(gate),
    files = new Map<string, unknown>([[GATE_PATH, gate]]),
    events: string[] = [];
  let current = completeObservation(gate, workerResult(gate), "CLOUD_COMPLETE"),
    failCleanup = true,
    failVerifyPersist = false;
  const pi = {
    now: () => new Date(END),
    logger: f.deps.log,
    private: {
      read: async (path: string) => files.get(path),
      write: async (path: string, value: unknown) => {
        if (
          failVerifyPersist && path === CONTROLLER_STATE_PATH &&
          (value as BackupV2ControllerState).job?.phase === "VERIFY_REQUESTED"
        ) throw new Error("Interrupted after removing the worker gate");
        files.set(path, structuredClone(value));
        if (path !== CONTROLLER_STATE_PATH) {
          events.push(
            (value as { exactStop?: unknown }).exactStop ? "stopped" : "proof",
          );
        }
      },
    },
    remote: {
      root: async (program: string) => {
        if (program.includes("\nsystemctl stop ")) {
          assert(program.includes(gate.custody!.invocationId));
          events.push("stop");
          current = { ...current, unit: "ABSENT" };
          return { code: 0, stdout: "", stderr: "" };
        }
        if (program === leaseCleanup) {
          events.push("lease-cleanup");
          return { code: failCleanup ? 1 : 0, stdout: "", stderr: "" };
        }
        assert(program.includes("observeBackupV2Kernel"));
        if (current.unit === "ABSENT") {
          assert(program.includes('"retainedTerminalProof"'));
          assert(program.includes('"completed":true'));
        }
        return {
          code: 0,
          stdout: JSON.stringify({
            ...current,
            resultBytes: [...current.resultBytes!],
          }),
          stderr: "",
        };
      },
    },
  } as unknown as PiDeps;
  const caps = realBackupV2ControllerCapabilities(
    pi,
    f.deps.bridge,
    async (path) => {
      events.push("remove");
      assert(files.delete(path));
    },
  );
  const settled = await stepBackupV2Controller(running, caps);
  equal(settled.job!.phase, "WORKER_SETTLED");
  const blocked = await stepBackupV2Controller(settled, caps);
  equal(blocked.job!.phase, "CANCELLATION_BLOCKED");
  equal(blocked.job!.cancellationBlockedReason, "SOURCE_GATE_CLEAR_FAILED");
  equal(events, ["proof", "stop", "stopped", "lease-cleanup"]);
  equal(files.get(GATE_PATH), gate);
  equal(blocked.job!.workerResultBytes, [...current.resultBytes!]);

  const invalid = structuredClone(blocked);
  invalid.job!.workerResultBytes!.push(0x20);
  await rejects(() => stepBackupV2Controller(invalid, caps));
  invalid.job!.workerResultBytes!.pop();
  invalid.job!.workerStatus = status(gate, "PREFLIGHT");
  await rejects(() => stepBackupV2Controller(invalid, caps));
  files.set(GATE_PATH, blocked.job!.verifierGate);
  await rejects(() => stepBackupV2Controller(blocked, caps));
  files.set(GATE_PATH, gate);

  const retained = current, terminalStatus = current.status as BackupV2Status;
  for (
    const mismatch of [
      { resultBytes: Uint8Array.from([...current.resultBytes!, 0x20]) },
      { nativeCustodySha256: "b".repeat(64) },
      {
        status: { ...terminalStatus, updatedAtUtc: "2026-10-18T10:02:00.000Z" },
      },
    ]
  ) {
    current = { ...retained, ...mismatch };
    const refused = await stepBackupV2Controller(
      files.get(CONTROLLER_STATE_PATH) as BackupV2ControllerState,
      caps,
    );
    equal(refused.job!.phase, "CANCELLATION_BLOCKED");
    equal(files.get(GATE_PATH), gate);
    equal(events, ["proof", "stop", "stopped", "lease-cleanup"]);
  }

  failCleanup = false;
  current = retained;
  failVerifyPersist = true;
  await rejects(() =>
    stepBackupV2Controller(
      files.get(CONTROLLER_STATE_PATH) as BackupV2ControllerState,
      caps,
    )
  );
  equal(await caps.gate.read(), null);
  equal(
    (files.get(CONTROLLER_STATE_PATH) as BackupV2ControllerState).job!.phase,
    "CANCELLATION_BLOCKED",
  );
  failVerifyPersist = false;
  const verify = await stepBackupV2Controller(
    files.get(CONTROLLER_STATE_PATH) as BackupV2ControllerState,
    caps,
  );
  equal(verify.job!.phase, "VERIFY_REQUESTED");
  equal(verify.job!.activeKind, "verify");
  equal(verify.job!.cancellationBlockedReason, undefined);
  equal(verify.job!.workerGate, gate);
  equal(verify.job!.verifierGate, blocked.job!.verifierGate);
  equal(verify.job!.workerResultBytes, blocked.job!.workerResultBytes);
  equal(verify.job!.workerStatus, blocked.job!.workerStatus);
  equal(verify.catalog, []);
  equal(await caps.gate.read(), null);
  equal(events, [
    "proof",
    "stop",
    "stopped",
    "lease-cleanup",
    "lease-cleanup",
    "remove",
  ]);
});

Deno.test("explicit verifier resume preserves selected cloud root and original intervals", async () => {
  let { f, state } = await launched();
  state = await workerDone(f, state);
  state = await stepBackupV2Controller(state, f.deps);
  f.observation = observation(state.job!.verifierGate);
  state = await stepBackupV2Controller(state, f.deps);
  const failed = structuredClone(state);
  failed.job!.phase = "FAILED";
  const gate = failed.job!.verifierGate;
  await f.deps.gate.replace(gate, null);
  const root = structuredClone(failed.job!.workerResult);
  const next = await resumeBackupV2ControllerJob(failed, f.deps);
  equal(next.job!.phase, "VERIFY_REQUESTED");
  equal(next.job!.workerResult, root);
  equal(next.job!.workerResultBytes, failed.job!.workerResultBytes);
  equal(failed.job!.phase, "FAILED");

  const resumed = await stepBackupV2Controller(next, f.deps);
  const retryGate = bound(resumed.job!.verifierGate);
  f.observation = {
    ...observation(retryGate),
    unit: "FAILED",
    status: status(retryGate, "FAILED"),
  };
  f.deps.failure.inspect = async () => ({
    result: "timeout",
    statusSha256: SHA,
    nativeCustodySha256: SHA,
  });
  f.deps.failure.proved = async () => true;
  const settled = await stepBackupV2Controller(resumed, f.deps);
  equal(settled.job!.phase, "FAILED");
  f.deps.admit = async () => {
    throw new Error("Admission remains blocked on its own evidence");
  };
  const pi = {
    now: f.deps.now,
    private: {
      read: async (path: string) =>
        path === CONTROLLER_STATE_PATH ? settled : undefined,
      write: async () => {},
    },
  } as unknown as PiDeps;
  const report = await runBackupV2ControllerCycle(
    pi,
    f.deps.bridge,
    "scheduled",
    f.deps,
  );
  equal(report.captureRetry?.attempts, 1);
  equal(report.jobId, failed.job!.settings.envelope.request.jobId);
  equal(f.calls.filter((call) => call === "launch:worker").length, 1);
});

Deno.test("a terminal verifier timeout waits for the exact bridge and retries with new IDs", async () => {
  let { f, state, gate } = await verifying();
  const worker = structuredClone(state.job!.workerResult);
  const cancelled = status(gate, "FAILED");
  let proved = false;
  f.deps.failure.inspect = async () => ({
    result: "timeout",
    statusSha256: SHA,
    nativeCustodySha256: SHA,
  });
  f.deps.failure.settle = async () => {
    f.calls.push("settle");
  };
  f.deps.failure.proved = async () => proved;
  f.observation = { ...f.observation, status: cancelled };
  state = await stepBackupV2Controller(state, f.deps);
  equal(state.job!.phase, "CANCELLATION_BLOCKED");
  assert(!f.calls.includes("settle") && !f.calls.includes("cancel"));
  f.observation = { ...f.observation, unit: "FAILED" };
  f.close = "PENDING";
  state = await stepBackupV2Controller(state, f.deps);
  equal(
    state.job!.cancellationBlockedReason,
    "BRIDGE_CANCELLATION_CLOSE_PENDING",
  );
  assert(f.live !== null && !f.calls.includes("settle"));
  f.close = "CLOSED";
  state = await stepBackupV2Controller(state, f.deps);
  equal(state.job!.cancellationBlockedReason, "SOURCE_CLEAR_PROOF_MISSING");
  assert(f.live !== null);
  proved = true;
  state = await stepBackupV2Controller(state, f.deps);
  equal(state.job!.phase, "FAILED");
  equal(state.job!.workerResult, worker);
  assert(!f.live && !state.job!.verified && !state.catalog.length);
  f.deps.create = async () =>
    settings(END, {
      jobUuid: uuid(88),
      sourceRevision: "b".repeat(40),
      gateIndex: 89,
    });
  const next = await resumeBackupV2ControllerJob(state, f.deps);
  equal(next.job!.phase, "REQUESTED");
  equal(next.job!.activeKind, "worker");
  assert(next.job!.workerResult === null);
  assert(next.job!.settings.envelope.request.jobId === "job-" + uuid(88));
  assert(next.job!.workerGate.gateId !== gate.gateId);
  assert(!f.calls.includes("protect"));
});

Deno.test("a failed source with no terminal binding or changed invocation retains its gate", async () => {
  let { f, state } = await launched();
  const gate = state.job!.workerGate;
  f.observation = {
    ...f.observation,
    unit: "FAILED",
    status: { ...status(gate, "CANCELLATION_BLOCKED") },
  };
  state = await stepBackupV2Controller(state, f.deps);
  assert(f.live && state.job!.phase === "CANCELLATION_BLOCKED");
  f.observation = {
    ...f.observation,
    identity: { ...gate.custody!, invocationId: "c".repeat(32) },
  };
  state = await stepBackupV2Controller(state, f.deps);
  equal(state.job!.cancellationBlockedReason, "SOURCE_INVOCATION_UNPROVED");
  assert(f.live && !f.calls.includes("clear") && !f.calls.includes("cancel"));
});

Deno.test("a native terminal result can settle the last nonterminal status in either phase", async () => {
  for (const kind of ["worker", "verify"] as const) {
    let { f, state } = kind === "worker" ? await launched() : await verifying();
    const gate = kind === "worker"
      ? state.job!.workerGate
      : state.job!.verifierGate;
    const last = status(
      gate,
      kind === "worker" ? "CAPTURING_AND_UPLOADING" : "VERIFYING",
    );
    if (kind === "worker") {
      last.activeRoleAttempt = { role: "root", attemptId: uuid(10) };
    }
    f.observation = { ...f.observation, unit: "FAILED", status: last };
    f.deps.failure.inspect = async () => ({
      result: "exit-code",
      statusSha256: SHA,
      nativeCustodySha256: SHA,
    });
    f.deps.failure.proved = async () => true;
    f.deps.failure.settle = async () => {
      f.calls.push("settle");
    };
    state = await stepBackupV2Controller(state, f.deps);
    equal(state.job!.phase, "FAILED");
    assert(f.calls.includes("settle") && f.live === null);
    assert(state.job!.verified === null && state.catalog.length === 0);
    const later = "2026-10-26T21:00:00.000Z";
    f.deps.now = () => new Date(later);
    f.deps.create = async (periodKey) => {
      equal(periodKey, "2026-10-25");
      return settings(later, {
        jobUuid: uuid(88),
        periodKey,
        gateIndex: 89,
      });
    };
    const admitted = await stepBackupV2Controller(state, f.deps);
    equal(admitted.job!.phase, "REQUESTED");
    equal(admitted.job!.settings.envelope.request.periodKey, "2026-10-25");
  }
});

Deno.test("an interrupted failed gate clear resumes without admitting a capture in that reconciliation", async () => {
  const { f, state } = await launched();
  const gate = state.job!.workerGate;
  f.observation = {
    ...f.observation,
    unit: "FAILED",
    status: status(gate, "CANCELLATION_BLOCKED"),
  };
  f.deps.failure.inspect = async () => ({
    result: "timeout",
    statusSha256: SHA,
    nativeCustodySha256: SHA,
  });
  f.deps.failure.proved = async () => true;
  const replace = f.deps.gate.replace;
  f.deps.gate.replace = async () => {
    throw new Error("Interrupted before gate clear");
  };
  await rejects(() => stepBackupV2Controller(state, f.deps));
  const saved = f.saved.at(-1)!;
  equal(saved.job!.phase, "FAILED");
  assert(f.live !== null);
  f.deps.gate.replace = replace;
  const cleared = await stepBackupV2Controller(saved, f.deps);
  equal(cleared.job!.phase, "FAILED");
  assert(f.live === null);
  assert(f.calls.filter((call) => call === "launch:worker").length === 1);
});

Deno.test({
  name:
    "scheduled Backblaze replacement budget survives dispatches and reports billed attempts to ntfy",
  ignore: !canUseBackupTestFixtures,
  fn: () =>
    withBackupTestFixture("b2-retry-budget", async (stateDirectory) => {
      let { f, state, gate } = await verifying();
      f.observation = completeObservation(
        gate,
        verifiedResult(state),
        "ACCEPTED",
      );
      state = await stepBackupV2Controller(state, f.deps);
      const accepted = await stepBackupV2Controller(state, f.deps);
      equal(accepted.job!.phase, "COMPLETE");

      // Recreate the deployed Nov 30 shape without additional controller keys.
      // Its predecessor is an actual accepted v2 job from an earlier week.
      const requestedAt = "2026-11-30T16:45:29.342Z";
      const periodKey = "2026-11-29";
      let now = new Date(requestedAt);
      f.deps.now = () => now;
      f.deps.create = async () =>
        settings(requestedAt, {
          jobUuid: "410e8074-6064-44d7-8d5c-73351a012076",
          periodKey,
          gateIndex: 45,
        });
      state = await stepBackupV2Controller(accepted, f.deps);
      const original = state.job!;
      const originalId = original.settings.envelope.request.jobId;
      original.workerGate = bound(original.workerGate);
      original.workerStatus = status(
        original.workerGate,
        "CANCELLATION_BLOCKED",
      );
      original.phase = "FAILED";
      original.updatedAtUtc = "2026-11-30T19:20:09.000Z";
      now = new Date(original.updatedAtUtc);
      await f.deps.persist(state);
      f.deps.failure.proved = async () => true;
      f.deps.failure.inspect = async () => ({
        result: "exit-code",
        statusSha256: SHA,
        nativeCustodySha256: SHA,
      });
      const binding = {
        kind: "worker" as const,
        jobId: originalId,
        requestSha256: original.settings.envelope.requestSha256,
        sourceRevision: original.settings.envelope.request.sourceRevision,
        gateId: original.workerGate.gateId,
        invocationId: original.workerGate.custody!.invocationId,
      };
      equal(await reconcileBackupV2Failure(state, f.deps, binding), state);
      equal(await reconcileBackupV2Failure(state, f.deps, binding), state);

      const reports = new Map<string, unknown>();
      const pi = {
        now: () => now,
        sleep: async () => {},
        private: {
          read: async (path: string) =>
            structuredClone(
              path === GATE_PATH
                ? f.live ?? undefined
                : path === CONTROLLER_STATE_PATH
                ? f.saved.at(-1)
                : reports.get(path),
            ),
          write: async (path: string, value: unknown) => {
            reports.set(path, structuredClone(value));
          },
        },
      } as unknown as PiDeps;
      const ids: string[] = [];
      let created = 0;
      f.deps.create = async (periodKey) => {
        const next = ++created;
        return settings(now.toISOString(), {
          jobUuid: uuid(100 + next),
          periodKey,
          gateIndex: 200 + 3 * next,
        });
      };
      f.deps.launch = async (settings, kind) => {
        equal(kind, "worker");
        ids.push(settings.envelope.request.captureId);
        f.observation = observation(f.live!);
      };
      const bodies: string[] = [];
      const request: typeof fetch = (_url, init) => {
        assert(init?.method === "POST" && typeof init.body === "string");
        const body = init.body;
        if (body.startsWith("backblaze-scheduled")) bodies.push(body);
        return Promise.resolve(Response.json({
          id: "fixture",
          event: "message",
          topic: "alerts",
          message: body,
        }));
      };
      const dispatch = () =>
        runScheduledBackblaze(
          () =>
            runBackupV2ControllerCycle(pi, f.deps.bridge, "scheduled", f.deps),
          (observations) =>
            notifyBackupAlerts(observations, { now, request, stateDirectory }),
        );
      const failed = async (
        attempts: number,
        delay: number,
        nextPeriod = periodKey,
      ) => {
        gate = f.live!;
        f.observation = {
          ...f.observation,
          unit: "FAILED",
          status: {
            ...status(gate, "FAILED"),
            updatedAtUtc: now.toISOString(),
            finishedAtUtc: now.toISOString(),
          },
        };
        const report = await dispatch();
        const nextAttemptAtUtc = new Date(now.getTime() + delay).toISOString();
        equal(report.status, "FAILED");
        equal(report.captureRetry, {
          periodKey: nextPeriod,
          attempts,
          nextAttemptAtUtc,
        });
        equal(reports.get(B2_REPORT_PATH), report);
        assert(
          bodies.at(-1)?.includes(
            `Weekly capture attempt ${attempts} (${nextPeriod}). Earliest retry ${nextAttemptAtUtc}.`,
          ),
        );
        equal(f.saved.at(-1)!.catalog, accepted.catalog);
        return nextAttemptAtUtc;
      };

      const first = await dispatch();
      equal(first.status, "WORKER");
      assert(first.jobId !== originalId);
      equal(created, 1);
      equal((await dispatch()).jobId, first.jobId);
      equal(ids.length, 1);
      const secondRetryAt = await failed(
        2,
        2 * ONLINE_RETRY_POLICY.initialDelayMs,
      );
      const secondRetry = Date.parse(secondRetryAt);
      const afterSecondAlert = bodies.length;
      for (const clock of [secondRetry - 15 * 60_000, secondRetry - 1]) {
        now = new Date(clock);
        equal((await dispatch()).captureRetry?.nextAttemptAtUtc, secondRetryAt);
        equal(ids.length, 1);
        equal(created, 1);
        equal(bodies.length, afterSecondAlert);
      }
      const pointer = f.saved.at(-1)!.job!.predecessor.sha256;
      const archive = f.archives.get(pointer);
      f.archives.set(pointer, { ...state, unexpected: "different bytes" });
      now = new Date(secondRetry);
      equal((await dispatch()).reason, "B2_CONTROLLER_STATE_UNREADABLE");
      equal(created, 1);
      f.archives.set(pointer, archive);
      const persist = f.deps.persist;
      f.deps.persist = async (next) => {
        await persist(next);
        if (next.job?.phase === "REQUESTED") {
          throw new Error("Interrupted after the request was persisted");
        }
      };
      equal((await dispatch()).reason, "B2_BACKUP_STEP_FAILED");
      equal(f.saved.at(-1)?.job?.phase, "REQUESTED");
      equal(created, 2);
      equal(ids.length, 1);
      f.deps.persist = persist;

      for (let attempt = 3; attempt <= 6; attempt++) {
        equal((await dispatch()).status, "WORKER");
        equal(ids.length, attempt - 1);
        const retryAt = await failed(
          attempt,
          attempt === 6
            ? ONLINE_RETRY_POLICY.cooldownMs
            : ONLINE_RETRY_POLICY.maximumDelayMs,
        );
        now = new Date(Date.parse(retryAt) - 1);
        equal((await dispatch()).captureRetry?.nextAttemptAtUtc, retryAt);
        equal(ids.length, attempt - 1);
        now = new Date(retryAt);
      }
      equal((await dispatch()).status, "WORKER");
      equal(ids.length, 6);
      // The first failed attempt of a later burst keeps the weekly count. A
      // long-running capture still waits the full delay measured at settlement.
      now = new Date(now.getTime() + 8 * 3_600_000);
      const afterLongUpload = await failed(
        7,
        ONLINE_RETRY_POLICY.initialDelayMs,
      );
      now = new Date(Date.parse(afterLongUpload) - 1);
      equal((await dispatch()).captureRetry?.nextAttemptAtUtc, afterLongUpload);
      equal(ids.length, 6);
      now = new Date("2026-12-06T05:05:00.000Z");
      equal((await dispatch()).status, "WORKER");
      await failed(1, 0, "2026-12-06");
      equal((await dispatch()).status, "WORKER");
      now = new Date(now.getTime() + ONLINE_RETRY_POLICY.burstDeadlineMs);
      const cooldown = await failed(
        2,
        ONLINE_RETRY_POLICY.cooldownMs,
        "2026-12-06",
      );
      now = new Date(cooldown);
      equal((await dispatch()).status, "WORKER");
      await failed(3, ONLINE_RETRY_POLICY.initialDelayMs, "2026-12-06");
      const burstDeadline = now.getTime() + ONLINE_RETRY_POLICY.burstDeadlineMs;
      now = new Date(burstDeadline - 1);
      f.deps.admit = async () => {
        now = new Date(burstDeadline);
      };
      const attemptedRequests = created;
      const crossed = await dispatch();
      equal(
        crossed.captureRetry?.nextAttemptAtUtc,
        new Date(burstDeadline + ONLINE_RETRY_POLICY.cooldownMs).toISOString(),
      );
      equal(created, attemptedRequests);
      equal(new Set(ids).size, ids.length);
    }),
});

async function failedReplacementFixture(
  secondRequestedAt = "2026-11-30T21:16:19.545Z",
  secondFailedAt = "2026-11-30T23:05:16.119Z",
) {
  const f = fixture();
  const periodKey = "2026-11-29";
  const replacementRevision = "c".repeat(40);
  const files = new Map<string, unknown>();
  let now = new Date("2026-11-30T16:45:29.342Z");
  let issued = 0;
  f.deps.now = () => now;
  f.deps.create = async (periodKey) => {
    const id = ++issued;
    return settings(now.toISOString(), {
      jobUuid: uuid(100 + id),
      gateIndex: 100 + 3 * id,
      periodKey,
      sourceRevision: id > 2 ? replacementRevision : "b".repeat(40),
    });
  };
  f.deps.failure.proved = async () => true;
  const terminate = async (
    state: BackupV2ControllerState,
    failedAt: string,
  ) => {
    now = new Date(failedAt);
    const job = state.job!;
    job.workerGate = bound(job.workerGate);
    job.workerStatus = {
      ...status(job.workerGate, "CANCELLATION_BLOCKED"),
      updatedAtUtc: failedAt,
    };
    job.phase = "FAILED";
    job.updatedAtUtc = failedAt;
    await f.deps.persist(state);
  };
  // The first V2 attempt still has its original V1 predecessor archive.
  const first = await stepBackupV2Controller(legacy(), f.deps);
  await terminate(first, "2026-11-30T19:20:09.663Z");
  now = new Date(secondRequestedAt);
  const second = await stepBackupV2Controller(first, f.deps);
  await terminate(second, secondFailedAt);
  const gate = second.job!.workerGate;
  const failure = {
    kind: "worker" as const,
    jobId: gate.envelope.request.jobId,
    requestSha256: gate.envelope.requestSha256,
    gateId: gate.gateId,
    sourceRevision: gate.envelope.request.sourceRevision,
    invocationId: gate.custody!.invocationId,
  };
  const pi = {
    now: f.deps.now,
    sleep: async () => {},
    lock: <T>(_path: string, run: () => Promise<T>) => run(),
    private: {
      read: async (path: string) =>
        structuredClone(
          path === CONTROLLER_STATE_PATH
            ? f.saved.at(-1)
            : path === GATE_PATH
            ? f.live ?? undefined
            : files.get(path),
        ),
      write: async (path: string, value: unknown) => {
        files.set(path, structuredClone(value));
      },
    },
  } as unknown as PiDeps;
  const binding = { failure, periodKey, replacementRevision };
  const options = {
    deps: pi,
    controllerDir: async () => PI_CONTROLLER_CWD,
    caps: f.deps,
    lock: <T>(_path: string, run: () => Promise<T>) => run(),
    verifyRelease: async (_pi: PiDeps, revision: string) => {
      equal(revision, replacementRevision);
    },
  };
  return {
    f,
    files,
    second,
    binding,
    options,
    issued: () => issued,
    setNow: (time: string) => {
      now = new Date(time);
    },
    cycle: () =>
      runBackupV2ControllerCycle(pi, f.deps.bridge, "scheduled", f.deps),
  };
}

Deno.test("the November 30 second capture exhausts its first-failure burst before a third can run", async () => {
  const { f, second, cycle, issued, setNow } = await failedReplacementFixture();
  const report = await cycle();
  equal(report.captureRetry, {
    periodKey: "2026-11-29",
    attempts: 2,
    nextAttemptAtUtc: "2026-12-01T23:05:16.119Z",
  });
  setNow("2026-11-30T23:35:16.119Z");
  equal(await stepBackupV2Controller(second, f.deps), second);
  equal(issued(), 2);
});

Deno.test("a first replacement after the full quiet interval starts a fresh burst and keeps its weekly ordinal", async () => {
  const { cycle, f, second, setNow } = await failedReplacementFixture(
    "2026-12-01T23:20:09.663Z",
    "2026-12-02T01:00:00.000Z",
  );
  equal((await cycle()).captureRetry, {
    periodKey: "2026-11-29",
    attempts: 2,
    nextAttemptAtUtc: "2026-12-02T01:15:00.000Z",
  });
  setNow("2026-12-02T01:15:00.000Z");
  equal((await stepBackupV2Controller(second, f.deps)).job?.phase, "REQUESTED");
});

Deno.test("exact cutover retry saves a non-secret intent before admission and replays without a second request", async () => {
  const { f, files, binding, options, second, issued } =
    await failedReplacementFixture();
  const command = () => admitBackupV2CutoverRetry(binding, options);
  await rejects(() =>
    admitBackupV2CutoverRetry({
      ...binding,
      failure: { ...binding.failure, invocationId: "9".repeat(32) },
    }, options)
  );
  await rejects(() =>
    admitBackupV2CutoverRetry({
      ...binding,
      replacementRevision: binding.failure.sourceRevision,
    }, options)
  );
  await rejects(() =>
    admitBackupV2CutoverRetry({
      ...binding,
      periodKey: "2026-11-22",
    }, options)
  );
  f.live = second.job!.workerGate;
  await rejects(command);
  f.live = null;
  f.deps.failure.proved = async () => false;
  await rejects(command);
  f.deps.failure.proved = async () => true;
  await rejects(() =>
    admitBackupV2CutoverRetry(binding, {
      ...options,
      verifyRelease: async () => {
        throw new Error("Missing verified VPS release");
      },
    })
  );
  equal(issued(), 2);
  equal(files.size, 0);

  const persist = f.deps.persist;
  f.deps.persist = async () => {
    throw new Error("Interrupted before publishing new controller state");
  };
  await rejects(command);
  equal(f.saved.at(-1), second);
  equal(files.size, 1);
  equal(issued(), 3);
  f.deps.persist = persist;
  const result = await command();
  equal(result.status, "B2_CUTOVER_RETRY_ADMITTED");
  equal(result.normalNextAttemptAtUtc, "2026-12-01T23:05:16.119Z");
  const saved = f.saved.at(-1)!;
  equal(saved.job?.phase, "REQUESTED");
  equal(saved.job?.predecessor.jobId, binding.failure.jobId);
  equal(saved.job?.predecessor.sha256, result.predecessorSha256);
  equal(
    saved.job?.settings.envelope.request.sourceRevision,
    binding.replacementRevision,
  );
  equal(saved.catalog, second.catalog);
  equal(f.archives.get(result.predecessorSha256), second);
  equal(f.live, null);
  const { status: _status, ...audit } = result;
  const path =
    `${PIP_JOB_EVIDENCE_PATH}/${result.replacementJobId}/cutover-retry.json`;
  equal(files.get(path), audit);
  assert(!JSON.stringify(audit).includes("secretAccessKey"));
  const replay = await command();
  equal(replay, { ...result, status: "B2_CUTOVER_RETRY_ALREADY_ADMITTED" });
  equal(issued(), 4);
  assert(!f.calls.includes("launch:worker"));

  const launched = await stepBackupV2Controller(saved, f.deps);
  equal(launched.job?.phase, "WORKER");
  equal((await command()).replacementJobId, result.replacementJobId);
  equal(f.calls.filter((call) => call === "launch:worker").length, 1);
});

Deno.test("cutover retry rechecks the weekly period after the last awaited request preparation", async () => {
  const { f, files, binding, options, second, setNow } =
    await failedReplacementFixture();
  const create = f.deps.create;
  f.deps.create = async (periodKey) => {
    const candidate = await create(periodKey);
    setNow("2026-12-06T05:05:00.000Z");
    return candidate;
  };
  await rejects(() => admitBackupV2CutoverRetry(binding, options));
  equal(f.saved.at(-1), second);
  equal(f.live, null);
  equal(files.size, 0);
});

Deno.test("post-stop namespace holders or changed native journal retain the exact gate", async () => {
  for (const issue of ["namespace", "journal"] as const) {
    const gate = bound(settings().workerGate),
      files = new Map<string, unknown>([[GATE_PATH, gate]]);
    let current = completeObservation(
      gate,
      workerResult(gate),
      "CLOUD_COMPLETE",
    );
    current.tree!.namespaceReferences = 1;
    current.managerNamespaceReferences = 1;
    const expected = {
      resultSha256: backupV2ArtifactSha256(current.resultBytes!),
      nativeCustodySha256: SHA,
    };
    const deps = {
      now: () => new Date(END),
      private: {
        read: async (path: string) => files.get(path),
        write: async (path: string, value: unknown) => {
          files.set(path, structuredClone(value));
        },
      },
      remote: {
        root: async (script: string) => {
          if (script.includes("\nsystemctl stop ")) {
            current = {
              ...current,
              unit: "ABSENT",
              managerNamespaceReferences: 0,
              tree: {
                ...current.tree!,
                namespaceReferences: issue === "namespace" ? 1 : 0,
              },
              nativeCustodySha256: issue === "journal" ? "e".repeat(64) : SHA,
            };
            return { code: 0, stdout: "", stderr: "" };
          }
          return {
            code: 0,
            stdout: JSON.stringify({
              ...current,
              resultBytes: current.resultBytes
                ? [...current.resultBytes]
                : null,
            }),
            stderr: "",
          };
        },
      },
    } as unknown as PiDeps;
    const caps = realBackupV2ControllerCapabilities(
      deps,
      fixture().deps.bridge,
      async (path) => {
        files.delete(path);
      },
    );
    await caps.stop(gate, expected);
    await rejects(() => caps.gate.replace(gate, null));
    assert(files.has(GATE_PATH));
  }
});

Deno.test("only manager-held namespaces permit the exact successful unit stop", async () => {
  const gate = bound(settings().workerGate),
    current = completeObservation(gate, workerResult(gate), "CLOUD_COMPLETE");
  current.tree!.namespaceReferences = 1;
  current.managerNamespaceReferences = 0;
  const writes: unknown[] = [];
  const deps = {
    now: () => new Date(END),
    private: {
      read: async () => undefined,
      write: async (_path: string, value: unknown) => {
        writes.push(value);
      },
    },
    remote: {
      root: async () => ({
        code: 0,
        stdout: JSON.stringify({
          ...current,
          resultBytes: [...current.resultBytes!],
        }),
        stderr: "",
      }),
    },
  } as unknown as PiDeps;
  const caps = realBackupV2ControllerCapabilities(deps, fixture().deps.bridge);
  await rejects(() => caps.stop(gate));
  equal(writes, []);
});

Deno.test("failed exact stop never records completed custody or permits gate release", async () => {
  const gate = bound(settings().workerGate),
    current = completeObservation(gate, workerResult(gate), "CLOUD_COMPLETE");
  const files = new Map<string, unknown>([[GATE_PATH, gate]]);
  const deps = {
    now: () => new Date(END),
    private: {
      read: async (path: string) => files.get(path),
      write: async (path: string, value: unknown) => {
        files.set(path, structuredClone(value));
      },
    },
    remote: {
      root: async (script: string) =>
        script.includes("\nsystemctl stop ")
          ? { code: 1, stdout: "", stderr: "stop failed" }
          : {
            code: 0,
            stdout: JSON.stringify({
              ...current,
              resultBytes: [...current.resultBytes!],
            }),
            stderr: "",
          },
    },
  } as unknown as PiDeps;
  const caps = realBackupV2ControllerCapabilities(deps, fixture().deps.bridge);
  await rejects(() => caps.stop(gate));
  await rejects(() => caps.gate.replace(gate, null));
  assert(
    [...files.values()].every((value) =>
      !(value as { exactStop?: unknown }).exactStop
    ),
  );
  assert(files.has(GATE_PATH));
});

Deno.test("protected graph copy checks every bounded page and complete direct references before descriptor publication", async () => {
  const selected = workerResult(bound(settings().workerGate)).selectedRoot,
    receiptReference = reference("receipt");
  const objects = [
    receiptReference.object,
    ...selected.root.roles.map((role) => role.manifest.object),
    ...Array.from(
      { length: 110 },
      (_, ordinal) => reference("manifest", ordinal + 50).object,
    ),
  ];
  for (const defect of [null, "hash", "receipt"] as const) {
    const graph = buildBackupV2Protection(
      selected.reference,
      defect === "receipt"
        ? objects.filter((object) =>
          object.fileId !== receiptReference.object.fileId
        )
        : objects,
    );
    const files = new Map<string, Uint8Array>([
      ["manifest.json", graph.manifestBytes],
      ...graph.pages.map((page) =>
        [backupV2ProtectionPageName(page.value.pageIndex), page.bytes] as [
          string,
          Uint8Array,
        ]
      ),
    ]);
    const copied = new Map<string, Uint8Array>();
    const verified = {
      selectedRoot: selected,
      receiptReference,
      protectedGraph: graph.descriptor,
    } as BackupV2VerifiedResult;
    const operation = () =>
      copyBackupV2Protection(verified, {
        read(name) {
          const bytes = files.get(name);
          if (!bytes) throw Error("Missing graph page");
          return Promise.resolve(
            defect === "hash" && name.endsWith("00000001.json")
              ? new Uint8Array([1])
              : bytes,
          );
        },
        write(name, bytes) {
          copied.set(name, bytes.slice());
          return Promise.resolve();
        },
      });
    if (defect) {
      await rejects(operation);
      assert(!copied.has("descriptor.json"));
    } else {
      equal(await operation(), graph.descriptor);
      assert(copied.size === graph.pages.length + 2);
      equal([...copied.get("manifest.json")!], [...graph.manifestBytes]);
    }
  }
});

function retentionControl(s = settings()): BackupV2RetentionControl {
  const pending = {
    ...s.workerGate,
    kind: "prune" as const,
    unitName: s.workerGate.unitName.replace("-worker-", "-prune-"),
  };
  const { B2Settings: _key, ...safeSettings } = s;
  return {
    schemaVersion: 3,
    anchor: "a".repeat(64),
    settings: safeSettings,
    format: "backup-v2-retention-controller",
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
        plannedAtUtc: END,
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

Deno.test("managed retention binds the start and settles an exact native failure before clearing", async () => {
  const s = settings();
  let control = retentionControl(s);
  const pending = control.gate;
  const f = fixture(), calls: string[] = [];
  let live: BackupV2Gate | null = null;
  // Acceptance is upstream; this fixture isolates the managed-stage crash seam.
  const state: BackupV2ControllerState = {
    schemaVersion: 2,
    format: "backup-v2-controller",
    legacy: { schemaVersion: 1, catalog: [] },
    job: null,
    catalog: [],
  };
  let observed = {
    sourceBootId: pending.sourceBootId,
    unit: "ABSENT",
    identity: null,
    status: null,
    resultBytes: null,
    tree: null,
  } as BackupV2ControllerObservation;
  const pi = {
    now: () => new Date(END),
    private: {
      read: async (path: string) =>
        path === B2_RETENTION_CONTROL_PATH
          ? structuredClone(control)
          : undefined,
      write: async (path: string, value: unknown) => {
        if (path !== B2_RETENTION_CONTROL_PATH) return;
        control = structuredClone(value) as BackupV2RetentionControl;
        calls.push(`save:${control.phase}`);
      },
    },
    remote: {
      root: async (script: string) => {
        calls.push(script.includes("systemd-run") ? "launch" : "install");
        return { code: 0, stdout: "", stderr: "" };
      },
    },
  } as unknown as PiDeps;
  const caps: BackupV2ControllerCapabilities = {
    ...f.deps,
    gate: {
      read: async () => live,
      replace: async (expected, next) => {
        equal(live, expected);
        live = next;
        calls.push(next?.custody ? "bind" : "gate");
      },
      cleared: async () => false,
      abandon: async () => {},
    },
    observe: async () => observed,
    cancel: async () => {
      throw Error("The source lease still owns the known failure");
    },
    acknowledge: async () => {
      calls.push("ack");
    },
  };
  const reconcile = () =>
    runBackupV2RetentionCycle(state, pi, caps, "scheduled", {
      proveIdle: async () => {},
      installRuntime: async () => {},
      readPlan: async () => {},
    });
  await reconcile();
  equal(calls, ["install", "gate", "save:RUNNING", "launch"]);
  equal(control.dispatch, {
    gateId: pending.gateId,
    dispatchedAtUtc: END,
  });
  observed = { ...observed, unit: "STARTING" };
  assert((await reconcile())!.healthy);
  equal(calls.filter((call) => call === "launch").length, 1);
  observed = observation(pending);
  await reconcile();
  assert(control.gate.custody !== null);
  assert(calls.indexOf("bind") < calls.indexOf("ack"));
  equal(calls.filter((call) => call === "launch").length, 1);
  const argv = backupV2LaunchArguments(s, "prune", pending);
  equal(
    argv.filter((arg) => arg.startsWith("--property=Memory")),
    [
      "--property=MemoryHigh=infinity",
      "--property=MemoryMax=6255601664",
      "--property=MemorySwapMax=0",
    ],
  );
  equal(
    argv.filter((arg) => arg.startsWith("--allow-sys")),
    ["--allow-sys=statfs"],
  );
  assert(argv.includes(`--setenv=BACKUP_V2_PRUNE_GATE_ID=${pending.gateId}`));
  assert(argv.at(-1)!.endsWith("/scripts/backup-v2-worker.ts"));
  assert(
    argv.includes("--property=Type=notify") &&
      argv.includes("--property=CPUWeight=1"),
  );
  observed = {
    ...observed,
    status: status(control.gate, "CANCELLATION_BLOCKED"),
  };
  const blocked = await reconcile();
  equal(blocked?.status, "B2_RETENTION_PLAN_CANCELLATION_BLOCKED");
  equal(blocked?.reason, "SOURCE_STATUS_CANCELLATION_BLOCKED");
  assert(blocked?.message);
  equal(
    control.cancellationBlockedReason,
    "SOURCE_STATUS_CANCELLATION_BLOCKED",
  );
  assert(
    f.journal.at(-1)?.endsWith(
      "kind=prune reason=SOURCE_STATUS_CANCELLATION_BLOCKED",
    ),
  );
  equal((await reconcile())?.status, "B2_RETENTION_PLAN_CANCELLATION_BLOCKED");
  equal(live, control.gate);
  observed = { ...observed, unit: "FAILED" };
  equal((await reconcile())?.status, "B2_RETENTION_PLAN_CANCELLATION_BLOCKED");
  equal(live, control.gate);
  caps.failure.inspect = async (gate, sourceStatus) => {
    equal(gate, control.gate);
    equal(sourceStatus, observed.status);
    return { result: "timeout", statusSha256: SHA, nativeCustodySha256: SHA };
  };
  caps.failure.settle = async () => {
    calls.push("settle-native-failure");
  };
  const refused = await reconcile();
  equal(refused?.status, "B2_RETENTION_PLAN_BLOCKED");
  equal(refused?.reason, "SOURCE_STATUS_CANCELLATION_BLOCKED");
  assert(refused?.message && refused.retention === undefined);
  assert(live === null);
  equal(calls.slice(-3), [
    "settle-native-failure",
    "gate",
    "save:PLAN_BLOCKED",
  ]);
});

Deno.test("an exact cancellation resume clears only fresh settled evidence", async () => {
  for (
    const phase of ["CANCELLATION_BLOCKED", "FAILED"] as const
  ) {
    const f = await acceptedRetentionFixture();
    const { initial, files, accepted, pi, caps } = f;
    const gate = bound(initial.gate);
    const proof =
      `${PIP_JOB_EVIDENCE_PATH}/${gate.envelope.request.jobId}/v2-${gate.gateId}-${
        gate.custody!.invocationId
      }-cleared.json`;
    const before = {
      ...observation(gate),
      status: status(gate, "CANCELLATION_BLOCKED"),
    };
    const tree = {
      ...before.tree!,
      mainPid: 0,
      controlPid: 0,
      cgroupPopulated: false,
      descendants: 0,
      sourceLockFree: true,
      namespaceReferences: 0,
    };
    const current = {
      ...before,
      unit: "ABSENT" as const,
      identity: gate.custody,
      status: status(gate, phase),
      tree,
      managerNamespaceReferences: 0,
    };
    files.set(GATE_PATH, gate);
    files.set(B2_RETENTION_CONTROL_PATH, {
      ...initial,
      gate,
      phase: "CANCELLATION_BLOCKED",
      cancellationBlockedReason: "SOURCE_CLEAR_PROOF_MISSING",
    });
    files.set(proof, {
      gate,
      proof: before,
      cancellation: true,
      recordedAtUtc: END,
      exactStop: {
        unitName: gate.unitName,
        invocationId: gate.custody!.invocationId,
        sourceBootId: gate.sourceBootId,
        completed: true,
        code: 0,
      },
    });
    const original = pi.remote.root;
    pi.remote.root = async (script) => {
      if (script.includes('printf "%s %s\\n" "$result" "$native"')) {
        return f.out("", 1);
      }
      if (script.includes("observeBackupV2Kernel")) {
        return f.out(JSON.stringify(current));
      }
      if (script.includes("removeBackupV2RuntimeLease")) return f.out();
      return await original(script);
    };
    let removed = false;
    const real = realBackupV2ControllerCapabilities(
      pi,
      caps.bridge,
      async (path) => {
        removed = true;
        assert(files.delete(path));
      },
    );
    const report = await runBackupV2RetentionCycle(
      accepted,
      pi,
      real,
      "scheduled",
    );
    const saved = files.get(
      B2_RETENTION_CONTROL_PATH,
    ) as BackupV2RetentionControl;
    if (phase === "CANCELLATION_BLOCKED") {
      assert(removed && !files.has(GATE_PATH));
      equal(report?.status, "B2_RETENTION_PLAN_BLOCKED");
      assert(saved.phase === "PLAN_BLOCKED" && saved.result === null);
    } else {
      assert(!removed && files.has(GATE_PATH));
      equal(report?.status, "B2_RETENTION_PLAN_CANCELLATION_BLOCKED");
      assert(saved.phase === "CANCELLATION_BLOCKED");
    }
  }
});

Deno.test("an exact cancellation resume requires positive manager absence", async () => {
  const f = await acceptedRetentionFixture();
  const { initial, files, accepted, pi, caps } = f;
  const gate = bound(initial.gate);
  const proof =
    `${PIP_JOB_EVIDENCE_PATH}/${gate.envelope.request.jobId}/v2-${gate.gateId}-${
      gate.custody!.invocationId
    }-cleared.json`;
  const before = {
    ...observation(gate),
    status: status(gate, "CANCELLATION_BLOCKED"),
  };
  const tree = {
    ...before.tree!,
    mainPid: 0,
    controlPid: 0,
    cgroupPopulated: false,
    descendants: 0,
    sourceLockFree: true,
    namespaceReferences: 0,
  };
  const current = {
    ...before,
    unit: "ABSENT" as const,
    identity: gate.custody,
    status: status(gate, "CANCELLATION_BLOCKED"),
    tree,
    managerNamespaceReferences: 0,
  };
  files.set(GATE_PATH, gate);
  files.set(B2_RETENTION_CONTROL_PATH, {
    ...initial,
    gate,
    phase: "CANCELLATION_BLOCKED",
    cancellationBlockedReason: "SOURCE_CLEAR_PROOF_MISSING",
  });
  files.set(proof, {
    gate,
    proof: before,
    cancellation: true,
    recordedAtUtc: END,
    exactStop: {
      unitName: gate.unitName,
      invocationId: gate.custody!.invocationId,
      sourceBootId: gate.sourceBootId,
      completed: true,
      code: 0,
    },
  });
  let loaded = true, removed = false;
  const original = pi.remote.root;
  pi.remote.root = async (script) => {
    if (script.includes('printf "%s %s\\n" "$result" "$native"')) {
      return f.out("", 1);
    }
    if (script.includes("observeBackupV2Kernel")) {
      return f.out(JSON.stringify(current));
    }
    if (
      script.includes("list-units --all --type=service") &&
      script.includes(gate.unitName)
    ) {
      return f.out(loaded ? `${gate.unitName} loaded failed failed\n` : "");
    }
    if (script.includes("list-jobs --no-legend")) return f.out("");
    if (script.includes("removeBackupV2RuntimeLease")) return f.out();
    return await original(script);
  };
  const real = realBackupV2ControllerCapabilities(
    pi,
    caps.bridge,
    async (path) => {
      removed = true;
      assert(files.delete(path));
    },
  );
  const first = await runBackupV2RetentionCycle(
    accepted,
    pi,
    real,
    "scheduled",
  );
  assert(!removed && files.has(GATE_PATH));
  equal(first?.status, "B2_RETENTION_PLAN_CANCELLATION_BLOCKED");
  const saved = files.get(
    B2_RETENTION_CONTROL_PATH,
  ) as BackupV2RetentionControl;
  assert(saved.phase === "CANCELLATION_BLOCKED");
  loaded = false;
  const second = await runBackupV2RetentionCycle(
    accepted,
    pi,
    real,
    "scheduled",
  );
  assert(removed && !files.has(GATE_PATH));
  equal(second?.status, "B2_RETENTION_PLAN_BLOCKED");
});

Deno.test("a recorded prune retirement is not reproved after a reboot", async () => {
  const f = await acceptedRetentionFixture();
  const { initial, files, pi, caps } = f;
  const gate = bound(initial.gate);
  const observed = completeObservation(gate, {}, "CLEANED");
  observed.unit = "FAILED";
  observed.status = status(gate, "CANCELLATION_BLOCKED");
  observed.statusSha256 = backupV2ArtifactSha256(
    backupV2ArtifactBytes(observed.status),
  );
  observed.resultBytes = null;
  const proof =
    `${PIP_JOB_EVIDENCE_PATH}/${gate.envelope.request.jobId}/v2-${gate.gateId}-${
      gate.custody!.invocationId
    }-cleared.json`;
  files.set(B2_RETENTION_CONTROL_PATH, {
    ...initial,
    gate,
    phase: "PLAN_BLOCKED",
    cancellationBlockedReason: "SOURCE_STATUS_CANCELLATION_BLOCKED",
  });
  files.set(proof, {
    gate,
    proof: observed,
    cancellation: true,
    recordedAtUtc: END,
    exactStop: {
      unitName: gate.unitName,
      invocationId: gate.custody!.invocationId,
      sourceBootId: gate.sourceBootId,
      completed: true,
      code: 0,
    },
  });
  let loaded = true, rebooted = false, launches = 0;
  const events: string[] = [], oldInvocationReads: string[] = [];
  const original = pi.remote.root;
  pi.remote.root = async (script) => {
    if (script.includes("-request.json")) {
      return f.out(JSON.stringify(initial.input));
    }
    if (script.includes("SOURCE_IDLE") && loaded) return f.out("", 1);
    if (script.includes("reset-failed --")) {
      assert(script.includes(gate.unitName));
      if (loaded) events.push("retired");
      loaded = false;
      return f.out();
    }
    if (script.includes("removeBackupV2RuntimeLease")) return f.out();
    if (script.includes('printf "%s %s\\n" "$result" "$native"')) {
      return loaded ? f.out(`timeout ${SHA}\n`) : f.out("", 1);
    }
    if (script.includes("observeBackupV2Kernel")) {
      if (script.includes(gate.custody!.invocationId) && rebooted) {
        oldInvocationReads.push(script);
      }
      return f.out(JSON.stringify({
        ...observed,
        sourceBootId: rebooted ? uuid(9) : gate.sourceBootId,
        unit: "ABSENT",
        nativeCustodySha256: SHA,
      }));
    }
    if (script.includes("systemd-run")) launches++;
    return await original(script);
  };
  const real = realBackupV2ControllerCapabilities(pi, caps.bridge);
  caps.gate = real.gate;
  caps.failure = real.failure;
  const binding = {
    jobId: gate.envelope.request.jobId,
    gateId: gate.gateId,
    requestSha256: gate.envelope.requestSha256,
    sourceRevision: gate.envelope.request.sourceRevision,
    invocationId: gate.custody!.invocationId,
    transactionId: initial.input.transactionId,
  };
  equal(
    await reconcileBackupV2PrunePlan(binding, pi, caps),
    "B2_FAILED_PRUNE_RETIRED",
  );
  assert(!loaded && events.length === 1);
  const receipt = [...files.keys()].find((path) =>
    path.endsWith("-prune-retired.json")
  );
  assert(receipt);
  rebooted = true;
  const report = await runBackupV2ControllerCycle(
    pi,
    caps.bridge,
    "scheduled",
    caps,
  );
  assert(report.healthy && report.status.startsWith("B2_BACKUP_CURRENT:"));
  equal(oldInvocationReads, []);
  equal(events, ["retired"]);
  equal(launches, 1);
  const next = files.get(
    B2_RETENTION_CONTROL_PATH,
  ) as BackupV2RetentionControl;
  assert(
    next.phase === "RUNNING" && next.gate.gateId !== gate.gateId &&
      next.dispatch?.gateId === next.gate.gateId,
  );
});

Deno.test("prune startup grace follows dispatch, not gate creation", () => {
  const base = settings(START);
  const unitName = base.workerGate.unitName.replace("worker", "prune");
  const gate = validateBackupV2Gate({
    ...base.workerGate,
    kind: "prune",
    unitName,
    createdAtUtc: START,
    updatedAtUtc: START,
  });
  const now = new Date(Date.parse(START) + 600_000);
  const observed = {
    ...observation(gate),
    unit: "STARTING" as const,
    identity: null,
    status: null,
  };
  const dispatch = { gateId: gate.gateId, dispatchedAtUtc: now.toISOString() };
  assert(!backupV2PruneStarting(gate, now, observed));
  assert(backupV2PruneStarting(gate, now, observed, dispatch));
  assert(
    !backupV2PruneStarting(
      gate,
      new Date(now.getTime() + 300_001),
      observed,
      dispatch,
    ),
  );
  assert(
    !backupV2PruneStarting(gate, now, observed, {
      ...dispatch,
      gateId: uuid(99),
    }),
  );
});

Deno.test("a prune that fails during START is retired with typed free-space evidence and backs off", async () => {
  const f = await acceptedRetentionFixture();
  const { initial, files, pi, caps } = f;
  const pending = initial.gate;
  const sourceGate = bound(pending);
  const dispatchTime = Date.parse(END) - 2 * 24 * 60 * 60_000;
  const control = {
    ...initial,
    phase: "RUNNING" as const,
    gate: pending,
    dispatch: {
      gateId: pending.gateId,
      dispatchedAtUtc: new Date(dispatchTime).toISOString(),
    },
  };
  files.set(B2_RETENTION_CONTROL_PATH, control);
  files.set(GATE_PATH, pending);
  const sourceStatus = status(sourceGate, "CANCELLATION_BLOCKED");
  const stopped = {
    ...observation(sourceGate),
    unit: "FAILED" as const,
    status: sourceStatus,
    statusSha256: backupV2ArtifactSha256(backupV2ArtifactBytes(sourceStatus)),
    resultBytes: null,
    nativeCustodySha256: SHA,
    managerNamespaceReferences: 0,
    tree: {
      ...observation(sourceGate).tree!,
      mainPid: 0,
      controlPid: 0,
      cgroupPopulated: false,
      descendants: 0,
      sourceLockFree: true,
      namespaceReferences: 0,
    },
  };
  const failure = {
    schemaVersion: 1,
    format: "backup-v2-failure",
    observedAtUtc: sourceStatus.updatedAtUtc,
    observedMonotonicMs: 10,
    identity: sourceGate.custody,
    reason: "OBSERVATION_OR_NOTIFICATION_UNPROVED",
    stage: "capacity",
    errorClass: "BackupV2CapacityGuardError",
    kind: "FREE_SPACE",
    observation: {
      capacity: {
        availableBytes: 0,
        allocatedWorkspaceBytes: 10526720,
      },
    },
  };
  let retired = false;
  const original = pi.remote.root;
  pi.remote.root = async (script) => {
    if (script.includes("-request.json")) {
      return f.out(JSON.stringify(initial.input));
    }
    if (script.includes("readBackupV2FailedPruneStart")) {
      return f.out(JSON.stringify({
        gate: sourceGate,
        invocationId: sourceGate.custody!.invocationId,
        unitResult: "timeout",
        failure,
        gateSha256: "a".repeat(64),
        failureSha256: "b".repeat(64),
      }));
    }
    if (script.includes("observeBackupV2Kernel")) {
      return f.out(JSON.stringify(stopped));
    }
    if (script.includes('printf "%s %s\\n" "$result" "$native"')) {
      return f.out(`timeout ${SHA}`);
    }
    if (script.includes("reset-failed --")) {
      retired = true;
      return f.out();
    }
    if (
      script.includes("list-units --all --type=service") &&
      script.includes(pending.unitName)
    ) {
      return f.out(retired ? "" : `${pending.unitName} loaded failed failed\n`);
    }
    if (script.includes("list-jobs --no-legend")) return f.out("");
    if (script.includes("removeBackupV2RuntimeLease")) return f.out();
    return await original(script);
  };
  let removed = false;
  const real = realBackupV2ControllerCapabilities(
    pi,
    caps.bridge,
    async (path) => {
      removed = true;
      assert(files.delete(path));
    },
  );
  const report = await runBackupV2RetentionCycle(
    f.accepted,
    pi,
    real,
    "scheduled",
  );
  equal(report?.status, "B2_RETENTION_PLAN_BLOCKED");
  equal(report?.reason, "B2_RETENTION_SOURCE_FREE_SPACE");
  equal(report?.freeSpace?.availableBytes, 0);
  equal(report?.freeSpace?.requiredBytes, 1331650560);
  assert(retired && removed && !files.has(GATE_PATH));
  const saved = files.get(
    B2_RETENTION_CONTROL_PATH,
  ) as BackupV2RetentionControl;
  assert(saved.phase === "PLAN_BLOCKED" && saved.result === null);
  equal(saved.failure?.reason, "B2_RETENTION_SOURCE_FREE_SPACE");
  equal(saved.failure?.freeSpace?.requiredBytes, 1331650560);
  assert(saved.failure!.retryAfterUtc > END);
  const backoff = files.get(B2_RETENTION_BACKOFF_PATH) as {
    attempts: number;
    retryAfterUtc: string;
  };
  equal(backoff.attempts, 1);
  assert(backoff.retryAfterUtc > END);
  const second = await runBackupV2RetentionCycle(
    f.accepted,
    pi,
    real,
    "scheduled",
  );
  equal(second, null);
  // One day later the failed retention is still backed off, but the new
  // weekly capture must be admitted instead of waiting behind maintenance.
  f.setNow(Date.parse(END) + 8 * 24 * 60 * 60_000);
  const cycleCaps: BackupV2ControllerCapabilities = {
    ...real,
    now: pi.now,
    create: caps.create,
    admit: async () => {},
    persist: async (state) => {
      files.set(CONTROLLER_STATE_PATH, structuredClone(state));
    },
  };
  const cycleReport = await runBackupV2ControllerCycle(
    pi,
    caps.bridge,
    "scheduled",
    cycleCaps,
  );
  const due = (files.get(CONTROLLER_STATE_PATH) as BackupV2ControllerState)
    .job;
  assert(due?.phase === "REQUESTED", JSON.stringify(cycleReport));
  assert(
    Date.parse(due.settings.envelope.request.requestedAtUtc) >
      Date.parse(END) + 8 * 24 * 60 * 60_000 - 60 * 60_000,
  );
  equal(
    (files.get(B2_RETENTION_CONTROL_PATH) as BackupV2RetentionControl).phase,
    "PLAN_BLOCKED",
  );
});

Deno.test("prune-start recovery accepts the control's pending gate through the CLI entry", async () => {
  const f = await failedPruneStartFixture();
  const args = (mode: "check" | "settle") => [
    mode,
    f.pending.envelope.request.jobId,
    f.pending.gateId,
    f.pending.envelope.requestSha256,
    "prune-start",
    f.pending.envelope.request.sourceRevision,
    f.control.input.transactionId,
  ];
  const cli = (mode: "check" | "settle") =>
    runReconcileFailed(
      args(mode),
      (binding, apply) =>
        recoverBackupV2PruneStart(binding, apply, {
          deps: f.pi,
          caps: f.real,
          controllerDir: async () => PI_CONTROLLER_CWD,
        }),
    );
  equal(await cli("check"), "B2_FAILED_PRUNE_START_BINDING_PROVED");
  assert(f.files.has(GATE_PATH));
  equal(await cli("settle"), "B2_FAILED_PRUNE_START_SETTLED");
  assert(!f.files.has(GATE_PATH));
  assert(f.retired);
  const settled = f.files.get(
    B2_RETENTION_CONTROL_PATH,
  ) as BackupV2RetentionControl;
  equal(settled.phase, "PLAN_BLOCKED");
  equal(settled.failure?.reason, "B2_RETENTION_SOURCE_FREE_SPACE");
  equal(settled.failure?.freeSpace?.requiredBytes, 1331650560);
});

Deno.test("a terminal prune-start failure with a live gate re-enters settlement on the next scheduled cycle", async () => {
  const f = await failedPruneStartFixture();
  const freeSpace = {
    observedAtUtc: f.sourceStatus.updatedAtUtc,
    availableBytes: 0,
    allocatedWorkspaceBytes: 10526720,
    requiredBytes: 1331650560,
  };
  const terminal: BackupV2RetentionControl = {
    ...f.control,
    phase: "PLAN_BLOCKED",
    gate: f.sourceGate,
    result: null,
    failure: {
      reason: "B2_RETENTION_SOURCE_FREE_SPACE",
      failedAtUtc: END,
      retryAfterUtc: END,
      attempts: 1,
      freeSpace,
    },
  };
  f.files.set(B2_RETENTION_CONTROL_PATH, terminal);
  f.files.set(GATE_PATH, f.sourceGate);
  f.files.set(f.proofPath, f.proof);
  f.files.set(B2_RETENTION_BACKOFF_PATH, {
    schemaVersion: 1,
    format: "backup-v2-retention-backoff",
    reason: "B2_RETENTION_SOURCE_FREE_SPACE",
    failedAtUtc: END,
    retryAfterUtc: END,
    attempts: 1,
    freeSpace,
  });
  const cycleCaps: BackupV2ControllerCapabilities = {
    ...f.caps,
    gate: f.real.gate,
    failure: f.real.failure,
    now: f.pi.now,
    create: f.caps.create,
    observe: f.caps.observe,
    admit: async () => {},
  };
  const report = await runBackupV2ControllerCycle(
    f.pi,
    f.caps.bridge,
    "scheduled",
    cycleCaps,
  );
  assert(!f.files.has(GATE_PATH));
  assert(f.retired);
  equal(
    report.maintenance?.retention?.reason,
    "B2_RETENTION_SOURCE_FREE_SPACE",
  );
  equal(report.maintenance?.retention?.freeSpace?.requiredBytes, 1331650560);
});

Deno.test("an unreadable post-retention control blocks the same cycle's capture", async () => {
  const f = await failedPruneStartFixture();
  f.files.delete(GATE_PATH);
  const originalRead = f.pi.private.read;
  let retentionReads = 0;
  f.pi.private.read = async (path: string) => {
    if (
      path === B2_RETENTION_CONTROL_PATH &&
      retentionReads++ > 0
    ) throw new Error("malformed retention control");
    return await originalRead(path);
  };
  let admitted = false;
  const cycleCaps: BackupV2ControllerCapabilities = {
    ...f.caps,
    gate: f.real.gate,
    failure: f.real.failure,
    now: f.pi.now,
    create: f.caps.create,
    observe: f.caps.observe,
    admit: async () => {
      admitted = true;
    },
  };
  const report = await runBackupV2ControllerCycle(
    f.pi,
    f.caps.bridge,
    "scheduled",
    cycleCaps,
  );
  equal(f.launches, 0);
  assert(!admitted);
  assert(report.status !== "WORKER");
});

Deno.test("a foreign pending prune gate is not replaced by the proof's gate", async () => {
  const f = await failedPruneStartFixture();
  const foreign = retentionControl(
    settings(END, { jobUuid: uuid(91), gateIndex: 92 }),
  ).gate;
  assert(foreign.gateId !== f.pending.gateId);
  f.files.set(GATE_PATH, foreign);
  const cycleCaps: BackupV2ControllerCapabilities = {
    ...f.caps,
    gate: f.real.gate,
    failure: f.real.failure,
    now: f.pi.now,
    create: f.caps.create,
    observe: f.caps.observe,
    admit: async () => {},
  };
  const report = await runBackupV2ControllerCycle(
    f.pi,
    f.caps.bridge,
    "scheduled",
    cycleCaps,
  );
  equal(
    JSON.stringify(f.files.get(GATE_PATH)),
    JSON.stringify(foreign),
  );
  assert(!f.retired);
  assert(report.maintenance?.retention?.healthy === false);
});

Deno.test({
  name:
    "December 4 retention start failure settles once, alerts free bytes, and admits both streams",
  ignore: !canUseBackupTestFixtures,
  fn: () =>
    withBackupTestFixture("dec4-retention-start", async (stateDirectory) => {
      const f = await failedPruneStartFixture();
      // The previous process wrote the proof and died before the control.
      f.files.set(f.proofPath, f.proof);
      const messages: string[] = [];
      const request: typeof fetch = (input, init) => {
        const body = String(init?.body);
        messages.push(body);
        return Promise.resolve(Response.json({
          id: "fixture",
          event: "message",
          topic: new URL(String(input)).pathname.slice(1),
          message: body,
        }));
      };
      const oracleState = f.files.get(".private/backup-runtime.json");
      let oracleAdmitted = false;
      const oracleScheduler = () => {
        if (f.files.has(GATE_PATH)) {
          throw new Error("Oracle scheduler is fenced by the prune gate");
        }
        assertBackblazeLaunchAllowed(oracleState, undefined);
        oracleAdmitted = true;
      };
      await rejects(() => oracleScheduler());
      let backblazeAdmitted = false;
      const cycleCaps: BackupV2ControllerCapabilities = {
        ...f.caps,
        gate: f.real.gate,
        failure: f.real.failure,
        now: f.pi.now,
        create: f.caps.create,
        observe: f.caps.observe,
        admit: async () => {
          assert(!f.files.has(GATE_PATH));
          assertBackblazeLaunchAllowed(oracleState, undefined);
          backblazeAdmitted = true;
        },
      };
      const dispatch = () =>
        runScheduledBackblaze(
          () =>
            runBackupV2ControllerCycle(
              f.pi,
              f.caps.bridge,
              "scheduled",
              cycleCaps,
            ),
          (observations) =>
            notifyBackupAlerts(observations, {
              now: f.pi.now(),
              request,
              stateDirectory,
            }),
        );
      const first = await dispatch();
      assert(!f.files.has(GATE_PATH));
      assert(f.retired);
      const control = f.files.get(
        B2_RETENTION_CONTROL_PATH,
      ) as BackupV2RetentionControl;
      equal(control.phase, "PLAN_BLOCKED");
      equal(control.failure?.reason, "B2_RETENTION_SOURCE_FREE_SPACE");
      equal(control.failure?.freeSpace?.availableBytes, 0);
      equal(control.failure?.freeSpace?.requiredBytes, 1331650560);
      equal(
        first.maintenance?.retention?.reason,
        "B2_RETENTION_SOURCE_FREE_SPACE",
      );
      equal(messages.length, 1);
      assert(messages[0].includes("B2_RETENTION_SOURCE_FREE_SPACE"));
      assert(
        messages[0].includes(
          "VPS free space 0 bytes (0 bytes); required 1.24 GiB (1331650560 bytes).",
        ),
      );
      assert(!backblazeAdmitted);
      oracleScheduler();
      assert(oracleAdmitted);
      f.setNow(Date.parse(END) + 7 * 24 * 60 * 60_000);
      await dispatch();
      assert(backblazeAdmitted);
    }),
});

Deno.test("a stalled retention plan is cancelled with proof before a due capture", async () => {
  const s = settings();
  const initial = retentionControl(s);
  let control: BackupV2RetentionControl = {
    ...initial,
    phase: "RUNNING",
    gate: bound(initial.gate),
    dispatch: {
      gateId: initial.gate.gateId,
      dispatchedAtUtc: new Date(Date.parse(END) - 60 * 60_000).toISOString(),
    },
  };
  let live: BackupV2Gate | null = control.gate;
  const calls: string[] = [];
  const stalled = {
    ...observation(control.gate),
    unit: "RUNNING" as const,
    status: {
      ...status(control.gate, "PREFLIGHT"),
      lease: {
        observedMonotonicMs: 10,
        usefulProgressAtMs: 0,
        usefulProgressExpiresAtMs: 0,
        retryEpisode: null,
      },
    },
  };
  const cleared =
    `${PIP_JOB_EVIDENCE_PATH}/${control.gate.envelope.request.jobId}/v2-${control.gate.gateId}-${
      control.gate.custody!.invocationId
    }-cleared.json`;
  const pi = {
    now: () => new Date(END),
    private: {
      read: async (path: string) =>
        path === B2_RETENTION_CONTROL_PATH
          ? structuredClone(control)
          : path === cleared
          ? {
            gate: control.gate,
            proof: stalled,
            cancellation: true,
            recordedAtUtc: END,
            exactStop: {
              unitName: control.gate.unitName,
              invocationId: control.gate.custody!.invocationId,
              sourceBootId: control.gate.sourceBootId,
              completed: true,
              code: 0,
            },
          }
          : undefined,
      write: async (path: string, value: unknown) => {
        if (path !== B2_RETENTION_CONTROL_PATH) return;
        control = structuredClone(value) as BackupV2RetentionControl;
        calls.push(`save:${control.phase}`);
      },
    },
    remote: { root: async () => ({ stdout: "", code: 0, stderr: "" }) },
  } as unknown as PiDeps;
  const caps: BackupV2ControllerCapabilities = {
    ...fixture().deps,
    now: () => new Date(END),
    observe: async () => structuredClone(stalled),
    acknowledge: async () => {
      calls.push("ack");
    },
    gate: {
      read: async () => live,
      replace: async (expected, next) => {
        equal(live, expected);
        live = next;
        calls.push(next ? "gate" : "clear");
      },
      cleared: async () => false,
      abandon: async () => {},
    },
    cancel: async () => {
      calls.push("cancel");
      return "SETTLED";
    },
  };
  const report = await runBackupV2RetentionCycle(
    {
      schemaVersion: 2,
      format: "backup-v2-controller",
      legacy: { schemaVersion: 1, catalog: [] },
      job: null,
      catalog: [],
    },
    pi,
    caps,
    "scheduled",
    {
      proveIdle: async () => {},
      installRuntime: async () => {},
      readPlan: async () => {},
    },
  );
  equal(report?.status, "B2_RETENTION_PLAN_BLOCKED");
  equal(report?.reason, "B2_RETENTION_PLAN_STALLED");
  assert(live === null);
  assert(calls.includes("cancel") && calls.includes("clear"));
  assert(control.phase === "PLAN_BLOCKED" && control.result === null);
  equal(control.failure?.reason, "B2_RETENTION_PLAN_STALLED");
  assert(control.failure!.retryAfterUtc > END);
});

Deno.test("capture capacity refusal names exact VPS free and required bytes", async () => {
  const f = fixture();
  const gate = bound(settings().workerGate);
  const sourceStatus = status(gate, "CANCELLATION_BLOCKED");
  const failure = {
    schemaVersion: 1,
    format: "backup-v2-failure",
    observedAtUtc: sourceStatus.updatedAtUtc,
    observedMonotonicMs: 10,
    identity: gate.custody,
    reason: "OBSERVATION_OR_NOTIFICATION_UNPROVED",
    stage: "capacity",
    errorClass: "BackupV2CapacityGuardError",
    kind: "FREE_SPACE",
    observation: {
      capacity: {
        availableBytes: 0,
        allocatedWorkspaceBytes: 10526720,
      },
    },
  };
  const pi = {
    private: {
      read: async (path: string) =>
        path === DEPLOYMENT_PATH
          ? {
            sourceRevision: gate.envelope.request.sourceRevision,
            recipientSha256: gate.envelope.request.recipientSha256,
            recipientFingerprint: gate.envelope.request.recipientFingerprint,
          }
          : undefined,
      write: async () => {},
    },
    remote: {
      root: async (script: string) =>
        script.includes("readBackupV2WorkerFailure")
          ? { stdout: JSON.stringify(failure), code: 0, stderr: "" }
          : { stdout: "", code: 0, stderr: "" },
    },
  } as unknown as PiDeps;
  const capacity = await realBackupV2ControllerCapabilities(
    pi,
    f.deps.bridge,
  ).failure.capacity(gate, sourceStatus);
  assert(capacity);
  equal(capacity.availableBytes, 0);
  equal(capacity.allocatedWorkspaceBytes, 10526720);
  equal(capacity.requiredBytes, 1331650560);
  const { state } = await launched();
  state.job!.phase = "FAILED";
  state.job!.capacityFailure = capacity;
  state.job!.workerStatus = status(state.job!.workerGate, "FAILED");
  const report = backupV2ControllerReport(state, new Date(END));
  equal(report.reason, "B2_BACKUP_SOURCE_FREE_SPACE");
  equal(report.freeSpace?.requiredBytes, 1331650560);
});

Deno.test("a prune launch that never created a unit or artifact is settled as never started", async () => {
  const s = settings();
  const initial = retentionControl(s);
  let control: BackupV2RetentionControl = {
    ...initial,
    phase: "RUNNING",
    dispatch: {
      gateId: initial.gate.gateId,
      dispatchedAtUtc: new Date(Date.parse(END) - 60 * 60_000).toISOString(),
    },
  };
  let live: BackupV2Gate | null = initial.gate;
  let abandoned = false;
  const pi = {
    now: () => new Date(END),
    private: {
      read: async (path: string) =>
        path === B2_RETENTION_CONTROL_PATH
          ? structuredClone(control)
          : path === DEPLOYMENT_PATH
          ? {
            sourceRevision: s.envelope.request.sourceRevision,
            recipientSha256: s.envelope.request.recipientSha256,
            recipientFingerprint: s.envelope.request.recipientFingerprint,
          }
          : undefined,
      write: async (path: string, value: unknown) => {
        if (path === B2_RETENTION_CONTROL_PATH) {
          control = structuredClone(value) as BackupV2RetentionControl;
        }
      },
    },
    remote: {
      root: async (script: string) =>
        script.includes("proveBackupV2PruneNeverStarted")
          ? { stdout: "NEVER_STARTED\n", code: 0, stderr: "" }
          : { stdout: "", code: 0, stderr: "" },
    },
  } as unknown as PiDeps;
  const caps: BackupV2ControllerCapabilities = {
    ...fixture().deps,
    now: () => new Date(END),
    gate: {
      read: async () => live,
      replace: async () => {},
      cleared: async () => false,
      abandon: async (gate) => {
        equal(live, gate);
        live = null;
        abandoned = true;
      },
    },
  };
  const report = await runBackupV2RetentionCycle(
    {
      schemaVersion: 2,
      format: "backup-v2-controller",
      legacy: { schemaVersion: 1, catalog: [] },
      job: null,
      catalog: [],
    },
    pi,
    caps,
    "scheduled",
    {
      proveIdle: async () => {},
      installRuntime: async () => {},
      readPlan: async () => {},
    },
  );
  equal(report?.status, "B2_RETENTION_PLAN_BLOCKED");
  equal(report?.reason, "B2_RETENTION_LAUNCH_FAILED");
  assert(abandoned && live === null);
  assert(control.phase === "PLAN_BLOCKED");
  equal(control.failure?.reason, "B2_RETENTION_LAUNCH_FAILED");
  assert(control.failure!.retryAfterUtc > END);
});

async function acceptedRetentionFixture() {
  const { f, state, gate } = await verifying();
  f.observation = completeObservation(gate, verifiedResult(state), "ACCEPTED");
  const settled = await stepBackupV2Controller(state, f.deps);
  const accepted = await stepBackupV2Controller(settled, f.deps);
  assert(accepted.job?.phase === "COMPLETE");
  const s = settings(END, { jobUuid: uuid(51), gateIndex: 52 });
  const recipient = new Uint8Array([4, 2]);
  const initial = retentionControl(s);
  initial.input.snapshot.catalog = accepted.catalog;
  const source = {
    instanceId: "ocid1.instance.oc1..aaaa",
    bootVolumeId: "ocid1.bootvolume.oc1..aaaa",
    rootVolumeId: "ocid1.volume.oc1..aaaa",
    compartmentId: "ocid1.compartment.oc1..aaaa",
    region: "us-ashburn-1",
  };
  const previousPair = {
    suffix: "20261011T050000Z",
    bootId: "ocid1.bootvolumebackup.oc1..bbbb",
    rootId: "ocid1.volumebackup.oc1..bbbb",
  };
  const files = new Map<string, unknown>([
    [CONTROLLER_STATE_PATH, accepted],
    [".private/backup-runtime.json", {
      policy: {
        source,
        acceptedPair: previousPair,
        retainPreviousPair: true,
        allowFifthSlot: true,
        standingApproval: {
          source,
          approvedAtUtc: START,
          exactOperation: "weekly paired backup rotation",
        },
      },
      cycle: {
        source,
        previousPair,
        suffix: "20261018T050000Z",
        phase: "complete",
        createdAtUtc: START,
        updatedAtUtc: END,
        sourceAcceptedAtUtc: END,
      },
    }],
    [B2_RETENTION_CONTROL_PATH, initial],
    [B2_RETENTION_POLICY_PATH, { execute: true }],
    [B2_CONFIG_PATH, { ...s.B2Settings, sources: s.captureSettings.sources }],
    [DEPLOYMENT_PATH, {
      sourceRevision: s.envelope.request.sourceRevision,
      recipientSha256: backupV2ArtifactSha256(recipient),
      recipientFingerprint: s.envelope.request.recipientFingerprint,
    }],
    [
      `${PIP_JOB_EVIDENCE_PATH}/${accepted.job.settings.envelope.request.jobId}/v2-scratch-cleanup.json`,
      {},
    ],
  ]);
  const out = (stdout = "", code = 0) => ({ stdout, code, stderr: "" });
  let now = new Date(END), launches = 0;
  const pi = {
    now: () => now,
    lock: <T>(_path: string, run: () => Promise<T>) => run(),
    sleep: async () => {},
    private: {
      read: async (path: string) => structuredClone(files.get(path)),
      readBytes: async (path: string) =>
        path === RECIPIENT_PATH
          ? recipient
          : path.includes("/roots/")
          ? backupV2ArtifactBytes(accepted.job!.verified!.protectedGraph)
          : undefined,
      readText: async () => s.captureSettings.exclusionsText,
      write: async (path: string, value: unknown) => {
        files.set(path, structuredClone(value));
      },
    },
    remote: {
      root: async (script: string) => {
        if (script.includes("SOURCE_IDLE")) return out("SOURCE_IDLE\n");
        if (script.includes("discoverBackupV2SourceGates")) {
          return out(
            JSON.stringify({
              sourceBootId: s.workerGate.sourceBootId,
              gates: [],
              unresolvedPuts: [],
            }),
          );
        }
        if (script.includes("missingBackupV2ProtectionFiles")) {
          return out("[]\n");
        }
        if (script.includes("systemd-run")) launches++;
        return out();
      },
    },
  } as unknown as PiDeps;
  const caps: BackupV2ControllerCapabilities = {
    ...f.deps,
    now: pi.now,
    create: async (periodKey) =>
      settings(now.toISOString(), {
        jobUuid: uuid(61),
        periodKey,
        gateIndex: 62,
      }),
    observe: async (gate) =>
      launches ? observation(gate) : {
        ...observation(gate),
        unit: "ABSENT",
        identity: null,
        tree: null,
        status: null,
      },
  };
  return {
    accepted,
    initial,
    files,
    pi,
    caps,
    out,
    setNow: (time: number) => {
      now = new Date(time);
    },
    get launches() {
      return launches;
    },
  };
}

async function failedPruneStartFixture() {
  const f = await acceptedRetentionFixture();
  const { initial, files, pi, caps } = f;
  const pending = initial.gate;
  const sourceGate = bound(pending);
  const dispatchTime = Date.parse(END) - 2 * 24 * 60 * 60_000;
  const control: BackupV2RetentionControl = {
    ...initial,
    phase: "RUNNING",
    gate: pending,
    dispatch: {
      gateId: pending.gateId,
      dispatchedAtUtc: new Date(dispatchTime).toISOString(),
    },
  };
  files.set(B2_RETENTION_CONTROL_PATH, control);
  files.set(GATE_PATH, pending);
  const sourceStatus = status(sourceGate, "CANCELLATION_BLOCKED");
  const stopped = {
    ...observation(sourceGate),
    unit: "FAILED" as const,
    status: sourceStatus,
    statusSha256: backupV2ArtifactSha256(backupV2ArtifactBytes(sourceStatus)),
    resultBytes: null,
    nativeCustodySha256: SHA,
    managerNamespaceReferences: 0,
    tree: {
      ...observation(sourceGate).tree!,
      mainPid: 0,
      controlPid: 0,
      cgroupPopulated: false,
      descendants: 0,
      sourceLockFree: true,
      namespaceReferences: 0,
    },
  };
  const failure = {
    schemaVersion: 1,
    format: "backup-v2-failure",
    observedAtUtc: sourceStatus.updatedAtUtc,
    observedMonotonicMs: 10,
    identity: sourceGate.custody,
    reason: "OBSERVATION_OR_NOTIFICATION_UNPROVED",
    stage: "capacity",
    errorClass: "BackupV2CapacityGuardError",
    kind: "FREE_SPACE",
    observation: {
      capacity: {
        availableBytes: 0,
        allocatedWorkspaceBytes: 10526720,
      },
    },
  };
  let retired = false;
  const original = pi.remote.root;
  pi.remote.root = async (script) => {
    if (script.includes("-request.json")) {
      return f.out(JSON.stringify(initial.input));
    }
    if (script.includes("readBackupV2FailedPruneStart")) {
      return f.out(JSON.stringify({
        gate: sourceGate,
        invocationId: sourceGate.custody!.invocationId,
        unitResult: "timeout",
        failure,
        gateSha256: "a".repeat(64),
        failureSha256: "b".repeat(64),
      }));
    }
    if (script.includes("observeBackupV2Kernel")) {
      return f.out(JSON.stringify(stopped));
    }
    if (script.includes('printf "%s %s\\n" "$result" "$native"')) {
      return f.out(`timeout ${SHA}`);
    }
    if (script.includes("reset-failed --")) {
      retired = true;
      return f.out();
    }
    if (
      script.includes("list-units --all --type=service") &&
      script.includes(pending.unitName)
    ) {
      return f.out(retired ? "" : `${pending.unitName} loaded failed failed\n`);
    }
    if (script.includes("list-jobs --no-legend")) return f.out("");
    if (script.includes("removeBackupV2RuntimeLease")) return f.out();
    return await original(script);
  };
  const removed: string[] = [];
  const real = realBackupV2ControllerCapabilities(
    pi,
    caps.bridge,
    async (path) => {
      removed.push(path);
      assert(files.delete(path));
    },
  );
  const proofPath =
    `${PIP_JOB_EVIDENCE_PATH}/${pending.envelope.request.jobId}/v2-${pending.gateId}-${
      sourceGate.custody!.invocationId
    }-cleared.json`;
  const proof = {
    gate: sourceGate,
    proof: { ...stopped, resultBytes: null },
    cancellation: true,
    failure: {
      result: "timeout",
      statusSha256: backupV2ArtifactSha256(
        backupV2ArtifactBytes(sourceStatus),
      ),
      nativeCustodySha256: SHA,
    },
    recordedAtUtc: END,
    exactStop: {
      unitName: sourceGate.unitName,
      invocationId: sourceGate.custody!.invocationId,
      sourceBootId: sourceGate.sourceBootId,
      completed: true,
      code: 0,
    },
  };
  return {
    ...f,
    pending,
    sourceGate,
    control,
    sourceStatus,
    stopped,
    failure,
    original,
    real,
    proofPath,
    proof,
    removed,
    get retired() {
      return retired;
    },
  };
}

Deno.test("scheduled dispatch proves and retires the old pinned PLAN failure before a new PLAN", async () => {
  for (
    const method of [
      "scheduled",
      "staged",
      "changed-journal",
      "unproved-absent",
      "generic-idle",
      "generic-loaded",
      "contradictory-receipt",
    ] as const
  ) {
    const f = await acceptedRetentionFixture();
    const { initial, files, pi, caps, out } = f;
    const gate = bound(initial.gate);
    const generic = method === "generic-idle" || method === "generic-loaded";
    const observed = generic
      ? observation(gate)
      : completeObservation(gate, {}, "CLEANED");
    if (!generic) {
      observed.unit = "FAILED";
      observed.status = status(gate, "CANCELLATION_BLOCKED");
      observed.statusSha256 = backupV2ArtifactSha256(
        backupV2ArtifactBytes(observed.status),
      );
      observed.resultBytes = null;
    }
    const proof =
      `${PIP_JOB_EVIDENCE_PATH}/${gate.envelope.request.jobId}/v2-${gate.gateId}-${
        gate.custody!.invocationId
      }-cleared.json`;
    const old = {
      ...initial,
      gate,
      phase: "PLAN_BLOCKED",
      cancellationBlockedReason: generic
        ? "SOURCE_TERMINAL_RESULT_MISSING"
        : "SOURCE_STATUS_CANCELLATION_BLOCKED",
    };
    files.set(B2_RETENTION_CONTROL_PATH, old);
    files.set(proof, {
      gate,
      proof: observed,
      cancellation: true,
      recordedAtUtc: END,
      exactStop: {
        unitName: gate.unitName,
        invocationId: method === "contradictory-receipt"
          ? "3".repeat(32)
          : gate.custody!.invocationId,
        sourceBootId: gate.sourceBootId,
        code: 0,
        completed: true,
      },
    });
    let loaded = !["unproved-absent", "generic-idle", "contradictory-receipt"]
      .includes(method);
    const original = pi.remote.root;
    const events: string[] = [];
    const previews: boolean[] = [];
    pi.remote.root = async (script) => {
      if (script.includes("-request.json")) {
        return out(JSON.stringify(initial.input));
      }
      if (script.includes("SOURCE_IDLE") && loaded) return out("", 1);
      if (script.includes("reset-failed --")) {
        assert(
          script.includes(gate.unitName) &&
            script.includes(gate.custody!.invocationId),
        );
        assert(script.includes(gate.sourceBootId) && script.includes(SHA));
        if (loaded) events.push("retired");
        loaded = false;
        return out();
      }
      if (script.includes("removeBackupV2RuntimeLease")) return out();
      if (script.includes('printf "%s %s\\n" "$result" "$native"')) {
        return loaded ? out(`timeout ${SHA}\n`) : out("", 1);
      }
      if (script.includes("observeBackupV2Kernel")) {
        assert(
          script.includes(gate.envelope.request.sourceRevision) &&
            script.includes(gate.custody!.invocationId),
        );
        if (script.includes("DENO_DIR='/proc/self'")) {
          assert(
            !script.includes("--allow-write") && script.includes("/proc/locks"),
          );
          assert(script.includes(`allowLoadedFailure = ${loaded}`));
          previews.push(loaded);
        }
        return out(JSON.stringify({
          ...observed,
          unit: "ABSENT",
          nativeCustodySha256: method === "changed-journal"
            ? "b".repeat(64)
            : SHA,
        }));
      }
      if (script.includes("systemd-run")) events.push("launched");
      return await original(script);
    };
    const real = realBackupV2ControllerCapabilities(pi, caps.bridge);
    caps.gate = real.gate;
    caps.failure = real.failure;
    if (loaded) {
      await rejects(() =>
        proveBackblazeSourceIdle(pi.remote, { proveLoadedUnits: true })
      );
    } else {
      await proveBackblazeSourceIdle(pi.remote, { proveLoadedUnits: true });
    }
    if (method === "staged" || generic) {
      const binding = {
        jobId: gate.envelope.request.jobId,
        gateId: gate.gateId,
        requestSha256: gate.envelope.requestSha256,
        sourceRevision: gate.envelope.request.sourceRevision,
        invocationId: gate.custody!.invocationId,
        transactionId: initial.input.transactionId,
      };
      const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor;
      new AsyncFunction(backupV2ObservationProgram(gate, {}, "failed-prune"));
      if (generic) {
        await rejects(() => reconcileBackupV2PrunePlan(binding, pi));
      } else {
        await rejects(() =>
          reconcileBackupV2PrunePlan(
            { ...binding, transactionId: uuid(19) },
            pi,
            caps,
          )
        );
        equal(
          await reconcileBackupV2PrunePlan(binding, pi),
          "B2_FAILED_PRUNE_BINDING_PROVED",
        );
        assert(loaded && !events.length);
        equal(
          await reconcileBackupV2PrunePlan(binding, pi, caps),
          "B2_FAILED_PRUNE_RETIRED",
        );
        assert(!loaded);
        equal(
          await reconcileBackupV2PrunePlan(binding, pi),
          "B2_FAILED_PRUNE_BINDING_PROVED",
        );
        equal(previews, [true, true, false]);
        await proveBackblazeSourceIdle(pi.remote, { proveLoadedUnits: true });
      }
    }
    const report = await runBackupV2ControllerCycle(
      pi,
      caps.bridge,
      "scheduled",
      caps,
    );
    assert(report.healthy && report.status.startsWith("B2_BACKUP_CURRENT:"));
    if (
      [
        "changed-journal",
        "unproved-absent",
        "generic-loaded",
        "contradictory-receipt",
      ].includes(method)
    ) {
      equal(
        report.maintenance?.retention?.reason,
        "B2_RETENTION_CUSTODY_UNPROVED",
      );
      assert(
        loaded ===
            (method === "changed-journal" || method === "generic-loaded") &&
          f.launches === 0,
      );
      equal(events, []);
      equal(files.get(B2_RETENTION_CONTROL_PATH), old);
    } else {
      equal(events, generic ? ["launched"] : ["retired", "launched"]);
      const next = files.get(
        B2_RETENTION_CONTROL_PATH,
      ) as BackupV2RetentionControl;
      assert(
        next.phase === "RUNNING" && next.gate.custody &&
          next.input.stage === "PLAN",
      );
      assert(
        next.input.transactionId !== initial.input.transactionId &&
          next.gate.gateId !== gate.gateId,
      );
      equal(next.input.snapshot.catalog, f.accepted.catalog);
      equal(
        [...files.keys()].some((path) => path.startsWith(proof + ".prior-")),
        !generic,
      );
      assert(!loaded && f.launches === 1);
    }
  }
});

Deno.test("scheduled terminal plans replan aged unaccepted uploads after a healthy capture", async () => {
  for (const phase of ["PLAN_ONLY", "COMPLETE", "PLAN_BLOCKED"] as const) {
    for (const pendingAges of [true, false]) {
      const f = await acceptedRetentionFixture();
      const { initial, files, accepted, pi, caps } = f;
      const current = accepted.job!;
      const acceptedEntry = accepted.catalog[0];
      assert(acceptedEntry.format === "backup-v2");
      const policy = { ...DEFAULT_BACKUP_V2_RETENTION_POLICY, execute: true };
      initial.anchor = backupV2ArtifactSha256(backupV2ArtifactBytes({
        accepted: [
          acceptedEntry.envelope.request.captureId,
          acceptedEntry.acceptedAtUtc,
        ],
        job: [current.settings.envelope.requestSha256, current.phase],
        policy,
      }));
      initial.input.snapshot.policy = policy;
      initial.gate = bound(initial.gate);
      initial.phase = phase;
      const summary: BackupV2RetentionSummary = {
        keptGenerations: 1,
        damagedCaptureIds: [],
        bucketBytes: 100,
        categories: Object.fromEntries(
          B2_RETENTION_CATEGORIES.map((category) => [category, {
            objects: category === "UNACCEPTED_V2" && pendingAges ? 1 : 0,
            bytes: category === "UNACCEPTED_V2" && pendingAges ? 50 : 0,
            plannedObjects: 0,
            plannedBytes: 0,
          }]),
        ) as BackupV2RetentionSummary["categories"],
        blockReason: phase === "PLAN_BLOCKED" ? "IDENTITY_CHANGED" : null,
        deletedObjects: 0,
        deletedBytes: 0,
        reconciledAbsentObjects: 0,
        reconciledAbsentBytes: 0,
      };
      const result = {
        schemaVersion: 2 as const,
        format: "backup-v2-prune-result" as const,
        gate: initial.gate,
        transactionId: initial.input.transactionId,
        stage: "PLAN" as const,
        state: "PLAN_PROVED" as const,
        plan: { sha256: SHA, digest: SHA, bytes: 51 },
        retainedCaptureIds: [acceptedEntry.envelope.request.captureId],
        retiredCaptureIds: [],
        obsoleteLegacyCaptureIds: [],
        summary,
        finishedAtUtc: END,
        nativeCustodySha256: SHA,
      };
      initial.plannedResult = result;
      initial.result = phase === "COMPLETE"
        ? { ...result, stage: "EXECUTE", state: "COMPLETE" }
        : result;
      if (phase === "COMPLETE") {
        initial.input.stage = "EXECUTE";
        initial.input.plan = result.plan;
      }
      files.set(B2_RETENTION_CONTROL_PATH, initial);
      const then = Date.parse(initial.input.snapshot.plannedAtUtc) +
        policy.orphanGraceHours * 3_600_000;
      f.setNow(then - 1);
      const early = await runBackupV2ControllerCycle(
        pi,
        caps.bridge,
        "scheduled",
        caps,
      );
      assert(early.maintenance?.retention?.healthy);
      if (phase === "PLAN_BLOCKED") {
        assert(f.launches === 1);
        const next = files.get(
          B2_RETENTION_CONTROL_PATH,
        ) as BackupV2RetentionControl;
        assert(
          next.input.stage === "PLAN" &&
            next.input.transactionId !== initial.input.transactionId,
        );
        continue;
      }
      assert(f.launches === 0);
      equal(files.get(B2_RETENTION_CONTROL_PATH), initial);
      f.setNow(then);
      await runBackupV2ControllerCycle(pi, caps.bridge, "scheduled", caps);
      equal(f.launches, pendingAges ? 1 : 0);
      const next = files.get(
        B2_RETENTION_CONTROL_PATH,
      ) as BackupV2RetentionControl;
      if (pendingAges) {
        assert(
          next.input.stage === "PLAN" &&
            next.input.transactionId !== initial.input.transactionId,
        );
        equal(next.input.snapshot.policy, policy);
      } else equal(next, initial);
    }
  }
});

Deno.test("retention execution needs a current explicit boolean policy", async () => {
  equal(
    backupV2RetentionPolicy(undefined).policy,
    DEFAULT_BACKUP_V2_RETENTION_POLICY,
  );
  equal(backupV2RetentionPolicy({ execute: true }).policy.execute, true);
  equal(backupV2RetentionPolicy({ execute: true }, true).policy.execute, false);
  await rejects(() => backupV2RetentionPolicy({ execute: "true" }));
  await rejects(() => backupV2RetentionPolicy({ enabled: true }));
  await rejects(() => backupV2RetentionPolicy({ keepAccepted: 0 }));
  equal(
    backupV2RetentionPolicy({ maxDeleteFraction: 0.5, execute: true }).policy,
    { ...DEFAULT_BACKUP_V2_RETENTION_POLICY, execute: true },
  );
});

Deno.test({
  name:
    "Pi publishes exact bounded plan pages privately and rejects changed or truncated copies",
  ignore: !canUseBackupTestFixtures,
  async fn() {
    await withBackupTestFixture("retention-plan", async (dir) => {
      const bytes = new Uint8Array(B2_RETENTION_PAGE_BYTES + 37).fill(1);
      bytes[0] = 3;
      const reference = {
        sha256: backupV2ArtifactSha256(bytes),
        bytes: bytes.length,
        digest: SHA,
      };
      const path = `${dir}/run/plan.json`, pages: number[] = [];
      await rejects(() =>
        persistPrivateRetentionPlan(
          path,
          reference,
          async () => bytes.subarray(0, 1),
        )
      );
      await rejects(() => Deno.stat(path));
      await persistPrivateRetentionPlan(path, reference, async (offset) => {
        pages.push(offset);
        return bytes.slice(offset, offset + B2_RETENTION_PAGE_BYTES);
      });
      equal(pages, [0, B2_RETENTION_PAGE_BYTES]);
      equal((await Deno.stat(path)).mode! & 0o777, 0o600);
      await persistPrivateRetentionPlan(path, reference);
      await rejects(() =>
        persistPrivateRetentionPlan(path, { ...reference, sha256: SHA })
      );
      assert(
        backupV2ArtifactSha256(await Deno.readFile(path)) === reference.sha256,
      );
    });
  },
});

Deno.test("verification work bounds cover replay without enlarging source admission", () => {
  const progress = new BackupV2WorkerProgress(), gib = 1024 ** 3;
  for (const pass of [1, 2]) {
    progress.verification({
      role: "root",
      pass,
      kind: "compressedPlaintext",
      bytes: 200 * gib,
    });
    progress.verification({
      role: "root",
      pass,
      kind: "decoded",
      bytes: 600 * gib,
    });
  }
  const value = progress.snapshot(1);
  equal(value.decodedBytes, 1200 * gib);
  equal(value.decryptedBytes, 400 * gib);
  equal(value.compressionInputBytes, 0);
});

Deno.test("initial persistence samples time after asynchronous request creation", async () => {
  const f = fixture();
  let clock = Date.parse(END);
  f.deps.now = () => new Date(clock);
  f.deps.create = async () => {
    clock += 1000;
    return settings(new Date(clock).toISOString());
  };
  const state = await stepBackupV2Controller(legacy(), f.deps);
  equal(state.job!.updatedAtUtc, new Date(clock).toISOString());
  equal(
    state.job!.settings.envelope.request.requestedAtUtc,
    state.job!.updatedAtUtc,
  );
});

function runningRetentionControl() {
  const control = retentionControl();
  control.phase = "RUNNING";
  control.gate = bound(control.gate);
  control.dispatch = {
    gateId: control.gate.gateId,
    dispatchedAtUtc: END,
  };
  return control;
}

function retentionCycleFixture(control: BackupV2RetentionControl) {
  const state: BackupV2ControllerState = {
    schemaVersion: 2,
    format: "backup-v2-controller",
    legacy: { schemaVersion: 1, catalog: [] },
    job: null,
    catalog: [],
  };
  let now = new Date(END);
  const pi = {
    now: () => now,
    private: {
      read: async (path: string) =>
        path === B2_RETENTION_CONTROL_PATH
          ? structuredClone(control)
          : undefined,
      write: async (path: string, value: unknown) => {
        if (path === B2_RETENTION_CONTROL_PATH) {
          control = structuredClone(value) as BackupV2RetentionControl;
        }
      },
    },
    remote: {
      root: async () => ({ code: 0, stdout: "", stderr: "" }),
    },
    sleep: async () => {},
  } as unknown as PiDeps;
  return {
    state,
    pi,
    setNow: (value: Date) => {
      now = value;
    },
    get control() {
      return control;
    },
  };
}

Deno.test("retention startup status without useful progress is pending inside dispatch grace", async () => {
  for (const phase of ["PREFLIGHT", "PRUNING"] as const) {
    const control = runningRetentionControl();
    const cycle = retentionCycleFixture(control);
    const observed = observation(control.gate);
    observed.status = {
      ...status(control.gate, phase),
      lease: {
        observedMonotonicMs: 10,
        usefulProgressAtMs: 0,
        usefulProgressExpiresAtMs: 0,
        retryEpisode: null,
      },
    };
    const f = fixture();
    f.live = control.gate;
    const caps = {
      ...f.deps,
      observe: async () => structuredClone(observed),
      acknowledge: async () => {},
    } as BackupV2ControllerCapabilities;
    const io = {
      proveIdle: async () => {},
      installRuntime: async () => {},
      readPlan: async () => {},
    };
    const pending = await runBackupV2RetentionCycle(
      cycle.state,
      cycle.pi,
      caps,
      "scheduled",
      io,
    );
    assert(pending?.healthy);
    equal(pending?.status, "B2_RETENTION_PLAN_RUNNING");
    equal(pending?.reason, "B2_RETENTION_RECONCILIATION_PENDING");
    assert(!backupRetentionAlert(pending));
    cycle.setNow(new Date(Date.parse(END) + 300_001));
    const expired = await runBackupV2RetentionCycle(
      cycle.state,
      cycle.pi,
      caps,
      "scheduled",
      io,
    );
    assert(expired && !expired.healthy);
    equal(expired.reason, "B2_RETENTION_STATUS_UNPROVED");
    assert(backupRetentionAlert(expired));
  }
});

Deno.test("one unproved retention observation is pending and a second alerts", async () => {
  const control = runningRetentionControl();
  const cycle = retentionCycleFixture(control);
  let fail = true;
  const success = observation(control.gate);
  const f = fixture();
  f.live = control.gate;
  const caps = {
    ...f.deps,
    observe: async () => {
      if (fail) {
        throw new BackupV2SourceObservationError("SOURCE_ARTIFACT_CHANGED");
      }
      return structuredClone(success);
    },
    acknowledge: async () => {},
  } as BackupV2ControllerCapabilities;
  const run = () =>
    runBackupV2RetentionCycle(cycle.state, cycle.pi, caps, "scheduled", {
      proveIdle: async () => {},
      installRuntime: async () => {},
      readPlan: async () => {},
    });
  const pending = await run();
  assert(pending?.healthy);
  equal(pending?.reason, "SOURCE_ARTIFACT_CHANGED");
  assert(!backupRetentionAlert(pending));
  equal(cycle.control.observationFailure?.failures, 1);
  let refused: unknown;
  try {
    await run();
  } catch (error) {
    refused = error;
  }
  assert(refused instanceof BackblazeReportError);
  equal(refused.reason, "SOURCE_ARTIFACT_CHANGED");
  equal(cycle.control.observationFailure?.failures, 2);
  fail = false;
  const recovered = await run();
  assert(recovered?.healthy);
  equal(recovered?.reason, "B2_RETENTION_RECONCILIATION_PENDING");
  equal(cycle.control.observationFailure, undefined);
});

Deno.test("source observation failures carry a fixed retryable reason", async () => {
  const gate = bound(settings().workerGate);
  const failed = async (code: number, stderr: string) => {
    const remote = {
      root: () => Promise.resolve({ code, stdout: "", stderr }),
    };
    let error: unknown;
    try {
      await observeBackupV2Source(gate, remote, {}, true);
    } catch (caught) {
      error = caught;
    }
    assert(error instanceof BackupV2SourceObservationError);
    return error.reason;
  };
  equal(
    await failed(1, "error: Uncaught Error: Changed artifact\n"),
    "SOURCE_ARTIFACT_CHANGED",
  );
  equal(await failed(255, "Connection timed out\n"), "B2_SOURCE_UNREACHABLE");
  equal(
    await failed(1, "error: Uncaught Error: Backup kernel evidence absent\n"),
    "SOURCE_OBSERVATION_UNPROVED",
  );
});
