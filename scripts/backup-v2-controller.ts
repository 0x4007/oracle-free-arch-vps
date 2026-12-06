/** Bounded Pi reconciliation. Source work and its decrypt bridge have their own
 * managed leases; a controller attempt never owns their process lifetime. */
import { isDeepStrictEqual } from "node:util";
import {
  B2_REPORT_PATH,
  type BackblazeRunReport,
  backblazeScheduledClaim,
  BACKUP_BASE,
  BACKUP_RUNTIME_BASE,
  CONTROLLER_LOCK_PATH,
  CONTROLLER_STATE_PATH,
  type ControllerState,
  GATE_PATH,
  JOBS_RUNTIME_ROOT,
  loadDeployment,
  loadSourceConfig,
  MANIFEST_PATH,
  PI_CONTROLLER_CWD,
  type PiDeps,
  PIP_JOB_EVIDENCE_PATH,
  type PrivateSeam,
  proveBackblazeSourceIdle,
  PUBLIC_HOME_BASE,
  realPiDeps,
  realPrivateSeam,
  realRemoteRunner,
  realRemoteSeam,
  type ReleaseManifest,
  RELEASES_ROOT,
  type RemoteSeam,
  type SourceIdleOptions,
  validateCatalogEntry,
  validateControllerState,
  validateReleaseManifest,
  weekWindow,
  withinCatchUp,
} from "./backblaze-file-backup.ts";
import { ONLINE_RETRY_POLICY } from "./online-backup-contract.ts";
import {
  assertBackupV2StatusTransition,
  type BackupRuntimeCatalogEntry,
  type BackupV2Gate,
  type BackupV2Request,
  backupV2RequestSha256,
  type BackupV2Result,
  type BackupV2Status,
  validateBackupRuntimeCatalogEntry,
  validateBackupV2CatalogEntry,
  validateBackupV2Gate,
  validateBackupV2Result,
  validateBackupV2Status,
} from "./backup-v2-runtime-contract.ts";
import {
  backupV2ArtifactBytes,
  backupV2ArtifactSha256,
  backupV2ControlCacheDirectory,
  backupV2GateDirectory,
  type BackupV2PruneWorkerResult,
  type BackupV2VerifiedResult,
  type BackupV2WorkerSettings,
  validateBackupV2VerifiedResult,
  validateBackupV2WorkerSettings,
} from "./backup-v2-worker.ts";
import {
  type BackupV2SupervisorIdentity,
  backupV2SupervisorUnitProperties,
  type BackupV2TreeObservation,
  pollBackupV2Settlement,
  settleBackupV2Cancellation,
} from "./backup-v2-supervisor.ts";
import { backupV2RuntimeLeaseDirectory } from "./backup-v2-runtime-lease.ts";
import { BACKUP_V2_LIMITS, BACKUP_V2_PROFILE_ID } from "./backup-v2-profile.ts";
import {
  type BackupV2FreeSpaceFailure,
  parseBackupV2CapacityGuardFailure,
  validateBackupV2FreeSpaceFailure,
} from "./backup-v2-capacity.ts";
import type { BackupV2FailedPruneStartProof } from "./backup-v2-launch-proof.ts";
import { type CaptureSettings } from "./backblaze-capture.ts";
import { backupV2SourceConfigSha256 } from "./backup-v2-metadata.ts";
import {
  assertBackblazeLaunchAllowed,
  type BackupControllerGate,
  GATE_BACKUP_CGROUP_ROOT,
  GATE_BACKUP_SLICE,
  GATE_OWNER,
  GATE_REMOTE_HOST,
  GATE_SOURCE_LOCK_PATH,
  validateGate,
} from "./backblaze-controller-contract.ts";
import { shellQuote } from "./backup-guest.ts";
import {
  validateBackupV2ObjectRef,
  validateBackupV2PutIntent,
} from "./backup-v2-contract.ts";
import {
  type B2Settings,
  selectB2RetentionCredential,
} from "./backblaze-storage.ts";
import {
  type BackupV2RetentionJob,
  type BackupV2RetentionPolicy,
  DEFAULT_BACKUP_V2_RETENTION_POLICY,
  validateBackupV2RetentionJob,
  validateBackupV2RetentionPolicy,
  validateBackupV2RetiredRestic,
} from "./backup-v2-retention.ts";
import {
  B2_CATALOG_CONTROL_PATH,
  B2_CATALOG_DAMAGED_ALERT,
  B2_RETENTION_BACKOFF_PATH,
  B2_RETENTION_CONTROL_PATH,
  B2_RETENTION_KEY_PATH,
  B2_RETENTION_ORPHAN_ALERT,
  B2_RETENTION_PAGE_BYTES,
  B2_RETENTION_POLICY_PATH,
  type BackblazeMaintenanceMode,
  type BackblazeMaintenanceReports,
  type BackblazeMaintenanceResult,
  type BackupV2PiRetentionReport,
  type BackupV2RetentionBackoff,
  type BackupV2RetentionFailure,
  maintenanceFailure,
  persistPrivateRetentionPlan,
  publishMaintenanceReport,
  readBackblazeMaintenance,
  retentionOrphansFound,
  retentionTransactionPath,
  validateRetentionPlanReference,
  validateRetentionSummary,
} from "./backup-v2-retention-report.ts";
import {
  addBackblazeFailureReason,
  BackblazeReportError,
  backblazeReportExplanation,
  type BackblazeReportReason,
  type BackblazeRetryReport,
  knownBackupReportReason,
  reasonForBackblazeError,
  withBackblazeReportReason,
} from "./backup-v2-report-reasons.ts";
import type {
  BackupV2KernelObservation,
  BackupV2KernelObservationOptions,
} from "./backup-v2-kernel.ts";
import {
  BACKUP_V2_PROTECTION_CONTROL_BASE,
  BACKUP_V2_PROTECTION_SOURCE_BASE,
  backupV2ProtectionControlDirectory,
  type BackupV2ProtectionDescriptor,
  backupV2ProtectionPageName,
  backupV2ProtectionSourceDirectory,
  type BackupV2PruneInput,
  parseBackupV2ProtectionManifest,
  parseBackupV2ProtectionPage,
  validateBackupV2ProtectionDescriptor,
} from "./backup-v2-protection.ts";

export type BackupV2ControllerPhase =
  | "REQUESTED"
  | "WORKER"
  | "WORKER_SETTLED"
  | "VERIFY_REQUESTED"
  | "VERIFY"
  | "VERIFY_SETTLED"
  | "COMPLETE"
  | "FAILED"
  | "CANCELLATION_BLOCKED";
const cancellationBlockedReasons = [
  "LEGACY_CANCELLATION_UNCLASSIFIED",
  "SOURCE_BOOT_CHANGED",
  "SOURCE_UNIT_ABSENT",
  "SOURCE_UNIT_FAILED",
  "SOURCE_INVOCATION_UNPROVED",
  "SOURCE_STATUS_FAILED",
  "SOURCE_STATUS_CANCELLATION_BLOCKED",
  "SOURCE_TERMINAL_STATUS_UNPROVED",
  "SOURCE_TERMINAL_PROCESSES_UNSETTLED",
  "SOURCE_TERMINAL_RESULT_MISSING",
  "SOURCE_TERMINAL_RESULT_HASH_MISMATCH",
  "SOURCE_TERMINAL_NATIVE_CUSTODY_MISMATCH",
  "SOURCE_TERMINAL_RESULT_INVALID",
  "SOURCE_OBSERVATION_UNPROVED",
  "SOURCE_CLEAR_PROOF_MISSING",
  "SOURCE_EXACT_STOP_FAILED",
  "SOURCE_GATE_CLEAR_FAILED",
  "SOURCE_CANCELLATION_SAMPLE_INVALID",
  "SOURCE_CANCELLATION_UNSETTLED",
  "BRIDGE_SETTINGS_UNPROVED",
  "BRIDGE_MANAGER_UNPROVED",
  "BRIDGE_STATUS_UNPROVED",
  "BRIDGE_BINDING_MISMATCH",
  "BRIDGE_SOURCE_UNPROVED",
  "BRIDGE_SOCKET_UNPROVED",
  "BRIDGE_READINESS_UNPROVED",
  "BRIDGE_TERMINAL_CLOSE_UNPROVED",
  "BRIDGE_CANCELLATION_CLOSE_PENDING",
  "BRIDGE_TERMINAL_PROCESSES_UNPROVED",
  "BRIDGE_EXACT_STOP_UNPROVED",
  "BRIDGE_KEEPER_CANCELLED",
  "BRIDGE_KEEPER_LEASE_EXPIRED",
  "BRIDGE_KEEPER_IDENTITY_CHANGED",
  "BRIDGE_KEEPER_PROGRESS_REGRESSED",
  "BRIDGE_KEEPER_PROGRESS_WRONG_PHASE",
  "BRIDGE_KEEPER_TUNNEL_LOST",
  "BRIDGE_KEEPER_OVERLAPPING_OPERATION",
  "BRIDGE_KEEPER_OBSERVATION_OR_NOTIFICATION_UNPROVED",
] as const;
export type BackupV2CancellationBlockedReason =
  typeof cancellationBlockedReasons[number];
export type BackupV2CancellationBlocked = {
  state: "CANCELLATION_BLOCKED";
  reason: BackupV2CancellationBlockedReason;
};
export interface BackupV2ControllerJob {
  settings: BackupV2WorkerSettings;
  phase: BackupV2ControllerPhase;
  activeKind: "worker" | "verify";
  predecessor: {
    format: "backup-v1" | "backup-v2";
    jobId: string | null;
    sha256: string;
  };
  workerGate: BackupV2Gate;
  verifierGate: BackupV2Gate;
  workerStatus: BackupV2Status | null;
  verifierStatus: BackupV2Status | null;
  workerResult: BackupV2Result | null;
  workerResultBytes: number[] | null;
  verified: BackupV2VerifiedResult | null;
  cancellationBlockedReason?: BackupV2CancellationBlockedReason;
  capacityFailure?: BackupV2FreeSpaceFailure;
  updatedAtUtc: string;
}
export interface BackupV2ControllerState {
  schemaVersion: 2;
  format: "backup-v2-controller";
  /** Preserved byte-for-byte as a JSON value, including its original FAILED job. */
  legacy: ControllerState;
  job: BackupV2ControllerJob | null;
  catalog: BackupRuntimeCatalogEntry[];
}
export interface BackupV2ControllerObservation {
  sourceBootId: string;
  unit: "ABSENT" | "STARTING" | "RUNNING" | "EXITED" | "FAILED";
  identity: BackupV2SupervisorIdentity | null;
  status: unknown | null;
  statusSha256?: string | null;
  resultBytes: Uint8Array | null;
  nativeCustodySha256?: string | null;
  managerNamespaceReferences?: number | null;
  /** Independent collector, never inferred from a source status or missing unit. */
  tree: BackupV2TreeObservation | null;
}
type TerminalArtifacts = { resultSha256: string; nativeCustodySha256: string };
const serviceFailureResults = [
  "timeout",
  "exit-code",
  "signal",
  "oom-kill",
  "core-dump",
] as const;
type BackupV2TerminalFailure = {
  result: typeof serviceFailureResults[number];
  statusSha256: string;
  nativeCustodySha256: string;
};
type BackupV2StopProof = {
  gate: BackupV2Gate;
  proof: BackupV2ControllerObservation;
  cancellation?: boolean;
  artifacts?: TerminalArtifacts;
  failure?: BackupV2TerminalFailure;
  recordedAtUtc?: string;
  exactStop?: {
    unitName: string;
    invocationId: string;
    sourceBootId: string;
    completed: true;
    code: 0;
  };
};
export interface BackupV2PruneDispatch {
  gateId: string;
  dispatchedAtUtc: string;
}
type BackupV2PruneRetirement = {
  schemaVersion: 1;
  format: "backup-v2-prune-retirement";
  gateId: string;
  jobId: string;
  transactionId: string;
  unitName: string;
  invocationId: string;
  sourceBootId: string;
  requestSha256: string;
  stopProofSha256: string;
  retiredAtUtc: string;
};
type BackupV2FailureRetirement = {
  schemaVersion: 1;
  format: "backup-v2-failure-retirement";
  gateId: string;
  jobId: string;
  kind: BackupV2Gate["kind"];
  unitName: string;
  invocationId: string;
  sourceBootId: string;
  requestSha256: string;
  statusSha256: string;
  nativeCustodySha256: string;
  stopProofSha256: string;
  retiredAtUtc: string;
};
export interface BackupV2ControllerCapabilities {
  now(): Date;
  log(message: string): void;
  persist(state: BackupV2ControllerState): Promise<void>;
  /** Snapshot predecessor/controller state before any replacement request. */
  archive(value: ControllerState | BackupV2ControllerState): Promise<void>;
  predecessor(sha256: string): Promise<unknown>;
  gate: {
    read(): Promise<unknown | null>;
    replace(
      expected: BackupV2Gate | null,
      next: BackupV2Gate | null,
    ): Promise<void>;
    /** Durable exact-gate tombstone, recorded only after independent settlement. */
    cleared(gate: BackupV2Gate, expected?: TerminalArtifacts): Promise<boolean>;
    /** Remove one exact pending gate after a source-proved never-started launch. */
    abandon(gate: BackupV2Gate): Promise<void>;
  };
  create(periodKey: string): Promise<BackupV2WorkerSettings>;
  /** Includes existing Oracle/scheduled claim, legacy invocation/lock settlement. */
  admit(legacy: ControllerState, freshCapture?: boolean): Promise<void>;
  install(settings: BackupV2WorkerSettings): Promise<void>;
  launch(
    settings: BackupV2WorkerSettings,
    kind: "worker" | "verify",
  ): Promise<void>;
  observe(gate: BackupV2Gate): Promise<BackupV2ControllerObservation>;
  acknowledge(gate: BackupV2Gate): Promise<void>;
  verifierInput(job: BackupV2ControllerJob): Promise<void>;
  preserveProtection(verified: BackupV2VerifiedResult): Promise<void>;
  /** Must freshly reconcile the exact retained invocation immediately before stop. */
  stop(
    gate: BackupV2Gate,
    expected?: TerminalArtifacts,
  ): Promise<void>;
  cancel(gate: BackupV2Gate): Promise<"SETTLED" | BackupV2CancellationBlocked>;
  failure: {
    capacity(
      gate: BackupV2Gate,
      status: BackupV2Status,
    ): Promise<BackupV2FreeSpaceFailure | null>;
    adopt(gate: BackupV2Gate, status: BackupV2Status): Promise<boolean>;
    inspect(
      gate: BackupV2Gate,
      status: BackupV2Status,
    ): Promise<BackupV2TerminalFailure | null>;
    /** Positive proof that the exact manager entry and job are absent. */
    absent(gate: BackupV2Gate): Promise<boolean>;
    settle(gate: BackupV2Gate, failure: BackupV2TerminalFailure): Promise<void>;
    proved(gate: BackupV2Gate, status: BackupV2Status): Promise<boolean>;
    retire(gate: BackupV2Gate): Promise<void>;
  };
  bridge: {
    ensure(
      settings: BackupV2WorkerSettings,
      gate: BackupV2Gate,
    ): Promise<"READY" | "PENDING" | BackupV2CancellationBlocked>;
    close(
      gate: BackupV2Gate,
      mode: "terminal" | "cancel",
    ): Promise<"CLOSED" | "PENDING" | BackupV2CancellationBlocked>;
  };
}
function fail(): never {
  throw new Error("Backup v2 controller state or custody invalid");
}

function sameLockIdentity(
  expected: Deno.FileInfo,
  actual: Deno.FileInfo,
): boolean {
  return expected.isFile && actual.isFile && !expected.isSymlink &&
    !actual.isSymlink && expected.dev === actual.dev &&
    expected.ino === actual.ino;
}

/** Staged settlement may use only the existing controller lock inode. Never
 * create a replacement pathname while another controller can hold the old one. */
async function withExistingControllerLock<T>(
  path: string,
  work: () => Promise<T>,
): Promise<T> {
  const before = await Deno.lstat(path);
  if (!before.isFile || before.isSymlink) {
    throw new Error("Existing controller lock is not a regular file");
  }
  using lock = await Deno.open(path, { read: true, write: true });
  if (!sameLockIdentity(before, await lock.stat())) {
    throw new Error("Controller lock changed before it was opened");
  }
  await lock.lock(true);
  try {
    const current = await Deno.lstat(path), held = await lock.stat();
    if (
      !sameLockIdentity(await lock.stat(), current) ||
      !sameLockIdentity(held, current)
    ) throw new Error("Controller lock no longer matches its pathname");
    return await work();
  } finally {
    await lock.unlock();
  }
}
function same(a: unknown, b: unknown): void {
  if (!isDeepStrictEqual(a, b)) fail();
}
function preserveLegacy(value: unknown): ControllerState {
  validateControllerState(value);
  return structuredClone(value) as ControllerState;
}
function record(value: unknown, keys: string[]): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail();
  const r = value as Record<string, unknown>;
  if (
    Object.keys(r).length !== keys.length ||
    keys.some((key) => !Object.hasOwn(r, key))
  ) fail();
  return r;
}
const phases: BackupV2ControllerPhase[] = [
  "REQUESTED",
  "WORKER",
  "WORKER_SETTLED",
  "VERIFY_REQUESTED",
  "VERIFY",
  "VERIFY_SETTLED",
  "COMPLETE",
  "FAILED",
  "CANCELLATION_BLOCKED",
];
export function validateBackupV2ControllerState(
  value: unknown,
): BackupV2ControllerState {
  const r = record(value, [
    "schemaVersion",
    "format",
    "legacy",
    "job",
    "catalog",
  ]);
  if (
    r.schemaVersion !== 2 || r.format !== "backup-v2-controller" ||
    !Array.isArray(r.catalog)
  ) fail();
  const legacy = preserveLegacy(r.legacy),
    catalog = r.catalog.map((entry) =>
      validateBackupRuntimeCatalogEntry(entry, validateCatalogEntry)
    );
  same(
    catalog.filter((entry) => entry.schemaVersion === 1).map((entry) =>
      entry.entry
    ),
    legacy.catalog,
  );
  const ids = catalog.map((entry) =>
    entry.schemaVersion === 1
      ? entry.entry.index.generation
      : entry.envelope.request.captureId
  );
  if (new Set(ids).size !== ids.length) fail();
  let job: BackupV2ControllerJob | null = null;
  if (r.job !== null) {
    const jobRecord = r.job as Record<string, unknown>;
    const hasBlockReason = Object.hasOwn(
      jobRecord,
      "cancellationBlockedReason",
    );
    const hasCapacityFailure = Object.hasOwn(jobRecord, "capacityFailure");
    const j = record(r.job, [
      "settings",
      "phase",
      "activeKind",
      "predecessor",
      "workerGate",
      "verifierGate",
      "workerStatus",
      "verifierStatus",
      "workerResult",
      "workerResultBytes",
      "verified",
      "updatedAtUtc",
      ...(hasBlockReason ? ["cancellationBlockedReason"] : []),
      ...(hasCapacityFailure ? ["capacityFailure"] : []),
    ]);
    const cancellationBlockedReason = j
      .cancellationBlockedReason as BackupV2CancellationBlockedReason;
    if (
      hasBlockReason &&
      (j.phase !== "CANCELLATION_BLOCKED" ||
        !cancellationBlockedReasons.includes(cancellationBlockedReason))
    ) fail();
    const capacityFailure = hasCapacityFailure
      ? validateBackupV2FreeSpaceFailure(j.capacityFailure)
      : undefined;
    if (
      capacityFailure &&
      !["FAILED", "CANCELLATION_BLOCKED"].includes(String(j.phase))
    ) fail();
    const settings = validateBackupV2WorkerSettings(j.settings),
      workerGate = validateBackupV2Gate(j.workerGate),
      verifierGate = validateBackupV2Gate(j.verifierGate);
    for (const gate of [workerGate, verifierGate]) {
      same(gate.envelope, settings.envelope);
    }
    if (
      workerGate.gateId !== settings.workerGate.gateId ||
      verifierGate.gateId !== settings.verifierGate.gateId ||
      !phases.includes(j.phase as BackupV2ControllerPhase) ||
      !["worker", "verify"].includes(String(j.activeKind))
    ) fail();
    const predecessor = record(j.predecessor, ["format", "jobId", "sha256"]);
    if (
      !["backup-v1", "backup-v2"].includes(String(predecessor.format)) ||
      predecessor.jobId !== null &&
        (typeof predecessor.jobId !== "string" ||
          !/^job-[0-9a-f-]{36}$/.test(predecessor.jobId)) ||
      typeof predecessor.sha256 !== "string" ||
      !/^[a-f0-9]{64}$/.test(predecessor.sha256)
    ) fail();
    const workerStatus = j.workerStatus === null
        ? null
        : validateBackupV2Status(j.workerStatus, workerGate),
      verifierStatus = j.verifierStatus === null
        ? null
        : validateBackupV2Status(j.verifierStatus, verifierGate);
    const workerResult = j.workerResult === null
      ? null
      : validateBackupV2Result(j.workerResult, workerGate);
    if ((workerResult === null) !== (j.workerResultBytes === null)) fail();
    let workerResultBytes: number[] | null = null;
    if (j.workerResultBytes !== null) {
      if (
        !Array.isArray(j.workerResultBytes) ||
        j.workerResultBytes.length > BACKUP_V2_LIMITS.controlResponseBytes ||
        j.workerResultBytes.some((n) =>
          !Number.isInteger(n) || n < 0 || n > 255
        )
      ) fail();
      workerResultBytes = j.workerResultBytes as number[];
      same(
        JSON.parse(
          new TextDecoder("utf-8", { fatal: true }).decode(
            new Uint8Array(workerResultBytes),
          ),
        ),
        workerResult,
      );
      if (
        !workerStatus || workerStatus.phase !== "CLOUD_COMPLETE" ||
        workerStatus.resultSha256 !==
          backupV2ArtifactSha256(new Uint8Array(workerResultBytes))
      ) fail();
    }
    const verified = j.verified === null
      ? null
      : workerResult && workerResultBytes
      ? validateBackupV2VerifiedResult(
        j.verified,
        verifierGate,
        workerResult,
        backupV2ArtifactSha256(new Uint8Array(workerResultBytes)),
      )
      : fail();
    if (
      typeof j.updatedAtUtc !== "string" ||
      !Number.isFinite(Date.parse(j.updatedAtUtc)) ||
      j.updatedAtUtc < settings.envelope.request.requestedAtUtc
    ) fail();
    if (
      [
          "WORKER_SETTLED",
          "VERIFY_REQUESTED",
          "VERIFY",
          "VERIFY_SETTLED",
          "COMPLETE",
        ].includes(String(j.phase)) && !workerResult ||
      ["VERIFY_SETTLED", "COMPLETE"].includes(String(j.phase)) && !verified
    ) fail();
    job = {
      settings,
      phase: j.phase as BackupV2ControllerPhase,
      activeKind: j.activeKind as "worker" | "verify",
      predecessor:
        predecessor as unknown as BackupV2ControllerJob["predecessor"],
      workerGate,
      verifierGate,
      workerStatus,
      verifierStatus,
      workerResult,
      workerResultBytes,
      verified,
      ...(hasBlockReason ? { cancellationBlockedReason } : {}),
      ...(capacityFailure ? { capacityFailure } : {}),
      updatedAtUtc: j.updatedAtUtc,
    };
    if (
      job.phase === "COMPLETE" &&
      !catalog.some((entry) =>
        entry.schemaVersion === 2 &&
        entry.envelope.requestSha256 === settings.envelope.requestSha256
      )
    ) fail();
  }
  return {
    schemaVersion: 2,
    format: "backup-v2-controller",
    legacy,
    job,
    catalog,
  };
}
export function backupV2PeriodSatisfied(
  state: BackupV2ControllerState,
  now: Date,
): boolean {
  const window = weekWindow(now),
    start = Date.parse(window.startAtUtc),
    end = Date.parse(window.endAtUtc);
  return state.catalog.some((entry) => {
    const times = entry.schemaVersion === 1
      ? [entry.entry.index.captureFinishedAtUtc]
      : entry.selectedRoot.root.roles.map((role) => role.captureFinishedAtUtc);
    const latest = Math.max(...times.map(Date.parse));
    return latest >= start && latest < end;
  });
}
/** Version-dispatch before recovery/watchdog field access; v1 validators stay unchanged. */
export function backupRuntimeCatalog(
  value: unknown,
): BackupRuntimeCatalogEntry[] {
  if ((value as { schemaVersion?: unknown } | null)?.schemaVersion === 1) {
    return validateControllerState(value).catalog.map((entry) => ({
      schemaVersion: 1,
      format: "backup-v1",
      entry,
    }));
  }
  return validateBackupV2ControllerState(value).catalog;
}
/** Strict gate union at the existing Pi path; no secret settings read is needed. */
export async function readBackupRuntimeGate(
  privateIO: PrivateSeam = realPrivateSeam(),
  path = GATE_PATH,
): Promise<BackupControllerGate | BackupV2Gate | null> {
  const value = await privateIO.read<unknown>(path);
  if (value === undefined) return null;
  return (value as { schemaVersion?: unknown } | null)?.schemaVersion === 2
    ? validateBackupV2Gate(value)
    : validateGate(value);
}
export function backupV2TreeSettled(
  gate: BackupV2Gate,
  observation: BackupV2ControllerObservation,
  retainedTerminalProof = false,
): boolean {
  return backupV2ProcessesSettled(gate, observation, retainedTerminalProof) &&
    observation.tree!.namespaceReferences === 0;
}
/** A retained unit may pin its own mount namespace after all work is gone.
 * Preserve this actual process proof before stopping that exact invocation;
 * only a separate fresh namespace-zero proof permits gate removal. */
export function backupV2ProcessesSettled(
  gate: BackupV2Gate,
  observation: BackupV2ControllerObservation,
  retainedTerminalProof = false,
): boolean {
  const tree = observation.tree;
  if (
    !gate.custody || !tree || observation.sourceBootId !== gate.sourceBootId ||
    !["EXITED", "FAILED", ...(retainedTerminalProof ? ["ABSENT"] : [])]
      .includes(observation.unit)
  ) return false;
  same(observation.identity, gate.custody);
  same(tree.identity, gate.custody);
  return tree.mainPid === 0 && tree.controlPid === 0 &&
    tree.cgroupPopulated === false && tree.descendants === 0 &&
    tree.escapedProcesses === 0 && tree.namespaceReferences !== null &&
    Number.isSafeInteger(tree.namespaceReferences) &&
    tree.namespaceReferences >= 0 &&
    tree.openPipelineHandles === 0 && tree.pendingOperations === 0 &&
    tree.sourceLockFree === true &&
    tree.namespaceReferences ===
      (observation.managerNamespaceReferences ?? null);
}

interface BackupV2VerifierRecoveryBinding {
  jobId: string;
  gateId: string;
  requestSha256: string;
}

export interface BackupV2FailureRecoveryBinding
  extends BackupV2VerifierRecoveryBinding {
  kind: "worker" | "verify";
  sourceRevision: string;
  invocationId: string;
}

function failureStatus(job: BackupV2ControllerJob): BackupV2Status | null {
  return job.activeKind === "worker" ? job.workerStatus : job.verifierStatus;
}

function failureGate(job: BackupV2ControllerJob): BackupV2Gate {
  return job.activeKind === "worker" ? job.workerGate : job.verifierGate;
}

const failureStatusHash = (status: BackupV2Status) =>
  backupV2ArtifactSha256(backupV2ArtifactBytes(validateBackupV2Status(status)));

function matchesBackupV2Failure(
  gate: BackupV2Gate,
  observed: BackupV2ControllerObservation,
  expected: BackupV2TerminalFailure,
): boolean {
  return Boolean(
    observed.status && !observed.resultBytes &&
      serviceFailureResults.includes(expected.result) &&
      observed.statusSha256 === expected.statusSha256 &&
      observed.nativeCustodySha256 === expected.nativeCustodySha256 &&
      failureStatusHash(validateBackupV2Status(observed.status, gate)) ===
        expected.statusSha256,
  );
}

/** Metadata only. The pinned kernel observer independently proves process and
 * namespace settlement after the exact stop. */
export function backupV2TerminalFailureProgram(
  gateInput: BackupV2Gate,
  statusSha256: string,
  stop?: BackupV2TerminalFailure,
  retire = false,
): string {
  const gate = validateBackupV2Gate(gateInput),
    identity = gate.custody;
  if (
    !identity || !/^[a-f0-9]{64}$/.test(statusSha256) ||
    stop && (stop.statusSha256 !== statusSha256 ||
        !serviceFailureResults.includes(stop.result) ||
        !/^[a-f0-9]{64}$/.test(stop.nativeCustodySha256))
  ) fail();
  return [
    "set -euo pipefail",
    "unit=" + shellQuote(identity.unitName),
    "group=" + shellQuote(identity.cgroup),
    "invocation=" + shellQuote(identity.invocationId),
    "boot=" + shellQuote(gate.sourceBootId),
    "directory=" + shellQuote(backupV2GateDirectory(gate)),
    'test "$(cat /proc/sys/kernel/random/boot_id)" = "$boot"',
    'props=$(systemctl show --no-pager --property=Id,LoadState,ActiveState,SubState,Result,InvocationID,MainPID,ControlPID,ControlGroup,KillMode,Job -- "$unit")',
    'for property in "Id=$unit" LoadState=loaded ActiveState=failed SubState=failed "InvocationID=$invocation" MainPID=0 ControlPID=0 KillMode=control-group Job=; do',
    '  grep -Fxq -- "$property" <<< "$props"',
    "done",
    'result=$(sed -n "s/^Result=//p" <<< "$props")',
    'case "$result" in ' + serviceFailureResults.join("|") +
    ") ;; *) exit 1 ;; esac",
    'actual_group=$(sed -n "s/^ControlGroup=//p" <<< "$props")',
    '[[ -z "$actual_group" || "$actual_group" == "$group" ]]',
    "test -r /sys/fs/cgroup/cgroup.controllers",
    'group_path="/sys/fs/cgroup$group"',
    'if [[ -d "$group_path" ]]; then',
    '  grep -qx "populated 0" "$group_path/cgroup.events"',
    "else",
    '  [[ ! -e "$group_path" && ! -L "$group_path" ]]',
    "fi",
    'for dir in "$directory" "${directory%/*}" "${directory%/*/*}" "${directory%/*/*/*}"; do',
    '  [[ $(realpath -e -- "$dir") == "$dir" && $(LC_ALL=C stat -c %u:%a:%F -- "$dir") == 0:700:directory ]]',
    "done",
    "digest() {",
    "  local path=$1 max=$2 bytes sum",
    '  [[ -f "$path" && ! -L "$path" && $(stat -c %u:%a:%h -- "$path") == 0:600:1 ]] || return 1',
    '  bytes=$(stat -c %s -- "$path") || return 1',
    "  (( bytes > 0 && bytes <= max )) || return 1",
    '  sum=$(sha256sum -- "$path") || return 1',
    '  printf "%s\\n" "${sum%% *}"',
    "}",
    '[[ ! -e "$directory/result.json" && ! -L "$directory/result.json" ]]',
    'status=$(digest "$directory/status.json" ' +
    BACKUP_V2_LIMITS.controlResponseBytes + ")",
    'test "$status" = ' + shellQuote(statusSha256),
    'native=$(digest "$directory/native-custody.ndjson" ' +
    BACKUP_V2_LIMITS.journalBytes + ")",
    ...(stop
      ? [
        'test "$result" = ' + shellQuote(stop.result),
        'test "$native" = ' + shellQuote(stop.nativeCustodySha256),
        retire
          ? 'systemctl reset-failed -- "$unit"'
          : 'systemctl stop -- "$unit"',
      ]
      : ['printf "%s %s\\n" "$result" "$native"']),
  ].join("\n");
}

async function inspectBackupV2TerminalFailure(
  remote: Pick<RemoteSeam, "root">,
  gate: BackupV2Gate,
  status: BackupV2Status,
): Promise<BackupV2TerminalFailure | null> {
  if (status.resultSha256 !== null) return null;
  const statusSha256 = failureStatusHash(status),
    inspected = await remote.root(
      backupV2TerminalFailureProgram(gate, statusSha256),
    );
  if (inspected.code !== 0) return null;
  const [result, nativeCustodySha256, extra] = inspected.stdout.trim().split(
    " ",
  );
  if (
    extra !== undefined ||
    !serviceFailureResults.includes(
      result as BackupV2TerminalFailure["result"],
    ) ||
    !/^[a-f0-9]{64}$/.test(nativeCustodySha256 ?? "")
  ) fail();
  return {
    result: result as BackupV2TerminalFailure["result"],
    statusSha256,
    nativeCustodySha256,
  };
}

/** Positive proof that no loaded manager entry or queued job remains for the
 * exact unit. This is deliberately stricter than observing a stopped unit as
 * ABSENT: a loaded failed entry still fences the next source admission. */
async function backupV2ManagerAbsent(
  remote: Pick<RemoteSeam, "root">,
  gate: BackupV2Gate,
): Promise<boolean> {
  const script = [
    "set -euo pipefail",
    'test "$(cat /proc/sys/kernel/random/boot_id)" = ' +
    shellQuote(gate.sourceBootId),
    "unit=" + shellQuote(gate.unitName),
    'loaded=$(systemctl list-units --all --type=service --plain --no-legend --no-pager -- "$unit")',
    'test -z "$loaded"',
    "jobs=$(systemctl list-jobs --no-legend --plain --no-pager)",
    'case "$jobs" in *"$unit"*) exit 1 ;; esac',
  ].join("\n");
  const result = await remote.root(script);
  return result.code === 0 && result.stdout === "" && result.stderr === "";
}

function checkFailureBinding(
  state: BackupV2ControllerState,
  binding: BackupV2FailureRecoveryBinding,
) {
  const job = state.job;
  if (!job || !["CANCELLATION_BLOCKED", "FAILED"].includes(job.phase)) fail();
  const gate = failureGate(job), status = failureStatus(job);
  if (
    gate.state !== "ACTIVE" || !gate.custody || !status ||
    status.resultSha256 !== null || job.verified !== null ||
    gate.envelope.request.jobId !== binding.jobId ||
    gate.envelope.requestSha256 !== binding.requestSha256 ||
    gate.envelope.request.sourceRevision !== binding.sourceRevision ||
    gate.gateId !== binding.gateId || gate.kind !== binding.kind ||
    gate.custody.invocationId !== binding.invocationId
  ) fail();
  return { gate, status };
}

function exactCancellationStop(gate: BackupV2Gate, saved?: BackupV2StopProof) {
  const stop = saved?.exactStop;
  const proof = saved?.proof, tree = proof?.tree;
  return Boolean(
    gate.custody && saved?.cancellation === true && stop?.completed === true &&
      stop.code === 0 && stop.invocationId === gate.custody.invocationId &&
      stop.unitName === gate.unitName &&
      stop.sourceBootId === gate.sourceBootId &&
      isDeepStrictEqual(saved.gate, gate) && proof && tree &&
      proof.sourceBootId === gate.sourceBootId &&
      ["RUNNING", "STARTING", "EXITED", "FAILED"].includes(proof.unit) &&
      isDeepStrictEqual(proof.identity, gate.custody) &&
      isDeepStrictEqual(tree.identity, gate.custody) &&
      [0, gate.custody.mainPid].includes(tree.mainPid) &&
      (!["RUNNING", "STARTING"].includes(proof.unit) ||
        tree.mainPid === gate.custody.mainPid),
  );
}

function exactFailureStop(gate: BackupV2Gate, saved?: BackupV2StopProof) {
  return exactCancellationStop(gate, saved) && saved?.proof.unit === "FAILED" &&
    saved.proof.tree?.mainPid === 0 && saved.proof.tree.controlPid === 0;
}

const recoverableBridgeStartupReasons:
  readonly BackupV2CancellationBlockedReason[] = [
    "BRIDGE_SETTINGS_UNPROVED",
    "BRIDGE_MANAGER_UNPROVED",
    "BRIDGE_STATUS_UNPROVED",
    "BRIDGE_SOURCE_UNPROVED",
    "BRIDGE_SOCKET_UNPROVED",
    "BRIDGE_READINESS_UNPROVED",
  ];

function logCancellationBlocked(
  log: BackupV2ControllerCapabilities["log"],
  gate: BackupV2Gate,
  reason: BackupV2CancellationBlockedReason,
): void {
  log(
    `Backup v2 CANCELLATION_BLOCKED job=${gate.envelope.request.jobId} gate=${gate.gateId} kind=${gate.kind} reason=${reason}`,
  );
}

type CaptureBackoff = {
  periodKey: string;
  attempts: number;
  burstAttempts: number;
  failedAt: number;
  periodEnd: number;
  nextAttempt: number;
  burstDeadline: number;
};

/** Replacement requests already bind an atomic archive of the prior state.
 * Read only the failed captures in this week, plus the boundary predecessor. */
async function failedCaptureBackoff(
  job: BackupV2ControllerJob,
  deps: Pick<BackupV2ControllerCapabilities, "predecessor">,
): Promise<CaptureBackoff> {
  const request = job.settings.envelope.request;
  const window = weekWindow(new Date(request.requestedAtUtc));
  const start = Date.parse(window.startAtUtc),
    end = Date.parse(window.endAtUtc);
  if (window.periodKey !== request.periodKey) fail();
  const attempts: { requestedAt: number; failedAt: number }[] = [];
  const ids = new Set<string>();
  let current = job, followingRequest = Infinity;
  // At most six attempts per burst, separated by at least one day of
  // cooldown. Leave room for exact same-capture operator settlement links.
  for (let links = 0;; links++) {
    const { request, requestSha256 } = current.settings.envelope;
    const requestedAt = Date.parse(request.requestedAtUtc);
    const failedAt = Date.parse(current.updatedAtUtc);
    if (
      links >= 64 || current.phase !== "FAILED" || requestedAt < start ||
      requestedAt >= end || failedAt < requestedAt ||
      failedAt > followingRequest
    ) fail();
    if (!ids.has(request.jobId)) {
      attempts.push({ requestedAt, failedAt });
      ids.add(request.jobId);
    }
    const pointer = current.predecessor;
    if (pointer.format === "backup-v1") break;
    const saved = await deps.predecessor(pointer.sha256);
    if (
      saved === undefined ||
      backupV2ArtifactSha256(backupV2ArtifactBytes(saved)) !== pointer.sha256
    ) fail();
    const previous = validateBackupV2ControllerState(saved);
    const prior = previous.job;
    if (
      (prior?.settings.envelope.request.jobId ??
        previous.legacy.job?.envelope.request.jobId ?? null) !== pointer.jobId
    ) fail();
    if (!prior) break;
    const priorRequest = prior.settings.envelope.request;
    if (
      !["FAILED", "COMPLETE"].includes(prior.phase) ||
      Date.parse(prior.updatedAtUtc) >
        (priorRequest.jobId === request.jobId ? failedAt : requestedAt)
    ) fail();
    if (priorRequest.periodKey < window.periodKey) break;
    if (priorRequest.periodKey !== window.periodKey) fail();
    if (priorRequest.jobId === request.jobId) {
      // A historical verifier-only resume archives the same capture. Follow
      // the link without charging for another filesystem capture.
      if (
        prior.phase !== "FAILED" ||
        prior.settings.envelope.requestSha256 !== requestSha256
      ) fail();
      followingRequest = failedAt;
    } else {
      if (ids.has(priorRequest.jobId)) fail();
      followingRequest = requestedAt;
    }
    current = prior;
  }

  const policy = ONLINE_RETRY_POLICY;
  let burstAttempts = 0, burstDeadline = 0, next = 0;
  for (const [index, attempt] of attempts.reverse().entries()) {
    const postBurst = next < burstDeadline
      ? burstDeadline + policy.cooldownMs
      : next;
    if (index === 0 || attempt.requestedAt >= postBurst) {
      burstAttempts = 0;
      burstDeadline = attempt.failedAt + policy.burstDeadlineMs;
    }
    burstAttempts++;
    // The first proved failure of a weekly period gets one immediate retry.
    if (index === 0) next = attempt.failedAt;
    else {
      const delay = Math.min(
        policy.initialDelayMs * 2 ** (burstAttempts - 1),
        policy.maximumDelayMs,
      );
      const exhausted = burstAttempts >= policy.maximumAttempts ||
        attempt.failedAt + delay >= burstDeadline;
      next = attempt.failedAt + (exhausted ? policy.cooldownMs : delay);
    }
  }
  return {
    periodKey: window.periodKey,
    attempts: attempts.length,
    burstAttempts,
    failedAt: Date.parse(job.updatedAtUtc),
    periodEnd: end,
    nextAttempt: next,
    burstDeadline,
  };
}

function nextCaptureAttemptAt(backoff: CaptureBackoff, now: number): number {
  const { attempts, nextAttempt, burstDeadline, periodEnd, failedAt } = backoff;
  // A missed burst deadline cools down from the deadline itself.
  const next =
    attempts > 1 && nextAttempt < burstDeadline && now >= burstDeadline
      ? burstDeadline + ONLINE_RETRY_POLICY.cooldownMs
      : nextAttempt;
  return Math.max(failedAt, Math.min(next, periodEnd));
}

function retentionBackoffRecord(value: unknown): BackupV2RetentionBackoff {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail();
  const r = value as Record<string, unknown>;
  const hasFreeSpace = Object.hasOwn(r, "freeSpace");
  const keys = [
    "schemaVersion",
    "format",
    "attempts",
    "failedAtUtc",
    "retryAfterUtc",
    "reason",
    ...(hasFreeSpace ? ["freeSpace"] : []),
  ];
  if (
    Object.keys(r).length !== keys.length ||
    keys.some((key) => !Object.hasOwn(r, key)) ||
    r.schemaVersion !== 1 || r.format !== "backup-v2-retention-backoff"
  ) fail();
  const failure = retentionFailure({
    reason: r.reason,
    failedAtUtc: r.failedAtUtc,
    retryAfterUtc: r.retryAfterUtc,
    attempts: r.attempts,
    ...(hasFreeSpace ? { freeSpace: r.freeSpace } : {}),
  });
  return {
    schemaVersion: 1,
    format: "backup-v2-retention-backoff",
    ...failure,
  };
}

async function readRetentionBackoff(
  privateIO: Pick<PrivateSeam, "read">,
): Promise<BackupV2RetentionBackoff | undefined> {
  const value = await privateIO.read<unknown>(B2_RETENTION_BACKOFF_PATH);
  return value === undefined ? undefined : retentionBackoffRecord(value);
}

async function recordRetentionFailureBackoff(
  privateIO: Pick<PrivateSeam, "read" | "write">,
  now: Date,
  reason: BackblazeReportReason,
  freeSpace?: BackupV2FreeSpaceFailure,
): Promise<BackupV2RetentionBackoff> {
  let prior: BackupV2RetentionBackoff | undefined;
  try {
    prior = await readRetentionBackoff(privateIO);
  } catch {
    prior = undefined;
  }
  const policy = ONLINE_RETRY_POLICY,
    previous = prior &&
        now.getTime() - Date.parse(prior.failedAtUtc) < policy.burstDeadlineMs
      ? prior.attempts
      : 0,
    attempts = Math.min(previous + 1, policy.maximumAttempts + 1),
    delay = attempts >= policy.maximumAttempts ? policy.cooldownMs : Math.min(
      policy.initialDelayMs * 2 ** (attempts - 1),
      policy.maximumDelayMs,
    ),
    retryAfterUtc = new Date(now.getTime() + delay).toISOString();
  const record: BackupV2RetentionBackoff = {
    schemaVersion: 1,
    format: "backup-v2-retention-backoff",
    reason,
    failedAtUtc: now.toISOString(),
    retryAfterUtc,
    attempts,
    ...(freeSpace ? { freeSpace } : {}),
  };
  await privateIO.write(B2_RETENTION_BACKOFF_PATH, record);
  return retentionBackoffRecord(record);
}

function retentionBackoffDue(
  backoff: BackupV2RetentionBackoff | undefined,
  now: Date,
): boolean {
  return !backoff || Date.parse(backoff.retryAfterUtc) <= now.getTime();
}

type CutoverCaptureAdmission = {
  periodKey: string;
  sourceRevision: string;
  record(job: BackupV2ControllerJob, checkedAt: Date): Promise<void>;
};

async function requestBackupV2Capture(
  input: ControllerState | BackupV2ControllerState,
  state: BackupV2ControllerState,
  deps: BackupV2ControllerCapabilities,
  backoff?: CaptureBackoff,
  cutover?: CutoverCaptureAdmission,
): Promise<BackupV2ControllerState> {
  const eligibleAt = (now: Date) => {
    const time = now.getTime();
    return withinCatchUp(now) && !backupV2PeriodSatisfied(state, now) &&
      (!cutover || weekWindow(now).periodKey === cutover.periodKey) &&
      (!backoff || (time >= backoff.failedAt &&
        (nextCaptureAttemptAt(backoff, time) <= time ||
          cutover &&
            backoff.burstAttempts < ONLINE_RETRY_POLICY.maximumAttempts)));
  };
  if (!eligibleAt(deps.now())) return state;
  if (await deps.gate.read() !== null) {
    throw new BackblazeReportError("B2_BACKUP_GATE_HELD");
  }
  await withBackblazeReportReason(
    "B2_BACKUP_ADMISSION_BLOCKED",
    () => deps.admit(state.legacy, !cutover),
  );
  await deps.archive(input);
  const admissionTime = deps.now();
  if (!eligibleAt(admissionTime)) return state;
  const window = weekWindow(admissionTime);
  const settings = validateBackupV2WorkerSettings(
    await deps.create(window.periodKey),
  );
  const request = settings.envelope.request;
  // create() stamps requestedAt before its remote boot-ID read. Recheck the
  // actual preparation time so a slow read cannot cross the week or a retry
  // deadline and still publish a launch intent.
  const readyAt = deps.now(), readyWindow = weekWindow(readyAt);
  if (
    !eligibleAt(readyAt) || readyWindow.periodKey !== window.periodKey ||
    !cutover && backoff &&
      nextCaptureAttemptAt(backoff, readyAt.getTime()) > readyAt.getTime()
  ) return state;
  if (
    request.periodKey !== window.periodKey ||
    request.periodKey !== readyWindow.periodKey ||
    cutover && request.sourceRevision !== cutover.sourceRevision
  ) fail();
  // A request being prepared during rollover has no launch intent yet. The
  // predecessor chronology binds both ordinary and cutover admissions; only
  // the ordinary retry delay is waived for a cutover.
  const requestedAt = Date.parse(request.requestedAtUtc);
  if (
    backoff && requestedAt < backoff.failedAt ||
    requestedAt >= Date.parse(window.endAtUtc) ||
    requestedAt < Date.parse(window.startAtUtc)
  ) return state;
  if (state.job) {
    const previous = state.job.settings;
    const oldGates = [previous.workerGate.gateId, previous.verifierGate.gateId];
    if (
      request.jobId === previous.envelope.request.jobId ||
      request.captureId === previous.envelope.request.captureId ||
      oldGates.includes(settings.workerGate.gateId) ||
      oldGates.includes(settings.verifierGate.gateId)
    ) fail();
  }
  const predecessor = {
    format: input.schemaVersion === 1
      ? "backup-v1" as const
      : "backup-v2" as const,
    jobId: state.job?.settings.envelope.request.jobId ??
      state.legacy.job?.envelope.request.jobId ?? null,
    sha256: backupV2ArtifactSha256(backupV2ArtifactBytes(input)),
  };
  const checkedAt = deps.now();
  const next = validateBackupV2ControllerState({
    ...state,
    job: {
      settings,
      phase: "REQUESTED",
      activeKind: "worker",
      predecessor,
      workerGate: settings.workerGate,
      verifierGate: settings.verifierGate,
      workerStatus: null,
      verifierStatus: null,
      workerResult: null,
      workerResultBytes: null,
      verified: null,
      updatedAtUtc: checkedAt.toISOString(),
    },
  });
  if (cutover) {
    if (!eligibleAt(checkedAt)) return state;
    await cutover.record(next.job!, checkedAt);
    if (!eligibleAt(deps.now())) return state;
  }
  await deps.persist(next);
  return next;
}

export function normalizeBackupV2ControllerState(
  input: ControllerState | BackupV2ControllerState,
): BackupV2ControllerState {
  return (input as { schemaVersion: number }).schemaVersion === 1
    ? {
      schemaVersion: 2,
      format: "backup-v2-controller",
      legacy: preserveLegacy(input),
      job: null,
      catalog: validateControllerState(input).catalog.map((entry) => ({
        schemaVersion: 1,
        format: "backup-v1",
        entry,
      })),
    }
    : validateBackupV2ControllerState(input);
}

/** Exactly one bounded reconciliation; no polling loop and no whole-job timer. */
export async function stepBackupV2Controller(
  input: ControllerState | BackupV2ControllerState,
  deps: BackupV2ControllerCapabilities,
  recover?: BackupV2VerifierRecoveryBinding,
  recoverFailure?: BackupV2FailureRecoveryBinding,
): Promise<BackupV2ControllerState> {
  const state = normalizeBackupV2ControllerState(input);
  if (recoverFailure) checkFailureBinding(state, recoverFailure);
  if (recover) {
    const job = state.job, gate = job?.verifierGate;
    if (
      !job || !gate || job.activeKind !== "verify" ||
      !["CANCELLATION_BLOCKED", "VERIFY_SETTLED"].includes(job.phase) ||
      gate.state !== "ACTIVE" || !gate.custody ||
      recover.jobId !== gate.envelope.request.jobId ||
      recover.gateId !== gate.gateId ||
      recover.requestSha256 !== gate.envelope.requestSha256
    ) {
      throw new Error(
        "Blocked verifier recovery no longer matches the job and gate",
      );
    }
  }
  const now = deps.now();
  const save = async () => {
    const checked = validateBackupV2ControllerState(state);
    await deps.persist(checked);
    return checked;
  };
  let retryCapture = false, retryFailed: CaptureBackoff | undefined;
  if (state.job?.phase === "FAILED") {
    const job = state.job,
      gate = failureGate(job),
      status = failureStatus(job),
      due = withinCatchUp(now) && !backupV2PeriodSatisfied(state, now);
    const live = await deps.gate.read();
    if (live !== null) same(validateBackupV2Gate(live), gate);
    let proved = status !== null && await deps.failure.proved(gate, status);
    if (!proved && status && live === null && (due || recoverFailure)) {
      proved = await deps.failure.adopt(gate, status);
      if (proved && recoverFailure) await deps.archive(input);
    }
    if (proved) {
      if (live !== null) {
        // A prior invocation can die after saving FAILED and before clearing.
        await deps.gate.replace(gate, null);
        return state;
      }
      if (recoverFailure) {
        await deps.failure.retire(gate);
        return state;
      }
      if (due) {
        const oldPeriod = job.settings.envelope.request.periodKey,
          currentPeriod = weekWindow(now).periodKey;
        if (oldPeriod < currentPeriod) {
          // A new weekly period starts with a fresh retry budget. The prior
          // week's terminal custody is already proved above; do not walk an
          // unbounded legacy chain merely to report its expired attempts.
          await deps.failure.retire(gate);
          retryCapture = true;
        } else {
          const backoff = await withBackblazeReportReason(
            "B2_CONTROLLER_STATE_UNREADABLE",
            () => failedCaptureBackoff(job, deps),
          );
          const checkedAt = deps.now().getTime();
          if (nextCaptureAttemptAt(backoff, checkedAt) > checkedAt) {
            return state;
          }
          await deps.failure.retire(gate);
          retryCapture = true;
          retryFailed = backoff;
        }
      }
    }
    if (!retryCapture) return state;
  }
  if (
    !state.job || retryCapture ||
    state.job.phase === "COMPLETE" &&
      state.job.settings.envelope.request.periodKey !==
        weekWindow(now).periodKey
  ) {
    return await requestBackupV2Capture(input, state, deps, retryFailed);
  }
  const job = state.job;
  job.updatedAtUtc = now.toISOString();
  if (job.phase === "COMPLETE" || job.phase === "FAILED") return state;
  const kind = job.activeKind;
  let gate = kind === "worker" ? job.workerGate : job.verifierGate;
  const block = async (reason: BackupV2CancellationBlockedReason) => {
    job.phase = "CANCELLATION_BLOCKED";
    job.cancellationBlockedReason = reason;
    logCancellationBlocked(deps.log, gate, reason);
    return await save();
  };
  const live = await deps.gate.read();
  if (job.phase === "REQUESTED" || job.phase === "VERIFY_REQUESTED") {
    if (live !== null) same(validateBackupV2Gate(live), gate);
    else {
      // An Oracle invocation could have acquired the controller lock
      // after a crash or between the worker and verifier gates.
      await withBackblazeReportReason(
        "B2_BACKUP_ADMISSION_BLOCKED",
        () => deps.admit(state.legacy),
      );
      await deps.gate.replace(null, gate);
    }
    await deps.install(job.settings);
    if (kind === "verify") await deps.verifierInput(job);
    job.phase = kind === "worker" ? "WORKER" : "VERIFY";
    const saved = await save();
    // PENDING gate exists before the launch intent. Resume only observes it;
    // an ambiguous failed launch never starts another invocation automatically.
    await deps.launch(job.settings, kind);
    return saved;
  }
  if (
    job.phase === "WORKER_SETTLED" || job.phase === "VERIFY_SETTLED" ||
    job.phase === "CANCELLATION_BLOCKED" &&
      (kind === "worker" ? job.workerResult : job.verified)
  ) {
    const terminal = kind === "worker" ? job.workerStatus : job.verifierStatus,
      output = kind === "worker" ? job.workerResult : job.verified;
    if (!terminal?.resultSha256 || !output?.nativeCustodySha256) {
      return await block("SOURCE_TERMINAL_NATIVE_CUSTODY_MISMATCH");
    }
    const artifacts = {
      resultSha256: terminal.resultSha256,
      nativeCustodySha256: output.nativeCustodySha256,
    };
    let proofFailure: BackupV2CancellationBlockedReason =
      "SOURCE_CLEAR_PROOF_MISSING";
    if (live !== null) {
      same(validateBackupV2Gate(live), gate);
      proofFailure = "SOURCE_TERMINAL_PROCESSES_UNSETTLED";
    }
    let proved: boolean;
    try {
      proved = (live !== null &&
        backupV2ProcessesSettled(gate, await deps.observe(gate))) ||
        await deps.gate.cleared(gate, artifacts);
    } catch {
      return await block("SOURCE_OBSERVATION_UNPROVED");
    }
    if (!proved) return await block(proofFailure);
    if (kind === "verify") {
      const close = await deps.bridge.close(gate, "terminal");
      if (close === "PENDING") {
        if (job.phase === "CANCELLATION_BLOCKED") {
          return await block("BRIDGE_TERMINAL_CLOSE_UNPROVED");
        }
        return state;
      }
      if (close !== "CLOSED") return await block(close.reason);
    }
    if (live !== null) {
      try {
        await deps.stop(gate, artifacts);
      } catch {
        return await block("SOURCE_EXACT_STOP_FAILED");
      }
      try {
        await deps.gate.replace(gate, null);
      } catch {
        return await block("SOURCE_GATE_CLEAR_FAILED");
      }
    }
    delete job.cancellationBlockedReason;
    if (kind === "worker") {
      job.phase = "VERIFY_REQUESTED";
      job.activeKind = "verify";
      delete job.capacityFailure;
      return await save();
    }
    const verified = job.verified!;
    if (!verified.protectedGraph) fail();
    await deps.preserveProtection(verified);
    const entry = validateBackupV2CatalogEntry({
      schemaVersion: 2,
      format: "backup-v2",
      envelope: job.settings.envelope,
      resultSha256: backupV2ArtifactSha256(
        new Uint8Array(job.workerResultBytes!),
      ),
      selectedRoot: verified.selectedRoot,
      receipt: verified.receipt,
      receiptReference: verified.receiptReference,
      acceptedAtUtc: deps.now().toISOString(),
    });
    const existing = state.catalog.find((old) =>
      old.schemaVersion === 2 &&
      old.envelope.requestSha256 === entry.envelope.requestSha256
    );
    if (existing) {
      if (existing.schemaVersion !== 2) fail();
      same({ ...existing, acceptedAtUtc: entry.acceptedAtUtc }, entry);
    } else state.catalog.push(entry);
    job.phase = "COMPLETE";
    delete job.capacityFailure;
    return await save();
  }
  if (live === null) fail();
  const savedLive = validateBackupV2Gate(live);
  if (recover) same(savedLive, gate);
  if (gate.custody === null && savedLive.custody !== null) {
    same({
      ...savedLive,
      custody: null,
      state: "PENDING",
      updatedAtUtc: gate.updatedAtUtc,
    }, gate);
    gate = savedLive;
    if (kind === "worker") job.workerGate = gate;
    else job.verifierGate = gate;
    await save();
  } else same(savedLive, gate);
  const wasBlocked = job.phase === "CANCELLATION_BLOCKED";
  let observation: BackupV2ControllerObservation;
  try {
    observation = await deps.observe(gate);
  } catch (error) {
    if (!recover && !wasBlocked) throw error;
    return await block("SOURCE_OBSERVATION_UNPROVED");
  }
  if (observation.sourceBootId !== gate.sourceBootId) {
    return await block(
      observation.sourceBootId
        ? "SOURCE_BOOT_CHANGED"
        : "SOURCE_OBSERVATION_UNPROVED",
    );
  }
  if (observation.unit === "ABSENT" && !observation.identity) {
    return await block("SOURCE_UNIT_ABSENT");
  }
  if (!observation.identity) {
    if (
      recover || wasBlocked ||
      !["RUNNING", "STARTING"].includes(observation.unit)
    ) {
      return await block("SOURCE_INVOCATION_UNPROVED");
    }
    return state;
  }
  if (gate.custody === null) {
    gate = validateBackupV2Gate({
      ...gate,
      state: "ACTIVE",
      custody: observation.identity,
      updatedAtUtc: now.toISOString(),
    });
    await deps.gate.replace(
      kind === "worker" ? job.workerGate : job.verifierGate,
      gate,
    );
    if (kind === "worker") job.workerGate = gate;
    else job.verifierGate = gate;
    await save();
  } else if (!isDeepStrictEqual(gate.custody, observation.identity)) {
    if (!recover && !wasBlocked) fail();
    return await block("SOURCE_INVOCATION_UNPROVED");
  }
  if (observation.status === null) {
    return recover || wasBlocked || observation.unit === "EXITED"
      ? await block("SOURCE_TERMINAL_STATUS_UNPROVED")
      : state;
  }
  const priorStatus = failureStatus(job);
  let status: BackupV2Status;
  try {
    status = validateBackupV2Status(observation.status, gate);
    if (priorStatus) assertBackupV2StatusTransition(priorStatus, status);
  } catch (error) {
    if (!recover && !wasBlocked) throw error;
    return await block("SOURCE_TERMINAL_STATUS_UNPROVED");
  }
  if (
    recover && (status.phase !== "ACCEPTED" || observation.unit !== "EXITED")
  ) {
    return await block("SOURCE_TERMINAL_STATUS_UNPROVED");
  }
  const sourceFailure = status.phase === "CANCELLATION_BLOCKED"
    ? "SOURCE_STATUS_CANCELLATION_BLOCKED"
    : status.phase === "FAILED"
    ? "SOURCE_STATUS_FAILED"
    : observation.unit === "FAILED" || observation.unit === "ABSENT"
    ? "SOURCE_UNIT_FAILED"
    : null;
  if (!sourceFailure && !status.finishedAtUtc) {
    // The remote kernel census can take seconds and reads status.json last.
    // Sample freshness only after that observation has completed.
    const observedAt = deps.now();
    const age = observedAt.getTime() - Date.parse(status.updatedAtUtc);
    // PREFLIGHT cannot advance until gate-bound.json is acknowledged. Allow
    // only that startup phase to retry bridge custody inside the same fresh
    // status window; a heartbeat is not counted as useful progress.
    const bridgeStartup = kind === "verify" &&
      status.phase === "PREFLIGHT" &&
      observation.unit === "RUNNING" && age >= -5000 && age <= 60_000 &&
      (!priorStatus || priorStatus.phase === "PREFLIGHT") &&
      (!wasBlocked ||
        recoverableBridgeStartupReasons.includes(
          job
            .cancellationBlockedReason as typeof recoverableBridgeStartupReasons[
              number
            ],
        ));
    const continuing = !recover && !recoverFailure &&
      observation.unit === "RUNNING" && age >= -5000 && age <= 60_000 &&
      priorStatus !== null &&
      !["FAILED", "CANCELLATION_BLOCKED"].includes(priorStatus.phase) &&
      status.lease.usefulProgressAtMs > priorStatus.lease.usefulProgressAtMs &&
      status.lease.usefulProgressExpiresAtMs > status.lease.observedMonotonicMs;
    // The validated transition requires real byte or inventory advance for a
    // renewed lease. Reattach only to that exact continuing invocation.
    if (wasBlocked && !continuing && !bridgeStartup) {
      return await block(
        job.cancellationBlockedReason ?? "LEGACY_CANCELLATION_UNCLASSIFIED",
      );
    }
    if (observation.unit === "EXITED") {
      return observedAt.getTime() - Date.parse(status.updatedAtUtc) <= 90_000
        ? state
        : await block("SOURCE_TERMINAL_STATUS_UNPROVED");
    }
    if (kind === "verify") {
      let bridge = await deps.bridge.ensure(job.settings, gate);
      if (
        typeof bridge === "object" && bridgeStartup &&
        recoverableBridgeStartupReasons.includes(bridge.reason)
      ) bridge = await deps.bridge.ensure(job.settings, gate);
      if (typeof bridge === "object") {
        // Preserve only a PREFLIGHT startup observation. The next
        // reconciliation must not be forced to prove progress that the
        // unacknowledged verifier cannot make.
        if (bridgeStartup) job.verifierStatus = status;
        return await block(bridge.reason);
      }
      if (bridge === "PENDING") return state;
    }
    await deps.acknowledge(gate);
    if (wasBlocked) {
      job.phase = kind === "worker" ? "WORKER" : "VERIFY";
      delete job.cancellationBlockedReason;
      delete job.capacityFailure;
    }
  }
  if (kind === "worker") job.workerStatus = status;
  else job.verifierStatus = status;
  if (sourceFailure && gate.custody) {
    try {
      const capacity = await deps.failure.capacity(gate, status);
      if (capacity) job.capacityFailure = capacity;
      else delete job.capacityFailure;
    } catch {
      // Diagnostic classification never changes custody or acceptance.
    }
  }
  if (sourceFailure) {
    // A live source's failure status is merely a request to retain the gate.
    // Native termination and the exact journal are needed to settle it.
    if (
      !["FAILED", "ABSENT"].includes(observation.unit) ||
      observation.resultBytes !== null || status.resultSha256 !== null
    ) return await block(sourceFailure);
    let failure: BackupV2TerminalFailure | null;
    try {
      failure = await deps.failure.inspect(gate, status);
    } catch {
      return await block("SOURCE_OBSERVATION_UNPROVED");
    }
    if (!failure) return await block(sourceFailure);
    // The verifier bridge must get its final source observation before unload.
    if (kind === "verify") {
      const close = await deps.bridge.close(gate, "cancel");
      if (close === "PENDING") {
        return await block("BRIDGE_CANCELLATION_CLOSE_PENDING");
      }
      if (close !== "CLOSED") return await block(close.reason);
    }
    try {
      await deps.failure.settle(gate, failure);
    } catch {
      return await block("SOURCE_CANCELLATION_UNSETTLED");
    }
    if (!await deps.failure.proved(gate, status)) {
      return await block("SOURCE_CLEAR_PROOF_MISSING");
    }
    await deps.archive(input);
    delete job.cancellationBlockedReason;
    job.phase = "FAILED";
    job.updatedAtUtc = deps.now().toISOString();
    const failed = await save();
    await deps.gate.replace(gate, null);
    return failed;
  }
  if (recoverFailure) return await block("SOURCE_TERMINAL_STATUS_UNPROVED");
  if (status.finishedAtUtc === null) return await save();
  if (["RUNNING", "STARTING"].includes(observation.unit)) {
    return wasBlocked
      ? await block("SOURCE_TERMINAL_PROCESSES_UNSETTLED")
      : await save();
  }
  let settled: boolean;
  try {
    settled = backupV2ProcessesSettled(gate, observation);
  } catch {
    return await block("SOURCE_INVOCATION_UNPROVED");
  }
  if (!settled) return await block("SOURCE_TERMINAL_PROCESSES_UNSETTLED");
  if (!observation.resultBytes) {
    return await block("SOURCE_TERMINAL_RESULT_MISSING");
  }
  if (backupV2ArtifactSha256(observation.resultBytes) !== status.resultSha256) {
    return await block("SOURCE_TERMINAL_RESULT_HASH_MISMATCH");
  }
  let result: Record<string, unknown> | null;
  try {
    result = JSON.parse(
      new TextDecoder("utf-8", { fatal: true }).decode(observation.resultBytes),
    );
  } catch {
    return await block("SOURCE_TERMINAL_RESULT_INVALID");
  }
  if (
    typeof result?.nativeCustodySha256 !== "string" ||
    result.nativeCustodySha256 !== observation.nativeCustodySha256
  ) return await block("SOURCE_TERMINAL_NATIVE_CUSTODY_MISMATCH");
  try {
    if (kind === "worker") {
      job.workerResult = validateBackupV2Result(result, gate);
      job.workerResultBytes = [...observation.resultBytes];
      job.phase = "WORKER_SETTLED";
      delete job.capacityFailure;
    } else {
      job.verified = validateBackupV2VerifiedResult(
        result,
        gate,
        job.workerResult!,
        backupV2ArtifactSha256(new Uint8Array(job.workerResultBytes!)),
      );
      job.phase = "VERIFY_SETTLED";
      delete job.capacityFailure;
    }
  } catch {
    return await block("SOURCE_TERMINAL_RESULT_INVALID");
  }
  if (recover || wasBlocked) await deps.archive(input);
  delete job.cancellationBlockedReason;
  return await save();
}

/** Actual capture intervals and independently accepted receipts determine
 * freshness. A request, heartbeat or new verification date cannot refresh it. */
export function acceptedBackupRuntimeCapture(
  value: unknown,
  now: Date,
  damaged: readonly string[] = [],
) {
  const window = weekWindow(now),
    start = Date.parse(window.startAtUtc),
    end = Date.parse(window.endAtUtc);
  let unknown = false;
  const entries = backupRuntimeCatalog(value).flatMap((entry) => {
    const capture = entry.schemaVersion === 2
      ? entry.envelope.request.captureId
      : entry.entry.index.generation;
    if (damaged.includes(capture)) return [];
    const verifiedAtUtc = entry.schemaVersion === 1
      ? entry.entry.receipt.verifiedAtUtc
      : entry.receipt.verifiedAtUtc;
    const acceptedAtUtc = entry.schemaVersion === 1
      ? entry.entry.acceptedAtUtc
      : entry.acceptedAtUtc;
    const starts = entry.schemaVersion === 1
      ? [entry.entry.index.captureStartedAtUtc]
      : entry.selectedRoot.root.roles.map((role) => role.captureStartedAtUtc);
    const finishes = entry.schemaVersion === 1
      ? [entry.entry.index.captureFinishedAtUtc]
      : entry.selectedRoot.root.roles.map((role) => role.captureFinishedAtUtc);
    const captured = Math.max(...finishes.map(Date.parse)),
      verified = Date.parse(verifiedAtUtc),
      accepted = Date.parse(acceptedAtUtc);
    if (
      ![captured, verified, accepted, ...starts.map(Date.parse)].every(
        Number.isFinite,
      ) || captured > verified || verified > now.getTime() ||
      accepted > now.getTime()
    ) {
      unknown = true;
      return [];
    }
    return [{
      entry,
      captureStartedAtUtc: new Date(Math.min(...starts.map(Date.parse)))
        .toISOString(),
      captureFinishedAtUtc: new Date(captured).toISOString(),
      verifiedAtUtc,
      current: captured >= start && captured < end,
    }];
  }).sort((a, b) =>
    Date.parse(b.captureFinishedAtUtc) - Date.parse(a.captureFinishedAtUtc)
  );
  return {
    latest: entries[0] ?? null,
    current: entries.find((entry) => entry.current) ?? null,
    periodKey: window.periodKey,
    unknown,
  };
}

export function backupV2ControllerReport(
  state: BackupV2ControllerState,
  now: Date,
  damaged: readonly string[] = [],
): BackblazeRunReport {
  const job = state.job, phase = job?.phase ?? "IDLE";
  const observedAtUtc = now.toISOString();
  if (phase === "COMPLETE" || phase === "IDLE") {
    const accepted = acceptedBackupRuntimeCapture(state, now, damaged);
    const entry = accepted.current?.entry;
    if (accepted.unknown) {
      return addBackblazeFailureReason({
        status: "B2_BACKUP_ACCEPTANCE_UNKNOWN",
        observedAtUtc,
        healthy: false,
      }, "B2_BACKUP_ACCEPTANCE_UNKNOWN");
    }
    if (entry) {
      const generation = acceptedId(entry);
      const jobId = entry.schemaVersion === 2
        ? entry.envelope.request.jobId
        : generation.replace(/^generation-/, "job-");
      return {
        status: `B2_BACKUP_CURRENT:${jobId}`,
        observedAtUtc,
        healthy: true,
        jobId,
        generation,
      };
    }
    const currentWasDamaged = damaged.length > 0 &&
      acceptedBackupRuntimeCapture(state, now).current !== null;
    return {
      status: currentWasDamaged
        ? B2_CATALOG_DAMAGED_ALERT
        : phase === "IDLE"
        ? "B2_BACKUP_IDLE"
        : `B2_PERIOD_MISSED:${accepted.periodKey}`,
      observedAtUtc,
      healthy: false,
      ...backblazeReportExplanation(
        currentWasDamaged ? "DAMAGED_ACCEPTED_GENERATION" : "B2_PERIOD_MISSED",
      ),
    };
  }
  const status = job?.activeKind === "worker"
    ? job.workerStatus
    : job?.verifierStatus;
  const fresh = status &&
    now.getTime() - Date.parse(status.updatedAtUtc) >= -5000 &&
    now.getTime() - Date.parse(status.updatedAtUtc) <= 60_000;
  const initializing = status?.phase === "PREFLIGHT" &&
    now.getTime() - Date.parse(status.startedAtUtc) <= 300_000;
  const leased = status &&
    Math.max(
        status.lease.usefulProgressExpiresAtMs,
        status.lease.retryEpisode?.expiresAtMs ?? 0,
        status.lease.transferEpisode?.expiresAtMs ?? 0,
      ) > status.lease.observedMonotonicMs;
  const healthy = ["WORKER", "VERIFY"].includes(phase) &&
    Boolean(fresh && (initializing || leased));
  const failureReason: BackblazeReportReason = job?.capacityFailure
    ? "B2_BACKUP_SOURCE_FREE_SPACE"
    : job?.cancellationBlockedReason ??
      (phase === "FAILED"
        ? status?.phase === "FAILED"
          ? "SOURCE_STATUS_FAILED"
          : "B2_BACKUP_FAILED"
        : ["WORKER", "VERIFY"].includes(phase)
        ? "B2_BACKUP_PROGRESS_UNKNOWN"
        : "B2_BACKUP_PENDING");
  return {
    status: phase,
    observedAtUtc,
    healthy,
    ...(job
      ? {
        jobId: job.settings.envelope.request.jobId,
        generation: job.settings.envelope.request.captureId,
      }
      : {}),
    ...(healthy ? {} : {
      ...backblazeReportExplanation(failureReason),
      ...(job?.capacityFailure ? { freeSpace: job.capacityFailure } : {}),
    }),
  };
}

/** On the Pi, finish only the named blocked verifier with the candidate
 * controller code and the original immutable source runtime. */
export async function recoverBlockedBackupV2Verifier(
  expected: BackupV2VerifierRecoveryBinding,
): Promise<BackblazeRunReport> {
  if (await Deno.realPath(".") !== PI_CONTROLLER_CWD) fail();
  if (!expected) fail();
  const deps = realPiDeps();
  const { realBackupV2BridgeRuntime } = await import(
    "./backup-v2-bridge-runtime.ts"
  );
  return await deps.lock(CONTROLLER_LOCK_PATH, async () => {
    const saved = await deps.private.read<BackupV2ControllerState>(
      CONTROLLER_STATE_PATH,
    );
    if (!saved) fail();
    const caps = realBackupV2ControllerCapabilities(
      deps,
      realBackupV2BridgeRuntime(deps),
    );
    let next = await stepBackupV2Controller(saved, caps, expected);
    if (next.job?.phase === "VERIFY_SETTLED") {
      next = await stepBackupV2Controller(next, caps, expected);
    }
    const now = deps.now();
    const { damaged } = await readBackblazeMaintenance(deps.private, now);
    const report = backupV2ControllerReport(next, now, damaged);
    await deps.private.write(B2_REPORT_PATH, report);
    return next.job?.phase === "COMPLETE"
      ? { ...report, status: "COMPLETE" }
      : report;
  });
}

/** Run the staged candidate against the named immutable failed source. The
 * preview reads manager and artifact metadata without taking either lock. */
export async function recoverBackupV2Failure(
  binding: BackupV2FailureRecoveryBinding,
  apply: boolean,
  {
    deps = realPiDeps(),
    controllerDir = async () => {
      const lock = await Deno.lstat(CONTROLLER_LOCK_PATH);
      if (!lock.isFile || lock.isSymlink) fail();
      return await Deno.realPath(".");
    },
    lockPath = CONTROLLER_LOCK_PATH,
  }: {
    deps?: PiDeps;
    controllerDir?: () => Promise<string>;
    lockPath?: string;
  } = {},
): Promise<"B2_FAILURE_BINDING_PROVED" | "FAILED"> {
  if (await controllerDir() !== PI_CONTROLLER_CWD) fail();
  const inspect = async () => {
    const input = await deps.private.read<BackupV2ControllerState>(
      CONTROLLER_STATE_PATH,
    );
    if (!input) fail();
    const state = validateBackupV2ControllerState(input),
      { gate, status } = checkFailureBinding(state, binding);
    return { state, gate, status };
  };
  if (!apply) {
    return await previewBackupV2Failure((await inspect()).state, deps, binding);
  }
  const { realBackupV2BridgeRuntime } = await import(
    "./backup-v2-bridge-runtime.ts"
  );
  return await withExistingControllerLock(lockPath, async () => {
    const { state } = await inspect();
    const caps = realBackupV2ControllerCapabilities(
      deps,
      realBackupV2BridgeRuntime(deps),
    );
    const next = await reconcileBackupV2Failure(state, caps, binding);
    await deps.private.write(
      B2_REPORT_PATH,
      backupV2ControllerReport(next, deps.now()),
    );
    return "FAILED" as const;
  });
}

/** The initial preview requires the loaded terminal manager. A sealed proof
 * can survive its retirement only with a fresh read-only kernel census. */
export async function previewBackupV2Failure(
  state: BackupV2ControllerState,
  deps: Pick<PiDeps, "private" | "remote">,
  binding: BackupV2FailureRecoveryBinding,
): Promise<"B2_FAILURE_BINDING_PROVED"> {
  const { gate, status } = checkFailureBinding(state, binding),
    live = await readBackupRuntimeGate(deps.private),
    saved = await deps.private.read<BackupV2StopProof>(proofPath(gate));
  if (live === null && state.job?.phase === "FAILED") {
    if (!exactFailureStop(gate, saved)) fail();
  } else same(live, gate);
  const loaded = await inspectBackupV2TerminalFailure(
    deps.remote,
    gate,
    status,
  );
  if (saved?.failure) {
    if (
      !isDeepStrictEqual(saved.gate, gate) ||
      saved.failure.statusSha256 !== failureStatusHash(status)
    ) fail();
    if (loaded) same(loaded, saved.failure);
    else {
      if (!saved.exactStop || !exactFailureStop(gate, saved)) fail();
      const current = await observeBackupV2Source(gate, deps.remote, {
        expectedCustodySha256: saved.failure.nativeCustodySha256,
        cancellationStopProof: {
          gate,
          observation: saved.proof as BackupV2KernelObservation,
          exactStop: saved.exactStop,
        },
      }, true);
      if (
        current.unit !== "ABSENT" ||
        !backupV2TreeSettled(gate, current, true) ||
        !matchesBackupV2Failure(gate, current, saved.failure)
      ) fail();
    }
  } else {
    if (!loaded) fail();
    if (
      saved?.proof.nativeCustodySha256 != null &&
      saved.proof.nativeCustodySha256 !== loaded.nativeCustodySha256
    ) fail();
  }
  same(await readBackupRuntimeGate(deps.private), live);
  same(await deps.private.read<BackupV2StopProof>(proofPath(gate)), saved);
  return "B2_FAILURE_BINDING_PROVED";
}

export async function reconcileBackupV2Failure(
  state: BackupV2ControllerState,
  caps: BackupV2ControllerCapabilities,
  binding: BackupV2FailureRecoveryBinding,
): Promise<BackupV2ControllerState> {
  const { gate } = checkFailureBinding(state, binding);
  const next = await stepBackupV2Controller(state, caps, undefined, binding);
  const status = next.job ? failureStatus(next.job) : null;
  if (
    next.job?.phase !== "FAILED" || !status ||
    await caps.gate.read() !== null ||
    !await caps.failure.proved(gate, status)
  ) fail();
  return next;
}

export interface BackupV2CutoverRetryBinding {
  failure: BackupV2FailureRecoveryBinding;
  periodKey: string;
  replacementRevision: string;
}

const cutoverRetryPath = (jobId: string) =>
  `${PIP_JOB_EVIDENCE_PATH}/${jobId}/cutover-retry.json`;

function cutoverRetryReceipt(
  binding: BackupV2CutoverRetryBinding,
  job: BackupV2ControllerJob,
  preparedAtUtc: string,
  normalNextAttemptAtUtc: string,
) {
  const { request, requestSha256 } = job.settings.envelope;
  if (
    job.predecessor.format !== "backup-v2" ||
    job.predecessor.jobId !== binding.failure.jobId ||
    request.jobId === binding.failure.jobId ||
    request.sourceRevision !== binding.replacementRevision ||
    request.periodKey !== binding.periodKey
  ) fail();
  for (const time of [preparedAtUtc, normalNextAttemptAtUtc]) {
    if (typeof time !== "string" || new Date(time).toISOString() !== time) {
      fail();
    }
  }
  return {
    schemaVersion: 1,
    binding,
    predecessorSha256: job.predecessor.sha256,
    replacementJobId: request.jobId,
    replacementCaptureId: request.captureId,
    replacementRequestSha256: requestSha256,
    preparedAtUtc,
    normalNextAttemptAtUtc,
  };
}

async function verifyBackupV2CutoverRelease(
  deps: PiDeps,
  revision: string,
): Promise<void> {
  if ((await loadDeployment(deps)).sourceRevision !== revision) fail();
  const piRelease = await installBackupV2PiRelease(deps, revision);
  const bytes = await Deno.readFile(`${piRelease}/release.json`);
  const manifest = validateReleaseManifest(
    JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)),
    revision,
  );
  const digests = manifest.files.map(({ path, sha256 }) => `${sha256}  ${path}`)
    .join("\n");
  const check = [
    "set -euo pipefail",
    "release=" + shellQuote(`${RELEASES_ROOT}/${revision}`),
    'for dir in "${release%/*/*}" "${release%/*}" "$release" "$release/scripts"; do',
    '  [[ -d "$dir" && ! -L "$dir" && $(realpath -e -- "$dir") == "$dir" && $(stat -c %u:%g:%a -- "$dir") == 0:0:700 ]]',
    "done",
    'cd "$release"',
    "check_file() {",
    '  [[ -f "$1" && ! -L "$1" && $(stat -c %u:%g:%a:%h -- "$1") == 0:0:600:1 ]]',
    "}",
    "check_file release.json",
    "printf '%s\\n' " +
    shellQuote(`${backupV2ArtifactSha256(bytes)}  release.json`) +
    " | sha256sum --check --strict --status",
    "digests=" + shellQuote(digests),
    'while read -r digest path; do check_file "$path"; done <<< "$digests"',
    'sha256sum --check --strict --status <<< "$digests"',
  ].join("\n");
  if ((await deps.remote.root(check)).code !== 0) fail();
}

/** Only the explicit supervisor CLI calls this. Publish one ordinary request
 * under the existing lock. The scheduled service owns launch and retention. */
export async function admitBackupV2CutoverRetry(
  binding: BackupV2CutoverRetryBinding,
  {
    deps = realPiDeps(),
    controllerDir = async () => {
      const lock = await Deno.lstat(CONTROLLER_LOCK_PATH);
      if (!lock.isFile || lock.isSymlink) fail();
      return await Deno.realPath(".");
    },
    verifyRelease = verifyBackupV2CutoverRelease,
    caps,
    lockPath = CONTROLLER_LOCK_PATH,
    lock = withExistingControllerLock,
  }: {
    deps?: PiDeps;
    controllerDir?: () => Promise<string>;
    verifyRelease?: (deps: PiDeps, revision: string) => Promise<void>;
    caps?: BackupV2ControllerCapabilities;
    lockPath?: string;
    lock?: <T>(path: string, work: () => Promise<T>) => Promise<T>;
  } = {},
) {
  const { failure, periodKey, replacementRevision } = binding;
  if (
    !/^[0-9a-f]{40}$/.test(replacementRevision) ||
    replacementRevision === failure.sourceRevision ||
    await controllerDir() !== PI_CONTROLLER_CWD
  ) fail();
  return await lock(lockPath, async () => {
    const input = await deps.private.read<BackupV2ControllerState>(
      CONTROLLER_STATE_PATH,
    );
    if (!input) fail();
    const state = validateBackupV2ControllerState(input), job = state.job;
    if (!job || weekWindow(deps.now()).periodKey !== periodKey) fail();
    const request = job.settings.envelope.request;
    if (request.jobId !== failure.jobId) {
      const saved = await deps.private.read<
        ReturnType<typeof cutoverRetryReceipt>
      >(
        cutoverRetryPath(request.jobId),
      );
      if (!saved) fail();
      const receipt = cutoverRetryReceipt(
        binding,
        job,
        saved.preparedAtUtc,
        saved.normalNextAttemptAtUtc,
      );
      same(saved, receipt);
      return {
        status: "B2_CUTOVER_RETRY_ALREADY_ADMITTED" as const,
        ...receipt,
      };
    }
    if (
      job.phase !== "FAILED" || request.periodKey !== periodKey ||
      backupV2PeriodSatisfied(state, deps.now())
    ) fail();
    const { gate, status } = checkFailureBinding(state, failure);
    if (await readBackupRuntimeGate(deps.private) !== null) {
      throw new BackblazeReportError("B2_BACKUP_GATE_HELD");
    }
    if (!await backupV2MaintenanceSettled(deps.private)) {
      throw new BackblazeReportError("B2_RETENTION_CUSTODY_UNPROVED");
    }
    const { realBackupV2BridgeRuntime } = await import(
      "./backup-v2-bridge-runtime.ts"
    );
    const runtime = caps ?? realBackupV2ControllerCapabilities(
      { ...deps, reconcileScheduledClaim: undefined },
      realBackupV2BridgeRuntime(deps),
    );
    if (!await runtime.failure.proved(gate, status)) {
      throw new BackblazeReportError("B2_BACKUP_SOURCE_CUSTODY_UNPROVED");
    }
    const backoff = await withBackblazeReportReason(
      "B2_CONTROLLER_STATE_UNREADABLE",
      () => failedCaptureBackoff(job, runtime),
    );
    await withBackblazeReportReason(
      "B2_DEPLOYMENT_UNPROVED",
      () => verifyRelease(deps, replacementRevision),
    );
    let receipt: ReturnType<typeof cutoverRetryReceipt> | undefined;
    const next = await requestBackupV2Capture(input, state, runtime, backoff, {
      periodKey,
      sourceRevision: replacementRevision,
      async record(successor, checkedAt) {
        receipt = cutoverRetryReceipt(
          binding,
          successor,
          checkedAt.toISOString(),
          new Date(nextCaptureAttemptAt(backoff, checkedAt.getTime()))
            .toISOString(),
        );
        // The intent is durable before the controller can expose this request.
        // A crash before publication leaves the old failure eligible for re-entry.
        await deps.private.write(
          cutoverRetryPath(receipt.replacementJobId),
          receipt,
        );
      },
    });
    if (!receipt || !next.job || next.job.phase !== "REQUESTED") fail();
    return { status: "B2_CUTOVER_RETRY_ADMITTED" as const, ...receipt };
  });
}

/** Explicit recovery after exact cancellation/settlement. Unknown failures are
 * never automatically retried. The complete failed state remains archived. */
export async function resumeBackupV2ControllerJob(
  input: BackupV2ControllerState,
  deps: BackupV2ControllerCapabilities,
): Promise<BackupV2ControllerState> {
  const state = validateBackupV2ControllerState(input), job = state.job;
  if (
    !job || job.phase !== "FAILED" || await deps.gate.read() !== null ||
    backupV2PeriodSatisfied(state, deps.now())
  ) fail();
  const old = job.activeKind === "worker" ? job.workerGate : job.verifierGate;
  const status = failureStatus(job);
  if (status && await deps.failure.proved(old, status)) {
    return await stepBackupV2Controller(state, deps);
  }
  // Historical verifier-only recovery requires the independently proved
  // complete worker result. A partial capture cannot replay its old IDs.
  if (!job.workerResult || !job.workerResultBytes) fail();
  if (!await deps.gate.cleared(old)) fail();
  await deps.archive(input);
  job.predecessor = {
    format: "backup-v2",
    jobId: job.settings.envelope.request.jobId,
    sha256: backupV2ArtifactSha256(backupV2ArtifactBytes(input)),
  };
  job.updatedAtUtc = deps.now().toISOString();
  job.verified = null;
  job.verifierStatus = null;
  job.verifierGate = job.settings.verifierGate;
  job.activeKind = "verify";
  job.phase = "VERIFY_REQUESTED";
  const checked = validateBackupV2ControllerState(state);
  await deps.persist(checked);
  return checked;
}

/** Real adapter is below; injectable coordination above is also the acceptance
 * surface for crash boundaries, legacy preservation and exact custody tests. */
export type BackupV2PiDependencies = PiDeps;

export function backupV2PiReleaseRoot(revision: string): string {
  if (!/^[0-9a-f]{40}$/.test(revision)) fail();
  return `${PI_CONTROLLER_CWD}/.private/file-backup/runtime/releases/${revision}`;
}
export interface BackupV2ReleaseFile {
  path: string;
  bytes: Uint8Array;
  sha256: string;
}
/** Full literal relative-import closure, including type-only and dynamic imports.
 * Every script must already be present in the guarded installation receipt. */
export async function collectBackupV2Release(
  revision: string,
  entries: readonly string[],
  read: (path: string) => Promise<Uint8Array>,
  trustedHashes: Readonly<Record<string, string>>,
): Promise<{ manifest: ReleaseManifest; files: BackupV2ReleaseFile[] }> {
  backupV2PiReleaseRoot(revision);
  const queue = [...entries],
    seen = new Set<string>(),
    files: BackupV2ReleaseFile[] = [];
  while (queue.length) {
    const path = queue.shift()!;
    if (seen.has(path)) continue;
    if (!/^scripts\/[A-Za-z0-9_.-]+\.ts$/.test(path) || seen.size >= 256) {
      fail();
    }
    seen.add(path);
    const bytes = await read(path), sha256 = backupV2ArtifactSha256(bytes);
    if (
      bytes.length > BACKUP_V2_LIMITS.controlResponseBytes ||
      trustedHashes[path] !== sha256
    ) throw new Error("Backup v2 module differs from installed receipt");
    files.push({ path, bytes, sha256 });
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    const imports =
      /(?:\bfrom\s*|\bimport\s*(?:\(\s*)?)["'](\.[^"']+\.ts)["']/g;
    for (const match of text.matchAll(imports)) {
      if (!/^\.\/[A-Za-z0-9_.-]+\.ts$/.test(match[1])) fail();
      queue.push(`scripts/${match[1].slice(2)}`);
    }
  }
  files.sort((a, b) => a.path.localeCompare(b.path));
  return {
    manifest: validateReleaseManifest({
      sourceRevision: revision,
      files: files.map(({ path, sha256 }) => ({ path, sha256 })),
    }, revision),
    files,
  };
}
/** Internal Pi release materialization beneath the existing private runtime.
 * It never changes a selector or a previously installed file. */
export async function installBackupV2PiRelease(
  deps: PiDeps,
  revision: string,
): Promise<string> {
  if (await Deno.realPath(".") !== PI_CONTROLLER_CWD) fail();
  const receipt = await deps.private.read<
    { sourceRevision: string; hashes: Record<string, string> }
  >(".private/reports/pi-session-deployment.json");
  if (!receipt || receipt.sourceRevision !== revision || !receipt.hashes) {
    fail();
  }
  const release = await collectBackupV2Release(revision, [
    "scripts/backblaze-file-backup.ts",
    "scripts/backup-v2-controller.ts",
    "scripts/backup-v2-worker.ts",
    "scripts/backup-v2-bridge-runtime.ts",
  ], async (path) => {
    const info = await Deno.lstat(path);
    if (
      !info.isFile || info.isSymlink ||
      info.size > BACKUP_V2_LIMITS.controlResponseBytes ||
      await Deno.realPath(path) !== `${PI_CONTROLLER_CWD}/${path}`
    ) fail();
    return await Deno.readFile(path);
  }, receipt.hashes);
  const root = backupV2PiReleaseRoot(revision), uid = Deno.uid();
  const ensure = async (path: string) => {
    try {
      await Deno.mkdir(path, { mode: 0o700 });
    } catch (e) {
      if (!(e instanceof Deno.errors.AlreadyExists)) throw e;
    }
    const info = await Deno.lstat(path);
    if (
      !info.isDirectory || info.isSymlink || info.uid !== uid ||
      info.mode === null || (info.mode & 0o777) !== 0o700 ||
      await Deno.realPath(path) !== path
    ) fail();
  };
  let path = PI_CONTROLLER_CWD;
  for (const part of root.slice(PI_CONTROLLER_CWD.length + 1).split("/")) {
    path += `/${part}`;
    await ensure(path);
  }
  await ensure(`${root}/scripts`);
  const install = async (relative: string, bytes: Uint8Array) => {
    const destination = `${root}/${relative}`;
    try {
      const info = await Deno.lstat(destination);
      if (
        !info.isFile || info.isSymlink || info.uid !== uid ||
        info.nlink !== 1 || info.mode === null ||
        (info.mode & 0o777) !== 0o600 || info.size !== bytes.length
      ) fail();
      same(await Deno.readFile(destination), bytes);
      return;
    } catch (e) {
      if (!(e instanceof Deno.errors.NotFound)) throw e;
    }
    const temporary = `${destination}.${crypto.randomUUID()}.tmp`,
      file = await Deno.open(temporary, {
        createNew: true,
        write: true,
        mode: 0o600,
      });
    try {
      let at = 0;
      while (at < bytes.length) {
        const count = await file.write(bytes.subarray(at));
        if (count <= 0) fail();
        at += count;
      }
      await file.sync();
    } finally {
      file.close();
    }
    await Deno.link(temporary, destination);
    await Deno.remove(temporary);
  };
  for (const file of release.files) await install(file.path, file.bytes);
  await install("release.json", backupV2ArtifactBytes(release.manifest));
  for (const directory of [`${root}/scripts`, root]) {
    using file = await Deno.open(directory, { read: true });
    await file.sync();
  }
  return root;
}

/** Existing immutable wrapper names, with an explicit version-specific import. */
export async function copyBackupV2Protection(
  verified: Pick<
    BackupV2VerifiedResult,
    "protectedGraph" | "selectedRoot" | "receiptReference"
  >,
  io: {
    read(name: string): Promise<Uint8Array>;
    write(name: string, bytes: Uint8Array): Promise<void>;
  },
): Promise<BackupV2ProtectionDescriptor> {
  const descriptor = validateBackupV2ProtectionDescriptor(
    verified.protectedGraph,
  );
  same(descriptor.root, verified.selectedRoot.reference);
  const manifestBytes = await io.read("manifest.json"),
    manifest = parseBackupV2ProtectionManifest(manifestBytes, descriptor);
  const objects = new Map<
    string,
    ReturnType<typeof validateBackupV2ObjectRef>
  >();
  for (const page of manifest.pages) {
    const name = backupV2ProtectionPageName(page.pageIndex),
      bytes = await io.read(name),
      checked = parseBackupV2ProtectionPage(bytes, manifest, page.pageIndex);
    for (const object of checked.objects) {
      if (objects.has(object.fileId)) fail();
      objects.set(object.fileId, object);
    }
    await io.write(name, bytes);
  }
  for (
    const required of [
      descriptor.root.object,
      verified.receiptReference.object,
      ...verified.selectedRoot.root.roles.map((role) => role.manifest.object),
      ...verified.selectedRoot.root.metadata,
    ]
  ) {
    same(objects.get(required.fileId), required);
  }
  if (objects.size !== descriptor.objectCount) fail();
  await io.write("manifest.json", manifestBytes);
  await io.write("descriptor.json", backupV2ArtifactBytes(descriptor));
  return descriptor;
}

export function backupV2Entrypoint(
  jobId: string,
  revision: string,
  kind: "worker" | "verify",
): string {
  if (
    !/^job-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(jobId) ||
    !/^[a-f0-9]{40}$/.test(revision)
  ) fail();
  return `import { runBackupV2RemoteWorker } from ${
    JSON.stringify(`${RELEASES_ROOT}/${revision}/scripts/backup-v2-worker.ts`)
  };\nawait runBackupV2RemoteWorker(${JSON.stringify(jobId)}, ${
    JSON.stringify(kind)
  });\n`;
}
export function backupV2LaunchArguments(
  settings: BackupV2WorkerSettings,
  kind: "worker" | "verify" | "prune",
  pruneGate?: BackupV2Gate,
): string[] {
  validateBackupV2WorkerSettings(settings);
  const gate = kind === "prune"
    ? validateBackupV2Gate(pruneGate)
    : kind === "worker"
    ? settings.workerGate
    : settings.verifierGate;
  if (gate.kind !== kind) fail();
  same(gate.envelope, settings.envelope);
  return backupV2ManagedLaunchArguments(gate);
}

export function backupV2PruneLaunchArguments(gate: BackupV2Gate): string[] {
  if (gate.kind !== "prune") fail();
  return backupV2ManagedLaunchArguments(validateBackupV2Gate(gate));
}

function backupV2ManagedLaunchArguments(gate: BackupV2Gate): string[] {
  const { kind, envelope: { request } } = gate;
  const runtime = `${JOBS_RUNTIME_ROOT}/${request.jobId}`,
    publicHome = `${PUBLIC_HOME_BASE}/${request.captureId}`;
  const stagingDevice =
    "/dev/disk/by-id/scsi-3608cae23d6ea4b84be48c40d288c890e";
  const properties = [
    ...Object.entries({
      ...backupV2SupervisorUnitProperties(30_000),
      RemainAfterExit: "yes",
      Slice: GATE_BACKUP_SLICE,
      MemoryHigh: "infinity",
      MemoryMax: "6255601664",
      MemorySwapMax: "0",
      CPUQuota: "100%",
      CPUWeight: "1",
      Nice: "19",
      TasksMax: "256",
      LimitCORE: "0",
      OOMPolicy: "kill",
      UMask: "0077",
      WorkingDirectory: runtime,
      Environment: `DENO_DIR=${runtime}/deno-cache`,
    }).map(([k, v]) => `${k}=${v}`),
    "IOAccounting=yes",
    "IOReadBandwidthMax=/ 36M",
    "IOWriteBandwidthMax=/ 36M",
    "IOReadIOPSMax=/ 4500",
    "IOWriteIOPSMax=/ 4500",
    `IOReadBandwidthMax=${stagingDevice} 12M`,
    `IOWriteBandwidthMax=${stagingDevice} 12M`,
    `IOReadIOPSMax=${stagingDevice} 1500`,
    `IOWriteIOPSMax=${stagingDevice} 1500`,
  ];
  return [
    "systemd-run",
    "--quiet",
    `--unit=${gate.unitName}`,
    ...properties.map((p) => `--property=${p}`),
    ...(kind === "prune"
      ? [`--setenv=BACKUP_V2_PRUNE_GATE_ID=${gate.gateId}`]
      : []),
    "/usr/local/bin/deno",
    "run",
    "--no-prompt",
    "--no-config",
    "--no-lock",
    "--cached-only",
    "--no-code-cache",
    `--allow-read=${BACKUP_BASE},${JOBS_RUNTIME_ROOT},${RELEASES_ROOT},${publicHome},${BACKUP_RUNTIME_BASE},${
      backupV2RuntimeLeaseDirectory(gate.unitName)
    }`,
    `--allow-write=${BACKUP_BASE},${PUBLIC_HOME_BASE},${BACKUP_V2_PROTECTION_SOURCE_BASE},${
      backupV2RuntimeLeaseDirectory(gate.unitName)
    }`,
    "--allow-env=INVOCATION_ID,NOTIFY_SOCKET" +
    (kind === "prune" ? ",BACKUP_V2_PRUNE_GATE_ID" : ""),
    "--allow-sys=statfs",
    "--allow-ffi=/usr/lib/libsystemd.so.0",
    "--allow-run=/bin/sh,/usr/bin/systemctl,/usr/bin/sha256sum,/usr/bin/flock,/usr/bin/bash,/usr/bin/unshare,/usr/bin/gpg,/usr/bin/zstd,/usr/bin/tar,/usr/bin/mkfifo,/usr/bin/curl,/usr/bin/sudo,/usr/bin/cat,/usr/bin/chown,/usr/bin/find,/usr/bin/stat,/usr/bin/readlink",
    kind === "prune"
      ? `${RELEASES_ROOT}/${request.sourceRevision}/scripts/backup-v2-worker.ts`
      : `${runtime}/entry-${kind}.ts`,
  ];
}

/** Root-only bounded control read; payload and private keys never cross this seam. */
export function backupV2RemoteProgram(
  jobId: string,
  program: string,
  readOnly = false,
): string {
  const helpers =
    "/usr/bin/systemctl,/usr/bin/cat,/usr/bin/find,/usr/bin/stat,/usr/bin/readlink,/usr/bin/sha256sum";
  // Deno writes analysis SQLite caches even with --no-code-cache on its
  // normal cache path. procfs has no writable cache target and works offline.
  const cache = readOnly ? "/proc/self" : backupV2ControlCacheDirectory(jobId);
  return `printf '%s' ${shellQuote(program)} | DENO_DIR=${
    shellQuote(cache)
  } /usr/local/bin/deno run --no-prompt --no-config --no-lock --no-code-cache --cached-only --allow-read=${BACKUP_BASE},${JOBS_RUNTIME_ROOT},${RELEASES_ROOT},${BACKUP_V2_PROTECTION_SOURCE_BASE} --allow-run=${
    readOnly ? helpers : "/bin/sh,/usr/bin/flock," + helpers
  } -`;
}
/** Only the exact settled invocation's two lease files may be removed. */
export function backupV2RuntimeLeaseCleanupProgram(
  gateInput: BackupV2Gate,
): string {
  const gate = validateBackupV2Gate(gateInput);
  if (!gate.custody) fail();
  const directory = backupV2RuntimeLeaseDirectory(gate.unitName),
    release = `${RELEASES_ROOT}/${gate.envelope.request.sourceRevision}`,
    program = `import { removeBackupV2RuntimeLease } from ${
      JSON.stringify(release + "/scripts/backup-v2-runtime-lease.ts")
    }; await removeBackupV2RuntimeLease(${JSON.stringify(gate.custody)});`;
  return `printf '%s' ${shellQuote(program)} | DENO_DIR=${
    shellQuote(backupV2ControlCacheDirectory(gate.envelope.request.jobId))
  } /usr/local/bin/deno run --no-prompt --no-config --no-lock --no-code-cache --cached-only --allow-read=${release},${directory} --allow-write=${directory} -`;
}
export function backupV2ObservationProgram(
  gateInput: BackupV2Gate,
  options: BackupV2KernelObservationOptions = {},
  readOnly: boolean | "failed-prune" = false,
): string {
  const gate = validateBackupV2Gate(gateInput);
  if (readOnly === "failed-prune" && (gate.kind !== "prune" || !gate.custody)) {
    fail();
  }
  const readOnlyCustody = readOnly
    ? `
const allowLoadedFailure = ${readOnly === "failed-prune"};
const isSettledManager = async () => {
  const answer = await realBackupV2KernelCommand("/usr/bin/systemctl", [
    "show", gate.unitName, "--all", "--no-pager",
    "--property=LoadState,ActiveState,SubState,MainPID,ControlPID,ControlGroup,InvocationID,Job"
  ]);
  const properties = answer.stdout.trimEnd().split("\\n");
  if (!["MainPID=0", "ControlPID=0", "Job="].every(property => properties.includes(property))) return false;
  if ([0, 1].includes(answer.code) && ["LoadState=not-found", "ControlGroup=", "InvocationID="].every(property => properties.includes(property))) return true;
  return allowLoadedFailure && answer.code === 0 && answer.stderr === "" &&
    ["LoadState=loaded", "ActiveState=failed", "SubState=failed", "InvocationID=" + gate.custody.invocationId].every(property => properties.includes(property)) &&
    (properties.includes("ControlGroup=") || properties.includes("ControlGroup=" + gate.custody.cgroup));
};
const observeReadOnly = async (command, args) => {
  if (command !== "/bin/sh") return await realBackupV2KernelCommand(command, args);
  // The pinned observer's source-lock acquisition is replaced only in this
  // preview. No shell or flock permission is granted to this Deno process.
  if (args.length !== 2 || args[0] !== "-c" || args[1] !== ${
      JSON.stringify(
        "exec 3<" + shellQuote(gate.sourceLockPath) + "\n/usr/bin/flock -n 3",
      )
    }) throw Error("Unknown pinned lock query");
  const read = async (helper, argv) => {
    const result = await realBackupV2KernelCommand(helper, argv);
    if (result.code !== 0) throw Error("Unreadable lock custody");
    return result.stdout;
  };
  const inode = async () => await read("/usr/bin/stat", [
    "--printf=%Hd:%Ld:%i", "--", gate.sourceLockPath
  ]);
  const before = await inode();
  if (!/^\\d+:\\d+:\\d+$/.test(before)) throw Error("Unknown lock inode");
  const wanted = before.split(":").map(BigInt);
  const locks = (await read("/usr/bin/cat", ["--", "/proc/locks"])).trim();
  const active = locks ? locks.split("\\n").some(line => {
    const entry = line.match(/(?:^|\\s)([a-fA-F0-9]+):([a-fA-F0-9]+):([0-9]+)(?:\\s|$)/);
    if (!entry) throw Error("Unknown kernel lock record");
    return [BigInt("0x" + entry[1]), BigInt("0x" + entry[2]), BigInt(entry[3])]
      .every((part, index) => part === wanted[index]);
  }) : false;
  const deletedArgs = [
    "/proc", "-ignore_readdir_race", "-maxdepth", "3", "-regextype", "posix-extended",
    "(", "-path", "/proc", "-o", "-regex", "/proc/[0-9]+(/fd)?", ")", "-o",
    "(", "-regex", "/proc/[0-9]+/fd/[0-9]+", "-lname",
    gate.sourceLockPath + " (deleted)", "-printf", "x", "-quit", ")", "-o", "-prune"
  ];
  let deleted;
  for (let attempt = 0; attempt < 2; attempt++) {
    const result = await realBackupV2KernelCommand("/usr/bin/find", deletedArgs);
    if (result.code === 0 && result.stderr === "") {
      deleted = result.stdout;
      break;
    }
    if (result.stdout !== "") throw Error("Changed deleted lock custody");
  }
  if (await inode() !== before || !["", "x"].includes(deleted)) {
    throw Error("Changed lock custody");
  }
  return {code: active || deleted ? 1 : 0, stdout: "", stderr: ""};
};
if (!await isSettledManager()) throw Error("Exact terminal source manager unproved");
`
    : "";
  return `
const {observeBackupV2Kernel,realBackupV2KernelCommand}=await import(${
    JSON.stringify(
      `${RELEASES_ROOT}/${gate.envelope.request.sourceRevision}/scripts/backup-v2-kernel.ts`,
    )
  });
const gate=${JSON.stringify(gate)},options=${JSON.stringify(options)};
${readOnlyCustody}
const observed=await observeBackupV2Kernel(gate,${
    readOnly ? "observeReadOnly" : "undefined"
  },options);
${
    readOnly
      ? 'if (!await isSettledManager()) throw Error("Source unit changed");'
      : ""
  }
const read=async(path,limit)=>{for(let attempt=0;;attempt++){try{const info=await Deno.lstat(path);if(!info.isFile||info.isSymlink||info.uid!==0||info.nlink!==1||(info.mode&511)!==384||info.size>limit)throw Error("Unsafe artifact");const bytes=await Deno.readFile(path),after=await Deno.lstat(path);if(bytes.length!==info.size||info.dev!==after.dev||info.ino!==after.ino||info.size!==after.size)throw Error("Changed artifact");return bytes;}catch(e){if(e instanceof Deno.errors.NotFound)return null;if(attempt<2&&e instanceof Error&&e.message==="Changed artifact"){await new Promise(r=>setTimeout(r,50));continue;}throw e;}}};
const directory=observed.identity?${
    JSON.stringify(BACKUP_BASE)
  }+"/"+gate.envelope.request.captureId+"/v2-"+gate.gateId+"/"+observed.identity.invocationId:null;
const statusBytes=directory?await read(directory+"/status.json",${BACKUP_V2_LIMITS.controlResponseBytes}):null;
const resultBytes=directory?await read(directory+"/result.json",${BACKUP_V2_LIMITS.controlResponseBytes}):null;
const sha256=async bytes=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)),b=>b.toString(16).padStart(2,"0")).join("");
console.log(JSON.stringify({...observed,status:statusBytes?JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(statusBytes)):null,statusSha256:statusBytes?await sha256(statusBytes):null,resultBytes:resultBytes?[...resultBytes]:null}));
`;
}

export type BackupV2SourceObservationFailure =
  | "B2_SOURCE_UNREACHABLE"
  | "SOURCE_ARTIFACT_CHANGED"
  | "SOURCE_INVOCATION_UNPROVED"
  | "SOURCE_OBSERVATION_UNPROVED";

/** Read-only observation failure. Its fixed reason is safe for private state
 * and shared reports; no SSH stderr, path or command line is retained. */
export class BackupV2SourceObservationError extends Error {
  constructor(readonly reason: BackupV2SourceObservationFailure) {
    super("Backup v2 independent source observation failed");
  }
}

function backupV2SourceObservationFailure(
  result: { code: number; stderr: string },
): BackupV2SourceObservationFailure {
  if (result.code === 255) return "B2_SOURCE_UNREACHABLE";
  if (result.stderr.includes("Changed artifact")) {
    return "SOURCE_ARTIFACT_CHANGED";
  }
  if (result.stderr.includes("Source unit changed")) {
    return "SOURCE_INVOCATION_UNPROVED";
  }
  return "SOURCE_OBSERVATION_UNPROVED";
}

export async function observeBackupV2Source(
  gate: BackupV2Gate,
  remote: Pick<RemoteSeam, "root"> = realRemoteSeam(realRemoteRunner),
  options: BackupV2KernelObservationOptions = {},
  readOnly: boolean | "failed-prune" = false,
): Promise<BackupV2ControllerObservation> {
  let result: Awaited<ReturnType<typeof remote.root>>;
  try {
    result = await remote.root(
      backupV2RemoteProgram(
        gate.envelope.request.jobId,
        backupV2ObservationProgram(gate, options, readOnly),
        Boolean(readOnly),
      ),
    );
  } catch {
    throw new BackupV2SourceObservationError("B2_SOURCE_UNREACHABLE");
  }
  if (
    result.code !== 0 ||
    result.stdout.length > 12 * BACKUP_V2_LIMITS.controlResponseBytes
  ) {
    throw new BackupV2SourceObservationError(
      backupV2SourceObservationFailure(result),
    );
  }
  let value: BackupV2ControllerObservation & { resultBytes: number[] | null };
  try {
    value = JSON.parse(result.stdout) as BackupV2ControllerObservation & {
      resultBytes: number[] | null;
    };
  } catch {
    throw new BackupV2SourceObservationError("SOURCE_OBSERVATION_UNPROVED");
  }
  if (value.tree) value.tree.observedMonotonicMs = performance.now();
  return {
    ...value,
    resultBytes: value.resultBytes ? new Uint8Array(value.resultBytes) : null,
  };
}

/** Persist one exact generated artifact without replacing an old job's bytes. */
async function installBackupV2Artifact(
  deps: PiDeps,
  jobId: string,
  path: string,
  value: unknown,
): Promise<void> {
  if (
    !path.startsWith(JOBS_RUNTIME_ROOT + "/") &&
    !path.startsWith(BACKUP_BASE + "/")
  ) fail();
  const bytes = [...backupV2ArtifactBytes(value)];
  const program = `const path=${JSON.stringify(path)},bytes=new Uint8Array(${
    JSON.stringify(bytes)
  });const before=await Deno.lstat(path.slice(0,path.lastIndexOf("/")));if(!before.isDirectory||before.isSymlink||before.uid!==0||(before.mode&511)!==448||await Deno.realPath(path.slice(0,path.lastIndexOf("/")))!==path.slice(0,path.lastIndexOf("/")))throw Error("Unsafe parent");try{const info=await Deno.lstat(path);if(!info.isFile||info.isSymlink||info.uid!==0||info.nlink!==1||(info.mode&511)!==384||info.size!==bytes.length)throw Error("Unsafe existing artifact");const prior=await Deno.readFile(path);if(prior.some((b,i)=>b!==bytes[i]))throw Error("Artifact conflict");}catch(e){if(!(e instanceof Deno.errors.NotFound))throw e;using file=await Deno.open(path,{createNew:true,write:true,mode:384});let at=0;while(at<bytes.length){const count=await file.write(bytes.subarray(at));if(count<=0)throw Error("Short write");at+=count;}await file.sync();}using parent=await Deno.open(path.slice(0,path.lastIndexOf("/")),{read:true});await parent.sync();`;
  const script = `printf '%s' ${shellQuote(program)} | DENO_DIR=${
    shellQuote(backupV2ControlCacheDirectory(jobId))
  } /usr/local/bin/deno run --no-prompt --no-config --no-lock --no-code-cache --allow-read=${BACKUP_BASE},${JOBS_RUNTIME_ROOT} --allow-write=${BACKUP_BASE},${JOBS_RUNTIME_ROOT} -`;
  if ((await deps.remote.root(script)).code !== 0) {
    throw new Error("Backup v2 immutable artifact installation failed");
  }
}

export function realBackupV2ControllerCapabilities(
  deps: PiDeps,
  bridge: BackupV2ControllerCapabilities["bridge"],
  removeGate: (path: string) => Promise<void> = Deno.remove,
): BackupV2ControllerCapabilities {
  const pathForClear = proofPath;
  type StopProof = BackupV2StopProof;
  const observe = async (gate: BackupV2Gate) => {
    const saved = await deps.private.read<StopProof>(pathForClear(gate));
    let options: BackupV2KernelObservationOptions = {};
    if (saved?.exactStop) {
      same(saved.gate, gate);
      if (saved.cancellation) {
        options = {
          expectedCustodySha256: saved.failure?.nativeCustodySha256,
          cancellationStopProof: {
            gate,
            observation: saved.proof as BackupV2KernelObservation,
            exactStop: saved.exactStop,
          },
        };
      } else {
        if (!backupV2ProcessesSettled(gate, saved.proof)) fail();
        options = {
          expectedCustodySha256: saved.artifacts?.nativeCustodySha256,
          retainedTerminalProof: {
            gate,
            observation: saved.proof as BackupV2KernelObservation,
            resultSha256: saved.artifacts?.resultSha256 ?? null,
            exactStop: saved.exactStop,
          },
        };
      }
    }
    return await observeBackupV2Source(gate, deps.remote, options);
  };
  const retainedProof = async (
    gate: BackupV2Gate,
    timeoutMs = 30_000,
    expected?: TerminalArtifacts,
  ): Promise<boolean> => {
    const saved = await deps.private.read<
      StopProof
    >(pathForClear(gate));
    if (!saved?.exactStop) return false;
    same(saved.gate, gate);
    if (
      expected &&
      (saved.cancellation || !isDeepStrictEqual(saved.artifacts, expected))
    ) return false;
    if (saved.cancellation) {
      if (saved.proof.sourceBootId !== gate.sourceBootId) fail();
      same(saved.proof.identity, gate.custody);
    } else if (!backupV2ProcessesSettled(gate, saved.proof, false)) fail();
    return await pollBackupV2Settlement(async () => {
      const current = await observe(gate);
      if (
        current.sourceBootId !== null &&
        current.sourceBootId !== gate.sourceBootId
      ) fail();
      if (current.identity !== null) same(current.identity, gate.custody);
      if (!backupV2TreeSettled(gate, current, true)) return false;
      if (saved.artifacts) {
        if (!current.resultBytes || !current.nativeCustodySha256) return false;
        if (
          backupV2ArtifactSha256(current.resultBytes) !==
            saved.artifacts.resultSha256 ||
          current.nativeCustodySha256 !== saved.artifacts.nativeCustodySha256
        ) fail();
        if (gate.kind === "worker") {
          const status = validateBackupV2Status(current.status, gate);
          if (
            status.phase !== "CLOUD_COMPLETE" ||
            status.resultSha256 !== saved.artifacts.resultSha256
          ) fail();
          same(status, validateBackupV2Status(saved.proof.status, gate));
        }
      }
      if (saved.failure) {
        if (
          !saved.cancellation ||
          !matchesBackupV2Failure(gate, current, saved.failure)
        ) fail();
      }
      return true;
    }, timeoutMs);
  };
  const retireCancelledUnit = async (gate: BackupV2Gate, proof: StopProof) => {
    if (!proof.cancellation || !proof.exactStop) fail();
    const script = [
      "set -euo pipefail",
      'test "$(cat /proc/sys/kernel/random/boot_id)" = ' +
      shellQuote(gate.sourceBootId),
      "unit=" + shellQuote(gate.unitName),
      "invocation=" + shellQuote(proof.exactStop.invocationId),
      'props=$(systemctl show --no-pager --property=LoadState,ActiveState,SubState,MainPID,ControlPID,ControlGroup,TasksCurrent,InvocationID,Job -- "$unit")',
      'if grep -Fxq LoadState=not-found <<< "$props"; then exit 0; fi',
      'for property in LoadState=loaded MainPID=0 ControlPID=0 "InvocationID=$invocation" Job=; do',
      '  grep -Fxq -- "$property" <<< "$props"',
      "done",
      'tasks=$(sed -n "s/^TasksCurrent=//p" <<< "$props")',
      '[[ "$tasks" == "[not set]" || "$tasks" == 0 ]]',
      'systemctl stop -- "$unit"',
      'systemctl reset-failed -- "$unit"',
      "for attempt in 1 2 3 4 5; do",
      '  remaining=$(systemctl list-units --all --type=service --plain --no-legend --no-pager -- "$unit")',
      '  [[ -z "$remaining" ]] && exit 0',
      "  sleep 0.1",
      "done",
      "exit 1",
    ].join("\n");
    if ((await deps.remote.root(script)).code !== 0) fail();
  };
  const retireFailureUnit = async (gate: BackupV2Gate, proof: StopProof) => {
    if (!proof.failure || !exactFailureStop(gate, proof)) fail();
    const script = [
      "set -euo pipefail",
      'test "$(cat /proc/sys/kernel/random/boot_id)" = ' +
      shellQuote(gate.sourceBootId),
      "unit=" + shellQuote(gate.unitName),
      'loaded() { systemctl list-units --all --type=service --plain --no-legend --no-pager -- "$unit"; }',
      "remaining=$(loaded)",
      'if [[ -n "$remaining" ]]; then',
      backupV2TerminalFailureProgram(
        gate,
        proof.failure.statusSha256,
        proof.failure,
        true,
      ),
      "  for attempt in 1 2 3 4 5; do",
      "    remaining=$(loaded)",
      '    [[ -n "$remaining" ]] || break',
      "    sleep 0.1",
      "  done",
      "fi",
      'test -z "$remaining"',
    ].join("\n");
    if ((await deps.remote.root(script)).code !== 0) fail();
  };
  return {
    now: deps.now,
    log: deps.logger,
    persist: (state) => deps.private.write(CONTROLLER_STATE_PATH, state),
    archive: (state) =>
      deps.private.write(
        predecessorPath(backupV2ArtifactSha256(backupV2ArtifactBytes(state))),
        state,
      ),
    predecessor: (sha256) => deps.private.read(predecessorPath(sha256)),
    gate: {
      read: async () => await deps.private.read(GATE_PATH) ?? null,
      async replace(expected, next) {
        same(await deps.private.read(GATE_PATH) ?? null, expected);
        if (next) {
          await deps.private.write(GATE_PATH, validateBackupV2Gate(next));
          return;
        }
        if (!expected || !await retainedProof(expected)) fail();
        if (
          (await deps.remote.root(backupV2RuntimeLeaseCleanupProgram(expected)))
            .code !== 0
        ) {
          throw new Error("Exact settled runtime lease cleanup failed");
        }
        const saved = await deps.private.read<StopProof>(
          pathForClear(expected),
        );
        if (saved?.failure) {
          await retireFailureUnit(expected, saved);
          await recordFailureRetirement(
            expected,
            saved,
            deps.private,
            deps.now(),
          );
        } else if (saved?.cancellation && saved.exactStop) {
          await retireCancelledUnit(expected, saved);
        }
        // Only the controller lock holder may remove the exact compared gate.
        same(await deps.private.read(GATE_PATH), expected);
        await removeGate(GATE_PATH);
      },
      cleared: (gate, expected) => retainedProof(gate, 30_000, expected),
      async abandon(gate) {
        const expected = validateBackupV2Gate(gate);
        if (expected.custody !== null || expected.state !== "PENDING") fail();
        same(await deps.private.read(GATE_PATH), expected);
        await removeGate(GATE_PATH);
      },
    },
    async create(periodKey) {
      const deployment = await loadDeployment(deps),
        config = await loadSourceConfig(deps),
        id = crypto.randomUUID(),
        jobId = `job-${id}`;
      const captureSettings: CaptureSettings = {
        sources: config.sources,
        generation: `generation-${id}`,
        recipientFile: `${JOBS_RUNTIME_ROOT}/${jobId}/recipient.asc`,
        recipientSha256: deployment.recipientSha256,
        recipientFingerprint: deployment.recipientFingerprint,
        exclusionsText: config.exclusionsText,
      };
      const request: BackupV2Request = {
        schemaVersion: 2,
        format: "backup-v2",
        profile: BACKUP_V2_PROFILE_ID,
        jobId,
        captureId: captureSettings.generation,
        periodKey,
        requestedAtUtc: deps.now().toISOString(),
        sourceRevision: deployment.sourceRevision,
        sourceConfigSha256: backupV2SourceConfigSha256(captureSettings),
        recipientSha256: deployment.recipientSha256,
        recipientFingerprint: deployment.recipientFingerprint,
      };
      const envelope = {
        request,
        requestSha256: backupV2RequestSha256(request),
      };
      const boot = await deps.remote.source(
        "cat /proc/sys/kernel/random/boot_id",
      );
      if (boot.code !== 0 || !/^[0-9a-f-]{36}$/.test(boot.stdout.trim())) {
        fail();
      }
      const gate = (kind: "worker" | "verify") => {
        const gateId = crypto.randomUUID();
        return validateBackupV2Gate({
          schemaVersion: 2,
          format: "backup-v2",
          owner: GATE_OWNER,
          envelope,
          gateId,
          sourceBootId: boot.stdout.trim(),
          kind,
          unitName: `arch-vps-b2-v2-${kind}-${id}-${gateId}.service`,
          custody: null,
          state: "PENDING",
          remoteHost: GATE_REMOTE_HOST,
          sourceLockPath: GATE_SOURCE_LOCK_PATH,
          createdAtUtc: request.requestedAtUtc,
          updatedAtUtc: request.requestedAtUtc,
        });
      };
      return validateBackupV2WorkerSettings({
        schemaVersion: 2,
        format: "backup-v2",
        envelope,
        captureSettings,
        B2Settings: config.b2,
        workerGate: gate("worker"),
        verifierGate: gate("verify"),
        publicationAttemptId: crypto.randomUUID(),
      });
    },
    async admit(legacy, freshCapture = false) {
      const oracleState = await deps.private.read(
        ".private/backup-runtime.json",
      );
      const claim = await backblazeScheduledClaim(
        deps,
        oracleState,
        deps.now(),
      );
      assertBackblazeLaunchAllowed(oracleState, claim);
      if (legacy.job && !["COMPLETE", "FAILED"].includes(legacy.job.phase)) {
        throw new BackblazeReportError("B2_BACKUP_SOURCE_CUSTODY_UNPROVED");
      }
      await withBackblazeReportReason(
        "B2_BACKUP_SOURCE_CUSTODY_UNPROVED",
        async () => {
          await proveBackblazeSourceIdle(
            deps.remote,
            await backupV2SourceIdleOptions(
              normalizeBackupV2ControllerState(legacy),
              deps.private,
              { initializeMissingLock: freshCapture, now: deps.now() },
            ),
          );
        },
      );
    },
    async install(settings) {
      const recipient = (await loadSourceConfig(deps)).recipientBytes;
      if (
        backupV2ArtifactSha256(recipient) !==
          settings.envelope.request.recipientSha256
      ) fail();
      const req = settings.envelope.request;
      const files = [
        { path: "settings.json", data: backupV2ArtifactBytes(settings) },
        { path: "recipient.asc", data: recipient },
        {
          path: "entry-worker.ts",
          data: new TextEncoder().encode(
            backupV2Entrypoint(req.jobId, req.sourceRevision, "worker"),
          ),
        },
        {
          path: "entry-verify.ts",
          data: new TextEncoder().encode(
            backupV2Entrypoint(req.jobId, req.sourceRevision, "verify"),
          ),
        },
      ].map((entry) => ({
        path: entry.path,
        data: [...entry.data],
        sha256: backupV2ArtifactSha256(entry.data),
      }));
      if (
        (await deps.remote.installer({
          jobId: req.jobId,
          sourceRevision: req.sourceRevision,
          files,
        })).code !== 0
      ) throw new Error("Backup v2 immutable runtime installation failed");
    },
    async launch(settings, kind) {
      const gate = kind === "worker"
        ? settings.workerGate
        : settings.verifierGate;
      const before = await observe(gate);
      if (
        before.unit !== "ABSENT" || before.sourceBootId !== gate.sourceBootId
      ) fail();
      if (
        (await deps.remote.root(
          backupV2LaunchArguments(settings, kind).map(shellQuote).join(" "),
        )).code !== 0
      ) throw new Error("Backup v2 launch outcome unproved");
    },
    observe,
    acknowledge: (gate) =>
      installBackupV2Artifact(
        deps,
        gate.envelope.request.jobId,
        `${backupV2GateDirectory(gate)}/gate-bound.json`,
        {
          gateId: gate.gateId,
          requestSha256: gate.envelope.requestSha256,
          sourceBootId: gate.sourceBootId,
          custody: gate.custody,
        },
      ),
    verifierInput: (job) =>
      installBackupV2Artifact(
        deps,
        job.settings.envelope.request.jobId,
        `${JOBS_RUNTIME_ROOT}/${job.settings.envelope.request.jobId}/verifier-request.json`,
        {
          workerGate: job.workerGate,
          workerResult: job.workerResult,
          workerResultBytes: job.workerResultBytes,
        },
      ),
    async preserveProtection(verified) {
      const descriptor = validateBackupV2ProtectionDescriptor(
          verified.protectedGraph,
        ),
        source = backupV2ProtectionSourceDirectory(descriptor.manifestSha256),
        target = backupV2ProtectionControlDirectory(descriptor.manifestSha256);
      const write = async (path: string, bytes: Uint8Array) => {
        const old = await deps.private.readBytes(
          path,
          BACKUP_V2_LIMITS.controlResponseBytes,
        );
        if (old) same([...old], [...bytes]);
        else await deps.private.writeBytes(path, bytes);
        const actual = await deps.private.readBytes(
          path,
          BACKUP_V2_LIMITS.controlResponseBytes,
        );
        if (
          !actual ||
          backupV2ArtifactSha256(actual) !== backupV2ArtifactSha256(bytes)
        ) fail();
      };
      await copyBackupV2Protection(verified, {
        async read(name) {
          if (name !== "manifest.json" && !/^page-[0-9]{8}\.json$/.test(name)) {
            fail();
          }
          const path = `${source}/${name}`;
          const program = `const path=${
            JSON.stringify(path)
          },parent=path.slice(0,path.lastIndexOf("/")),dir=await Deno.lstat(parent);if(!dir.isDirectory||dir.isSymlink||dir.uid!==0||(dir.mode&511)!==448||await Deno.realPath(parent)!==parent)throw Error("Unsafe graph parent");const before=await Deno.lstat(path);if(!before.isFile||before.isSymlink||before.uid!==0||before.nlink!==1||(before.mode&511)!==384||before.size>${BACKUP_V2_LIMITS.controlResponseBytes})throw Error("Unsafe graph");const bytes=await Deno.readFile(path),after=await Deno.lstat(path);if(bytes.length!==before.size||before.dev!==after.dev||before.ino!==after.ino||before.size!==after.size)throw Error("Changed graph");let at=0;while(at<bytes.length){const count=await Deno.stdout.write(bytes.subarray(at));if(count<=0)throw Error("Short graph read");at+=count;}`;
          const result = await deps.remote.root(
            backupV2RemoteProgram(verified.envelope.request.jobId, program),
          );
          const bytes = new TextEncoder().encode(result.stdout);
          if (
            result.code !== 0 ||
            bytes.length > BACKUP_V2_LIMITS.controlResponseBytes
          ) fail();
          return bytes;
        },
        write: (name, bytes) => write(`${target}/${name}`, bytes),
      });
      await write(
        `${
          target.slice(0, target.lastIndexOf("/"))
        }/roots/${descriptor.root.plaintextSha256}.json`,
        backupV2ArtifactBytes(descriptor),
      );
    },
    async stop(gate, expected) {
      const actual = await observe(gate);
      if (actual.unit === "ABSENT") {
        if (!await retainedProof(gate, 30_000, expected)) fail();
        return;
      }
      if (!backupV2ProcessesSettled(gate, actual)) fail();
      if (
        expected &&
        (!actual.resultBytes ||
          backupV2ArtifactSha256(actual.resultBytes) !==
            expected.resultSha256 ||
          actual.nativeCustodySha256 !== expected.nativeCustodySha256)
      ) fail();
      const artifacts = expected ??
        (actual.resultBytes && actual.nativeCustodySha256
          ? {
            resultSha256: backupV2ArtifactSha256(actual.resultBytes),
            nativeCustodySha256: actual.nativeCustodySha256,
          }
          : undefined);
      const prior = await deps.private.read<StopProof>(pathForClear(gate));
      if (prior) {
        same(prior.gate, gate);
        if (
          expected &&
          (prior.cancellation || !isDeepStrictEqual(prior.artifacts, expected))
        ) fail();
      } else {
        await deps.private.write(pathForClear(gate), {
          gate,
          proof: { ...actual, resultBytes: null },
          ...(artifacts ? { artifacts } : {}),
          recordedAtUtc: deps.now().toISOString(),
        });
      }
      const script = `test "$(cat /proc/sys/kernel/random/boot_id)" = ${
        shellQuote(gate.sourceBootId)
      }\ntest "$(systemctl show --value --property=InvocationID ${
        shellQuote(gate.unitName)
      })" = ${shellQuote(gate.custody!.invocationId)}\nsystemctl stop ${
        shellQuote(gate.unitName)
      }`;
      if ((await deps.remote.root(script)).code !== 0) {
        throw new Error("Exact source unit stop failed");
      }
      const saved = await deps.private.read<StopProof>(pathForClear(gate));
      if (!saved) fail();
      same(saved.gate, gate);
      await deps.private.write(pathForClear(gate), {
        ...saved,
        exactStop: {
          unitName: gate.unitName,
          invocationId: gate.custody!.invocationId,
          sourceBootId: gate.sourceBootId,
          completed: true,
          code: 0,
        },
      });
    },
    failure: {
      async capacity(gate, status) {
        if (!gate.custody) return null;
        const revision = (await loadDeployment(deps)).sourceRevision,
          program = `import { readBackupV2WorkerFailure } from ${
            JSON.stringify(
              `${RELEASES_ROOT}/${revision}/scripts/backup-v2-launch-proof.ts`,
            )
          };console.log(JSON.stringify(await readBackupV2WorkerFailure(${
            JSON.stringify(gate)
          })));`,
          response = await deps.remote.root(
            backupV2RemoteProgram(
              gate.envelope.request.jobId,
              program,
              true,
            ),
          );
        if (
          response.code !== 0 ||
          new TextEncoder().encode(response.stdout).length >
            BACKUP_V2_LIMITS.controlResponseBytes
        ) return null;
        let value: unknown;
        try {
          value = JSON.parse(response.stdout);
        } catch {
          return null;
        }
        if (value === null) return null;
        return parseBackupV2CapacityGuardFailure(
          value,
          gate.custody,
          status.startedAtUtc,
          status.updatedAtUtc,
        );
      },
      async adopt(gate, status) {
        const saved = await deps.private.read<StopProof>(pathForClear(gate));
        if (
          await deps.private.read(GATE_PATH) !== undefined ||
          !saved || saved.failure || !exactFailureStop(gate, saved)
        ) return false;
        const failure = await this.inspect(gate, status);
        if (!failure) return false;
        const current = await observe(gate);
        if (
          !backupV2TreeSettled(gate, current, true) ||
          !matchesBackupV2Failure(gate, current, failure) ||
          saved.proof.nativeCustodySha256 != null &&
            saved.proof.nativeCustodySha256 !== failure.nativeCustodySha256 ||
          gate.kind === "verify" &&
            await bridge.close(gate, "cancel") !== "CLOSED"
        ) return false;
        await this.settle(gate, failure);
        return await this.proved(gate, status);
      },
      async inspect(gate, status) {
        if (
          Date.parse(status.updatedAtUtc) > deps.now().getTime() + 5000
        ) return null;
        const saved = await deps.private.read<StopProof>(pathForClear(gate));
        if (saved?.failure && saved.exactStop) {
          same(saved.gate, gate);
          return saved.failure.statusSha256 === failureStatusHash(status)
            ? saved.failure
            : null;
        }
        return await inspectBackupV2TerminalFailure(deps.remote, gate, status);
      },
      async absent(gate) {
        return await backupV2ManagerAbsent(deps.remote, gate);
      },
      async settle(gate, failure) {
        const path = pathForClear(gate);
        const saved = await deps.private.read<StopProof>(path);
        if (saved) {
          same(saved.gate, gate);
          if (
            !saved.cancellation || saved.artifacts ||
            saved.proof.nativeCustodySha256 != null &&
              saved.proof.nativeCustodySha256 !== failure.nativeCustodySha256
          ) fail();
          if (saved.failure) same(saved.failure, failure);
          if (saved.exactStop && saved.failure) return;
        }
        const observed = await observe(gate);
        if (
          !gate.custody || observed.sourceBootId !== gate.sourceBootId ||
          observed.unit !== "FAILED" && observed.unit !== "ABSENT" ||
          !observed.tree || observed.tree.mainPid !== 0 ||
          observed.tree.controlPid !== 0 ||
          observed.nativeCustodySha256 !== failure.nativeCustodySha256 ||
          !observed.status || observed.resultBytes !== null ||
          failureStatusHash(validateBackupV2Status(observed.status, gate)) !==
            failure.statusSha256
        ) fail();
        same(observed.identity, gate.custody);
        same(observed.tree.identity, gate.custody);
        const proof: StopProof = {
          ...saved,
          gate,
          proof: saved?.proof ?? { ...observed, resultBytes: null },
          cancellation: true,
          failure,
          recordedAtUtc: saved?.recordedAtUtc ?? deps.now().toISOString(),
        };
        // A pre-upgrade cancellation tombstone can already contain the exact
        // stop. Keep its original observation and strengthen its evidence.
        if (saved?.exactStop) {
          const previous = backupV2ArtifactSha256(backupV2ArtifactBytes(saved));
          await deps.private.write(path + ".prior-" + previous, saved);
          await deps.private.write(path, {
            ...proof,
            exactStop: saved.exactStop,
          });
          return;
        }
        await deps.private.write(path, proof);
        const stop = await deps.remote.root(
          backupV2TerminalFailureProgram(gate, failure.statusSha256, failure),
        );
        if (stop.code !== 0) fail();
        await deps.private.write(
          path,
          {
            ...proof,
            exactStop: {
              unitName: gate.unitName,
              invocationId: gate.custody.invocationId,
              sourceBootId: gate.sourceBootId,
              completed: true,
              code: 0,
            },
          } satisfies StopProof,
        );
      },
      async proved(gate, status) {
        if (!gate.custody) return false;
        const saved = await deps.private.read<StopProof>(pathForClear(gate));
        if (saved?.failure?.statusSha256 !== failureStatusHash(status)) {
          return false;
        }
        if (
          await failureRetirementProved(gate, saved, deps.private)
        ) return true;
        return await retainedProof(gate);
      },
      async retire(gate) {
        const saved = await deps.private.read<StopProof>(pathForClear(gate));
        if (!saved?.failure) fail();
        if (
          await failureRetirementProved(gate, saved, deps.private)
        ) return;
        if (!await retainedProof(gate)) fail();
        if (
          (await deps.remote.root(backupV2RuntimeLeaseCleanupProgram(gate)))
            .code !== 0
        ) fail();
        await retireFailureUnit(gate, saved);
        await recordFailureRetirement(gate, saved, deps.private, deps.now());
      },
    },
    async cancel(gate) {
      if (!gate.custody) {
        return {
          state: "CANCELLATION_BLOCKED",
          reason: "SOURCE_INVOCATION_UNPROVED",
        };
      }
      let observationFailure: BackupV2CancellationBlockedReason | undefined;
      const deadline = performance.now() + 30_000;
      const settled = await settleBackupV2Cancellation(gate.custody, {
        now: () => performance.now(),
        observe: async () => {
          observationFailure = undefined;
          const value = await observe(gate);
          if (value.sourceBootId === null) return null;
          if (value.sourceBootId !== gate.sourceBootId) {
            observationFailure = "SOURCE_BOOT_CHANGED";
            fail();
          }
          if (
            value.identity !== null &&
            !isDeepStrictEqual(value.identity, gate.custody)
          ) {
            observationFailure = "SOURCE_INVOCATION_UNPROVED";
            fail();
          }
          if (!value.tree && value.unit === "ABSENT") {
            observationFailure = "SOURCE_UNIT_ABSENT";
          }
          return value.tree;
        },
        stop: async () => {
          const before = await observe(gate);
          same(before.identity, gate.custody);
          if (before.sourceBootId !== gate.sourceBootId) fail();
          if (!await deps.private.read(pathForClear(gate))) {
            await deps.private.write(pathForClear(gate), {
              gate,
              proof: { ...before, resultBytes: null },
              cancellation: true,
              recordedAtUtc: deps.now().toISOString(),
            });
          }
          if (
            (await deps.remote.root(
              `test "$(cat /proc/sys/kernel/random/boot_id)" = ${
                shellQuote(gate.sourceBootId)
              }
test "$(systemctl show --value --property=InvocationID ${
                shellQuote(gate.unitName)
              })" = ${shellQuote(gate.custody!.invocationId)}\nsystemctl stop ${
                shellQuote(gate.unitName)
              }`,
            )).code !== 0
          ) fail();
          const saved = await deps.private.read<StopProof>(pathForClear(gate));
          if (!saved) fail();
          same(saved.gate, gate);
          await deps.private.write(pathForClear(gate), {
            ...saved,
            exactStop: {
              unitName: gate.unitName,
              invocationId: gate.custody!.invocationId,
              sourceBootId: gate.sourceBootId,
              completed: true,
              code: 0,
            },
          });
        },
      });
      if (settled.state !== "SETTLED") {
        return {
          state: settled.state,
          reason: observationFailure ?? settled.reason,
        };
      }
      const remaining = deadline - performance.now();
      try {
        if (remaining > 0 && await retainedProof(gate, remaining)) {
          return "SETTLED";
        }
      } catch {
        return {
          state: "CANCELLATION_BLOCKED",
          reason: "SOURCE_OBSERVATION_UNPROVED",
        };
      }
      return {
        state: "CANCELLATION_BLOCKED",
        reason: "SOURCE_CLEAR_PROOF_MISSING",
      };
    },
    bridge,
  };
}

type RetentionPhase =
  | "REQUESTED"
  | "RUNNING"
  | "SETTLED"
  | "PLAN_ONLY"
  | "PLAN_BLOCKED"
  | "COMPLETE"
  | "PARTIAL"
  | "CANCELLATION_BLOCKED";

type MaintenanceSettings = Omit<BackupV2WorkerSettings, "B2Settings">;

export interface BackupV2RetentionControl {
  schemaVersion: 3;
  format: "backup-v2-retention-controller";
  anchor: string;
  settings: MaintenanceSettings;
  input: BackupV2PruneInput;
  gate: BackupV2Gate;
  phase: RetentionPhase;
  result: BackupV2PruneWorkerResult | null;
  resultSha256?: string;
  retryInterrupted?: boolean;
  plannedResult?: BackupV2PruneWorkerResult;
  cancellationBlockedReason?: BackupV2CancellationBlockedReason;
  dispatch?: BackupV2PruneDispatch;
  failure?: BackupV2RetentionFailure;
  /** One proved read-only observation failure is pending; a second alerts. */
  observationFailure?: {
    gateId: string;
    observedAtUtc: string;
    reason: BackblazeReportReason;
    failures: number;
  };
}

type RetiredRestic = NonNullable<
  BackupV2PruneInput["snapshot"]["retiredRestic"]
>;
interface RetiredLegacyCapture {
  captureId: string;
  retiredAtUtc: string;
  evidenceSha256: string;
}

export function backupV2RetentionPolicy(
  value: unknown,
  planOnly = false,
): {
  policy: BackupV2RetentionPolicy;
  retiredRestic?: RetiredRestic;
  retiredLegacyCaptures?: RetiredLegacyCapture[];
} {
  const defaults = DEFAULT_BACKUP_V2_RETENTION_POLICY;
  if (value === undefined) return { policy: { ...defaults } };
  if (!value || typeof value !== "object" || Array.isArray(value)) fail();
  const { retiredRestic, retiredLegacyCaptures, ...raw } = value as Record<
    string,
    unknown
  >;
  const policy = validateBackupV2RetentionPolicy({ ...defaults, ...raw });
  if (planOnly) policy.execute = false;
  let legacy: RetiredLegacyCapture[] | undefined;
  if (retiredLegacyCaptures !== undefined) {
    if (
      !Array.isArray(retiredLegacyCaptures) ||
      retiredLegacyCaptures.length > 256
    ) fail();
    legacy = retiredLegacyCaptures.map((value) => {
      const r = record(value, ["captureId", "retiredAtUtc", "evidenceSha256"]);
      const job = validateBackupV2RetentionJob({
        captureId: r.captureId,
        evidenceSha256: r.evidenceSha256,
        format: "backup-v1",
        custody: "SETTLED_UNACCEPTED",
      });
      if (
        typeof r.retiredAtUtc !== "string" ||
        new Date(r.retiredAtUtc).toISOString() !== r.retiredAtUtc
      ) fail();
      return {
        captureId: job.captureId,
        evidenceSha256: job.evidenceSha256!,
        retiredAtUtc: r.retiredAtUtc,
      };
    });
    if (
      new Set(legacy.map((entry) => entry.captureId)).size !== legacy.length
    ) fail();
  }
  return {
    policy,
    ...(retiredRestic !== undefined
      ? { retiredRestic: validateBackupV2RetiredRestic(retiredRestic) }
      : {}),
    ...(legacy ? { retiredLegacyCaptures: legacy } : {}),
  };
}

const acceptedId = (entry: BackupRuntimeCatalogEntry) =>
  entry.format === "backup-v2"
    ? entry.envelope.request.captureId
    : entry.entry.index.generation;
const acceptedAt = (entry: BackupRuntimeCatalogEntry) =>
  entry.format === "backup-v2"
    ? entry.acceptedAtUtc
    : entry.entry.acceptedAtUtc;
const digest = (value: unknown) =>
  backupV2ArtifactSha256(backupV2ArtifactBytes(value));
const withoutKey = (
  { B2Settings: _key, ...settings }: BackupV2WorkerSettings,
): MaintenanceSettings => settings;
const predecessorPath = (sha256: string) =>
  `${PIP_JOB_EVIDENCE_PATH}/predecessor-${sha256}.json`;
const proofPath = (gate: BackupV2Gate) =>
  `${PIP_JOB_EVIDENCE_PATH}/${gate.envelope.request.jobId}/v2-${gate.gateId}-${gate.custody?.invocationId}-cleared.json`;

const failureRetirementPath = (gate: BackupV2Gate) =>
  `${PIP_JOB_EVIDENCE_PATH}/${gate.envelope.request.jobId}/v2-${gate.gateId}-${gate.custody?.invocationId}-failure-retired.json`;

function validateFailureRetirement(
  value: unknown,
  gate: BackupV2Gate,
  saved: BackupV2StopProof,
): void {
  const r = record(value, [
    "schemaVersion",
    "format",
    "gateId",
    "jobId",
    "kind",
    "unitName",
    "invocationId",
    "sourceBootId",
    "requestSha256",
    "statusSha256",
    "nativeCustodySha256",
    "stopProofSha256",
    "retiredAtUtc",
  ]);
  if (
    !saved.failure ||
    r.schemaVersion !== 1 || r.format !== "backup-v2-failure-retirement" ||
    r.gateId !== gate.gateId || r.jobId !== gate.envelope.request.jobId ||
    r.kind !== gate.kind || r.unitName !== gate.unitName ||
    r.invocationId !== gate.custody?.invocationId ||
    r.sourceBootId !== gate.sourceBootId ||
    r.requestSha256 !== gate.envelope.requestSha256 ||
    r.statusSha256 !== saved.failure.statusSha256 ||
    r.nativeCustodySha256 !== saved.failure.nativeCustodySha256 ||
    r.stopProofSha256 !==
      backupV2ArtifactSha256(backupV2ArtifactBytes(saved)) ||
    typeof r.retiredAtUtc !== "string" ||
    new Date(r.retiredAtUtc).toISOString() !== r.retiredAtUtc
  ) fail();
}

async function failureRetirementProved(
  gate: BackupV2Gate,
  saved: BackupV2StopProof | undefined,
  privateIO: Pick<PrivateSeam, "read">,
): Promise<boolean> {
  if (
    !saved?.failure || saved.cancellation !== true ||
    !exactFailureStop(gate, saved)
  ) return false;
  const receipt = await privateIO.read<unknown>(failureRetirementPath(gate));
  if (receipt === undefined) return false;
  validateFailureRetirement(receipt, gate, saved);
  return true;
}

async function recordFailureRetirement(
  gate: BackupV2Gate,
  saved: BackupV2StopProof,
  privateIO: Pick<PrivateSeam, "read" | "write">,
  now: Date,
): Promise<void> {
  if (!saved.failure || !exactFailureStop(gate, saved)) fail();
  const existing = await privateIO.read<unknown>(failureRetirementPath(gate));
  if (existing !== undefined) {
    validateFailureRetirement(existing, gate, saved);
    return;
  }
  await privateIO.write(
    failureRetirementPath(gate),
    {
      schemaVersion: 1,
      format: "backup-v2-failure-retirement",
      gateId: gate.gateId,
      jobId: gate.envelope.request.jobId,
      kind: gate.kind,
      unitName: gate.unitName,
      invocationId: gate.custody!.invocationId,
      sourceBootId: gate.sourceBootId,
      requestSha256: gate.envelope.requestSha256,
      statusSha256: saved.failure.statusSha256,
      nativeCustodySha256: saved.failure.nativeCustodySha256,
      stopProofSha256: backupV2ArtifactSha256(backupV2ArtifactBytes(saved)),
      retiredAtUtc: now.toISOString(),
    } satisfies BackupV2FailureRetirement,
  );
}

export function backupV2RetentionNeedsReconcile(
  control: BackupV2RetentionControl,
): boolean {
  return !["PLAN_ONLY", "PLAN_BLOCKED", "COMPLETE"].includes(control.phase);
}

export function backupV2PruneStarting(
  gate: BackupV2Gate,
  now: Date,
  observed: BackupV2ControllerObservation,
  dispatch?: BackupV2PruneDispatch,
): boolean {
  const startedAt = Date.parse(
    dispatch?.gateId === gate.gateId
      ? dispatch.dispatchedAtUtc
      : gate.createdAtUtc,
  );
  const age = now.getTime() - startedAt;
  return gate.kind === "prune" && Number.isFinite(startedAt) && age >= 0 &&
    age <= 300_000 &&
    observed.sourceBootId === gate.sourceBootId &&
    ["STARTING", "RUNNING"].includes(observed.unit) &&
    (observed.identity === null ||
      observed.identity.unitName === gate.unitName &&
        observed.identity.cgroup ===
          `${GATE_BACKUP_CGROUP_ROOT}/${gate.unitName}`) &&
    (gate.state === "PENDING" || gate.state === "ACTIVE" &&
        isDeepStrictEqual(observed.identity, gate.custody));
}

/** One acceptance rule for scheduled control and the independent watchdog.
 * A fresh startup status may be pending without a useful-progress lease only
 * when the recorded dispatch names this gate and remains inside its window. */
export function backupV2RetentionProgress(
  status: BackupV2Status,
  gate: BackupV2Gate,
  now: Date,
  observed: BackupV2ControllerObservation,
  dispatch?: BackupV2PruneDispatch,
): { fresh: boolean; leased: boolean; starting: boolean; pending: boolean } {
  const updated = Date.parse(status.updatedAtUtc);
  const fresh = Number.isFinite(updated) && Math.abs(now.getTime() - updated) <=
      60_000;
  const leased = Math.max(
    status.lease.usefulProgressExpiresAtMs,
    status.lease.retryEpisode?.expiresAtMs ?? 0,
    status.lease.transferEpisode?.expiresAtMs ?? 0,
  ) > status.lease.observedMonotonicMs;
  const starting = (status.phase === "PREFLIGHT" ||
    status.phase === "PRUNING") &&
    dispatch?.gateId === gate.gateId &&
    backupV2PruneStarting(gate, now, observed, dispatch);
  return {
    fresh,
    leased,
    starting,
    pending: fresh && (status.phase === "PREFLIGHT" ||
      status.phase === "PRUNING") &&
      (leased || starting),
  };
}

const retentionFailureReasons = [
  "B2_RETENTION_SOURCE_FREE_SPACE",
  "B2_RETENTION_LAUNCH_FAILED",
  "B2_RETENTION_PLAN_STALLED",
] as const;

function retentionFailure(value: unknown): BackupV2RetentionFailure {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail();
  const r = value as Record<string, unknown>;
  const hasFreeSpace = Object.hasOwn(r, "freeSpace");
  const keys = [
    "reason",
    "failedAtUtc",
    "retryAfterUtc",
    "attempts",
    ...(hasFreeSpace ? ["freeSpace"] : []),
  ];
  if (
    Object.keys(r).length !== keys.length ||
    keys.some((key) => !Object.hasOwn(r, key))
  ) fail();
  const reason = knownBackupReportReason(r.reason);
  if (
    !reason ||
    !retentionFailureReasons.includes(
      reason as typeof retentionFailureReasons[number],
    )
  ) fail();
  const failedAtUtc = r.failedAtUtc, retryAfterUtc = r.retryAfterUtc;
  if (
    typeof failedAtUtc !== "string" || new Date(failedAtUtc).toISOString() !==
      failedAtUtc ||
    typeof retryAfterUtc !== "string" ||
    new Date(retryAfterUtc).toISOString() !== retryAfterUtc ||
    Date.parse(retryAfterUtc) < Date.parse(failedAtUtc)
  ) fail();
  const attempts = r.attempts;
  if (
    typeof attempts !== "number" || !Number.isSafeInteger(attempts) ||
    attempts < 1 || attempts > 64
  ) fail();
  const freeSpace = hasFreeSpace
    ? validateBackupV2FreeSpaceFailure(r.freeSpace)
    : undefined;
  return {
    reason,
    failedAtUtc,
    retryAfterUtc,
    attempts,
    ...(freeSpace ? { freeSpace } : {}),
  };
}

export async function readBackupV2RetentionControl(
  privateIO: Pick<PrivateSeam, "read">,
  verifyCatalogOnly = false,
): Promise<BackupV2RetentionControl | undefined> {
  const control = await privateIO.read<BackupV2RetentionControl>(
    verifyCatalogOnly ? B2_CATALOG_CONTROL_PATH : B2_RETENTION_CONTROL_PATH,
  );
  if (control === undefined) return undefined;
  if (
    !control || control.schemaVersion !== 3 ||
    control.format !== "backup-v2-retention-controller" ||
    !/^[a-f0-9]{64}$/.test(control.anchor) ||
    ![
      "REQUESTED",
      "RUNNING",
      "SETTLED",
      "PLAN_ONLY",
      "PLAN_BLOCKED",
      "COMPLETE",
      "PARTIAL",
      "CANCELLATION_BLOCKED",
    ].includes(control.phase) ||
    !control.input || control.input.schemaVersion !== 2 ||
    control.input.format !== "backup-v2-prune" ||
    !["PLAN", "EXECUTE"].includes(control.input.stage)
  ) fail();
  const gate = validateBackupV2Gate(control.gate),
    pending = validateBackupV2Gate(control.input.gate);
  if (
    gate.kind !== "prune" || pending.kind !== "prune" ||
    pending.state !== "PENDING"
  ) fail();
  same({
    ...gate,
    custody: null,
    state: "PENDING",
    updatedAtUtc: pending.updatedAtUtc,
  }, pending);
  same(gate.envelope, control.settings.envelope);
  if (control.dispatch !== undefined) {
    const dispatch = record(control.dispatch, ["gateId", "dispatchedAtUtc"]);
    if (
      dispatch.gateId !== gate.gateId ||
      typeof dispatch.dispatchedAtUtc !== "string" ||
      new Date(dispatch.dispatchedAtUtc).toISOString() !==
        dispatch.dispatchedAtUtc
    ) fail();
  }
  if (control.observationFailure !== undefined) {
    const failure = record(control.observationFailure, [
      "gateId",
      "observedAtUtc",
      "reason",
      "failures",
    ]);
    if (
      failure.gateId !== gate.gateId ||
      typeof failure.observedAtUtc !== "string" ||
      new Date(failure.observedAtUtc).toISOString() !==
        failure.observedAtUtc ||
      !knownBackupReportReason(failure.reason) ||
      typeof failure.failures !== "number" ||
      !Number.isSafeInteger(failure.failures) || failure.failures < 1 ||
      failure.failures > 2
    ) fail();
  }
  retentionTransactionPath(control.input.transactionId, "plan");
  if (
    verifyCatalogOnly !== (control.input.snapshot.verifyCatalogOnly === true)
  ) fail();
  if (
    control.input.stage === "EXECUTE" &&
    (!control.plannedResult || !control.input.snapshot.policy.execute ||
      !isDeepStrictEqual(control.input.plan, control.plannedResult.plan))
  ) fail();
  if (
    control.phase === "SETTLED" &&
    (!control.result || !/^[a-f0-9]{64}$/.test(control.resultSha256 ?? ""))
  ) fail();
  if (control.failure !== undefined) {
    const failure = retentionFailure(control.failure);
    if (
      !["PLAN_BLOCKED", "PARTIAL"].includes(control.phase) ||
      control.input.stage === "PLAN" && control.phase !== "PLAN_BLOCKED" ||
      control.input.stage === "EXECUTE" && control.phase !== "PARTIAL"
    ) fail();
    same(failure, control.failure);
  }
  return control;
}

function failedPruneStatus(value: unknown, gate: BackupV2Gate) {
  if (value == null) return null;
  const status = validateBackupV2Status(value, gate);
  return status.phase === "FAILED" || status.phase === "CANCELLATION_BLOCKED"
    ? status
    : null;
}

async function blockedPruneFailure(
  control: BackupV2RetentionControl | undefined,
  privateIO: Pick<PrivateSeam, "read">,
) {
  if (
    control?.failure !== undefined || control?.phase !== "PLAN_BLOCKED" ||
    control.input.stage !== "PLAN" || control.result !== null
  ) return null;
  const gate = control.gate;
  if (!gate.custody) fail();
  const saved = await privateIO.read<BackupV2StopProof>(proofPath(gate));
  // Historical controls without a receipt use ordinary source-idle admission.
  if (saved === undefined) return null;
  if (!exactCancellationStop(gate, saved) || saved.artifacts !== undefined) {
    fail();
  }
  const status = failedPruneStatus(saved.proof.status, gate);
  if (saved.proof.unit === "FAILED" && status) {
    if (
      !exactFailureStop(gate, saved) ||
      saved.failure !== undefined && !saved.failure
    ) fail();
    return { gate, saved, status, transactionId: control.input.transactionId };
  }
  // A generic exact stop still needs independent idle admission. A claimed
  // terminal failure requires its corresponding failed manager and status.
  if (saved.failure !== undefined) fail();
  return null;
}

const pruneRetirementPath = (gate: BackupV2Gate) =>
  `${PIP_JOB_EVIDENCE_PATH}/${gate.envelope.request.jobId}/v2-${gate.gateId}-${gate.custody?.invocationId}-prune-retired.json`;

function validatePruneRetirement(
  value: unknown,
  control: BackupV2RetentionControl,
  gate: BackupV2Gate,
  stopProofSha256: string,
): void {
  const r = record(value, [
    "schemaVersion",
    "format",
    "gateId",
    "jobId",
    "transactionId",
    "unitName",
    "invocationId",
    "sourceBootId",
    "requestSha256",
    "stopProofSha256",
    "retiredAtUtc",
  ]);
  if (
    r.schemaVersion !== 1 || r.format !== "backup-v2-prune-retirement" ||
    r.gateId !== gate.gateId || r.jobId !== gate.envelope.request.jobId ||
    r.transactionId !== control.input.transactionId ||
    r.unitName !== gate.unitName ||
    r.invocationId !== gate.custody?.invocationId ||
    r.sourceBootId !== gate.sourceBootId ||
    r.requestSha256 !== gate.envelope.requestSha256 ||
    r.stopProofSha256 !== stopProofSha256 ||
    typeof r.retiredAtUtc !== "string" ||
    new Date(r.retiredAtUtc).toISOString() !== r.retiredAtUtc
  ) fail();
}

/** A proved retirement is historical evidence. Later dispatches must not
 * re-prove its old boot or invocation before ordinary source admission. */
async function pruneRetirementProved(
  control: BackupV2RetentionControl | undefined,
  privateIO: Pick<PrivateSeam, "read">,
): Promise<boolean> {
  if (
    control?.phase !== "PLAN_BLOCKED" || control.input.stage !== "PLAN" ||
    control.result !== null
  ) return false;
  const gate = control.gate;
  if (!gate.custody) return false;
  const receipt = await privateIO.read<unknown>(pruneRetirementPath(gate));
  if (receipt === undefined) return false;
  const proof = await privateIO.read<BackupV2StopProof>(proofPath(gate));
  if (
    !proof || !proof.failure || proof.cancellation !== true ||
    proof.artifacts !== undefined || !exactFailureStop(gate, proof)
  ) fail();
  validatePruneRetirement(
    receipt,
    control,
    gate,
    backupV2ArtifactSha256(backupV2ArtifactBytes(proof)),
  );
  return true;
}

async function recordPruneRetirement(
  failure: NonNullable<Awaited<ReturnType<typeof blockedPruneFailure>>>,
  privateIO: Pick<PrivateSeam, "read" | "write">,
  now: Date,
): Promise<void> {
  const { gate, transactionId } = failure;
  if (!gate.custody) fail();
  const proof = await privateIO.read<BackupV2StopProof>(proofPath(gate));
  if (!proof || !proof.failure || !exactFailureStop(gate, proof)) fail();
  const receipt: BackupV2PruneRetirement = {
    schemaVersion: 1,
    format: "backup-v2-prune-retirement",
    gateId: gate.gateId,
    jobId: gate.envelope.request.jobId,
    transactionId,
    unitName: gate.unitName,
    invocationId: gate.custody.invocationId,
    sourceBootId: gate.sourceBootId,
    requestSha256: gate.envelope.requestSha256,
    stopProofSha256: backupV2ArtifactSha256(backupV2ArtifactBytes(proof)),
    retiredAtUtc: now.toISOString(),
  };
  await privateIO.write(pruneRetirementPath(gate), receipt);
}

async function verifyBackupV2PruneSourceRequest(
  control: BackupV2RetentionControl,
  remote: Pick<RemoteSeam, "root">,
): Promise<void> {
  const request = control.settings.envelope.request,
    gate = control.input.gate,
    path =
      `${JOBS_RUNTIME_ROOT}/${request.jobId}/prune-${gate.gateId}-request.json`,
    parent = path.slice(0, path.lastIndexOf("/")),
    program = `const path=${
      JSON.stringify(path)
    },limit=${BACKUP_V2_LIMITS.controlResponseBytes};for(const dir of ${
      JSON.stringify([
        BACKUP_RUNTIME_BASE,
        JOBS_RUNTIME_ROOT,
        parent,
      ])
    }){const info=await Deno.lstat(dir);if(!info.isDirectory||info.isSymlink||info.uid!==0||info.mode===null||(info.mode&511)!==448||await Deno.realPath(dir)!==dir)throw Error("Unsafe source prune request");}const before=await Deno.lstat(path);if(!before.isFile||before.isSymlink||before.uid!==0||before.nlink!==1||before.mode===null||(before.mode&511)!==384||before.size<=0||before.size>limit)throw Error("Unsafe source prune request");const bytes=await Deno.readFile(path),after=await Deno.lstat(path);if(bytes.length!==before.size||before.dev!==after.dev||before.ino!==after.ino||before.size!==after.size)throw Error("Changed source prune request");console.log(new TextDecoder("utf-8",{fatal:true}).decode(bytes));`;
  const result = await remote.root(
    backupV2RemoteProgram(request.jobId, program, true),
  );
  if (
    result.code !== 0 ||
    new TextEncoder().encode(result.stdout).length >
      BACKUP_V2_LIMITS.controlResponseBytes + 1024
  ) fail();
  let source: Record<string, unknown>;
  try {
    source = JSON.parse(result.stdout) as Record<string, unknown>;
  } catch {
    return fail();
  }
  if (
    source.schemaVersion !== 2 || source.format !== "backup-v2-prune" ||
    source.stage !== control.input.stage ||
    source.transactionId !== control.input.transactionId ||
    !isDeepStrictEqual(validateBackupV2Gate(source.gate), gate)
  ) fail();
}

async function retireBlockedPrune(
  failure: NonNullable<Awaited<ReturnType<typeof blockedPruneFailure>>>,
  control: BackupV2RetentionControl,
  caps: BackupV2ControllerCapabilities,
  privateIO: Pick<PrivateSeam, "read" | "write">,
  remote: Pick<RemoteSeam, "root">,
): Promise<boolean> {
  if (await caps.gate.read() !== null) return false;
  await verifyBackupV2PruneSourceRequest(control, remote);
  const { gate, status } = failure;
  if (
    !await caps.failure.proved(gate, status) &&
    !await caps.failure.adopt(gate, status)
  ) return false;
  await caps.failure.retire(gate);
  await recordPruneRetirement(failure, privateIO, caps.now());
  return true;
}

export interface BackupV2PruneRecoveryBinding
  extends Omit<BackupV2FailureRecoveryBinding, "kind"> {
  transactionId: string;
}

/** A staged release can prove and retire the exact failed PLAN before the
 * general source-idle preflight. Use the original immutable source observer. */
export async function recoverBackupV2PrunePlan(
  binding: BackupV2PruneRecoveryBinding,
  apply: boolean,
): Promise<"B2_FAILED_PRUNE_BINDING_PROVED" | "B2_FAILED_PRUNE_RETIRED"> {
  if (await Deno.realPath(".") !== PI_CONTROLLER_CWD) fail();
  const deps = realPiDeps();
  if (!apply) return await reconcileBackupV2PrunePlan(binding, deps);
  const { realBackupV2BridgeRuntime } = await import(
    "./backup-v2-bridge-runtime.ts"
  );
  const caps = realBackupV2ControllerCapabilities(
    deps,
    realBackupV2BridgeRuntime(deps),
  );
  return await reconcileBackupV2PrunePlan(binding, deps, caps);
}

/** A preview requires no Pi lock. Applying repeats that proof under the
 * controller lock before the exact terminal retirement can run. */
export async function reconcileBackupV2PrunePlan(
  binding: BackupV2PruneRecoveryBinding,
  deps: Pick<PiDeps, "private" | "remote" | "lock">,
  caps?: BackupV2ControllerCapabilities,
): Promise<"B2_FAILED_PRUNE_BINDING_PROVED" | "B2_FAILED_PRUNE_RETIRED"> {
  const preview = async () => {
    const control = await readBackupV2RetentionControl(deps.private);
    const catalog = await readBackupV2RetentionControl(deps.private, true);
    const failure = await blockedPruneFailure(control, deps.private);
    if (
      !failure || control?.input.transactionId !== binding.transactionId ||
      catalog && backupV2RetentionNeedsReconcile(catalog) ||
      await readBackupRuntimeGate(deps.private) !== null
    ) fail();
    await verifyBackupV2PruneSourceRequest(control!, deps.remote);
    const { gate, saved, status } = failure;
    if (
      gate.envelope.request.jobId !== binding.jobId ||
      gate.envelope.request.sourceRevision !== binding.sourceRevision ||
      gate.envelope.requestSha256 !== binding.requestSha256 ||
      gate.gateId !== binding.gateId ||
      gate.custody?.invocationId !== binding.invocationId || !saved.exactStop
    ) fail();
    const loaded = await inspectBackupV2TerminalFailure(
      deps.remote,
      gate,
      status,
    );
    if (saved.failure && loaded) same(saved.failure, loaded);
    if (
      !saved.failure && loaded &&
      saved.proof.nativeCustodySha256 != null &&
      saved.proof.nativeCustodySha256 !== loaded.nativeCustodySha256
    ) fail();
    const evidence = loaded ?? saved.failure;
    if (!evidence || evidence.statusSha256 !== failureStatusHash(status)) {
      fail();
    }
    const current = await observeBackupV2Source(gate, deps.remote, {
      expectedCustodySha256: evidence.nativeCustodySha256,
      cancellationStopProof: {
        gate,
        observation: saved.proof as BackupV2KernelObservation,
        exactStop: saved.exactStop,
      },
    }, loaded ? "failed-prune" : true);
    if (
      current.unit !== "ABSENT" || !backupV2TreeSettled(gate, current, true) ||
      !matchesBackupV2Failure(gate, current, evidence)
    ) fail();
    same(await readBackupRuntimeGate(deps.private), null);
    same(await readBackupV2RetentionControl(deps.private), control);
    same(await deps.private.read<BackupV2StopProof>(proofPath(gate)), saved);
    return failure;
  };
  if (!caps) {
    await preview();
    return "B2_FAILED_PRUNE_BINDING_PROVED";
  }
  return await deps.lock(CONTROLLER_LOCK_PATH, async () => {
    const failure = await preview();
    const control = await readBackupV2RetentionControl(deps.private);
    if (
      !control || !await retireBlockedPrune(
        failure,
        control,
        caps,
        deps.private,
        deps.remote,
      )
    ) fail();
    return "B2_FAILED_PRUNE_RETIRED" as const;
  });
}

function newPruneGate(settings: MaintenanceSettings, now: Date): BackupV2Gate {
  const id = crypto.randomUUID();
  return validateBackupV2Gate({
    ...settings.verifierGate,
    kind: "prune",
    gateId: id,
    unitName: `arch-vps-b2-v2-prune-${
      settings.envelope.request.captureId.slice("generation-".length)
    }-${id}.service`,
    state: "PENDING",
    custody: null,
    createdAtUtc: now.toISOString(),
    updatedAtUtc: now.toISOString(),
  });
}

type CleanupProof = {
  gate: BackupV2Gate;
  proof: BackupV2ControllerObservation & BackupV2KernelObservation;
  artifacts: TerminalArtifacts;
  exactStop:
    & NonNullable<
      BackupV2KernelObservationOptions["retainedTerminalProof"]
    >["exactStop"]
    & { code: 0 };
};

async function readHistoricalBackupCheckpoint(
  root: string,
  jobId: string,
): Promise<unknown> {
  if (!/^job-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(jobId)) {
    throw new Error("Historical checkpoint job identity is invalid");
  }
  // Bind a relative checkpoint root to the canonical controller tree. Resolving
  // the process cwd here would require an unrelated read permission in the
  // weekly Oracle service, which runs with --allow-read=.private.
  const expectedRoot = root.startsWith("/")
    ? root
    : `${PI_CONTROLLER_CWD}/${root}`;
  if (await Deno.realPath(root).catch(() => "") !== expectedRoot) {
    throw new Error("Historical checkpoint directory identity is unproved");
  }
  const directory = `${expectedRoot}/${jobId}`;
  const rootInfo = await Deno.lstat(root).catch(() => null);
  if (
    !rootInfo || !rootInfo.isDirectory || rootInfo.isSymlink ||
    rootInfo.mode === null || (rootInfo.mode & 0o777) !== 0o700 ||
    await Deno.realPath(root).catch(() => "") !== expectedRoot
  ) throw new Error("Historical checkpoint directory identity is unproved");
  const directoryInfo = await Deno.lstat(directory).catch(() => null);
  if (
    !directoryInfo || !directoryInfo.isDirectory ||
    directoryInfo.isSymlink || directoryInfo.uid !== rootInfo.uid ||
    directoryInfo.mode === null || (directoryInfo.mode & 0o777) !== 0o700 ||
    await Deno.realPath(directory).catch(() => "") !==
      `${expectedRoot}/${jobId}`
  ) throw new Error("Historical checkpoint directory identity is unproved");
  const path = `${directory}/settled-controller.json`;
  const before = await Deno.lstat(path).catch((error) => {
    if (error instanceof Deno.errors.NotFound) return undefined;
    throw error;
  });
  if (!before) return undefined;
  if (!before.isFile || before.isSymlink) {
    throw new Error("Historical checkpoint must be a regular file");
  }
  if (
    before.uid !== rootInfo.uid || before.nlink !== 1 ||
    before.mode === null || (before.mode & 0o777) !== 0o600
  ) throw new Error("Historical checkpoint file identity is unproved");
  if (
    !Number.isSafeInteger(before.size) || before.size <= 0 ||
    before.size > BACKUP_V2_LIMITS.controlResponseBytes
  ) throw new Error("Historical checkpoint exceeds its read bound");

  using file = await Deno.open(path, { read: true });
  const opened = await file.stat();
  if (
    !opened.isFile || opened.dev !== before.dev || opened.ino !== before.ino ||
    opened.uid !== before.uid || opened.nlink !== before.nlink ||
    opened.mode !== before.mode || opened.size !== before.size
  ) throw new Error("Historical checkpoint changed before read");

  const bytes = new Uint8Array(before.size);
  let at = 0;
  while (at < bytes.length) {
    const count = await file.read(bytes.subarray(at));
    if (count === null || count <= 0) {
      throw new Error("Historical checkpoint was truncated during read");
    }
    at += count;
  }
  if (await file.read(new Uint8Array(1)) !== null) {
    throw new Error("Historical checkpoint grew during read");
  }
  const after = await Deno.lstat(path);
  const ended = await file.stat();
  if (
    !after.isFile || after.isSymlink || after.dev !== before.dev ||
    after.ino !== before.ino || after.uid !== before.uid ||
    after.nlink !== before.nlink || after.mode !== before.mode ||
    after.size !== before.size || ended.dev !== opened.dev ||
    ended.ino !== opened.ino || ended.size !== opened.size ||
    ended.mode !== opened.mode
  ) throw new Error("Historical checkpoint changed during read");
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
}

async function legacySourceIdleOptions(
  legacy: ControllerState | undefined,
  privateIO: Pick<PrivateSeam, "read">,
  now: Date,
  historicalCheckpointRoot = PIP_JOB_EVIDENCE_PATH,
): Promise<SourceIdleOptions> {
  const operator = legacy?.job?.phase === "FAILED"
    ? await (await import("./backblaze-operator-continuation.ts"))
      .readOperatorSourceIdleEvidence(legacy, privateIO, now)
    : undefined;
  return {
    legacyJob: legacy?.job,
    operator,
    now,
    readLegacyCheckpoint: (jobId) =>
      readHistoricalBackupCheckpoint(historicalCheckpointRoot, jobId),
  };
}

async function backupV2MaintenanceSettled(
  privateIO: Pick<PrivateSeam, "read">,
): Promise<boolean> {
  const [retention, catalog] = await Promise.all([
    readBackupV2RetentionControl(privateIO),
    readBackupV2RetentionControl(privateIO, true),
  ]);
  return (!retention || !backupV2RetentionNeedsReconcile(retention)) &&
    (!catalog || !backupV2RetentionNeedsReconcile(catalog));
}

/** Separately authorize an inode replacement and any loaded legacy unit. */
export async function backupV2SourceIdleOptions(
  state: BackupV2ControllerState | undefined,
  privateIO: Pick<PrivateSeam, "read">,
  {
    initializeMissingLock = false,
    historicalCheckpointRoot = PIP_JOB_EVIDENCE_PATH,
    now = new Date(),
  } = {},
): Promise<SourceIdleOptions> {
  return {
    ...await legacySourceIdleOptions(
      state?.legacy,
      privateIO,
      now,
      historicalCheckpointRoot,
    ),
    proveLoadedUnits: true,
    initializeMissingLock: initializeMissingLock &&
      await backupV2SourceCanReplaceLock(state, privateIO).catch(() => false),
  };
}

async function backupV2SourceCanReplaceLock(
  state: BackupV2ControllerState | undefined,
  privateIO: Pick<PrivateSeam, "read">,
): Promise<boolean> {
  const job = state?.job;
  if (job && job.phase !== "COMPLETE") {
    if (job.phase !== "FAILED") return false;
    for (
      const gate of job.activeKind === "worker"
        ? [job.workerGate]
        : [job.workerGate, job.verifierGate]
    ) {
      if (!gate.custody) return false;
      const saved = await privateIO.read<
        CleanupProof & {
          cancellation?: boolean;
        }
      >(proofPath(gate));
      const stop = saved?.exactStop;
      if (
        !stop || stop.code !== 0 || stop.completed !== true ||
        stop.unitName !== gate.unitName ||
        stop.invocationId !== gate.custody.invocationId ||
        stop.sourceBootId !== gate.sourceBootId ||
        !isDeepStrictEqual(saved.gate, gate) ||
        saved.proof?.sourceBootId !== gate.sourceBootId ||
        !isDeepStrictEqual(saved.proof.identity, gate.custody) ||
        (saved.cancellation !== true &&
          !backupV2ProcessesSettled(gate, saved.proof))
      ) return false;
    }
  }
  return await backupV2MaintenanceSettled(privateIO);
}

async function prepareAcceptedBackupV2ScratchCleanup(
  job: BackupV2ControllerJob,
  maintenanceJobId: string,
  deps: PiDeps,
  caps: BackupV2ControllerCapabilities,
): Promise<void> {
  if (job.phase !== "COMPLETE" || !job.verified?.protectedGraph) fail();
  const proofs = [];
  for (const gate of [job.workerGate, job.verifierGate]) {
    if (!await caps.gate.cleared(gate)) fail();
    const saved = await deps.private.read<CleanupProof>(proofPath(gate));
    if (!saved?.artifacts || !saved.exactStop) fail();
    same(saved.gate, gate);
    proofs.push({
      gate,
      options: {
        expectedCustodySha256: saved.artifacts.nativeCustodySha256,
        retainedTerminalProof: {
          gate,
          observation: saved.proof,
          resultSha256: saved.artifacts.resultSha256,
          exactStop: saved.exactStop,
        },
      },
    });
  }
  await installBackupV2Artifact(
    deps,
    maintenanceJobId,
    `${JOBS_RUNTIME_ROOT}/${maintenanceJobId}/prune-cleanup-proofs.json`,
    proofs,
  );
}

async function proveRetentionIdle(
  deps: PiDeps,
  state: BackupV2ControllerState,
  initializeMissingLock = false,
): Promise<void> {
  await withBackblazeReportReason(
    "B2_RETENTION_ORACLE_CUSTODY_UNPROVED",
    async () => {
      const oracle = await deps.private.read(".private/backup-runtime.json");
      const claim = await deps.private.read(MANIFEST_PATH);
      assertBackblazeLaunchAllowed(oracle, claim);
    },
  );
  await withBackblazeReportReason(
    "B2_RETENTION_CUSTODY_UNPROVED",
    async () => {
      await proveBackblazeSourceIdle(
        deps.remote,
        await backupV2SourceIdleOptions(state, deps.private, {
          initializeMissingLock,
          now: deps.now(),
        }),
      );
    },
  );
}

async function discoverRetentionCustody(
  deps: PiDeps,
  settings: MaintenanceSettings,
  state: BackupV2ControllerState,
  options: ReturnType<typeof backupV2RetentionPolicy>,
): Promise<Pick<BackupV2PruneInput["snapshot"], "protection" | "jobs">> {
  const request = settings.envelope.request;
  const result = await deps.remote.root(backupV2RemoteProgram(
    request.jobId,
    `import { discoverBackupV2SourceGates, discoverBackupV2UnresolvedPuts } from ${
      JSON.stringify(
        `${RELEASES_ROOT}/${request.sourceRevision}/scripts/backup-v2-worker.ts`,
      )
    };const boot=await (async()=>{const read=await new Deno.Command("/usr/bin/cat",{args:["/proc/sys/kernel/random/boot_id"],clearEnv:true,env:{PATH:"/usr/bin:/bin"},stdout:"piped",stderr:"piped"}).output();if(!read.success)throw Error("Source boot unavailable");return new TextDecoder().decode(read.stdout);})();console.log(JSON.stringify({sourceBootId:boot.trim(),gates:(await discoverBackupV2SourceGates()).filter(g=>g.kind!=="prune"),unresolvedPuts:await discoverBackupV2UnresolvedPuts()}));`,
  ));
  if (
    result.code !== 0 ||
    new TextEncoder().encode(result.stdout).length >
      BACKUP_V2_LIMITS.controlResponseBytes
  ) fail();
  const observed = JSON.parse(result.stdout);
  if (
    observed.sourceBootId !== settings.verifierGate.sourceBootId ||
    !Array.isArray(observed.gates) || !Array.isArray(observed.unresolvedPuts) ||
    observed.gates.length > 256
  ) fail();
  const jobs = new Map<string, BackupV2RetentionJob>();
  const settledGates = new Map<string, BackupV2Gate>();
  for (const raw of observed.gates) {
    const gate = validateBackupV2Gate(raw),
      capture = gate.envelope.request.captureId;
    if (gate.kind === "prune" || !gate.custody) fail();
    if (jobs.get(capture)?.custody === "PROTECTED") continue;
    const saved = await deps.private.read<
      CleanupProof & { cancellation?: boolean }
    >(proofPath(gate));
    const exact = saved?.exactStop;
    const settled = saved && exact &&
      isDeepStrictEqual(
        { ...saved.gate, updatedAtUtc: gate.updatedAtUtc },
        gate,
      ) &&
      exact.code === 0 && exact.completed === true &&
      exact.unitName === gate.unitName &&
      exact.invocationId === gate.custody.invocationId &&
      exact.sourceBootId === gate.sourceBootId &&
      saved.proof.sourceBootId === gate.sourceBootId &&
      isDeepStrictEqual(saved.proof.identity, gate.custody) &&
      (saved.cancellation === true ||
        backupV2ProcessesSettled(gate, saved.proof));
    if (settled) settledGates.set(gate.gateId, gate);
    jobs.set(capture, {
      captureId: capture,
      custody: settled ? "SETTLED_UNACCEPTED" : "PROTECTED",
    });
  }
  // A fresh retry uses other capture IDs. The exact failed capture becomes
  // eligible only if all of its activated gates appear as settled here.
  if (state.job) {
    const job = state.job, captureId = job.settings.envelope.request.captureId;
    const exact = (gate: BackupV2Gate) => {
      const observed = settledGates.get(gate.gateId);
      return observed && isDeepStrictEqual(
        { ...observed, updatedAtUtc: gate.updatedAtUtc },
        gate,
      );
    };
    const settledFailure = job.phase === "FAILED" &&
      exact(job.workerGate) &&
      (job.activeKind === "worker" || exact(job.verifierGate)) &&
      jobs.get(captureId)?.custody === "SETTLED_UNACCEPTED";
    if (!settledFailure && (job.phase !== "COMPLETE" || !jobs.has(captureId))) {
      jobs.set(captureId, { captureId, custody: "PROTECTED" });
    }
  }
  if (state.legacy.job && state.legacy.job.phase !== "COMPLETE") {
    const captureId = state.legacy.job.envelope.request.generation;
    jobs.set(captureId, {
      captureId,
      custody: "PROTECTED",
      format: "backup-v1",
    });
  }
  const cutoff = deps.now().getTime() -
    options.policy.orphanGraceHours * 3_600_000;
  for (const entry of options.retiredLegacyCaptures ?? []) {
    if (
      !jobs.has(entry.captureId) && Date.parse(entry.retiredAtUtc) <= cutoff
    ) {
      jobs.set(entry.captureId, {
        captureId: entry.captureId,
        custody: "SETTLED_UNACCEPTED",
        format: "backup-v1",
        evidenceSha256: entry.evidenceSha256,
      });
    }
  }
  const accepted = new Set(state.catalog.map(acceptedId));
  return {
    jobs: [...jobs.values()].filter((job) =>
      job.custody === "PROTECTED" || !accepted.has(job.captureId)
    )
      .sort((a, b) => a.captureId.localeCompare(b.captureId)),
    protection: {
      acceptedRoots: [],
      activeObjects: [],
      sealedRoleManifests: [],
      unresolvedPuts: observed.unresolvedPuts.map(validateBackupV2PutIntent),
    },
  };
}

async function configuredRetentionKey(deps: PiDeps): Promise<B2Settings> {
  const config = await loadSourceConfig(deps);
  return await selectB2RetentionCredential(
    config.b2,
    () => deps.private.read(B2_RETENTION_KEY_PATH),
  );
}

async function startRetentionControl(
  state: BackupV2ControllerState,
  deps: PiDeps,
  caps: BackupV2ControllerCapabilities,
  anchor: string,
  options: ReturnType<typeof backupV2RetentionPolicy>,
  verifyCatalogOnly: boolean,
): Promise<BackupV2RetentionControl> {
  // Only fresh admission, with the Pi gate absent, can initialize the lock.
  await proveRetentionIdle(deps, state, true);
  const settings = withoutKey(
    await withBackblazeReportReason(
      "B2_RETENTION_SOURCE_PREFLIGHT_FAILED",
      () => caps.create(weekWindow(deps.now()).periodKey),
    ),
  );
  const graphs = await withBackblazeReportReason(
    "B2_RETENTION_CATALOG_BINDING_INVALID",
    async () => {
      const graphs: BackupV2ProtectionDescriptor[] = [];
      for (const entry of state.catalog) {
        if (entry.format !== "backup-v2") continue;
        const bytes = await deps.private.readBytes(
          `${BACKUP_V2_PROTECTION_CONTROL_BASE}/roots/${entry.selectedRoot.reference.plaintextSha256}.json`,
          BACKUP_V2_LIMITS.controlResponseBytes,
        );
        if (!bytes) fail();
        const descriptor = validateBackupV2ProtectionDescriptor(
          JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)),
        );
        same(descriptor.root, entry.selectedRoot.reference);
        graphs.push(descriptor);
      }
      return graphs;
    },
  );
  const custody = verifyCatalogOnly
    ? {
      jobs: [],
      protection: {
        acceptedRoots: [],
        activeObjects: [],
        sealedRoleManifests: [],
        unresolvedPuts: [],
      },
    }
    : await withBackblazeReportReason(
      "B2_RETENTION_CUSTODY_UNPROVED",
      () => discoverRetentionCustody(deps, settings, state, options),
    );
  const gate = newPruneGate(settings, deps.now());
  const job = state.job;
  const scratchProof = job?.phase === "COMPLETE"
    ? await deps.private.read(
      `${PIP_JOB_EVIDENCE_PATH}/${job.settings.envelope.request.jobId}/v2-scratch-cleanup.json`,
    )
    : undefined;
  const scratchCleanupRequestSha256 =
    !verifyCatalogOnly && job?.phase === "COMPLETE" &&
      job.workerGate.sourceBootId === gate.sourceBootId &&
      job.verifierGate.sourceBootId === gate.sourceBootId &&
      scratchProof === undefined
      ? job.settings.envelope.requestSha256
      : null;
  return {
    schemaVersion: 3,
    format: "backup-v2-retention-controller",
    anchor,
    settings,
    gate,
    phase: "REQUESTED",
    result: null,
    input: {
      schemaVersion: 2,
      format: "backup-v2-prune",
      gate,
      transactionId: crypto.randomUUID(),
      stage: "PLAN",
      plan: null,
      scratchCleanupRequestSha256,
      graphs,
      snapshot: {
        policy: options.policy,
        ...(options.retiredRestic
          ? { retiredRestic: options.retiredRestic }
          : {}),
        ...(verifyCatalogOnly ? { verifyCatalogOnly: true as const } : {}),
        plannedAtUtc: deps.now().toISOString(),
        catalog: state.catalog,
        custody: {
          lockId: GATE_SOURCE_LOCK_PATH,
          sourceBootId: gate.sourceBootId,
          sourceSettled: true,
        },
        receipts: [],
        ...custody,
      },
    },
  };
}

export function validateBackupV2PruneWorkerResult(
  value: unknown,
  gate: BackupV2Gate,
  input: BackupV2PruneInput,
): BackupV2PruneWorkerResult {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail();
  const r = value as BackupV2PruneWorkerResult;
  if (
    r.schemaVersion !== 2 || r.format !== "backup-v2-prune-result" ||
    r.transactionId !== input.transactionId || r.stage !== input.stage ||
    !/^[a-f0-9]{64}$/.test(r.nativeCustodySha256) ||
    !["PLAN_PROVED", "COMPLETE", "PARTIAL"].includes(r.state) ||
    (r.stage === "PLAN") !== (r.state === "PLAN_PROVED") ||
    new Date(r.finishedAtUtc).toISOString() !== r.finishedAtUtc
  ) fail();
  const actual = validateBackupV2Gate(r.gate);
  same({ ...actual, updatedAtUtc: gate.updatedAtUtc }, gate);
  const plan = validateRetentionPlanReference(r.plan);
  if (input.stage === "EXECUTE") same(plan, input.plan);
  const summary = validateRetentionSummary(r.summary);
  const originals = input.snapshot.catalog;
  const ranking = [...originals].sort((a, b) =>
    (acceptedAt(a) === acceptedAt(b)
      ? 0
      : acceptedAt(a) > acceptedAt(b)
      ? -1
      : 1) ||
    (acceptedId(a) < acceptedId(b) ? -1 : 1)
  );
  const damaged = new Set(summary.damagedCaptureIds);
  const ids = ranking.map(acceptedId);
  if (
    [...damaged].some((id) => !ids.includes(id)) ||
    !Array.isArray(r.retainedCaptureIds) ||
    new Set(r.retainedCaptureIds).size !== r.retainedCaptureIds.length ||
    r.retainedCaptureIds.some((id) => !ids.includes(id) || damaged.has(id))
  ) fail();
  const kept = r.retainedCaptureIds;
  same(kept, ids.filter((id) => kept.includes(id)));
  const intact = ids.filter((id) => !damaged.has(id));
  if (r.stage === "PLAN") {
    const required = damaged.size || input.snapshot.verifyCatalogOnly
      ? intact
      : intact.slice(0, input.snapshot.policy.keepAccepted);
    if (required.some((id) => !kept.includes(id))) fail();
  }
  const old = new Set(
    ids.filter((id) => !kept.includes(id) && !damaged.has(id)),
  );
  if (
    summary.keptGenerations !== kept.length ||
    !Array.isArray(r.retiredCaptureIds) ||
    new Set(r.retiredCaptureIds).size !== r.retiredCaptureIds.length ||
    r.retiredCaptureIds.some((id) => !old.has(id)) ||
    !Array.isArray(r.obsoleteLegacyCaptureIds) ||
    r.obsoleteLegacyCaptureIds.some((id) =>
      !r.retiredCaptureIds.includes(id) ||
      !originals.some((entry) =>
        entry.format === "backup-v1" && acceptedId(entry) === id
      )
    )
  ) fail();
  if (
    input.stage === "PLAN" && (summary.deletedObjects || summary.deletedBytes ||
      summary.reconciledAbsentObjects || summary.reconciledAbsentBytes)
  ) fail();
  let scratchCleanup: BackupV2PruneWorkerResult["scratchCleanup"];
  if (
    r.stage === "PLAN" && input.scratchCleanupRequestSha256 !== null &&
    (r.scratchCleanup !== undefined || summary.damagedCaptureIds.length === 0)
  ) {
    const cleanup = r.scratchCleanup;
    if (
      !cleanup || cleanup.schemaVersion !== 2 ||
      cleanup.format !== "backup-v2-scratch-cleanup" ||
      cleanup.requestSha256 !== input.scratchCleanupRequestSha256 ||
      !Number.isSafeInteger(cleanup.entriesRemoved) ||
      cleanup.entriesRemoved < 0 ||
      !Number.isSafeInteger(cleanup.logicalBytesRemoved) ||
      cleanup.logicalBytesRemoved < 0 ||
      cleanup.logicalBytesRemoved > BACKUP_V2_LIMITS.workspaceBytes
    ) fail();
    scratchCleanup = cleanup;
  } else if (r.scratchCleanup !== undefined) fail();
  return {
    schemaVersion: 2,
    format: "backup-v2-prune-result",
    gate: actual,
    transactionId: r.transactionId,
    stage: r.stage,
    state: r.state,
    plan,
    retainedCaptureIds: kept,
    retiredCaptureIds: r.retiredCaptureIds,
    obsoleteLegacyCaptureIds: r.obsoleteLegacyCaptureIds,
    summary,
    finishedAtUtc: r.finishedAtUtc,
    nativeCustodySha256: r.nativeCustodySha256,
    ...(scratchCleanup ? { scratchCleanup } : {}),
  };
}

function planStatus(
  control: BackupV2RetentionControl,
  result: BackupV2PruneWorkerResult,
): string {
  if (result.summary.damagedCaptureIds.length) return B2_CATALOG_DAMAGED_ALERT;
  if (
    control.input.snapshot.verifyCatalogOnly && control.phase === "PLAN_ONLY"
  ) return "B2_RETENTION_CATALOG_VERIFIED";
  if (
    control.phase === "PLAN_ONLY" && !control.input.snapshot.policy.execute &&
    retentionOrphansFound(result.summary)
  ) {
    return B2_RETENTION_ORPHAN_ALERT;
  }
  if (control.phase === "PLAN_ONLY" || control.phase === "PLAN_BLOCKED") {
    return `B2_RETENTION_${control.phase}`;
  }
  return `B2_RETENTION_${control.input.stage}_${control.phase}`;
}

async function retentionReport(
  control: BackupV2RetentionControl,
  deps: PiDeps,
  healthy: boolean,
  publish = false,
  pendingReason?: BackblazeReportReason,
): Promise<BackblazeMaintenanceResult> {
  const result = control.result ?? control.plannedResult;
  const status = result
    ? planStatus(control, result)
    : control.phase === "PLAN_BLOCKED"
    ? "B2_RETENTION_PLAN_BLOCKED"
    : `B2_RETENTION_${control.input.stage}_${control.phase}`;
  const mode = control.input.snapshot.verifyCatalogOnly
    ? "verify-catalog"
    : "scheduled";
  const now = deps.now();
  const terminal = result && (publish ||
    ["PLAN_ONLY", "PLAN_BLOCKED", "COMPLETE", "PARTIAL"].includes(
      control.phase,
    ));
  const summary = result ? validateRetentionSummary(result.summary) : undefined;
  const reason = healthy
    ? terminal
      ? undefined
      : pendingReason ?? "B2_RETENTION_RECONCILIATION_PENDING"
    : control.failure?.reason ?? summary?.blockReason ??
      control.cancellationBlockedReason ?? "B2_RETENTION_STATUS_UNPROVED";
  const checkedCaptureIds = control.input.snapshot.verifyCatalogOnly && result
    ? control.input.snapshot.catalog.map(acceptedId)
    : undefined;
  const observation: BackblazeMaintenanceResult = {
    status,
    observedAtUtc: terminal ? result.finishedAtUtc : now.toISOString(),
    healthy,
    retentionTransactionId: control.input.transactionId,
    ...(reason ? backblazeReportExplanation(reason) : {}),
    ...(control.failure?.freeSpace
      ? { freeSpace: control.failure.freeSpace }
      : {}),
    ...(summary ? { retention: summary } : {}),
    ...(checkedCaptureIds ? { checkedCaptureIds } : {}),
  };
  if (terminal) {
    const report: BackupV2PiRetentionReport = {
      schemaVersion: 1,
      format: "backblaze-retention-report",
      transactionId: control.input.transactionId,
      observedAtUtc: observation.observedAtUtc,
      status,
      healthy,
      policy: control.input.snapshot.policy,
      plan: {
        ...result.plan,
        path: retentionTransactionPath(control.input.transactionId, "plan"),
      },
      summary: summary!,
      retainedCaptureIds: result.retainedCaptureIds,
      ...(checkedCaptureIds ? { checkedCaptureIds } : {}),
      ...(reason ? backblazeReportExplanation(reason) : {}),
    };
    await withBackblazeReportReason("B2_REPORT_WRITE_FAILED", async () => {
      const path = retentionTransactionPath(
        control.input.transactionId,
        "report",
      );
      if (!isDeepStrictEqual(report, await deps.private.read(path))) {
        await deps.private.write(path, report);
      }
      await publishMaintenanceReport(
        deps.private,
        mode,
        observation,
        now,
        report,
      );
    });
  } else {
    await withBackblazeReportReason(
      "B2_REPORT_WRITE_FAILED",
      () => publishMaintenanceReport(deps.private, mode, observation, now),
    );
  }
  return observation;
}

async function readPrivatePlan(
  control: BackupV2RetentionControl,
  deps: PiDeps,
  fetchFromSource: boolean,
): Promise<void> {
  const result = control.plannedResult ?? control.result;
  if (!result) fail();
  const ref = validateRetentionPlanReference(result.plan);
  const transaction = control.input.transactionId;
  const path = retentionTransactionPath(transaction, "plan");
  const req = control.gate.envelope.request;
  await persistPrivateRetentionPlan(
    path,
    ref,
    fetchFromSource
      ? async (offset) => {
        const response = await deps.remote.root(
          backupV2RemoteProgram(
            req.jobId,
            `import { Buffer } from "node:buffer";import { readBackupV2RetentionPlanPage } from ${
              JSON.stringify(
                `${RELEASES_ROOT}/${req.sourceRevision}/scripts/backup-v2-prune-runtime.ts`,
              )
            };console.log(Buffer.from(await readBackupV2RetentionPlanPage(${
              JSON.stringify(transaction)
            },${JSON.stringify(ref)},${offset})).toString("base64"));`,
          ),
        );
        const text = response.stdout.trim();
        if (
          response.code !== 0 ||
          text.length > 4 * Math.ceil(B2_RETENTION_PAGE_BYTES / 3) ||
          !/^[A-Za-z0-9+/]+={0,2}$/.test(text)
        ) fail();
        return Uint8Array.from(atob(text), (byte) => byte.charCodeAt(0));
      }
      : undefined,
  );
}

interface BackupV2RetentionCycleSeam {
  proveIdle(deps: PiDeps, state: BackupV2ControllerState): Promise<void>;
  installRuntime(
    control: BackupV2RetentionControl,
    deps: PiDeps,
    caps: BackupV2ControllerCapabilities,
    preflightCredential?: B2Settings,
  ): Promise<void>;
  readPlan(
    control: BackupV2RetentionControl,
    deps: PiDeps,
    fetchFromSource: boolean,
  ): Promise<void>;
}
const retentionIO: BackupV2RetentionCycleSeam = {
  proveIdle: proveRetentionIdle,
  readPlan: readPrivatePlan,
  async installRuntime(control, deps, caps, preflightCredential) {
    const key = preflightCredential ?? await configuredRetentionKey(deps);
    if (!preflightCredential) await deps.verifyRetentionCredential?.(key);
    await caps.install({
      ...control.settings,
      B2Settings: key,
    });
    await withBackblazeReportReason(
      "B2_RETENTION_CATALOG_BINDING_INVALID",
      () => restoreRetentionGraphs(control, deps),
    );
  },
};

export async function restoreBackupV2RetentionGraphs(
  input: BackupV2PruneInput,
  io: {
    missing(graph: BackupV2ProtectionDescriptor): Promise<unknown>;
    read(path: string, maxBytes: number): Promise<Uint8Array | undefined>;
    install(
      graph: BackupV2ProtectionDescriptor,
      name: string,
      bytes: Uint8Array,
    ): Promise<void>;
  },
) {
  for (const graph of input.graphs) {
    const descriptor = validateBackupV2ProtectionDescriptor(graph);
    const entry = input.snapshot.catalog.find((entry) =>
      entry.format === "backup-v2" &&
      isDeepStrictEqual(entry.selectedRoot.reference, descriptor.root)
    );
    if (entry?.format !== "backup-v2") fail();
    const names = await io.missing(descriptor);
    if (!Array.isArray(names) || names.length > descriptor.pageCount + 2) {
      fail();
    }
    const missing = new Set(names);
    if (!missing.size) continue;
    const directory = backupV2ProtectionControlDirectory(
      descriptor.manifestSha256,
    );
    await copyBackupV2Protection({ ...entry, protectedGraph: descriptor }, {
      async read(name) {
        const bytes = await io.read(
          `${directory}/${name}`,
          BACKUP_V2_LIMITS.controlResponseBytes,
        );
        if (!bytes) fail();
        return bytes;
      },
      async write(name, bytes) {
        if (missing.delete(name)) await io.install(descriptor, name, bytes);
      },
    });
    if (missing.size) fail();
  }
}

async function restoreRetentionGraphs(
  control: BackupV2RetentionControl,
  deps: PiDeps,
) {
  if (!control.input.graphs.length) return;
  const request = control.settings.envelope.request;
  // The controller can resume an immutable job pinned before this helper existed.
  const deployment = await loadDeployment(deps);
  const module = JSON.stringify(
    `${RELEASES_ROOT}/${deployment.sourceRevision}/scripts/backup-v2-worker.ts`,
  );
  await restoreBackupV2RetentionGraphs(control.input, {
    read: (path, maxBytes) => deps.private.readBytes(path, maxBytes),
    async missing(graph) {
      const program =
        `import { missingBackupV2ProtectionFiles } from ${module}; console.log(JSON.stringify(await missingBackupV2ProtectionFiles(${
          JSON.stringify(graph)
        })));`;
      const response = await deps.remote.root(
        backupV2RemoteProgram(request.jobId, program),
      );
      if (
        response.code !== 0 ||
        response.stdout.length > BACKUP_V2_LIMITS.controlResponseBytes
      ) fail();
      return JSON.parse(response.stdout);
    },
    async install(graph, name, bytes) {
      const value = JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(bytes),
      );
      const program =
        `import { restoreBackupV2ProtectionFile } from ${module}; await restoreBackupV2ProtectionFile(${
          JSON.stringify(graph)
        },${JSON.stringify(name)},${JSON.stringify(value)},${
          JSON.stringify(backupV2ArtifactSha256(bytes))
        });`;
      const command = `printf '%s' ${shellQuote(program)} | DENO_DIR=${
        shellQuote(backupV2ControlCacheDirectory(request.jobId))
      } /usr/local/bin/deno run --no-prompt --no-config --no-lock --no-code-cache --cached-only --allow-read=${RELEASES_ROOT},${BACKUP_V2_PROTECTION_SOURCE_BASE} --allow-write=${BACKUP_V2_PROTECTION_SOURCE_BASE} -`;
      if ((await deps.remote.root(command)).code !== 0) fail();
    },
  });
}

/** Record the retirement decision before mutation. Apply the visible catalog
 * change only after the source has proved completion and retained integrity. */
export async function authorizeCatalogRetirement(
  deps: PiDeps,
  caps: BackupV2ControllerCapabilities,
  control: BackupV2RetentionControl,
  commit = false,
): Promise<void> {
  const plan = control.plannedResult;
  const snapshot = control.input.snapshot;
  if (
    !plan || !snapshot.policy.execute || plan.summary.blockReason !== null ||
    plan.summary.damagedCaptureIds.length || !plan.retainedCaptureIds.length
  ) fail();
  const originals = snapshot.catalog;
  const retired = new Set(plan.retiredCaptureIds),
    kept = new Set(plan.retainedCaptureIds);
  if (
    retired.size !== plan.retiredCaptureIds.length ||
    [...retired].some((id) => kept.has(id))
  ) fail();
  const surviving = originals.filter((entry) =>
    !retired.has(acceptedId(entry))
  );
  if (
    surviving.length < 1 ||
    surviving.length !== originals.length - retired.size ||
    [...kept].some((id) => !surviving.some((entry) => acceptedId(entry) === id))
  ) fail();
  const live = normalizeBackupV2ControllerState(
    await deps.private.read<ControllerState | BackupV2ControllerState>(
      CONTROLLER_STATE_PATH,
    ) ?? { schemaVersion: 1, catalog: [] },
  );
  if (live.job && !["COMPLETE", "FAILED"].includes(live.job.phase)) fail();
  const evidence = {
    transactionId: control.input.transactionId,
    planSha256: plan.plan.sha256,
    oldCatalog: originals,
    newCatalogSha256: digest(surviving),
    retiredCaptureIds: plan.retiredCaptureIds,
  };
  const path = retentionTransactionPath(
    control.input.transactionId,
    "retirement",
  );
  const prior = await deps.private.read(path);
  if (prior !== undefined) same(prior, evidence);
  if (isDeepStrictEqual(live.catalog, surviving) && prior !== undefined) return;
  same(live.catalog, originals);
  const next = validateBackupV2ControllerState({
    ...live,
    catalog: surviving,
    legacy: {
      ...live.legacy,
      catalog: surviving.flatMap((entry) =>
        entry.format === "backup-v1" ? [entry.entry] : []
      ),
    },
  });
  if (prior === undefined) await deps.private.write(path, evidence);
  same(await deps.private.read(path), evidence);
  if (commit && retired.size) await caps.persist(next);
}

type BackupV2PruneStartFailure = {
  sourceGate: BackupV2Gate;
  observation: BackupV2ControllerObservation;
  status: BackupV2Status;
  failure: BackupV2TerminalFailure;
  freeSpace?: BackupV2FreeSpaceFailure;
  proof: BackupV2FailedPruneStartProof;
};

const PRUNE_START_SETTLE_DELAY_MS = 30_000;
const RETENTION_PLAN_STALL_MS = 30 * 60_000;
const RETENTION_EXECUTE_STALL_MS = 2 * 60 * 60_000;

function retentionStallBound(stage: "PLAN" | "EXECUTE"): number {
  return stage === "PLAN"
    ? RETENTION_PLAN_STALL_MS
    : RETENTION_EXECUTE_STALL_MS;
}

function retentionDispatchedAt(control: BackupV2RetentionControl): number {
  return Date.parse(
    control.dispatch?.gateId === control.gate.gateId
      ? control.dispatch.dispatchedAtUtc
      : control.gate.createdAtUtc,
  );
}

function retentionStalled(
  control: BackupV2RetentionControl,
  now: Date,
): boolean {
  const dispatched = retentionDispatchedAt(control);
  return Number.isFinite(dispatched) && now.getTime() >= dispatched &&
    now.getTime() - dispatched >= retentionStallBound(control.input.stage);
}

function zeroRetentionProgress(status: BackupV2Status): boolean {
  const progress = status.progress;
  return progress.sourceBytes === 0 && progress.compressionInputBytes === 0 &&
    progress.verifiedChunks === 0 && progress.decryptedBytes === 0 &&
    (progress.decodedBytes ?? 0) === 0 && progress.inventoryMembers === 0;
}

async function readBackupV2FailedPruneStartProof(
  control: BackupV2RetentionControl,
  deps: Pick<PiDeps, "private" | "remote">,
): Promise<BackupV2FailedPruneStartProof> {
  const request = control.input.gate.envelope.request,
    revision = (await loadDeployment(deps as PiDeps)).sourceRevision,
    program = `import { readBackupV2FailedPruneStart } from ${
      JSON.stringify(
        `${RELEASES_ROOT}/${revision}/scripts/backup-v2-launch-proof.ts`,
      )
    };console.log(JSON.stringify(await readBackupV2FailedPruneStart(${
      JSON.stringify(control.input.gate)
    })));`,
    response = await deps.remote.root(
      backupV2RemoteProgram(request.jobId, program, true),
    );
  if (
    response.code !== 0 ||
    new TextEncoder().encode(response.stdout).length >
      BACKUP_V2_LIMITS.controlResponseBytes ||
    response.stderr !== ""
  ) fail();
  let value: BackupV2FailedPruneStartProof;
  try {
    value = JSON.parse(response.stdout) as BackupV2FailedPruneStartProof;
  } catch {
    return fail();
  }
  const gate = validateBackupV2Gate(value.gate),
    pending = validateBackupV2Gate(control.input.gate);
  if (
    gate.kind !== "prune" || gate.state !== "ACTIVE" || !gate.custody ||
    gate.gateId !== pending.gateId ||
    gate.envelope.request.jobId !== pending.envelope.request.jobId ||
    gate.envelope.request.captureId !== pending.envelope.request.captureId ||
    gate.envelope.requestSha256 !== pending.envelope.requestSha256 ||
    gate.envelope.request.sourceRevision !==
      pending.envelope.request.sourceRevision ||
    value.invocationId !== gate.custody.invocationId ||
    !/^[a-f0-9]{64}$/.test(value.gateSha256) ||
    !/^[a-f0-9]{64}$/.test(value.failureSha256) ||
    !["timeout", "exit-code", "signal", "oom-kill"].includes(value.unitResult)
  ) fail();
  return { ...value, gate };
}

async function proveBackupV2PruneNeverStartedRemote(
  gate: BackupV2Gate,
  deps: Pick<PiDeps, "private" | "remote">,
): Promise<boolean> {
  const request = gate.envelope.request,
    revision = (await loadDeployment(deps as PiDeps)).sourceRevision,
    program = `import { proveBackupV2PruneNeverStarted } from ${
      JSON.stringify(
        `${RELEASES_ROOT}/${revision}/scripts/backup-v2-launch-proof.ts`,
      )
    };await proveBackupV2PruneNeverStarted(${
      JSON.stringify(gate)
    });console.log("NEVER_STARTED");`,
    response = await deps.remote.root(
      backupV2RemoteProgram(request.jobId, program, true),
    );
  return response.code === 0 && response.stderr === "" &&
    response.stdout.trim() === "NEVER_STARTED";
}

async function settleBackupV2PruneNeverStarted(
  control: BackupV2RetentionControl,
  deps: PiDeps,
  caps: BackupV2ControllerCapabilities,
  proveIdle: () => Promise<void>,
): Promise<BackupV2RetentionControl> {
  await proveIdle();
  const current = structuredClone(control),
    now = deps.now(),
    backoff = await recordRetentionFailureBackoff(
      deps.private,
      now,
      "B2_RETENTION_LAUNCH_FAILED",
    );
  if (current.gate.custody !== null) fail();
  current.phase = current.input.stage === "PLAN" ? "PLAN_BLOCKED" : "PARTIAL";
  current.result = null;
  delete current.resultSha256;
  delete current.cancellationBlockedReason;
  current.failure = {
    reason: "B2_RETENTION_LAUNCH_FAILED",
    failedAtUtc: backoff.failedAtUtc,
    retryAfterUtc: backoff.retryAfterUtc,
    attempts: backoff.attempts,
  };
  await withBackblazeReportReason(
    "B2_RETENTION_CONTROL_WRITE_FAILED",
    () => deps.private.write(B2_RETENTION_CONTROL_PATH, current),
  );
  await finishBackupV2PruneStartSettlement(
    current,
    caps,
    deps.private,
    proveIdle,
  );
  return current;
}

async function proveBackupV2PruneStartFailure(
  control: BackupV2RetentionControl,
  deps: Pick<PiDeps, "private" | "remote" | "now">,
): Promise<BackupV2PruneStartFailure> {
  if (
    control.phase !== "RUNNING" || control.gate.custody !== null ||
    control.gate.state !== "PENDING" ||
    control.dispatch?.gateId !== control.gate.gateId
  ) fail();
  const dispatched = Date.parse(control.dispatch.dispatchedAtUtc);
  if (
    !Number.isFinite(dispatched) ||
    deps.now().getTime() - dispatched < PRUNE_START_SETTLE_DELAY_MS
  ) fail();
  const proof = await readBackupV2FailedPruneStartProof(control, deps),
    sourceGate = validateBackupV2Gate(proof.gate);
  const observation = await observeBackupV2Source(
    sourceGate,
    deps.remote,
    {},
    "failed-prune",
  );
  if (
    observation.sourceBootId !== sourceGate.sourceBootId ||
    observation.unit !== "FAILED" ||
    !observation.identity ||
    !isDeepStrictEqual(observation.identity, sourceGate.custody) ||
    !observation.status ||
    !backupV2ProcessesSettled(sourceGate, observation)
  ) fail();
  const status = validateBackupV2Status(observation.status, sourceGate);
  if (
    !["CANCELLATION_BLOCKED", "FAILED"].includes(status.phase) ||
    status.finishedAtUtc !== null || status.resultSha256 !== null ||
    !zeroRetentionProgress(status)
  ) fail();
  const failure = await inspectBackupV2TerminalFailure(
    deps.remote,
    sourceGate,
    status,
  );
  if (
    !failure || failure.result !== proof.unitResult ||
    failure.nativeCustodySha256 !== observation.nativeCustodySha256
  ) fail();
  const freeSpace = parseBackupV2CapacityGuardFailure(
    proof.failure,
    sourceGate.custody!,
    status.startedAtUtc,
    status.updatedAtUtc,
  ) ?? undefined;
  return {
    sourceGate,
    observation,
    status,
    failure,
    ...(freeSpace ? { freeSpace } : {}),
    proof,
  };
}

function samePruneStartProof(
  saved: BackupV2StopProof | undefined,
  proof: BackupV2PruneStartFailure,
): boolean {
  const gate = proof.sourceGate;
  return Boolean(
    saved && gate.custody && saved.cancellation === true &&
      saved.failure && isDeepStrictEqual(saved.failure, proof.failure) &&
      isDeepStrictEqual(saved.gate, gate) &&
      isDeepStrictEqual(
        stablePruneStartObservation(saved.proof),
        stablePruneStartObservation(proof.observation),
      ) &&
      saved.exactStop?.unitName === gate.unitName &&
      saved.exactStop.invocationId === gate.custody.invocationId &&
      saved.exactStop.sourceBootId === gate.sourceBootId &&
      saved.exactStop.completed === true && saved.exactStop.code === 0,
  );
}

/** The Pi's local monotonic clock changes on every observation and cannot bind
 * a saved proof to a later read. Keep every source-provided field. */
function stablePruneStartObservation(
  observation: BackupV2ControllerObservation,
): BackupV2ControllerObservation {
  const stable = structuredClone(observation);
  if (stable.tree) {
    delete (stable.tree as Partial<BackupV2TreeObservation>)
      .observedMonotonicMs;
  }
  return { ...stable, resultBytes: null };
}

async function saveBackupV2PruneStartProof(
  proof: BackupV2PruneStartFailure,
  privateIO: Pick<PrivateSeam, "read" | "write">,
  now: Date,
): Promise<void> {
  const gate = proof.sourceGate;
  if (!gate.custody) fail();
  const record: BackupV2StopProof = {
    gate,
    proof: { ...proof.observation, resultBytes: null },
    cancellation: true,
    failure: proof.failure,
    recordedAtUtc: now.toISOString(),
    exactStop: {
      unitName: gate.unitName,
      invocationId: gate.custody.invocationId,
      sourceBootId: gate.sourceBootId,
      completed: true,
      code: 0,
    },
  };
  const saved = await privateIO.read<BackupV2StopProof>(proofPath(gate));
  if (saved !== undefined) {
    if (!samePruneStartProof(saved, proof)) fail();
    return;
  }
  await privateIO.write(proofPath(gate), record);
}

function pruneStartFailure(
  proof: BackupV2PruneStartFailure,
  backoff: BackupV2RetentionBackoff,
): BackupV2RetentionFailure {
  return {
    reason: proof.freeSpace
      ? "B2_RETENTION_SOURCE_FREE_SPACE"
      : "B2_RETENTION_LAUNCH_FAILED",
    failedAtUtc: backoff.failedAtUtc,
    retryAfterUtc: backoff.retryAfterUtc,
    attempts: backoff.attempts,
    ...(proof.freeSpace ? { freeSpace: proof.freeSpace } : {}),
  };
}

/** Complete a settlement whose terminal control was already saved. This is
 * idempotent so a gate-file write or unit reset interrupted by a crash can be
 * finished on the next scheduled run without re-proving a vanished invocation. */
async function finishBackupV2PruneStartSettlement(
  control: BackupV2RetentionControl,
  caps: BackupV2ControllerCapabilities,
  privateIO: Pick<PrivateSeam, "read">,
  proveIdle?: () => Promise<void>,
): Promise<void> {
  if (
    !control.failure || control.input.stage !== "PLAN" &&
      control.input.stage !== "EXECUTE"
  ) fail();
  const gate = control.gate;
  const live = await caps.gate.read();
  if (live === null) return;
  const current = validateBackupV2Gate(live);
  if (!gate.custody) {
    same(current, gate);
    if (
      control.failure.reason !== "B2_RETENTION_LAUNCH_FAILED" || !proveIdle
    ) fail();
    await proveIdle();
    await caps.gate.abandon(gate);
    return;
  }
  if (!current.custody && current.gateId === gate.gateId) {
    same({
      ...gate,
      custody: null,
      state: "PENDING",
      updatedAtUtc: current.updatedAtUtc,
    }, current);
    await caps.gate.replace(current, gate);
  } else {
    same(current, gate);
  }
  const saved = await privateIO.read<BackupV2StopProof>(proofPath(gate));
  if (saved?.failure) {
    await caps.failure.retire(gate);
    await caps.gate.replace(gate, null);
  } else if (saved?.cancellation && saved.exactStop) {
    await caps.gate.replace(gate, null);
  } else fail();
}

async function settleBackupV2PruneStart(
  control: BackupV2RetentionControl,
  deps: PiDeps,
  caps: BackupV2ControllerCapabilities,
  proof?: BackupV2PruneStartFailure,
): Promise<BackupV2RetentionControl> {
  const current = structuredClone(control),
    proven = proof ?? await proveBackupV2PruneStartFailure(current, deps),
    now = deps.now();
  const saved = await deps.private.read<BackupV2StopProof>(
    proofPath(proven.sourceGate),
  );
  if (saved !== undefined && !samePruneStartProof(saved, proven)) fail();
  if (saved === undefined) {
    await saveBackupV2PruneStartProof(proven, deps.private, now);
  }
  const backoff = await recordRetentionFailureBackoff(
    deps.private,
    now,
    proven.freeSpace
      ? "B2_RETENTION_SOURCE_FREE_SPACE"
      : "B2_RETENTION_LAUNCH_FAILED",
    proven.freeSpace,
  );
  current.gate = proven.sourceGate;
  current.phase = current.input.stage === "PLAN" ? "PLAN_BLOCKED" : "PARTIAL";
  current.result = null;
  delete current.resultSha256;
  delete current.cancellationBlockedReason;
  current.failure = pruneStartFailure(proven, backoff);
  await withBackblazeReportReason(
    "B2_RETENTION_CONTROL_WRITE_FAILED",
    () => deps.private.write(B2_RETENTION_CONTROL_PATH, current),
  );
  const live = await caps.gate.read();
  if (live === null) {
    await caps.gate.replace(null, current.gate);
  } else {
    const pending = validateBackupV2Gate(live);
    if (pending.custody === null) {
      same(pending, control.input.gate);
      await caps.gate.replace(pending, current.gate);
    } else same(pending, current.gate);
  }
  await finishBackupV2PruneStartSettlement(current, caps, deps.private);
  return current;
}

export interface BackupV2PruneStartRecoveryBinding {
  jobId: string;
  gateId: string;
  requestSha256: string;
  sourceRevision: string;
  transactionId: string;
}

export interface BackupV2PruneStartRecoveryOptions {
  deps?: PiDeps;
  caps?: BackupV2ControllerCapabilities;
  controllerDir?: () => Promise<string>;
}

/** Staged recovery for a source-proved failed prune START. The control is
 * still RUNNING and the Pi never bound an invocation. */
export async function recoverBackupV2PruneStart(
  binding: BackupV2PruneStartRecoveryBinding,
  apply: boolean,
  options: BackupV2PruneStartRecoveryOptions = {},
): Promise<
  "B2_FAILED_PRUNE_START_BINDING_PROVED" | "B2_FAILED_PRUNE_START_SETTLED"
> {
  const controllerDir = options.controllerDir ??
    (() => Deno.realPath("."));
  if (await controllerDir() !== PI_CONTROLLER_CWD) fail();
  const deps = options.deps ?? realPiDeps();
  const preview = async () => {
    const control = await readBackupV2RetentionControl(deps.private);
    if (
      !control || control.phase !== "RUNNING" ||
      control.gate.custody !== null ||
      control.input.transactionId !== binding.transactionId ||
      control.gate.envelope.request.jobId !== binding.jobId ||
      control.gate.envelope.request.sourceRevision !== binding.sourceRevision ||
      control.gate.envelope.requestSha256 !== binding.requestSha256 ||
      control.gate.gateId !== binding.gateId ||
      !await pendingPruneGateMatches(control, deps)
    ) fail();
    let proof: BackupV2PruneStartFailure | undefined;
    try {
      proof = await proveBackupV2PruneStartFailure(control, deps);
    } catch {
      if (!await proveBackupV2PruneNeverStartedRemote(control.gate, deps)) {
        fail();
      }
    }
    same(await readBackupV2RetentionControl(deps.private), control);
    return { control, proof };
  };
  await preview();
  if (!apply) return "B2_FAILED_PRUNE_START_BINDING_PROVED";
  const caps = options.caps ?? await (async () => {
    const { realBackupV2BridgeRuntime } = await import(
      "./backup-v2-bridge-runtime.ts"
    );
    return realBackupV2ControllerCapabilities(
      deps,
      realBackupV2BridgeRuntime(deps),
    );
  })();
  return await deps.lock(CONTROLLER_LOCK_PATH, async () => {
    const { control, proof } = await preview();
    if (proof) {
      await settleBackupV2PruneStart(control, deps, caps, proof);
    } else {
      const saved = await deps.private.read<
        ControllerState | BackupV2ControllerState
      >(CONTROLLER_STATE_PATH);
      if (!saved) fail();
      const state = normalizeBackupV2ControllerState(saved);
      await settleBackupV2PruneNeverStarted(
        control,
        deps,
        caps,
        () => proveRetentionIdle(deps, state),
      );
    }
    return "B2_FAILED_PRUNE_START_SETTLED" as const;
  });
}

/** The failed-start state keeps the Pi gate PENDING and custody-free. Accept
 * exactly that gate; a changed or absent gate is a different state. */
async function pendingPruneGateMatches(
  control: BackupV2RetentionControl,
  deps: Pick<PiDeps, "private">,
): Promise<boolean> {
  const live = await readBackupRuntimeGate(deps.private);
  if (live === null) return false;
  try {
    same(validateBackupV2Gate(live), control.input.gate);
    return true;
  } catch {
    return false;
  }
}

export async function runBackupV2RetentionCycle(
  state: BackupV2ControllerState,
  deps: PiDeps,
  caps: BackupV2ControllerCapabilities,
  mode: "scheduled" | "plan" | "verify-catalog" = "scheduled",
  io: BackupV2RetentionCycleSeam = retentionIO,
): Promise<BackblazeMaintenanceResult | null> {
  const verifyCatalogOnly = mode === "verify-catalog";
  const planOnly = mode !== "scheduled";
  const path = verifyCatalogOnly
    ? B2_CATALOG_CONTROL_PATH
    : B2_RETENTION_CONTROL_PATH;
  let control = await readBackupV2RetentionControl(
    deps.private,
    verifyCatalogOnly,
  );
  let live = await caps.gate.read();
  if (
    planOnly && !verifyCatalogOnly && control &&
    backupV2RetentionNeedsReconcile(control) &&
    control.input.snapshot.policy.execute
  ) throw new BackblazeReportError("B2_RETENTION_EXECUTION_IN_PROGRESS");
  if (state.job && !["COMPLETE", "FAILED"].includes(state.job.phase)) {
    return null;
  }
  if (
    state.legacy.job && !["COMPLETE", "FAILED"].includes(state.legacy.job.phase)
  ) return null;
  const backoff = !planOnly
    ? await readRetentionBackoff(deps.private)
    : undefined;
  let settledNow = false;
  if (
    control?.failure && control.phase !== "RUNNING" && live !== null
  ) {
    await finishBackupV2PruneStartSettlement(
      control,
      caps,
      deps.private,
      () => proveRetentionIdle(deps, state),
    );
    control = await readBackupV2RetentionControl(
      deps.private,
      verifyCatalogOnly,
    );
    live = await caps.gate.read();
    settledNow = live === null && control?.failure !== undefined;
  }
  if (settledNow && control) {
    return await retentionReport(control, deps, false);
  }
  if (
    !planOnly && control && !backupV2RetentionNeedsReconcile(control) &&
    !retentionBackoffDue(backoff, deps.now())
  ) return null;
  if (!planOnly && !control && !retentionBackoffDue(backoff, deps.now())) {
    return null;
  }
  const { rawPolicy, options } = await withBackblazeReportReason(
    "B2_RETENTION_POLICY_INVALID",
    async () => {
      const rawPolicy = await deps.private.read(B2_RETENTION_POLICY_PATH);
      return {
        rawPolicy,
        options: backupV2RetentionPolicy(rawPolicy, planOnly),
      };
    },
  );
  const head =
    [...state.catalog].sort((a, b) =>
      acceptedAt(b).localeCompare(acceptedAt(a))
    )[0];
  // Pre-upgrade anchors include the retired policy field. A settled plan
  // from that release must go through a fresh PLAN under the current policy.
  const anchor = digest({
    accepted: head ? [acceptedId(head), acceptedAt(head)] : null,
    job: state.job
      ? [state.job.settings.envelope.requestSha256, state.job.phase]
      : null,
    ...options,
  });
  let preflightCredential: B2Settings | undefined;
  if (!control || !backupV2RetentionNeedsReconcile(control)) {
    if (live !== null) return null;
    if (!planOnly && control?.phase !== "PLAN_BLOCKED") {
      if (control?.anchor === anchor) {
        const prior = control.plannedResult ?? control.result;
        const unaccepted = prior &&
          validateRetentionSummary(prior.summary).categories.UNACCEPTED_V2;
        const pendingAge = state.job?.phase === "FAILED" ||
          unaccepted && unaccepted.objects > unaccepted.plannedObjects;
        // Refresh a settled plan with young unaccepted uploads even if the
        // next capture succeeded. Keep the existing bounded FAILED refresh.
        const graceElapsed = deps.now().getTime() -
            Date.parse(control.input.snapshot.plannedAtUtc) >=
          options.policy.orphanGraceHours * 3_600_000;
        if (!pendingAge || !graceElapsed) {
          return retentionReport(control, deps, true);
        }
      }
      if (!state.catalog.length) return null;
    }
    if (state.job?.phase === "FAILED" && !verifyCatalogOnly) {
      const gate = failureGate(state.job), status = failureStatus(state.job);
      if (!status || !await caps.failure.proved(gate, status)) return null;
      if (mode === "scheduled") await caps.failure.retire(gate);
    }
    preflightCredential = await configuredRetentionKey(deps);
    await deps.verifyRetentionCredential?.(preflightCredential);
    control = await startRetentionControl(
      state,
      deps,
      caps,
      anchor,
      options,
      verifyCatalogOnly,
    );
    await withBackblazeReportReason(
      "B2_RETENTION_CONTROL_WRITE_FAILED",
      () => deps.private.write(path, control),
    );
  }
  const current = control;
  const input = current.input;
  const save = () =>
    withBackblazeReportReason(
      "B2_RETENTION_CONTROL_WRITE_FAILED",
      () => deps.private.write(path, current),
    );
  const report = (
    healthy = false,
    publish = false,
    reason?: BackblazeReportReason,
  ) => retentionReport(current, deps, healthy, publish, reason);
  if (
    !planOnly && current.phase === "RUNNING" &&
    current.gate.custody === null &&
    current.dispatch?.gateId === current.gate.gateId
  ) {
    let proof: BackupV2PruneStartFailure | undefined;
    try {
      proof = await proveBackupV2PruneStartFailure(current, deps);
    } catch {
      /* Ordinary startup or an unproved variant keeps its old path. */
    }
    if (proof) {
      const settled = await settleBackupV2PruneStart(
        current,
        deps,
        caps,
        proof,
      );
      return await retentionReport(settled, deps, false);
    }
    let neverStarted = false;
    try {
      neverStarted = await proveBackupV2PruneNeverStartedRemote(
        current.gate,
        deps,
      );
    } catch { /* A changed or unreadable unit keeps its old path. */ }
    if (neverStarted) {
      const settled = await settleBackupV2PruneNeverStarted(
        current,
        deps,
        caps,
        () => io.proveIdle(deps, state),
      );
      return await retentionReport(settled, deps, false);
    }
  }
  if (input.stage === "EXECUTE" && planOnly) return report(false);
  if (input.stage === "EXECUTE") {
    if (current.anchor !== anchor) {
      throw new BackblazeReportError("B2_RETENTION_APPROVAL_CHANGED");
    }
    const livePolicy = backupV2RetentionPolicy(rawPolicy);
    if (
      !isDeepStrictEqual(livePolicy.policy, input.snapshot.policy) ||
      !isDeepStrictEqual(livePolicy.retiredRestic, input.snapshot.retiredRestic)
    ) {
      throw new BackblazeReportError("B2_RETENTION_APPROVAL_CHANGED");
    }
  }
  const block = async (reason: BackupV2CancellationBlockedReason) => {
    current.phase = "CANCELLATION_BLOCKED";
    current.cancellationBlockedReason = reason;
    logCancellationBlocked(caps.log, current.gate, reason);
    await save();
    return await report();
  };
  const cancelStalled = async () => {
    const settled = await caps.cancel(current.gate);
    if (settled !== "SETTLED") return block(settled.reason);
    current.phase = input.stage === "PLAN" ? "PLAN_BLOCKED" : "PARTIAL";
    current.result = null;
    delete current.resultSha256;
    delete current.cancellationBlockedReason;
    const backoff = await recordRetentionFailureBackoff(
      deps.private,
      deps.now(),
      "B2_RETENTION_PLAN_STALLED",
    );
    current.failure = {
      reason: "B2_RETENTION_PLAN_STALLED",
      failedAtUtc: backoff.failedAtUtc,
      retryAfterUtc: backoff.retryAfterUtc,
      attempts: backoff.attempts,
    };
    await save();
    await finishBackupV2PruneStartSettlement(
      current,
      caps,
      deps.private,
      () => io.proveIdle(deps, state),
    );
    return await report(false);
  };
  const req = current.settings.envelope.request;
  const launch = async () => {
    if (
      (await deps.remote.root(
        backupV2PruneLaunchArguments(current.gate).map(shellQuote).join(" "),
      )).code !== 0
    ) {
      throw new BackblazeReportError("B2_RETENTION_LAUNCH_UNPROVED");
    }
  };
  const freshStage = () => {
    const next = newPruneGate(current.settings, deps.now());
    current.gate = next;
    current.result = null;
    delete current.resultSha256;
    delete current.cancellationBlockedReason;
    delete current.retryInterrupted;
    delete current.dispatch;
    delete current.observationFailure;
    current.phase = "REQUESTED";
    current.input = {
      ...input,
      gate: next,
      stage: "EXECUTE",
      plan: current.plannedResult!.plan,
      scratchCleanupRequestSha256: null,
    };
  };

  if (current.phase === "PARTIAL") {
    if (
      live !== null ||
      (!current.retryInterrupted &&
        current.result?.summary.blockReason !== "TRANSPORT_UNCERTAIN")
    ) return report();
    freshStage();
    await save();
    return report(true);
  }
  if (current.phase === "CANCELLATION_BLOCKED") {
    if (!current.gate.custody) {
      return block(
        current.cancellationBlockedReason ?? "SOURCE_INVOCATION_UNPROVED",
      );
    }
    if (live !== null) {
      same(validateBackupV2Gate(live), current.gate);
      const expectedFailure = current.cancellationBlockedReason ===
        "SOURCE_STATUS_CANCELLATION_BLOCKED";
      const observed = await caps.observe(current.gate);
      if (observed.sourceBootId === null) return report();
      if (observed.sourceBootId !== current.gate.sourceBootId) {
        return block("SOURCE_BOOT_CHANGED");
      }
      if (observed.identity) same(observed.identity, current.gate.custody);
      const status = failedPruneStatus(observed.status, current.gate);
      if (expectedFailure || status) {
        // The finite source lease owns the fail-stop. Preserve this gate
        // until the pinned manager and failure artifacts prove its exit.
        if (
          !status || observed.resultBytes !== null ||
          !["FAILED", "ABSENT"].includes(observed.unit)
        ) return report();
        const failure = await caps.failure.inspect(current.gate, status);
        if (failure) {
          await caps.failure.settle(current.gate, failure);
        } else {
          // A crash can follow the exact cancellation stop before the gate is
          // removed. The final CANCELLATION_BLOCKED status then has no failure
          // receipt. Clear only the exact stop when the manager proves the
          // unit absent and fresh gate settlement proves the tree and lock are
          // free. A loaded failed entry still fences the next admission.
          const saved = await deps.private.read<BackupV2StopProof>(
            proofPath(current.gate),
          );
          if (
            status.phase !== "CANCELLATION_BLOCKED" ||
            saved?.cancellation !== true || saved.exactStop === undefined ||
            saved.failure !== undefined || saved.artifacts !== undefined ||
            !exactCancellationStop(current.gate, saved) ||
            !await caps.failure.absent(current.gate) ||
            !await caps.gate.cleared(current.gate)
          ) return report();
        }
      } else {
        const settled = await caps.cancel(current.gate);
        if (settled !== "SETTLED") return block(settled.reason);
      }
      await caps.gate.replace(current.gate, null);
    } else if (!await caps.gate.cleared(current.gate)) fail();
    if (input.stage === "PLAN") {
      current.phase = "PLAN_BLOCKED";
    } else {
      current.phase = "PARTIAL";
      current.retryInterrupted = [
        "SOURCE_STATUS_CANCELLATION_BLOCKED",
        "SOURCE_TERMINAL_RESULT_MISSING",
      ].includes(current.cancellationBlockedReason ?? "");
    }
    await save();
    return report();
  }
  if (current.phase === "REQUESTED") {
    if (live !== null) same(validateBackupV2Gate(live), current.gate);
    await io.proveIdle(deps, state);
    const before = await caps.observe(current.gate);
    if (
      before.unit !== "ABSENT" ||
      before.sourceBootId !== current.gate.sourceBootId
    ) fail();
    if (input.stage === "EXECUTE") {
      await withBackblazeReportReason(
        "B2_RETENTION_PLAN_UNPROVED",
        async () => {
          await io.readPlan(current, deps, false);
          const saved = await deps.private.read<BackupV2PiRetentionReport>(
            retentionTransactionPath(input.transactionId, "report"),
          );
          if (
            saved?.schemaVersion !== 1 ||
            saved.format !== "backblaze-retention-report" ||
            saved.transactionId !== input.transactionId ||
            saved.plan.path !==
              retentionTransactionPath(input.transactionId, "plan")
          ) fail();
          same(validateRetentionPlanReference(saved.plan), input.plan);
          await authorizeCatalogRetirement(deps, caps, current);
        },
      );
    }
    await withBackblazeReportReason(
      "B2_RETENTION_SOURCE_SETTINGS_FAILED",
      async () => {
        await io.installRuntime(current, deps, caps, preflightCredential);
        if (input.scratchCleanupRequestSha256 !== null) {
          if (
            state.job?.settings.envelope.requestSha256 !==
              input.scratchCleanupRequestSha256
          ) fail();
          await prepareAcceptedBackupV2ScratchCleanup(
            state.job,
            req.jobId,
            deps,
            caps,
          );
        }
        await installBackupV2Artifact(
          deps,
          req.jobId,
          `${JOBS_RUNTIME_ROOT}/${req.jobId}/prune-${current.gate.gateId}-request.json`,
          input,
        );
      },
    );
    if (live === null) await caps.gate.replace(null, current.gate);
    current.phase = "RUNNING";
    current.dispatch = {
      gateId: current.gate.gateId,
      dispatchedAtUtc: deps.now().toISOString(),
    };
    await save();
    await launch();
    return await report(true);
  }
  if (current.phase === "RUNNING") {
    if (!live) fail();
    const liveGate = validateBackupV2Gate(live);
    if (!current.gate.custody && liveGate.custody) {
      same({
        ...liveGate,
        custody: null,
        state: "PENDING",
        updatedAtUtc: current.gate.updatedAtUtc,
      }, current.gate);
      current.gate = liveGate;
      await save();
    } else same(liveGate, current.gate);
    let observed: BackupV2ControllerObservation;
    try {
      observed = await caps.observe(current.gate);
      if (current.observationFailure !== undefined) {
        delete current.observationFailure;
        await save();
      }
    } catch (error) {
      if (!(error instanceof BackupV2SourceObservationError)) throw error;
      // A bound running transaction can survive one unproved read-only poll.
      // The next scheduled run retries; two consecutive failures alert.
      if (!current.gate.custody) throw error;
      const now = deps.now(), prior = current.observationFailure;
      const priorAt = Date.parse(prior?.observedAtUtc ?? "");
      const repeated = prior?.gateId === current.gate.gateId &&
        Number.isFinite(priorAt) && now.getTime() >= priorAt &&
        now.getTime() - priorAt <= 30 * 60_000;
      current.observationFailure = {
        gateId: current.gate.gateId,
        observedAtUtc: now.toISOString(),
        reason: error.reason,
        failures: repeated ? 2 : 1,
      };
      await save();
      if (!repeated) return await report(true, false, error.reason);
      throw new BackblazeReportError(error.reason);
    }
    if (observed.sourceBootId !== current.gate.sourceBootId) {
      return block("SOURCE_BOOT_CHANGED");
    }
    if (!observed.identity) {
      if (observed.unit === "ABSENT" && !current.gate.custody) {
        // With no acknowledged invocation, the exact unique unit can be
        // retried after a controller crash preceding the launch.
        await io.proveIdle(deps, state);
        current.dispatch = {
          gateId: current.gate.gateId,
          dispatchedAtUtc: deps.now().toISOString(),
        };
        await save();
        await launch();
        return report(true);
      }
      return report(
        backupV2PruneStarting(
          current.gate,
          deps.now(),
          observed,
          current.dispatch,
        ),
      );
    }
    if (!current.gate.custody) {
      const bound = validateBackupV2Gate({
        ...current.gate,
        state: "ACTIVE",
        custody: observed.identity,
        updatedAtUtc: deps.now().toISOString(),
      });
      await caps.gate.replace(current.gate, bound);
      current.gate = bound;
      await save();
    }
    if (input.stage === "EXECUTE") {
      await authorizeCatalogRetirement(deps, caps, current);
    }
    await caps.acknowledge(current.gate);
    if (!observed.status) {
      if (retentionStalled(current, deps.now())) return await cancelStalled();
      return report(
        backupV2PruneStarting(
          current.gate,
          deps.now(),
          observed,
          current.dispatch,
        ),
      );
    }
    const status = validateBackupV2Status(observed.status, current.gate);
    if (status.phase === "CANCELLATION_BLOCKED") {
      return block("SOURCE_STATUS_CANCELLATION_BLOCKED");
    }
    if (status.finishedAtUtc === null) {
      const progress = backupV2RetentionProgress(
        status,
        current.gate,
        deps.now(),
        observed,
        current.dispatch,
      ).pending;
      if (!progress && retentionStalled(current, deps.now())) {
        return await cancelStalled();
      }
      return report(progress);
    }
    if (["RUNNING", "STARTING"].includes(observed.unit)) return report(true);
    if (!observed.resultBytes || !observed.nativeCustodySha256) {
      return block("SOURCE_TERMINAL_RESULT_MISSING");
    }
    if (status.phase !== "CLEANED" || observed.unit !== "EXITED") {
      return block("SOURCE_TERMINAL_STATUS_UNPROVED");
    }
    const resultSha256 = backupV2ArtifactSha256(observed.resultBytes);
    if (status.resultSha256 !== resultSha256) {
      return block("SOURCE_TERMINAL_RESULT_HASH_MISMATCH");
    }
    const result = validateBackupV2PruneWorkerResult(
      JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(observed.resultBytes),
      ),
      current.gate,
      input,
    );
    if (result.nativeCustodySha256 !== observed.nativeCustodySha256) {
      return block("SOURCE_TERMINAL_NATIVE_CUSTODY_MISMATCH");
    }
    if (!backupV2ProcessesSettled(current.gate, observed)) {
      return block("SOURCE_TERMINAL_PROCESSES_UNSETTLED");
    }
    if (input.stage === "EXECUTE" && result.state === "COMPLETE") {
      same(result.retiredCaptureIds, current.plannedResult?.retiredCaptureIds);
      same(
        result.retainedCaptureIds,
        current.plannedResult?.retainedCaptureIds,
      );
    }
    current.result = result;
    current.resultSha256 = resultSha256;
    current.phase = "SETTLED";
    await save();
    return report(true);
  }
  if (current.phase !== "SETTLED" || !current.result || !current.resultSha256) {
    fail();
  }
  const result = validateBackupV2PruneWorkerResult(
    current.result,
    current.gate,
    input,
  );
  const artifacts = {
    resultSha256: current.resultSha256,
    nativeCustodySha256: result.nativeCustodySha256,
  };
  if (live !== null) {
    same(validateBackupV2Gate(live), current.gate);
    await caps.stop(current.gate, artifacts);
    await caps.gate.replace(current.gate, null);
  } else if (!await caps.gate.cleared(current.gate, artifacts)) fail();

  if (input.stage === "PLAN") {
    await withBackblazeReportReason(
      "B2_RETENTION_PLAN_UNPROVED",
      () => io.readPlan(current, deps, true),
    );
    if (result.scratchCleanup && state.job) {
      await deps.private.write(
        `${PIP_JOB_EVIDENCE_PATH}/${state.job.settings.envelope.request.jobId}/v2-scratch-cleanup.json`,
        result.scratchCleanup,
      );
    }
    current.plannedResult = result;
    if (
      result.summary.blockReason !== null || !result.retainedCaptureIds.length
    ) {
      current.phase = "PLAN_BLOCKED";
      await save();
      return report();
    }
    const hasWork = result.retiredCaptureIds.length > 0 ||
      Object.values(result.summary.categories).some((category) =>
        category.plannedObjects > 0
      );
    if (!input.snapshot.policy.execute || planOnly || !hasWork) {
      current.phase = "PLAN_ONLY";
      await save();
      return report(true);
    }
    // Both the full plan bytes and its private, redacted summary must exist
    // before execution can be requested or the accepted catalog changed.
    await retentionReport(current, deps, true, true);
    freshStage();
    await save();
    return report(true);
  }
  if (result.state === "COMPLETE") {
    await authorizeCatalogRetirement(deps, caps, current, true);
  }
  current.phase = result.state === "COMPLETE" ? "COMPLETE" : "PARTIAL";
  await save();
  return report(current.phase === "COMPLETE");
}

/** A terminal retention failure may proceed to capture only after its exact
 * source gate is gone. An active or unproved gate still owns custody. */
function retentionBlocksCapture(
  control: BackupV2RetentionControl | undefined,
  gate: BackupControllerGate | BackupV2Gate | null,
  afterRetention = false,
): boolean {
  if (gate?.schemaVersion === 2 && gate.kind === "prune") return true;
  if (!control) return afterRetention;
  if (
    control.failure &&
    ["PLAN_BLOCKED", "PARTIAL"].includes(control.phase)
  ) return false;
  return backupV2RetentionNeedsReconcile(control);
}

/** A terminal failure may have saved its control before a crash or a
 * transient gate-clear failure. Its exact live prune gate re-enters
 * settlement instead of being mistaken for a settled retention. */
function retentionSettlementPending(
  control: BackupV2RetentionControl,
  gate: BackupControllerGate | BackupV2Gate | null,
): boolean {
  return Boolean(
    control.failure &&
      ["PLAN_BLOCKED", "PARTIAL"].includes(control.phase) &&
      gate?.schemaVersion === 2 && gate.kind === "prune" &&
      gate.gateId === control.gate.gateId,
  );
}

export async function runBackupV2ControllerCycle(
  deps: PiDeps,
  bridge: BackupV2ControllerCapabilities["bridge"],
  mode: BackblazeMaintenanceMode = "scheduled",
  caps = realBackupV2ControllerCapabilities(deps, bridge),
): Promise<BackblazeRunReport> {
  let { value, state } = await withBackblazeReportReason(
    "B2_CONTROLLER_STATE_UNREADABLE",
    async () => {
      const value =
        await deps.private.read<ControllerState | BackupV2ControllerState>(
          CONTROLLER_STATE_PATH,
        ) ?? { schemaVersion: 1 as const, catalog: [] };
      return { value, state: normalizeBackupV2ControllerState(value) };
    },
  );
  const deadline = performance.now() + 240_000;
  const observations: BackblazeMaintenanceReports = {};
  const record = (
    requested: BackblazeMaintenanceMode,
    result: BackblazeMaintenanceResult,
  ) => {
    observations[requested === "verify-catalog" ? "catalog" : "retention"] =
      result;
    return result;
  };
  const refused = async (
    requested: BackblazeMaintenanceMode,
    reason: BackblazeReportReason,
    status?: string,
    transactionId?: string,
  ) => {
    const now = deps.now();
    const result = {
      ...maintenanceFailure(requested, now, reason, status),
      ...(transactionId ? { retentionTransactionId: transactionId } : {}),
    };
    try {
      await publishMaintenanceReport(deps.private, requested, result, now);
      return record(requested, result);
    } catch {
      return record(requested, {
        ...result,
        reportWriteError: "B2_REPORT_WRITE_FAILED",
      });
    }
  };
  const publishBackup = async (failed?: BackblazeReportReason) => {
    const now = deps.now();
    const { damaged, reports } = await readBackblazeMaintenance(
      deps.private,
      now,
    );
    const backup = backupV2ControllerReport(state, now, damaged);
    const maintenance = { ...reports, ...observations };
    let captureRetry: BackblazeRetryReport | undefined;
    if (
      state.job?.phase === "FAILED" && !backupV2PeriodSatisfied(state, now)
    ) {
      const gate = failureGate(state.job), status = failureStatus(state.job);
      let proved = false;
      try {
        proved = status !== null && await caps.failure.proved(gate, status);
      } catch {
        proved = false;
      }
      if (!proved) {
        failed ??= "B2_BACKUP_SOURCE_CUSTODY_UNPROVED";
      } else {
        try {
          const backoff = await failedCaptureBackoff(state.job, caps);
          captureRetry = {
            periodKey: backoff.periodKey,
            attempts: backoff.attempts,
            nextAttemptAtUtc: new Date(
              nextCaptureAttemptAt(backoff, now.getTime()),
            ).toISOString(),
          };
        } catch {
          failed ??= "B2_CONTROLLER_STATE_UNREADABLE";
        }
      }
    }
    if (
      !failed && backup.healthy &&
      (!state.job || state.job.phase === "COMPLETE")
    ) {
      try {
        const gate = await readBackupRuntimeGate(deps.private);
        if (gate && (gate.schemaVersion !== 2 || gate.kind !== "prune")) {
          failed = "B2_BACKUP_GATE_HELD";
        }
      } catch {
        failed = "B2_BACKUP_GATE_UNKNOWN";
      }
    }
    const report: BackblazeRunReport = {
      ...backup,
      ...(failed
        ? {
          status: "B2_BACKUP_FAILED",
          healthy: false,
          ...backblazeReportExplanation(failed),
        }
        : {}),
      ...(captureRetry ? { captureRetry } : {}),
      ...(Object.keys(maintenance).length ? { maintenance } : {}),
    };
    try {
      await deps.private.write(B2_REPORT_PATH, report);
      return report;
    } catch {
      return {
        ...report,
        reportWriteError: "B2_REPORT_WRITE_FAILED",
        ...(!report.reason
          ? backblazeReportExplanation("B2_REPORT_WRITE_FAILED")
          : {}),
      } satisfies BackblazeRunReport;
    }
  };
  const readControl = (requested: BackblazeMaintenanceMode) =>
    withBackblazeReportReason(
      "B2_RETENTION_CONTROL_INVALID",
      () =>
        readBackupV2RetentionControl(
          deps.private,
          requested === "verify-catalog",
        ),
    );
  const retention = async (
    requested: BackblazeMaintenanceMode,
    control?: BackupV2RetentionControl,
  ) => {
    let report: BackblazeMaintenanceResult | null = null;
    try {
      do {
        report = await runBackupV2RetentionCycle(state, deps, caps, requested);
        if (!report || !report.healthy) break;
        control = await readControl(requested);
        if (
          !control || !backupV2RetentionNeedsReconcile(control) ||
          (control.phase === "RUNNING" && control.gate.custody &&
            !control.result)
        ) break;
        await deps.sleep(1000);
      } while (performance.now() < deadline);
    } catch (error) {
      const reason = error instanceof BackupV2SourceObservationError
        ? error.reason
        : reasonForBackblazeError(error, "B2_RETENTION_STEP_FAILED");
      // Fresh admission can fail before it writes its own transaction.
      let transactionId = control?.input.transactionId;
      if (!control || !backupV2RetentionNeedsReconcile(control)) {
        const latest = await readControl(requested).catch(() => undefined);
        transactionId = latest?.input.transactionId === transactionId
          ? undefined
          : latest?.input.transactionId;
      }
      return await refused(
        requested,
        reason,
        undefined,
        transactionId,
      );
    }
    return report ? record(requested, report) : null;
  };

  if (mode !== "scheduled") {
    try {
      const gate = await withBackblazeReportReason(
        "B2_RETENTION_CONTROL_INVALID",
        () => readBackupRuntimeGate(deps.private),
      );
      const control = await readControl(mode);
      const other = await readControl(
        mode === "plan" ? "verify-catalog" : "plan",
      );
      if (
        (gate && (gate.schemaVersion !== 2 || gate.kind !== "prune" ||
          gate.gateId !== control?.gate.gateId)) ||
        other && backupV2RetentionNeedsReconcile(other)
      ) {
        return await refused(
          mode,
          "B2_RETENTION_BACKUP_IN_PROGRESS",
          "B2_RETENTION_BUSY",
        );
      }
      return await retention(mode, control) ??
        await refused(
          mode,
          "B2_RETENTION_BACKUP_IN_PROGRESS",
          "B2_RETENTION_BUSY",
        );
    } catch (error) {
      return await refused(
        mode,
        reasonForBackblazeError(error, "B2_RETENTION_STEP_FAILED"),
      );
    }
  }

  let liveGate: Awaited<ReturnType<typeof readBackupRuntimeGate>>;
  try {
    liveGate = await readBackupRuntimeGate(deps.private);
  } catch {
    return await publishBackup("B2_BACKUP_GATE_UNKNOWN");
  }
  const observeControl = async (requested: BackblazeMaintenanceMode) => {
    try {
      return await readControl(requested);
    } catch {
      await refused(requested, "B2_RETENTION_CONTROL_INVALID");
      return undefined;
    }
  };
  const verify = await observeControl("verify-catalog");
  const prune = await observeControl("scheduled");
  if (
    verify &&
    (backupV2RetentionNeedsReconcile(verify) ||
      retentionSettlementPending(verify, liveGate)) &&
    (!liveGate || liveGate.schemaVersion === 2 && liveGate.kind === "prune" &&
        liveGate.gateId === verify.gate.gateId)
  ) {
    if (!await retention("verify-catalog", verify)) {
      await refused("verify-catalog", "B2_RETENTION_CUSTODY_UNPROVED");
    }
    const after = await observeControl("verify-catalog");
    try {
      liveGate = await readBackupRuntimeGate(deps.private);
    } catch {
      return await publishBackup("B2_BACKUP_GATE_UNKNOWN");
    }
    if (retentionBlocksCapture(after, liveGate, true)) {
      return await publishBackup();
    }
  }
  if (
    prune &&
    (backupV2RetentionNeedsReconcile(prune) ||
      retentionSettlementPending(prune, liveGate))
  ) {
    if (!await retention("scheduled", prune)) {
      await refused("scheduled", "B2_RETENTION_CUSTODY_UNPROVED");
    }
    const after = await observeControl("scheduled");
    try {
      liveGate = await readBackupRuntimeGate(deps.private);
    } catch {
      return await publishBackup("B2_BACKUP_GATE_UNKNOWN");
    }
    if (retentionBlocksCapture(after, liveGate, true)) {
      return await publishBackup();
    }
  }
  if (liveGate?.schemaVersion === 2 && liveGate.kind === "prune") {
    await refused(
      "scheduled",
      "B2_RETENTION_CUSTODY_UNPROVED",
      "B2_RETENTION_LEGACY_CUSTODY_UNSETTLED",
    );
    return await publishBackup();
  }

  if (liveGate === null) {
    // Older controllers could clear a failed PLAN's gate while systemd
    // retained the failed unit. Retire only its exact proved invocation.
    for (
      const [requested, control] of [["verify-catalog", verify], [
        "scheduled",
        prune,
      ]] as const
    ) {
      try {
        if (await pruneRetirementProved(control, deps.private)) continue;
        const failure = await blockedPruneFailure(control, deps.private);
        if (
          failure &&
          !await retireBlockedPrune(
            failure,
            control!,
            caps,
            deps.private,
            deps.remote,
          )
        ) fail();
      } catch {
        await refused(
          requested,
          "B2_RETENTION_CUSTODY_UNPROVED",
          undefined,
          control?.input.transactionId,
        );
        return await publishBackup();
      }
    }
  }

  const failureCleanupPending = value.schemaVersion === 2 &&
      value.job?.phase === "FAILED" && liveGate !== null,
    failureCleanupCompleted = { value: false };
  // A terminal plan-only or refused transaction cannot keep a due capture
  // behind maintenance. Schedule the backup before creating a new plan.
  try {
    do {
      const previousPhase = value.schemaVersion === 2
        ? value.job?.phase
        : undefined;
      state = await stepBackupV2Controller(value, caps);
      value = state;
      const job = state.job;
      if (
        !job ||
        ["COMPLETE", "FAILED", "CANCELLATION_BLOCKED"].includes(job.phase)
      ) break;
      if (previousPhase === "VERIFY_SETTLED" && job.phase === previousPhase) {
        break;
      }
      const status = job.activeKind === "worker"
        ? job.workerStatus
        : job.verifierStatus;
      if (["WORKER", "VERIFY"].includes(job.phase) && status !== null) break;
      if (["WORKER", "VERIFY"].includes(job.phase)) await deps.sleep(1000);
    } while (performance.now() < deadline);
  } catch (error) {
    return await publishBackup(
      reasonForBackblazeError(error, "B2_BACKUP_STEP_FAILED"),
    );
  }
  if (failureCleanupPending && state.job?.phase === "FAILED") {
    try {
      failureCleanupCompleted.value =
        await readBackupRuntimeGate(deps.private) === null;
    } catch {
      return await publishBackup("B2_BACKUP_GATE_UNKNOWN");
    }
  }
  // Complete the failed-gate cleanup in this dispatch, but let the next
  // scheduled run own retention. Otherwise a maintenance plan can outrank the
  // due capture immediately after an interrupted gate clear.
  if (!observations.retention && !failureCleanupCompleted.value) {
    await retention("scheduled", prune);
  }
  return await publishBackup();
}
