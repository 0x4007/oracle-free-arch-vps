/**
 * m09-controller focused tests.
 *
 * All orchestration wiring is injected: fake remote/B2/gate/private seams
 * drive the Pi step machine while the production seam functions remain
 * fixed-wired; fixtures are small one-chunk descriptors so no minute of real
 * work or network access is needed. Cases cover the immutable Sunday/DST
 * catch-up window, duplicate invocation reconciliation, SSH loss without a
 * replacement, terminal-proof mismatch orphaning, PENDING_VERIFIER
 * non-acceptance, corrupt receipt refusal, durable acceptance before
 * deletion, four-retained selection with pending/foreign/start preservation,
 * partial pruning resume and the retained-ID guard, the watchdog assessment
 * and the production command wiring. No payload, credential or live access
 * occurs here.
 */
import {
  authorizeCatalogRetirement,
  type BackupV2ControllerCapabilities,
  type BackupV2ControllerObservation,
  type BackupV2ControllerState,
  type BackupV2RetentionControl,
  previewBackupV2Failure,
  realBackupV2ControllerCapabilities,
  reconcileBackupV2Failure,
  runBackupV2ControllerCycle,
  runBackupV2RetentionCycle,
} from "../scripts/backup-v2-controller.ts";
import {
  B2_CATALOG_CONTROL_PATH,
  B2_CATALOG_DAMAGED_ALERT,
  B2_CATALOG_REPORT_PATH,
  B2_RETENTION_CATEGORIES,
  B2_RETENTION_CONTROL_PATH,
  B2_RETENTION_KEY_PATH,
  B2_RETENTION_POLICY_PATH,
  B2_RETENTION_REPORT_PATH,
  type BackupV2PiRetentionReport,
  maintenanceFailure,
  publishMaintenanceReport,
  readBackblazeMaintenance,
  retentionTransactionPath,
} from "../scripts/backup-v2-retention-report.ts";
import {
  type BackupV2Gate,
  type BackupV2Request,
  backupV2RequestSha256,
  type BackupV2Status,
  validateBackupV2Gate,
  validateBackupV2Status,
} from "../scripts/backup-v2-runtime-contract.ts";
import {
  type BackupV2ListedVersion,
  backupV2ObjectName,
} from "../scripts/backup-v2-contract.ts";
import { backupV2SourceConfigSha256 } from "../scripts/backup-v2-metadata.ts";
import { BACKUP_V2_PROFILE_ID } from "../scripts/backup-v2-profile.ts";
import { runBackupV2SourcePruner } from "../scripts/backup-v2-source-pruner.ts";
import {
  backupV2ArtifactBytes,
  backupV2ArtifactSha256,
} from "../scripts/backup-v2-worker.ts";
import {
  type BackupV2RetentionJournalEntry,
  type BackupV2RetentionSummary,
  DEFAULT_BACKUP_V2_RETENTION_POLICY,
  planBackupV2Retention,
} from "../scripts/backup-v2-retention.ts";
import { createHash } from "node:crypto";
import {
  saveBackblazeScheduledDiagnostic,
  scheduledStopPostObservation,
} from "../scripts/backup-mac-alert.ts";
import type {
  WorkerRequest,
  WorkerStatus,
} from "../scripts/backblaze-source-worker.ts";
import {
  CAPTURE_RESULT_FILE,
  INDEX_RESULT_FILE,
  sourceConfigSha256,
  UPLOAD_RESULT_FILE,
  workerUnitName,
} from "../scripts/backblaze-source-worker.ts";
import {
  type BackupControllerGate,
  GATE_BACKUP_CGROUP_ROOT,
  GATE_DEADLINE_HOURS,
  GATE_DEADLINE_MS,
  GATE_OWNER,
  GATE_REMOTE_HOST,
  GATE_SOURCE_LOCK_PATH,
  type OrphanReason,
} from "../scripts/backblaze-controller-contract.ts";
import type {
  CaptureResult,
  CaptureSettings,
} from "../scripts/backblaze-capture.ts";
import type { UploadResult } from "../scripts/backblaze-upload.ts";
import {
  generationChunkName,
  UPLOAD_ROLE_ORDER,
} from "../scripts/backblaze-upload.ts";
import {
  B2CredentialError,
  type B2Object,
} from "../scripts/backblaze-storage.ts";
import type {
  IndexRecipient,
  PublishedIndex,
  RecoveryIndex,
} from "../scripts/backblaze-index.ts";
import { buildRecoveryIndex } from "../scripts/backblaze-index.ts";
import type { FileSource } from "../scripts/backblaze-capture.ts";
import type { CommandResult } from "../scripts/oci.ts";
import type { DecryptedVerification } from "../scripts/backblaze-verifier.ts";
import {
  assertVerifierHeadroom,
  assessBackblazeWatchdog,
  B2_REPORT_PATH,
  backblazeOperatorExitCode,
  buildCleanupScript,
  buildClearProof,
  buildRequestEnvelope,
  buildScratchSweepScript,
  type CatalogEntry,
  cleanupAllowedName,
  cleanupGpgHomeAllowedName,
  CONTROLLER_LOCK_PATH,
  CONTROLLER_STATE_PATH,
  type ControllerPhase,
  type ControllerState,
  decideGpgStatus,
  defaultTunnelChildFactory,
  deriveVerifierGate,
  entryVerifyText,
  entryWorkerText,
  GATE_PATH,
  type GateSeam,
  generationPrefixes,
  JOBS_RUNTIME_ROOT,
  makeStreamDecryptArchive,
  type MetadataStore,
  newJobState,
  type ObservedUnit,
  PI_CONTROLLER_CWD,
  type PiDeps,
  PIP_JOB_EVIDENCE_PATH,
  type PrivateSeam,
  PUBLIC_HOME_BASE,
  pumpGpgStdout,
  readVerifierAvailBytes,
  realPrivateSeam,
  realRemoteRunner,
  realRemoteSeam,
  realTunnelSeam,
  type RemoteRunner,
  type RemoteSeam,
  resumePruneDeletions,
  retainedIdsPresent,
  revalidatePruneDeletions,
  runBackblazeCycle,
  runBackblazePiController,
  SCRATCH_SWEEP_MIN_AGE_SECONDS,
  selectPruneCandidates,
  SOURCE_HOST,
  stepBackupController,
  type TunnelChildFactory,
  tunnelForwardArgs,
  type TunnelHandle,
  type TunnelSeam,
  validateAcceptedReceipt,
  validateCatalogEntry,
  validateControllerState,
  validateReleaseManifest,
  validateSavedWorkerResult,
  validateTransportSettings,
  validateVerifierStatus,
  verifierCiphertextTotal,
  verifierHeadroomRequirement,
  verifyUnitName,
  type WatchdogAssessment,
  weekWindow,
  withinCatchUp,
  workerUnitNameOf,
} from "../scripts/backblaze-file-backup.ts";
import { shellQuote } from "../scripts/backup-guest.ts";
import {
  canUseBackupTestFixtures,
  withBackupTestFixture,
} from "./backup-test-fixtures.ts";

function assert(value: unknown, message?: string): asserts value {
  if (!value) throw new Error(message ?? "Assertion failed");
}

/** Whether an injected fake remote script is the stale-scratch sweep. Its
 * embedded producer whitelist contains `result.json`/`receipt.json`, so
 * responders that dispatch on those substrings must skip it. */
function isSweepScript(script: string): boolean {
  return script.includes("SWEEP_DONE");
}

function sha256HexSync(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function iso(ms: number): string {
  return new Date(ms).toISOString();
}

function uuidFor(seed: number): string {
  const hex = sha256HexSync(new TextEncoder().encode(`uuid:${seed}`))
    .slice(0, 32);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${
    hex.slice(16, 20)
  }-${hex.slice(20, 32)}`;
}

const EXCLUSIONS_TEXT = [
  "/home/codex/repos",
  "/.swapfile",
  "/tmp",
  "/var/tmp",
  "/run",
  "/proc",
  "/sys",
  "/dev",
  "/home/codex/.cache",
  "/var/log",
].join("\n");

const RECIPIENT_TEXT = [
  "-----BEGIN PGP PUBLIC KEY BLOCK-----",
  "",
  "synthetic recipient used only by focused tests",
  "-----END PGP PUBLIC KEY BLOCK-----",
  "",
].join("\n");

/** Exact fixed diagnostic labels of the capture module's runBash children;
 * every one produces `${label.replaceAll(":", "-")}.stderr.log`. This pins
 * the cleanup contract independently of the controller internals. */
const CLEANUP_LABELS = [
  "boot-before",
  "boot-after",
  "packages-before",
  "packages-after",
  "recipient-key",
  "layout-initial",
  "layout-final",
  "guard-initial",
  "guard-final",
  "recovery-efivars",
  "recovery-findmnt",
  "recovery-mount-options",
  "recovery-sfdisk",
  "recovery-lvm",
  "recovery-cmdline",
  "recovery-fstab",
  "recovery-encrypt",
  "recovery-compress",
  "hash-recovery",
  "tools-tar",
  "tools-zstd",
  "tools-gpg",
  "tools-sfdisk",
  "tools-vgcfgbackup",
] as const;
const RECIPIENT_SHA256 = sha256HexSync(
  new TextEncoder().encode(RECIPIENT_TEXT),
);
const RECIPIENT_FINGERPRINT = "BB".repeat(20);
const REVISION = "41c9841624fca662beaaabeadc67636846ef4345";
const SOURCE_CONFIG_SHA256 = sourceConfigSha256({
  sources: sourceConfig(),
  generation: "generation-00000000-0000-0000-0000-000000000000",
  recipientFile: "/tmp/recipient.asc",
  recipientSha256: RECIPIENT_SHA256,
  recipientFingerprint: RECIPIENT_FINGERPRINT,
  exclusionsText: EXCLUSIONS_TEXT,
});

Deno.test("child environment: actual SSH gpgconf and decrypt factories isolate notification credentials", async () => {
  const originalCommand = Object.getOwnPropertyDescriptor(Deno, "Command")!;
  const originalReadDir = Object.getOwnPropertyDescriptor(Deno, "readDir")!;
  const observed: { command: string; options: Deno.CommandOptions }[] = [];
  const bytes = (text: string) =>
    new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new TextEncoder().encode(text));
        c.close();
      },
    });
  class CommandFixture {
    constructor(
      readonly command: string,
      readonly options: Deno.CommandOptions,
    ) {
      observed.push({ command, options });
    }
    output() {
      const socket = this.options.args?.includes("--homedir")
        ? "/run/user/1002/custom/S.gpg-agent"
        : "/run/user/1002/default/S.gpg-agent";
      return Promise.resolve({
        success: true,
        code: 0,
        signal: null,
        stdout: new TextEncoder().encode(socket + "\n"),
        stderr: new Uint8Array(),
      });
    }
    spawn() {
      return {
        stdin: new WritableStream<Uint8Array>({ write() {} }),
        stdout: bytes("plaintext"),
        stderr: bytes("[GNUPG:] DECRYPTION_OKAY\n[GNUPG:] GOODMDC\n"),
        status: Promise.resolve({ success: true, code: 0, signal: null }),
        output: () => this.output(),
      };
    }
  }
  try {
    Object.defineProperty(Deno, "Command", {
      configurable: originalCommand.configurable,
      enumerable: originalCommand.enumerable,
      writable: true,
      value: CommandFixture,
    });
    Object.defineProperty(Deno, "readDir", {
      configurable: originalReadDir.configurable,
      enumerable: originalReadDir.enumerable,
      writable: true,
      value: () => ({
        async *[Symbol.asyncIterator]() {
          yield* [];
        },
      }),
    });
    await realRemoteRunner("gpgconf", ["--list-dirs", "agent-extra-socket"]);
    defaultTunnelChildFactory(["-o", "BatchMode=yes", "fixture"]);
    let received = 0;
    await makeStreamDecryptArchive("/fixture/public-only")(
      bytes("ciphertext"),
      {
        write(part) {
          received += part.length;
          return Promise.resolve(part.length);
        },
      },
    );
    assert(received === 9, "the real decrypt seam still drains plaintext");
    assert(
      observed.length === 5,
      "runner, SSH, two socket resolvers and decrypt all ran through the command boundary",
    );
    for (const { options } of observed) {
      assert(
        options.clearEnv === true,
        "child must not inherit parent environment",
      );
      assert(
        Object.keys(options.env ?? {}).sort().join(",") === "LANG,LC_ALL,PATH",
        "only fixed approved variables reach children",
      );
      assert(!Object.hasOwn(options.env ?? {}, "NOTIFY_SOCKET"));
      assert(!Object.hasOwn(options.env ?? {}, "SSH_AUTH_SOCK"));
    }
  } finally {
    Object.defineProperty(Deno, "Command", originalCommand);
    Object.defineProperty(Deno, "readDir", originalReadDir);
  }
});

/** 2026-09-06 is a Sunday; local 00:05 is 04:05 UTC (EDT). */
const WINDOW_START = Date.parse("2026-09-06T04:05:00.000Z");
const INVOCATION_A = "11111111111111111111111111111111";
const INVOCATION_B = "22222222222222222222222222222222";

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

interface GenerationFixture {
  jobId: string;
  generation: string;
  request: WorkerRequest;
  requestSha256: string;
  capture: CaptureResult;
  upload: UploadResult;
  publishedIndex: PublishedIndex;
  index: RecoveryIndex;
  indexSha256: string;
  receipt: DecryptedVerification;
  workerResult: Record<string, unknown>;
}

export type { WorkerStatus };

function generationFixture(
  seed: number,
  requestedAtMs: number,
): GenerationFixture {
  return generationFixtureFor(uuidFor(seed), requestedAtMs);
}

function generationFixtureFor(
  uuid: string,
  requestedAtMs: number,
): GenerationFixture {
  const seed = Number.parseInt(uuid.replaceAll("-", "").slice(0, 8), 16) %
    10_000;
  const jobId = `job-${uuid}`;
  const generation = `generation-${uuid}`;
  const stage = `/var/tmp/arch-vps-file-backup/${generation}`;
  const captureStarted = requestedAtMs + 3_600_000;
  const captureFinished = captureStarted + 120_000;
  const uploadStarted = captureFinished + 30_000;
  const uploadFinished = uploadStarted + 90_000;
  const archives: CaptureResult["archives"] = [];
  const uploadArchives: UploadResult["archives"] = [];
  let total = 0;
  for (let i = 0; i < UPLOAD_ROLE_ORDER.length; i += 1) {
    const role = UPLOAD_ROLE_ORDER[i];
    const format = role === "recovery" ? "json.zst.gpg" : "tar.zst.gpg";
    const bytes = 4096 + seed * 1000 + i;
    const sha256 = sha256HexSync(new TextEncoder().encode(`${seed}:${role}`));
    const path = `${stage}/${role}.${format}`;
    archives.push({ role, path, bytes, sha256, format });
    const name = generationChunkName(generation, role, 0);
    const sha1 = createHash("sha1").update(new TextEncoder().encode(name))
      .digest("hex");
    const fileId = `file-${uuid.slice(0, 8)}-${i}`.padEnd(20, "0");
    const uploadTimestamp = uploadStarted + i;
    const chunk = {
      role,
      index: 0,
      name,
      size: bytes,
      sha256,
      sha1,
      fileId,
      uploadTimestamp,
      verifiedAtUtc: iso(uploadStarted + i),
      reused: false,
      versions: [{
        fileId,
        fileName: name,
        contentLength: bytes,
        contentSha1: sha1,
        action: "upload" as const,
        uploadTimestamp,
      }],
    };
    uploadArchives.push({
      role,
      format,
      path,
      bytes,
      sha256,
      chunks: [chunk],
      verifiedAtUtc: iso(uploadStarted + i),
    });
    total += bytes;
  }
  const capture: CaptureResult = {
    generation,
    stageDirectory: stage,
    archives,
    startedAtUtc: iso(captureStarted),
    finishedAtUtc: iso(captureFinished),
    consistency: "live-file-copy",
    sourceShutdown: false,
  };
  const upload: UploadResult = {
    generation,
    stageDirectory: stage,
    archives: uploadArchives,
    chunkCount: uploadArchives.length,
    totalBytes: total,
    duplicateVersions: [],
    startedAtUtc: iso(uploadStarted),
    finishedAtUtc: iso(uploadFinished),
    uploadVerified: true,
    decryptedRestoreProved: false,
    machineBootRestoreProved: false,
  };
  const recipient: IndexRecipient = {
    recipientFile: "/tmp/recipient.asc",
    recipientSha256: RECIPIENT_SHA256,
    recipientFingerprint: RECIPIENT_FINGERPRINT,
  };
  const index = buildRecoveryIndex(capture, upload, recipient);
  const indexSha256 = sha256HexSync(
    new TextEncoder().encode(JSON.stringify(index)),
  );
  const indexObject: B2Object = {
    fileId: `index-${uuid.slice(0, 8)}`.padEnd(20, "0"),
    fileName: `${generationPrefixes(generation)[1]}index.json.gpg`,
    contentLength: 1024 + seed,
    contentSha1: "11".repeat(20),
    action: "upload",
    uploadTimestamp: uploadFinished + 1000,
  };
  const publishedIndex = {
    generation,
    object: indexObject,
    ciphertextBytes: indexObject.contentLength,
    ciphertextSha256: "22".repeat(32),
    indexSha256,
    uploadVerified: true,
    decryptedRestoreProved: false,
    machineBootRestoreProved: false,
  } as PublishedIndex;
  const archiveReceipts = uploadArchives.map((archive, i) => ({
    role: archive.role,
    format: archive.format,
    ciphertextBytes: archive.bytes,
    ciphertextSha256: archive.sha256,
    compressedBytes: 64,
    compressedSha256: "33".repeat(32),
    ...(archive.role === "recovery" ? {} : { entries: 15 + i }),
  })) as DecryptedVerification["archives"];
  const receipt: DecryptedVerification = {
    schemaVersion: 1,
    generation,
    indexSha256,
    recipientFingerprint: RECIPIENT_FINGERPRINT,
    recipientSha256: RECIPIENT_SHA256,
    verifiedAtUtc: iso(uploadFinished + 5000),
    archives: archiveReceipts,
    metadataSha256: "66".repeat(32),
    bootSamples: [{
      role: "root",
      member: "./boot/Image",
      bytes: 4096,
      sha256: "44".repeat(32),
    }, {
      role: "root",
      member: "./boot/initramfs-linux.img",
      bytes: 8192,
      sha256: "55".repeat(32),
    }, {
      role: "staging-boot",
      member: "./arch-vmlinuz",
      bytes: 4096,
      sha256: "44".repeat(32),
    }, {
      role: "staging-boot",
      member: "./arch-initrd.img",
      bytes: 8192,
      sha256: "55".repeat(32),
    }],
    decryptedRestoreProved: true,
    machineBootRestoreProved: false,
  };
  const envelope = buildRequestEnvelope({
    jobUuid: uuid,
    periodKey: "2026-09-06",
    requestedAtUtc: iso(requestedAtMs),
    recipientSha256: RECIPIENT_SHA256,
    recipientFingerprint: RECIPIENT_FINGERPRINT,
    sourceRevision: REVISION,
    sourceConfigSha256: SOURCE_CONFIG_SHA256,
  });
  return {
    jobId,
    generation,
    request: envelope.request,
    requestSha256: envelope.requestSha256,
    capture,
    upload,
    publishedIndex,
    index,
    indexSha256,
    receipt,
    workerResult: { envelope, capture, upload, publishedIndex },
  };
}

function catalogEntry(
  fixture: GenerationFixture,
  acceptedAtMs: number,
): CatalogEntry {
  return {
    index: fixture.index,
    publishedIndex: fixture.publishedIndex,
    receipt: fixture.receipt,
    acceptedAtUtc: iso(acceptedAtMs),
  };
}

function priorPeriodFixture(
  seed: number,
  requestedAtMs: number,
): GenerationFixture {
  const fixture = generationFixture(seed, requestedAtMs);
  const envelope = buildRequestEnvelope({
    jobUuid: fixture.generation.slice("generation-".length),
    periodKey: "2026-08-30",
    requestedAtUtc: fixture.request.requestedAtUtc,
    recipientSha256: RECIPIENT_SHA256,
    recipientFingerprint: RECIPIENT_FINGERPRINT,
    sourceRevision: REVISION,
    sourceConfigSha256: SOURCE_CONFIG_SHA256,
  });
  return {
    ...fixture,
    request: envelope.request,
    requestSha256: envelope.requestSha256,
    workerResult: { ...fixture.workerResult, envelope },
  };
}

function objectForChunk(fixture: GenerationFixture, role: string): B2Object {
  const archive = fixture.upload.archives.find((entry) => entry.role === role)!;
  const chunk = archive.chunks[0];
  return {
    fileId: chunk.fileId,
    fileName: chunk.name,
    contentLength: chunk.size,
    contentSha1: chunk.sha1,
    action: "upload",
    uploadTimestamp: chunk.uploadTimestamp,
  };
}

function inventoryFor(fixtures: GenerationFixture[]): B2Object[] {
  const objects: B2Object[] = [];
  for (const fixture of fixtures) {
    for (const role of UPLOAD_ROLE_ORDER) {
      objects.push(objectForChunk(fixture, role));
    }
    objects.push(fixture.publishedIndex.object);
  }
  return objects;
}

/** Terminal worker status whose timestamps stay within the proof window. */
function workerPendingStatus(
  fixture: GenerationFixture,
  invocationId: string,
): Record<string, unknown> {
  const request = fixture.request;
  const started = Date.parse(request.requestedAtUtc) + 1000;
  return {
    schemaVersion: 1,
    jobId: request.jobId,
    periodKey: request.periodKey,
    generation: request.generation,
    requestSha256: fixture.requestSha256,
    requestedAtUtc: request.requestedAtUtc,
    deadlineAtUtc: request.deadlineAtUtc,
    invocationId,
    state: "PENDING_VERIFIER",
    startedAtUtc: iso(started),
    updatedAtUtc: iso(started + 10_000),
    heartbeatAtUtc: iso(started + 9_000),
    finishedAtUtc: iso(started + 10_000),
    resultSha256: "77".repeat(32),
  };
}

function verifierAcceptedStatus(
  fixture: GenerationFixture,
  invocationId: string,
  receiptSha256: string,
): Record<string, unknown> {
  const request = fixture.request;
  const started = Date.parse(request.requestedAtUtc) + 1000;
  return {
    schemaVersion: 1,
    jobId: request.jobId,
    periodKey: request.periodKey,
    generation: request.generation,
    requestSha256: fixture.requestSha256,
    requestedAtUtc: request.requestedAtUtc,
    deadlineAtUtc: request.deadlineAtUtc,
    invocationId,
    state: "ACCEPTED",
    startedAtUtc: iso(started),
    updatedAtUtc: iso(started + 10_000),
    heartbeatAtUtc: iso(started + 9_000),
    finishedAtUtc: iso(started + 10_000),
    receiptSha256,
  };
}

function terminalObserved(
  status: Record<string, unknown>,
): ObservedUnit {
  const props = new Map<string, string>([
    ["LoadState", "loaded"],
    ["ActiveState", "active"],
    ["SubState", "exited"],
    ["Result", "success"],
    ["MainPID", "0"],
    ["ControlPID", "0"],
    ["ControlGroup", ""],
    ["InvocationID", String(status.invocationId)],
  ]);
  return { props, status, lockFree: true, reachable: true };
}

function stateWithJob(
  fixture: GenerationFixture,
  phase: ControllerPhase,
  overrides: Record<string, unknown> = {},
): ControllerState {
  const envelope = buildRequestEnvelope({
    jobUuid: fixture.request.jobId.slice("job-".length),
    periodKey: fixture.request.periodKey,
    requestedAtUtc: fixture.request.requestedAtUtc,
    recipientSha256: RECIPIENT_SHA256,
    recipientFingerprint: RECIPIENT_FINGERPRINT,
    sourceRevision: REVISION,
    sourceConfigSha256: SOURCE_CONFIG_SHA256,
  });
  const job = {
    ...newJobState(
      envelope,
      new Date(Date.parse(fixture.request.requestedAtUtc)),
    ),
    phase,
    ...overrides,
  };
  return validateControllerState({ schemaVersion: 1, catalog: [], job });
}

function sourceConfig(): FileSource[] {
  return [
    {
      name: "root",
      uuid: "11111111-1111-1111-1111-111111111111",
      filesystem: "ext4",
      size: 50,
      livePath: "/",
    },
    {
      name: "efi",
      uuid: "22222222-2222-2222-2222-222222222222",
      filesystem: "vfat",
      size: 10,
      livePath: "/efi",
    },
    {
      name: "staging-boot",
      uuid: "33333333-3333-3333-3333-333333333333",
      filesystem: "xfs",
      size: 20,
    },
    {
      name: "staging-efi",
      uuid: "44444444-4444-4444-4444-444444444444",
      filesystem: "vfat",
      size: 10,
    },
    {
      name: "oracle-root",
      uuid: "55555555-5555-5555-5555-555555555555",
      filesystem: "xfs",
      size: 100,
    },
    {
      name: "oracle-oled",
      uuid: "66666666-6666-6666-6666-666666666666",
      filesystem: "xfs",
      size: 2,
    },
  ];
}

function validSettings(fixture: GenerationFixture, runtimeDir: string) {
  return {
    schemaVersion: 1,
    envelope: {
      request: fixture.request,
      requestSha256: fixture.requestSha256,
    },
    captureSettings: {
      sources: sourceConfig(),
      generation: fixture.generation,
      recipientFile: `${runtimeDir}/recipient.asc`,
      recipientSha256: RECIPIENT_SHA256,
      recipientFingerprint: RECIPIENT_FINGERPRINT,
      exclusionsText: EXCLUSIONS_TEXT,
    },
    indexRecipient: {
      recipientFile: `${runtimeDir}/recipient.asc`,
      recipientSha256: RECIPIENT_SHA256,
      recipientFingerprint: RECIPIENT_FINGERPRINT,
    },
    B2Settings: {
      accessKeyId: "key",
      secretAccessKey: "secret",
      bucketId: "bucket",
      bucketName: "pavlovcik-arch-vps-backups",
    },
    sourceRevision: REVISION,
  };
}

// ---------------------------------------------------------------------------
// Harness with fully injected seams
// ---------------------------------------------------------------------------

interface Harness {
  deps: PiDeps;
  clock: { current: Date };
  privateMap: Map<string, unknown | Uint8Array>;
  events: string[];
  logs: string[];
  gate: { value: BackupControllerGate | null; orphaned: OrphanReason[] };
  store: MetadataStore & { versionsList: B2Object[]; removed: B2Object[] };
  launches: { unitName: string; runtimeDir: string; remainingSec: number }[];
  installs: unknown[];
  tunnels: string[];
  tunnelOpen: () => boolean;
  tunnelCloses: () => number;
}

interface HarnessOptions {
  now: Date;
  observed?: (unitName: string, jobId: string) => ObservedUnit;
  rootResponder?: (script: string) => CommandResult | undefined;
  launchUnitOverride?: (spec: {
    unitName: string;
    runtimeDir: string;
    remainingSec: number;
  }) => Promise<CommandResult>;
  versions?: B2Object[];
  gateValue?: BackupControllerGate | null;
  socket?: { socket: string; defaultSocket: string };
  socketResolver?: (
    publicHome: string,
  ) => Promise<{ socket: string; defaultSocket: string }>;
  seedPrivate?: (map: Map<string, unknown | Uint8Array>) => void;
}

function harness(options: HarnessOptions): Harness {
  const clock = { current: new Date(options.now) };
  const privateMap = new Map<string, unknown | Uint8Array>();
  privateMap.set("config/restic-excludes.txt", EXCLUSIONS_TEXT);
  privateMap.set(RECIPIENT_PATH_KEY, new TextEncoder().encode(RECIPIENT_TEXT));
  privateMap.set(B2_CONFIG_PATH_KEY, {
    accessKeyId: "key",
    secretAccessKey: "secret",
    bucketId: "bucket",
    bucketName: "pavlovcik-arch-vps-backups",
    repository:
      "s3:https://s3.us-east-005.backblazeb2.com/pavlovcik-arch-vps-backups/restic",
    createdAtUtc: iso(0),
    sources: sourceConfig(),
  });
  privateMap.set(DEPLOYMENT_PATH_KEY, {
    sourceRevision: REVISION,
    recipientSha256: RECIPIENT_SHA256,
    recipientFingerprint: RECIPIENT_FINGERPRINT,
  });
  privateMap.set(".private/backup-runtime.json", ORACLE_STATE_FIXTURE);
  options.seedPrivate?.(privateMap);
  const events: string[] = [];
  const logs: string[] = [];
  const gate = {
    value: options.gateValue ?? null,
    orphaned: [] as OrphanReason[],
  };
  const store = {
    versionsList: options.versions ?? [],
    removed: [] as B2Object[],
    versions() {
      return Promise.resolve(structuredClone(this.versionsList));
    },
    remove(object: B2Object) {
      events.push(`remove:${object.fileId}`);
      this.removed.push(object);
      this.versionsList = this.versionsList.filter(
        (entry) => entry.fileId !== object.fileId,
      );
      return Promise.resolve();
    },
  };
  const launches: Harness["launches"] = [];
  const installs: unknown[] = [];
  const tunnels: string[] = [];
  const remote: RemoteSeam = {
    source(script) {
      events.push(`source:${script.slice(0, 40)}`);
      return Promise.resolve({ code: 0, stdout: "", stderr: "" });
    },
    root(script) {
      events.push(`root:${script.slice(0, 40)}`);
      const responder = options.rootResponder?.(script);
      return Promise.resolve(
        responder ?? { code: 0, stdout: "", stderr: "" },
      );
    },
    installer(payload) {
      installs.push(payload);
      return Promise.resolve({ code: 0, stdout: "{}", stderr: "" });
    },
    launchUnit(spec) {
      launches.push({
        unitName: spec.unitName,
        runtimeDir: spec.runtimeDir,
        remainingSec: spec.remainingSec,
      });
      events.push(`launch:${spec.unitName}`);
      if (options.launchUnitOverride !== undefined) {
        return options.launchUnitOverride(spec);
      }
      return Promise.resolve({ code: 0, stdout: "", stderr: "" });
    },
    observe: (unitName, jobId) =>
      Promise.resolve(
        options.observed?.(unitName, jobId) ?? {
          props: new Map(),
          status: null,
          lockFree: false,
          reachable: false,
        },
      ),
    resolveAgentSocket(publicHome) {
      if (options.socketResolver !== undefined) {
        return options.socketResolver(publicHome);
      }
      return Promise.resolve(
        options.socket ?? {
          socket: "/run/user/1002/gnupg/custom/S.gpg-agent",
          defaultSocket: "/run/user/1002/gnupg/S.gpg-agent",
        },
      );
    },
  };
  const privateSeam: PrivateSeam = {
    read<T>(path: string): Promise<T | undefined> {
      const value = privateMap.get(path);
      if (value === undefined) return Promise.resolve(undefined);
      if (typeof value === "string") {
        return Promise.resolve(JSON.parse(value) as T);
      }
      if (value instanceof Uint8Array) {
        return Promise.resolve(
          JSON.parse(new TextDecoder().decode(value)) as T,
        );
      }
      return Promise.resolve(value as T);
    },
    write(path, value) {
      const record = value as Record<string, unknown>;
      const plan = (record?.job as Record<string, unknown> | undefined)
        ?.prune as { plan?: unknown[] } | undefined;
      events.push(
        `write:${path}${plan?.plan?.length ? ":plan" : ""}`,
      );
      privateMap.set(path, structuredClone(value));
      return Promise.resolve();
    },
    readBytes(path, maxBytes) {
      const value = privateMap.get(path);
      if (value === undefined) return Promise.resolve(undefined);
      if (value instanceof Uint8Array) {
        if (value.byteLength > maxBytes) {
          return Promise.reject(new Error("exceeds bound"));
        }
        return Promise.resolve(value.slice());
      }
      const bytes = new TextEncoder().encode(
        typeof value === "string" ? value : JSON.stringify(value),
      );
      if (bytes.byteLength > maxBytes) {
        return Promise.reject(new Error("exceeds bound"));
      }
      return Promise.resolve(bytes);
    },
    writeBytes(path, bytes) {
      events.push(`writebytes:${path}`);
      privateMap.set(path, bytes.slice());
      return Promise.resolve();
    },
    async readText(path, maxBytes) {
      const bytes = await this.readBytes(path, maxBytes);
      return bytes === undefined ? undefined : new TextDecoder().decode(bytes);
    },
  };
  const gateSeam: GateSeam = {
    read() {
      return Promise.resolve(gate.value);
    },
    create(value) {
      if (gate.value !== null) {
        return Promise.reject(new Error("Gate already exists"));
      }
      gate.value = value;
      events.push("gate:create");
      return Promise.resolve();
    },
    bind(_expected, invocationId) {
      if (gate.value === null) return Promise.reject(new Error("Gate absent"));
      gate.value = { ...gate.value, unitInvocationId: invocationId };
      return Promise.resolve(gate.value);
    },
    orphan(_expected, reason) {
      if (gate.value === null) return Promise.reject(new Error("Gate absent"));
      gate.value = { ...gate.value, state: "orphaned", orphanReason: reason };
      gate.orphaned.push(reason);
      return Promise.resolve(gate.value);
    },
    clear() {
      if (gate.value === null) return Promise.reject(new Error("Gate absent"));
      gate.value = null;
      events.push("gate:clear");
      return Promise.resolve();
    },
  };
  const tunnelCurrent = { value: null as TunnelHandle | null, closes: 0 };
  const tunnel: TunnelSeam = {
    current() {
      return tunnelCurrent.value;
    },
    open(remoteSocket) {
      tunnels.push(remoteSocket);
      events.push(`tunnel:open:${remoteSocket}`);
      const close = () => {
        tunnelCurrent.closes += 1;
        if (tunnelCurrent.value === handle) tunnelCurrent.value = null;
        return Promise.resolve();
      };
      const handle = { close } as TunnelHandle;
      tunnelCurrent.value = handle;
      return Promise.resolve(handle);
    },
    close() {
      const handle = tunnelCurrent.value;
      tunnelCurrent.value = null;
      if (handle === null) return Promise.resolve();
      tunnelCurrent.closes += 1;
      return Promise.resolve();
    },
  };
  const deps: PiDeps = {
    now: () => new Date(clock.current),
    lock: (path, work) => {
      if (path !== CONTROLLER_LOCK_PATH) {
        throw new Error("Unexpected lock path");
      }
      return work();
    },
    private: privateSeam,
    remote,
    tunnel,
    metadataStore: () => store,
    gate: gateSeam,
    logger: (message) => {
      logs.push(message);
    },
    sleep: async () => {},
  };
  return {
    deps,
    clock,
    privateMap,
    events,
    logs,
    gate,
    store,
    launches,
    installs,
    tunnels,
    tunnelOpen: () => tunnelCurrent.value !== null,
    tunnelCloses: () => tunnelCurrent.closes,
  };
}

const RECIPIENT_PATH_KEY = ".private/file-backup/recipient.asc";
const B2_CONFIG_PATH_KEY = ".private/b2-file-backup.json";
const DEPLOYMENT_PATH_KEY = ".private/backblaze-deployment.json";

// ---------------------------------------------------------------------------
// Sunday/DST catch-up window
// ---------------------------------------------------------------------------

Deno.test("period: Sunday window and DST boundaries", () => {
  const start = weekWindow(new Date(WINDOW_START));
  assert(start.periodKey === "2026-09-06");
  assert(start.startAtUtc === "2026-09-06T04:05:00.000Z");
  assert(start.endAtUtc === "2026-09-13T04:05:00.000Z");
  assert(withinCatchUp(new Date(WINDOW_START)));
  // The catch-up window ends exactly where the next period begins.
  assert(withinCatchUp(new Date(Date.parse(start.endAtUtc) - 1)));
  assert(withinCatchUp(new Date(Date.parse(start.endAtUtc))));
  // Just before this Sunday's 00:05 the latest Sunday window is the prior
  // week's; its catch-up stays open until exactly the new 00:05.
  const justBefore = weekWindow(new Date("2026-09-06T04:04:59.000Z"));
  assert(justBefore.periodKey === "2026-08-30");
  assert(justBefore.startAtUtc === "2026-08-30T04:05:00.000Z");
  assert(justBefore.endAtUtc === "2026-09-06T04:05:00.000Z");
  assert(withinCatchUp(new Date("2026-09-06T04:04:59.000Z")));
  // Days missed coalesce: a Saturday run still targets the latest Sunday.
  const saturday = weekWindow(new Date("2026-09-05T23:00:00.000Z"));
  assert(saturday.periodKey === "2026-08-30");
  assert(withinCatchUp(new Date("2026-09-05T23:00:00.000Z")));
  const spring = weekWindow(new Date("2026-03-08T05:05:00.000Z"));
  assert(spring.periodKey === "2026-03-08");
  assert(spring.startAtUtc === "2026-03-08T05:05:00.000Z");
  assert(spring.endAtUtc === "2026-03-15T04:05:00.000Z");
  assert(
    Date.parse(spring.endAtUtc) - Date.parse(spring.startAtUtc) ===
      167 * 3_600_000,
    "the spring-forward week is 167 hours",
  );
  const fall = weekWindow(new Date("2026-11-01T04:05:00.000Z"));
  assert(fall.periodKey === "2026-11-01");
  assert(fall.startAtUtc === "2026-11-01T04:05:00.000Z");
  assert(fall.endAtUtc === "2026-11-08T05:05:00.000Z");
  assert(
    Date.parse(fall.endAtUtc) - Date.parse(fall.startAtUtc) ===
      169 * 3_600_000,
    "the fall-back week is 169 hours",
  );
  assert(
    weekWindow(new Date("2026-09-06T09:59:59.000Z")).periodKey === "2026-09-06",
  );
});

Deno.test(
  `request: immutable envelope with a fixed ${GATE_DEADLINE_HOURS}-hour deadline`,
  () => {
    const parts = {
      jobUuid: uuidFor(1),
      periodKey: "2026-09-06",
      requestedAtUtc: iso(WINDOW_START),
      recipientSha256: RECIPIENT_SHA256,
      recipientFingerprint: RECIPIENT_FINGERPRINT,
      sourceRevision: REVISION,
      sourceConfigSha256: SOURCE_CONFIG_SHA256,
    };
    const first = buildRequestEnvelope(parts);
    const second = buildRequestEnvelope(parts);
    assert(first.requestSha256 === second.requestSha256);
    assert(
      Date.parse(first.request.deadlineAtUtc) -
          Date.parse(first.request.requestedAtUtc) === GATE_DEADLINE_MS,
    );
    assert(
      first.request.generation.slice("generation-".length) ===
        first.request.jobId.slice("job-".length),
    );
    let threw = false;
    try {
      buildRequestEnvelope({ ...parts, periodKey: "2026-09-07" });
    } catch {
      threw = true;
    }
    assert(threw, "A non-Sunday period key must be rejected");
  },
);

// ---------------------------------------------------------------------------
// Settings, release manifest, wrappers
// ---------------------------------------------------------------------------

Deno.test("settings: strict keys and recipient consistency", () => {
  const fixture = generationFixture(1, WINDOW_START);
  const runtimeDir = `${JOBS_RUNTIME_ROOT}/${fixture.jobId}`;
  const settings = validSettings(fixture, runtimeDir);
  assert(validateTransportSettings(settings).sourceRevision === REVISION);
  let threw = false;
  try {
    validateTransportSettings({ ...settings, deps: {} });
  } catch {
    threw = true;
  }
  assert(threw, "A settings deps field must be rejected");
  threw = false;
  try {
    validateTransportSettings({
      ...settings,
      indexRecipient: {
        ...settings.indexRecipient,
        recipientSha256: "99".repeat(32),
      },
    });
  } catch {
    threw = true;
  }
  assert(threw, "A mismatched recipient must be rejected");
  threw = false;
  try {
    validateTransportSettings({
      ...settings,
      B2Settings: { ...settings.B2Settings, bucketId: "" },
    });
  } catch {
    threw = true;
  }
  assert(threw, "An empty B2 bucket id must be rejected");
});

Deno.test("release: manifest path and hash validation", () => {
  const manifest = {
    sourceRevision: REVISION,
    files: [{
      path: "scripts/backblaze-file-backup.ts",
      sha256: "aa".repeat(32),
    }],
  };
  assert(validateReleaseManifest(manifest, REVISION).files.length === 1);
  let threw = false;
  try {
    validateReleaseManifest({
      ...manifest,
      files: [{ path: "config/x", sha256: "aa".repeat(32) }],
    }, REVISION);
  } catch {
    threw = true;
  }
  assert(threw, "A disallowed release path must be rejected");
  threw = false;
  try {
    validateReleaseManifest(manifest, "f".repeat(40));
  } catch {
    threw = true;
  }
  assert(threw, "A mismatched release revision must be rejected");
});

Deno.test("entry: generated wrappers bind a validated UUID and revision", () => {
  const fixture = generationFixture(2, WINDOW_START);
  const worker = entryWorkerText(fixture.jobId, REVISION);
  assert(worker.includes(`runRemoteWorker("${fixture.jobId}")`));
  assert(
    worker.includes(`/releases/${REVISION}/scripts/backblaze-file-backup.ts`),
  );
  const verify = entryVerifyText(fixture.jobId, REVISION);
  assert(verify.includes(`runRemoteVerifier("${fixture.jobId}")`));
  let threw = false;
  try {
    entryWorkerText("job-not-a-uuid", REVISION);
  } catch {
    threw = true;
  }
  assert(threw, "An unvalidated jobId must never be interpolated");
  threw = false;
  try {
    entryVerifyText(fixture.jobId, "not-a-revision");
  } catch {
    threw = true;
  }
  assert(threw, "An unvalidated revision must never be interpolated");
});

// ---------------------------------------------------------------------------
// Verifier status schema and GPG status parsing
// ---------------------------------------------------------------------------

Deno.test("verifier status: terminal proof fields", () => {
  const fixture = generationFixture(3, WINDOW_START);
  const base = {
    schemaVersion: 1,
    jobId: fixture.jobId,
    periodKey: fixture.request.periodKey,
    generation: fixture.generation,
    requestSha256: fixture.requestSha256,
    requestedAtUtc: fixture.request.requestedAtUtc,
    deadlineAtUtc: fixture.request.deadlineAtUtc,
    invocationId: INVOCATION_B,
    state: "ACCEPTED",
    startedAtUtc: iso(WINDOW_START + 1000),
    updatedAtUtc: iso(WINDOW_START + 2000),
    heartbeatAtUtc: iso(WINDOW_START + 1900),
    finishedAtUtc: iso(WINDOW_START + 2000),
    receiptSha256: "88".repeat(32),
  };
  assert(validateVerifierStatus(base).state === "ACCEPTED");
  let threw = false;
  try {
    validateVerifierStatus({ ...base, receiptSha256: undefined });
  } catch {
    threw = true;
  }
  assert(threw, "ACCEPTED requires a receipt hash");
  threw = false;
  try {
    validateVerifierStatus({
      ...base,
      state: "VERIFYING",
      finishedAtUtc: null,
    });
  } catch {
    threw = true;
  }
  assert(threw, "VERIFYING must be nonterminal");
  const failedBase: Record<string, unknown> = { ...base };
  delete failedBase.receiptSha256;
  assert(
    validateVerifierStatus({
      ...failedBase,
      state: "FAILED",
      finishedAtUtc: iso(WINDOW_START + 2000),
      errorCode: "DECRYPT_FAILED",
    }).errorCode === "DECRYPT_FAILED",
  );
});

Deno.test("gpg: status-line decisions", () => {
  assert(
    !decideGpgStatus([
      "[GNUPG:] DECRYPTION_OKAY",
      "[GNUPG:] GOODMDC",
    ]).rejected,
  );
  assert(
    !decideGpgStatus([
      "[GNUPG:] DECRYPTION_OKAY",
      "[GNUPG:] DECRYPTION_INFO 1 2 3",
    ]).rejected,
  );
  assert(
    decideGpgStatus([
      "[GNUPG:] DECRYPTION_OKAY",
      "[GNUPG:] BADMDC",
    ]).rejected,
  );
  assert(decideGpgStatus(["[GNUPG:] DECRYPTION_FAILED"]).rejected);
  assert(decideGpgStatus(["[GNUPG:] GOODMDC"]).rejected);
});

// ---------------------------------------------------------------------------
// Result and receipt binding
// ---------------------------------------------------------------------------

Deno.test("result: saved worker result identity binding", async () => {
  const fixture = generationFixture(4, WINDOW_START);
  const recipient = {
    recipientFile: "/tmp/recipient.asc",
    recipientSha256: RECIPIENT_SHA256,
    recipientFingerprint: RECIPIENT_FINGERPRINT,
  };
  const binding = {
    requestSha256: fixture.requestSha256,
    generation: fixture.generation,
    recipientSha256: RECIPIENT_SHA256,
    recipientFingerprint: RECIPIENT_FINGERPRINT,
  };
  const saved = await validateSavedWorkerResult(
    fixture.workerResult,
    recipient,
    binding,
  );
  assert(saved.indexSha256 === fixture.indexSha256);
  let threw = false;
  try {
    await validateSavedWorkerResult(
      {
        ...fixture.workerResult,
        publishedIndex: {
          ...fixture.publishedIndex,
          indexSha256: "99".repeat(32),
        },
      },
      recipient,
      binding,
    );
  } catch {
    threw = true;
  }
  assert(threw, "A mismatched published index hash must be rejected");
  threw = false;
  try {
    await validateSavedWorkerResult(fixture.workerResult, recipient, {
      ...binding,
      requestSha256: "00".repeat(32),
    });
  } catch {
    threw = true;
  }
  assert(threw, "A mismatched request hash must be rejected");
});

Deno.test("acceptance: receipt identity binding", () => {
  const fixture = generationFixture(5, WINDOW_START);
  const binding = {
    generation: fixture.generation,
    indexSha256: fixture.indexSha256,
    recipientSha256: RECIPIENT_SHA256,
    recipientFingerprint: RECIPIENT_FINGERPRINT,
  };
  const receipt = validateAcceptedReceipt(
    fixture.receipt,
    fixture.index,
    binding,
  );
  assert(receipt.machineBootRestoreProved === false);
  let threw = false;
  try {
    validateAcceptedReceipt(
      { ...fixture.receipt, generation: `generation-${uuidFor(99)}` },
      fixture.index,
      binding,
    );
  } catch {
    threw = true;
  }
  assert(threw, "A receipt for another generation must be rejected");
  threw = false;
  try {
    validateAcceptedReceipt(
      {
        ...fixture.receipt,
        archives: fixture.receipt.archives.map((archive, i) =>
          i === 0 ? { ...archive, ciphertextSha256: "00".repeat(32) } : archive
        ),
      },
      fixture.index,
      binding,
    );
  } catch {
    threw = true;
  }
  assert(threw, "A drifting ciphertext identity must be rejected");
});

// ---------------------------------------------------------------------------
// Retention
// ---------------------------------------------------------------------------

Deno.test("retention: keeps newest four, preserves pending/foreign/start", () => {
  const fixtures = [1, 2, 3, 4, 5].map((seed) =>
    generationFixture(seed, WINDOW_START + seed * 3_600_000)
  );
  const catalog = fixtures.map((fixture, i) =>
    catalogEntry(fixture, WINDOW_START + i * 1000)
  );
  const inventory = inventoryFor(fixtures);
  const pending = generationFixture(6, WINDOW_START + 6 * 3_600_000);
  inventory.push(...inventoryFor([pending]));
  inventory.push({
    fileId: "foreign000000000000",
    fileName: "restic/direct-v1/other/generation-11111/role/00000000",
    contentLength: 10,
    contentSha1: "11".repeat(20),
    action: "upload",
    uploadTimestamp: 1,
  });
  inventory.push({
    fileId: "start0000000000000",
    fileName: `${generationPrefixes(fixtures[1].generation)[0]}root/00000000`,
    contentLength: 1,
    contentSha1: "11".repeat(20),
    action: "start",
    uploadTimestamp: 1,
  });
  inventory.push({
    fileId: "hide00000000000000",
    fileName: `${generationPrefixes(fixtures[0].generation)[0]}root/00000000`,
    contentLength: 0,
    contentSha1: "11".repeat(20),
    action: "hide",
    uploadTimestamp: 1,
  });
  const oldestIds = new Set(
    fixtures[0].upload.archives.flatMap((archive) =>
      archive.chunks.map((chunk) => chunk.fileId)
    ).concat([fixtures[0].publishedIndex.object.fileId]),
  );
  const newestIds = new Set(
    fixtures.slice(1).flatMap((fixture) =>
      fixture.upload.archives.flatMap((archive) =>
        archive.chunks.map((chunk) => chunk.fileId)
      ).concat([fixture.publishedIndex.object.fileId])
    ),
  );
  const selection = selectPruneCandidates(inventory, catalog);
  assert(selection.toPrune.length === 1);
  assert(selection.toPrune[0] === fixtures[0].generation);
  assert(
    selection.toDelete.every((object) =>
      oldestIds.has(object.fileId) ||
      object.fileId === "hide00000000000000"
    ),
    "Only the oldest accepted generation may be selected",
  );
  assert(
    selection.toDelete.every((object) =>
      object.action !== "start" &&
      !object.fileName.includes("other/") &&
      !newestIds.has(object.fileId) &&
      !object.fileId.startsWith(
        `file-${
          pending.generation.slice(
            "generation-".length,
            "generation-".length + 8,
          )
        }-`,
      )
    ),
    "Pending, foreign and start markers must be preserved",
  );
  assert(
    !selection.retainedFileIds.some((id) => oldestIds.has(id)),
  );
  assert(retainedIdsPresent(inventory, selection.retainedFileIds));
  const fifthsId = fixtures[4].upload.archives[0].chunks[0].fileId;
  const missing = inventory.filter((object) => object.fileId !== fifthsId);
  assert(!retainedIdsPresent(missing, selection.retainedFileIds));
});

Deno.test("retention: partial deletion resume and retained-ID guard", () => {
  const fixtures = [1, 2, 3, 4, 5].map((seed) =>
    generationFixture(seed, WINDOW_START + seed * 3_600_000)
  );
  const catalog = fixtures.map((fixture, i) =>
    catalogEntry(fixture, WINDOW_START + i * 1000)
  );
  const inventory = inventoryFor(fixtures);
  const selection = selectPruneCandidates(inventory, catalog);
  const plan = [{
    generation: fixtures[0].generation,
    fileIds: selection.toDelete.map((object) => object.fileId),
  }];
  const half = Math.floor(plan[0].fileIds.length / 2);
  const halfway = inventory.filter((object) =>
    !plan[0].fileIds.slice(0, half).includes(object.fileId)
  );
  const resumed = resumePruneDeletions(halfway, plan);
  assert(resumed.remaining.length === plan[0].fileIds.length - half);
  assert(resumed.removed.length === half);
  assert(
    retainedIdsPresent(halfway, selection.retainedFileIds),
    "Retained IDs must remain present mid-prune",
  );
  const absentAll = inventory.filter((object) =>
    !plan[0].fileIds.includes(object.fileId)
  );
  const final = resumePruneDeletions(absentAll, plan);
  assert(final.remaining.length === 0);
  assert(final.removed.length === plan[0].fileIds.length);
});

// ---------------------------------------------------------------------------
// Watchdog assessment
// ---------------------------------------------------------------------------

Deno.test("watchdog: active/stale/orphan/pending/missed/complete", () => {
  const fixture = generationFixture(7, WINDOW_START);
  const orphanGate: BackupControllerGate = {
    ...deriveVerifierGate(fixture.request, fixture.requestSha256),
    state: "orphaned",
    orphanReason: "TERMINAL_PROOF_MISSING",
  };
  const orphaned = assessBackblazeWatchdog(
    stateWithJob(fixture, "VERIFIER_RUNNING"),
    orphanGate,
    new Date(WINDOW_START + 60_000),
  );
  assert(!orphaned.healthy);
  assert(orphaned.status.startsWith("B2_JOB_ORPHANED"));
  const workerGate: BackupControllerGate = {
    ...deriveVerifierGate(fixture.request, fixture.requestSha256),
    unitName: workerUnitName(fixture.generation),
    unitInvocationId: INVOCATION_A,
  };
  const active = stateWithJob(fixture, "WORKER_RUNNING", {
    workerInvocationId: INVOCATION_A,
    workerStatus: workerPendingStatus(fixture, INVOCATION_A),
  });
  assert(
    assessBackblazeWatchdog(
      active,
      workerGate,
      new Date(WINDOW_START + 60_000),
    ).healthy,
  );
  const stale = stateWithJob(fixture, "WORKER_RUNNING", {
    workerInvocationId: INVOCATION_A,
    // The source status heartbeat is old; a fresh Pi polling time in the
    // job heartbeat must never make the run look healthy.
    workerStatus: {
      ...workerPendingStatus(fixture, INVOCATION_A),
      heartbeatAtUtc: iso(WINDOW_START + 1_000),
      updatedAtUtc: iso(WINDOW_START + 11_000),
    },
  });
  stale.job!.heartbeatAtUtc = iso(WINDOW_START + 30_000);
  stale.job!.updatedAtUtc = iso(WINDOW_START + 30_000);
  assert(
    !assessBackblazeWatchdog(
      stale,
      workerGate,
      new Date(WINDOW_START + 300_000),
    ).healthy,
  );
  assert(
    !assessBackblazeWatchdog(
      active,
      workerGate,
      new Date(Date.parse(fixture.request.deadlineAtUtc) + 1000),
    ).healthy,
  );
  assert(
    !assessBackblazeWatchdog(
      stateWithJob(fixture, "WORKER_TERMINAL"),
      null,
      new Date(WINDOW_START + 60_000),
    ).healthy,
  );
  const complete = stateWithJob(fixture, "COMPLETE");
  assert(
    assessBackblazeWatchdog(
      complete,
      null,
      new Date(WINDOW_START + 60_000),
    ).healthy,
  );
  const previousPeriod = {
    ...complete,
    job: {
      ...complete.job!,
      envelope: {
        ...complete.job!.envelope,
        request: {
          ...complete.job!.envelope.request,
          periodKey: "2026-08-30",
        },
      },
    },
  } as ControllerState;
  const missed = assessBackblazeWatchdog(
    previousPeriod,
    null,
    new Date("2026-09-08T00:00:00.000Z"),
  );
  assert(!missed.healthy);
  assert(missed.status.startsWith("B2_PERIOD_MISSED"));
  // An unrecognized phase never looks healthy (last-resort branch).
  const unknown = {
    schemaVersion: 1 as const,
    catalog: [],
    job: {
      ...stateWithJob(fixture, "WORKER_RUNNING").job!,
      phase: "UNKNOWN",
    },
  };
  const assessment = assessBackblazeWatchdog(
    unknown as unknown as ControllerState,
    null,
    new Date(WINDOW_START),
  ) as WatchdogAssessment;
  assert(!assessment.healthy);
  assert(assessment.status.startsWith("B2_STATE_UNKNOWN"));
});

Deno.test(
  "watchdog: previous-period complete is current only with its exact catalog proof",
  () => {
    // A late catch-up capture completed inside the current Sunday window.
    const now = new Date(WINDOW_START + 2 * 3_600_000);
    const acceptedAt = WINDOW_START + 3_600_000;
    const fixture = generationFixture(23, WINDOW_START - 30 * 60_000);
    const complete = stateWithJob(fixture, "COMPLETE");
    const previousPeriod = {
      ...complete,
      job: {
        ...complete.job!,
        envelope: {
          ...complete.job!.envelope,
          request: {
            ...complete.job!.envelope.request,
            periodKey: "2026-08-30",
          },
        },
      },
    } as ControllerState;
    const entry = catalogEntry(fixture, acceptedAt);
    const proved = {
      ...previousPeriod,
      catalog: [{
        ...entry,
        receipt: { ...entry.receipt, verifiedAtUtc: iso(acceptedAt) },
      }],
    } as ControllerState;
    const current = assessBackblazeWatchdog(proved, null, now);
    assert(current.healthy);
    assert(current.status === `B2_BACKUP_CURRENT:${fixture.jobId}`);

    const missed = (state: ControllerState) => {
      const assessment = assessBackblazeWatchdog(state, null, now);
      assert(!assessment.healthy);
      assert(assessment.status.startsWith("B2_PERIOD_MISSED"));
    };
    // A cached Pi poll time does not override the completed capture's period.
    assert(
      assessBackblazeWatchdog(
        {
          ...previousPeriod,
          catalog: [{
            ...entry,
            receipt: { ...entry.receipt, verifiedAtUtc: iso(acceptedAt) },
            acceptedAtUtc: iso(WINDOW_START - 3_600_000),
          }],
        } as ControllerState,
        null,
        now,
      ).healthy,
    );
    // Current verification of a capture from before this period is insufficient.
    missed({
      ...proved,
      catalog: [{
        ...proved.catalog[0],
        index: {
          ...proved.catalog[0].index,
          captureFinishedAtUtc: iso(WINDOW_START - 1000),
        },
      }],
    } as ControllerState);
    // An unrelated (newer) catalog generation never satisfies the old job.
    missed({
      ...previousPeriod,
      catalog: [
        catalogEntry(generationFixture(31, acceptedAt - 3_600_000), acceptedAt),
      ],
    } as ControllerState);
    // Future verification and acceptance timestamps are not in-window proof.
    missed({
      ...previousPeriod,
      catalog: [{
        ...entry,
        receipt: {
          ...entry.receipt,
          verifiedAtUtc: iso(now.getTime() + 3_600_000),
        },
      }],
    } as ControllerState);
    missed({
      ...previousPeriod,
      catalog: [{
        ...entry,
        receipt: { ...entry.receipt, verifiedAtUtc: iso(acceptedAt) },
        acceptedAtUtc: iso(now.getTime() + 3_600_000),
      }],
    } as ControllerState);
  },
);

Deno.test("watchdog: source heartbeat never falls back to Pi polling time", () => {
  const fixture = generationFixture(15, WINDOW_START);
  const workerGate: BackupControllerGate = {
    ...deriveVerifierGate(fixture.request, fixture.requestSha256),
    unitName: workerUnitName(fixture.generation),
    unitInvocationId: INVOCATION_A,
  };
  // A fresh Pi heartbeat with no bound source status at all is unhealthy.
  const missing = stateWithJob(fixture, "WORKER_RUNNING", {
    workerInvocationId: INVOCATION_A,
  });
  missing.job!.heartbeatAtUtc = iso(WINDOW_START + 30_000);
  missing.job!.updatedAtUtc = iso(WINDOW_START + 30_000);
  const missingAssessment = assessBackblazeWatchdog(
    missing,
    workerGate,
    new Date(WINDOW_START + 60_000),
  );
  assert(!missingAssessment.healthy);
  assert(
    missingAssessment.status.startsWith("B2_BACKUP_SOURCE_STATUS_MISSING"),
  );
  // An unreachable source stays unhealthy even with a fresh Pi heartbeat.
  const unreachable = stateWithJob(fixture, "WORKER_RUNNING", {
    workerInvocationId: INVOCATION_A,
    workerStatus: workerPendingStatus(fixture, INVOCATION_A),
  });
  unreachable.job!.heartbeatAtUtc = iso(WINDOW_START + 30_000);
  const unreachableAssessment = assessBackblazeWatchdog(
    unreachable,
    workerGate,
    new Date(WINDOW_START + 60_000),
    {
      observedAtUtc: iso(WINDOW_START + 60_000),
      reachable: false,
      invocationId: null,
      status: null,
    },
  );
  assert(!unreachableAssessment.healthy);
  assert(unreachableAssessment.status.startsWith("B2_SOURCE_UNREACHABLE"));
  // An altered status identity is rejected even when it is otherwise fresh:
  // a valid-but-different period key does not bind this request.
  const altered = stateWithJob(fixture, "WORKER_RUNNING", {
    workerInvocationId: INVOCATION_A,
    workerStatus: {
      ...workerPendingStatus(fixture, INVOCATION_A),
      periodKey: "2026-09-13",
    },
  });
  altered.job!.heartbeatAtUtc = iso(WINDOW_START + 30_000);
  const alteredAssessment = assessBackblazeWatchdog(
    altered,
    workerGate,
    new Date(WINDOW_START + 60_000),
  );
  assert(!alteredAssessment.healthy);
  assert(alteredAssessment.status.startsWith("B2_BACKUP_SOURCE_MISMATCH"));
  // The live source status must bind the same request and invocation.
  const swapped = stateWithJob(fixture, "WORKER_RUNNING", {
    workerInvocationId: INVOCATION_A,
    workerStatus: workerPendingStatus(fixture, INVOCATION_A),
  });
  swapped.job!.heartbeatAtUtc = iso(WINDOW_START + 30_000);
  const swappedAssessment = assessBackblazeWatchdog(
    swapped,
    workerGate,
    new Date(WINDOW_START + 60_000),
    {
      observedAtUtc: iso(WINDOW_START + 60_000),
      reachable: true,
      invocationId: INVOCATION_B,
      status: workerPendingStatus(fixture, INVOCATION_A),
    },
  );
  assert(!swappedAssessment.healthy);
  assert(swappedAssessment.status.startsWith("B2_BACKUP_SOURCE_MISMATCH"));
  // A verifier live status in a worker phase is malformed for this phase.
  const wrongSchema = assessBackblazeWatchdog(
    swapped,
    workerGate,
    new Date(WINDOW_START + 60_000),
    {
      observedAtUtc: iso(WINDOW_START + 60_000),
      reachable: true,
      invocationId: INVOCATION_A,
      status: {
        ...workerPendingStatus(fixture, INVOCATION_A),
        state: "VERIFYING",
        receiptSha256: undefined,
      },
    },
  );
  assert(!wrongSchema.healthy);
});

// ---------------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------------

Deno.test("orchestration: days missed coalesce into one job for the latest Sunday period", async () => {
  // Sep 6 and Sep 13 (both Sundays) were missed; a later run still creates
  // exactly one job for the latest Sunday period.
  const h = harness({
    now: new Date("2026-09-15T12:00:00.000Z"),
    seedPrivate: (map) => {
      map.set(".private/backup-runtime.json", ORACLE_STATE_FIXTURE);
      map.set(
        ".private/backup-scheduled-window.json",
        SCHEDULED_CLAIM_FIXTURE,
      );
    },
  });
  const created = await stepBackupController(undefined, h.deps, h.deps.now());
  assert(created.job!.phase === "REQUESTED", `phase=${created.job!.phase}`);
  assert(
    created.job!.envelope.request.periodKey === "2026-09-13",
    `period=${created.job!.envelope.request.periodKey}`,
  );
  const again = await stepBackupController(created, h.deps, h.deps.now());
  assert(
    again.job!.envelope.request.jobId ===
      created.job!.envelope.request.jobId,
    "one coalesced job per latest Sunday period",
  );
});

Deno.test(
  `orchestration: a Monday launch carries the prior Sunday period with a fresh ${GATE_DEADLINE_HOURS}-hour deadline`,
  async () => {
    const monday = Date.parse("2026-09-07T14:00:00.000Z");
    const h = harness({
      now: new Date(monday),
      seedPrivate: (map) => {
        map.set(".private/backup-runtime.json", ORACLE_STATE_FIXTURE);
        map.set(
          ".private/backup-scheduled-window.json",
          SCHEDULED_CLAIM_FIXTURE,
        );
      },
    });
    const report = await runBackblazeCycle(h.deps, 4);
    const persisted = h.privateMap.get(
      CONTROLLER_STATE_PATH,
    ) as ControllerState;
    const job = persisted.job!;
    assert(
      job.envelope.request.periodKey === "2026-09-06",
      `period=${job.envelope.request.periodKey}`,
    );
    assert(Date.parse(job.envelope.request.requestedAtUtc) === monday);
    assert(
      Date.parse(job.envelope.request.deadlineAtUtc) -
          Date.parse(job.envelope.request.requestedAtUtc) === GATE_DEADLINE_MS,
      `the per-job request deadline stays ${GATE_DEADLINE_HOURS} hours from the request`,
    );
    assert(h.launches.length === 1, `launches=${h.launches.length}`);
    assert(
      h.launches[0].remainingSec === GATE_DEADLINE_MS / 1000,
      `remainingSec=${h.launches[0].remainingSec}`,
    );
    assert(!report.status.startsWith("B2_BACKUP_FAILED"), report.status);
  },
);

Deno.test("orchestration: Oracle runtime is required before new work", async () => {
  const h = harness({ now: new Date(WINDOW_START + 1000) });
  h.privateMap.delete(".private/backup-runtime.json");
  const report = await runBackblazeCycle(h.deps, 4);
  assert(report.status.startsWith("B2_SKIPPED"));
  assert(!h.privateMap.has(CONTROLLER_STATE_PATH));
});

Deno.test("orchestration: a refused admission leaves a saved request ready to retry", async () => {
  const fixture = generationFixture(8, WINDOW_START);
  const state = stateWithJob(fixture, "REQUESTED");
  const h = harness({ now: new Date(WINDOW_START + 1000) });
  await h.deps.private.write(CONTROLLER_STATE_PATH, state);
  h.privateMap.delete(".private/backup-runtime.json");
  const report = await runBackblazeCycle(h.deps, 1);
  assert(report.status.startsWith("B2_SKIPPED"));
  const saved = await h.deps.private.read<ControllerState>(
    CONTROLLER_STATE_PATH,
  );
  assert(saved?.job?.phase === "REQUESTED" && h.launches.length === 0);
  h.privateMap.set(".private/backup-runtime.json", ORACLE_STATE_FIXTURE);
  const resumed = await stepBackupController(saved, h.deps, h.deps.now());
  assert(resumed.job?.envelope.request.jobId === fixture.jobId);
  assert(Number(h.launches.length) === 1);
});

Deno.test("orchestration: duplicate invocation never creates a second job", async () => {
  const fixture = generationFixture(8, WINDOW_START);
  const state = stateWithJob(fixture, "REQUESTED");
  const h = harness({ now: new Date(WINDOW_START + 1000) });
  const first = await stepBackupController(state, h.deps, h.deps.now());
  assert(first.job!.envelope.request.jobId === fixture.jobId);
  assert(h.launches.length === 1);
  assert(h.installs.length === 1);
  assert(
    Date.parse(first.job!.updatedAtUtc) ===
        Date.parse(first.job!.envelope.request.requestedAtUtc) ||
      Date.parse(first.job!.updatedAtUtc) >=
        Date.parse("2026-09-06T04:05:01.000Z"),
  );
  const h2 = harness({ now: new Date(WINDOW_START + 2000) });
  const second = await stepBackupController(first, h2.deps, h2.deps.now());
  assert(second.job!.envelope.request.jobId === fixture.jobId);
  assert(
    Date.parse(second.job!.envelope.request.requestedAtUtc) ===
      Date.parse(first.job!.envelope.request.requestedAtUtc),
  );
  assert(h2.launches.length === 0, "A resume must not relaunch the unit");
});

Deno.test("orchestration: transient installer failure stays REQUESTED and retries the same request", async () => {
  const fixture = generationFixture(26, WINDOW_START);
  const state = stateWithJob(fixture, "REQUESTED");
  const h = harness({ now: new Date(WINDOW_START + 60_000) });
  let failed = true;
  const originalInstaller = h.deps.remote.installer.bind(h.deps.remote);
  h.deps.remote.installer = async (payload) => {
    if (failed) {
      failed = false;
      return { code: 1, stdout: "", stderr: "transport error" };
    }
    return await originalInstaller(payload);
  };
  const first = await stepBackupController(state, h.deps, h.deps.now());
  assert(first.job!.phase === "REQUESTED", `phase=${first.job!.phase}`);
  const launchCount = (): number => h.launches.length;
  const currentGate = () => h.gate.value;
  if (launchCount() !== 0) {
    throw new Error("no launch until the install succeeds");
  }
  if (currentGate() !== null) {
    throw new Error("no gate was created by a failed install");
  }
  const second = await stepBackupController(first, h.deps, h.deps.now());
  assert(second.job!.phase === "WORKER_LAUNCHED");
  assert(second.job!.envelope.request.jobId === fixture.jobId);
  if (launchCount() !== 1) {
    throw new Error("the retry launches after the same install succeeded");
  }
  const gateAfter = currentGate();
  if (gateAfter === null || gateAfter.jobId !== fixture.jobId) {
    throw new Error("the retry owns the exact worker gate");
  }
});

Deno.test("orchestration: the REQUESTED launch sweeps stale scratch before installing and launching", async () => {
  const fixture = generationFixture(52, WINDOW_START);
  const state = stateWithJob(fixture, "REQUESTED");
  const h = harness({
    now: new Date(WINDOW_START + 60_000),
    rootResponder: (script) =>
      script.includes("SWEEP_DONE")
        ? {
          code: 0,
          stdout: "SWEPT /var/tmp/x\nSWEEP_DONE\n",
          stderr: "",
        }
        : undefined,
  });
  const stepped = await stepBackupController(state, h.deps, h.deps.now());
  assert(stepped.job!.phase === "WORKER_LAUNCHED");
  const rootIndex = h.events.findIndex((event) => event.startsWith("root:"));
  const launchIndex = h.events.findIndex((event) =>
    event.startsWith("launch:")
  );
  assert(rootIndex >= 0, "the sweep root script ran");
  assert(launchIndex > rootIndex, "the sweep ran before the launch");
  assert(h.installs.length === 1, "the transport runtime was installed");
  assert(
    h.logs.some((line) => line.includes("Scratch sweep SWEPT /var/tmp/x")),
    "reclaimed directories are reported",
  );
});

Deno.test("orchestration: a transient sweep transport failure stays REQUESTED and retries the same request", async () => {
  const fixture = generationFixture(53, WINDOW_START);
  const state = stateWithJob(fixture, "REQUESTED");
  const h = harness({ now: new Date(WINDOW_START + 60_000) });
  const originalRoot = h.deps.remote.root.bind(h.deps.remote);
  let failed = true;
  h.deps.remote.root = (script) => {
    if (failed) {
      failed = false;
      throw new Error("ssh transport lost");
    }
    return originalRoot(script);
  };
  const first = await stepBackupController(state, h.deps, h.deps.now());
  assert(first.job!.phase === "REQUESTED", `phase=${first.job!.phase}`);
  const launchCount = (): number => h.launches.length;
  assert(launchCount() === 0, "no launch before the sweep succeeds");
  assert(h.gate.value === null, "no gate was created by the failed sweep");
  const second = await stepBackupController(first, h.deps, h.deps.now());
  assert(second.job!.phase === "WORKER_LAUNCHED");
  assert(launchCount() === 1, "the retry launches after the sweep retry");
});

Deno.test("orchestration: launch loss after gate creation resumes without replacement or FAILED", async () => {
  const fixture = generationFixture(27, WINDOW_START);
  const state = stateWithJob(fixture, "REQUESTED");
  const h = harness({ now: new Date(WINDOW_START + 60_000) });
  let failed = true;
  h.deps.remote.launchUnit = (spec) => {
    if (failed) {
      failed = false;
      return Promise.reject(new Error("ssh lost after systemd-run"));
    }
    h.launches.push({
      unitName: spec.unitName,
      runtimeDir: spec.runtimeDir,
      remainingSec: spec.remainingSec,
    });
    return Promise.resolve({ code: 0, stdout: "", stderr: "" });
  };
  const first = await stepBackupController(state, h.deps, h.deps.now());
  assert(first.job!.phase === "REQUESTED", `phase=${first.job!.phase}`);
  assert(
    h.gate.value !== null && h.gate.value.jobId === fixture.jobId,
    "the exact unbound gate survives the launch loss",
  );
  assert(
    h.events.filter((entry) => entry === "gate:create").length === 1,
    "the gate is created exactly once",
  );
  assert(h.gate.orphaned.length === 0, "no orphan on an uncertain launch");
  assert(
    first.job!.failure === undefined,
    "a lost launch response is never a terminal FAILED",
  );
  const observed = (): ObservedUnit => ({
    props: new Map<string, string>([
      ["LoadState", "loaded"],
      ["ActiveState", "active"],
      ["SubState", "running"],
      ["Result", "success"],
      ["MainPID", "123"],
      ["ControlPID", "0"],
      ["InvocationID", INVOCATION_A],
    ]),
    status: null,
    lockFree: false,
    reachable: true,
  });
  h.deps.remote.observe = () => Promise.resolve(observed());
  const second = await stepBackupController(first, h.deps, h.deps.now());
  assert(second.job!.phase === "WORKER_LAUNCHED");
  assert(h.launches.length === 1, "the retry relaunches the same unit");
  assert(
    h.events.filter((entry) => entry === "gate:create").length === 1,
    "the existing exact gate is never replaced",
  );
  const third = await stepBackupController(second, h.deps, h.deps.now());
  assert(third.job!.phase === "WORKER_RUNNING");
  assert(
    third.job!.workerInvocationId === INVOCATION_A,
    "the matching source observation binds the same job/unit invocation",
  );
});

Deno.test("orchestration: an expired request never installs or launches", async () => {
  const fixture = generationFixture(28, WINDOW_START);
  const state = stateWithJob(fixture, "REQUESTED");
  const h = harness({
    now: new Date(Date.parse(fixture.request.deadlineAtUtc) + 1000),
  });
  const next = await stepBackupController(state, h.deps, h.deps.now());
  assert(next.job!.phase === "FAILED", `phase=${next.job!.phase}`);
  assert(
    next.job!.failure!.code === "ORPHANED_SOURCE_UNREACHABLE_AT_DEADLINE",
    `code=${next.job!.failure!.code}`,
  );
  assert(h.installs.length === 0, "an expired request never installs");
  assert(h.launches.length === 0, "an expired request never launches");
});

Deno.test("orchestration: SSH loss after launch preserves gate and job", async () => {
  const fixture = generationFixture(9, WINDOW_START);
  const state = stateWithJob(fixture, "WORKER_RUNNING", {
    workerInvocationId: INVOCATION_A,
    workerStatus: workerPendingStatus(fixture, INVOCATION_A),
  });
  const gate = {
    ...deriveVerifierGate(fixture.request, fixture.requestSha256),
    unitName: workerUnitName(fixture.generation),
    unitInvocationId: INVOCATION_A,
  };
  const h = harness({
    now: new Date(WINDOW_START + 60_000),
    gateValue: gate,
  });
  const waiting = await stepBackupController(state, h.deps, h.deps.now());
  assert(waiting.job!.phase === "WORKER_RUNNING");
  assert(h.gate.value !== null);
  assert((h.gate.value!.state as string) === "active");
  assert(waiting.job!.envelope.request.jobId === fixture.jobId);
  h.clock.current = new Date(Date.parse(fixture.request.deadlineAtUtc) + 1000);
  const orphaned = await stepBackupController(waiting, h.deps, h.deps.now());
  assert(orphaned.job!.phase === "FAILED");
  assert((h.gate.value!.state as string) === "orphaned");
  assert(h.gate.orphaned.includes("SOURCE_UNREACHABLE_AT_DEADLINE"));
  assert(orphaned.job!.envelope.request.jobId === fixture.jobId);
});

Deno.test("orchestration: terminal proof mismatch orphans and never clears", async () => {
  const fixture = generationFixture(10, WINDOW_START);
  const state = stateWithJob(fixture, "WORKER_RUNNING", {
    workerInvocationId: INVOCATION_A,
  });
  const gate = {
    ...deriveVerifierGate(fixture.request, fixture.requestSha256),
    unitName: workerUnitName(fixture.generation),
    unitInvocationId: INVOCATION_A,
  };
  const observed = terminalObserved(
    workerPendingStatus(fixture, INVOCATION_B),
  );
  const h = harness({
    now: new Date(WINDOW_START + 60_000),
    gateValue: gate,
    observed: () => observed,
  });
  const failed = await stepBackupController(state, h.deps, h.deps.now());
  assert(failed.job!.phase === "FAILED");
  assert(
    failed.job!.failure!.code === "ORPHANED_UNIT_IDENTITY_MISMATCH",
    `code=${failed.job!.failure!.code}`,
  );
  assert((h.gate.value!.state as string) === "orphaned");
  assert(h.gate.value!.orphanReason === "UNIT_IDENTITY_MISMATCH");
  assert(!h.events.includes("gate:clear"));
});

Deno.test("proof: recorded terminal units with unset TasksCurrent clear (live m09 recording)", () => {
  // Live recording 2026-09-06T02:03:00Z:
  // systemd-remount-fs.service ActiveState=active SubState=exited
  // RemainAfterExit=yes MainPID=0 ControlPID=0 ControlGroup empty
  // TasksCurrent=[not set]; the completed verify unit recorded the same
  // empty group with [not set] after its exited run.
  const fixture = generationFixture(31, WINDOW_START);
  const props = new Map<string, string>([
    ["LoadState", "loaded"],
    ["ActiveState", "active"],
    ["SubState", "exited"],
    ["Result", "success"],
    ["MainPID", "0"],
    ["ControlPID", "0"],
    ["ControlGroup", ""],
    ["TasksCurrent", "[not set]"],
    ["InvocationID", INVOCATION_A],
  ]);
  const checkedAtUtc = iso(WINDOW_START + 60_000);
  const timestamps = {
    updatedAtUtc: iso(WINDOW_START + 50_000),
    heartbeatAtUtc: iso(WINDOW_START + 49_000),
    finishedAtUtc: iso(WINDOW_START + 50_000),
  };
  for (
    const unitName of [
      workerUnitNameOf(fixture.generation),
      verifyUnitName(fixture.generation),
    ]
  ) {
    const gate = {
      ...deriveVerifierGate(fixture.request, fixture.requestSha256),
      unitName,
      unitInvocationId: INVOCATION_A,
    };
    const proof = buildClearProof(
      { props, lockFree: true, checkedAtUtc },
      gate,
      "PENDING_VERIFIER",
      timestamps,
    ) as { tasksCurrent: unknown; controlGroup: unknown };
    assert(proof.tasksCurrent === null, "[not set] maps to unset tasks");
    assert(proof.controlGroup === "", "the recorded empty group stays empty");
  }
});

Deno.test("proof: malformed task counts and nonempty groups stay rejected", () => {
  const fixture = generationFixture(32, WINDOW_START);
  const checkedAtUtc = iso(WINDOW_START + 60_000);
  const timestamps = {
    updatedAtUtc: iso(WINDOW_START + 50_000),
    heartbeatAtUtc: iso(WINDOW_START + 49_000),
    finishedAtUtc: iso(WINDOW_START + 50_000),
  };
  const gate = {
    ...deriveVerifierGate(fixture.request, fixture.requestSha256),
    unitName: verifyUnitName(fixture.generation),
    unitInvocationId: INVOCATION_A,
  };
  const base = new Map<string, string>([
    ["LoadState", "loaded"],
    ["ActiveState", "active"],
    ["SubState", "exited"],
    ["Result", "success"],
    ["MainPID", "0"],
    ["ControlPID", "0"],
    ["InvocationID", INVOCATION_A],
  ]);
  const cases: Map<string, string>[] = [
    new Map([...base, ["ControlGroup", ""], ["TasksCurrent", "not set"]]),
    new Map([...base, ["ControlGroup", ""], ["TasksCurrent", "3.14"]]),
    new Map([
      ...base,
      ["ControlGroup", `/system.slice/${verifyUnitName(fixture.generation)}`],
      ["TasksCurrent", "[not set]"],
    ]),
    new Map([...base, ["ControlGroup", ""], ["TasksCurrent", "-1"]]),
  ];
  for (const props of cases) {
    let threw = false;
    try {
      buildClearProof(
        { props, lockFree: true, checkedAtUtc },
        gate,
        "PENDING_VERIFIER",
        timestamps,
      );
    } catch {
      threw = true;
    }
    assert(
      threw,
      `only the exact [not set] marker may be unset: ${
        props.get("TasksCurrent")
      }`,
    );
  }
  // The canonical unit cgroup with zero tasks is the only nonempty-group
  // proof, and it must still clear.
  const zero = new Map([
    ...base,
    ["ControlGroup", `/system.slice/${verifyUnitName(fixture.generation)}`],
    ["TasksCurrent", "0"],
  ]);
  const proof = buildClearProof(
    { props: zero, lockFree: true, checkedAtUtc },
    gate,
    "PENDING_VERIFIER",
    timestamps,
  ) as { tasksCurrent: unknown };
  assert(proof.tasksCurrent === 0);
});

Deno.test("orchestration: worker PENDING_VERIFIER is never accepted", async () => {
  const fixture = generationFixture(11, WINDOW_START);
  const state = stateWithJob(fixture, "WORKER_TERMINAL", {
    workerStatus: workerPendingStatus(fixture, INVOCATION_A),
    resultSha256: "77".repeat(32),
  });
  const h = harness({ now: new Date(WINDOW_START + 60_000) });
  const next = await stepBackupController(state, h.deps, h.deps.now());
  assert(next.job!.phase === "VERIFIER_LAUNCHED");
  assert(h.tunnels.length === 1);
  const persisted = h.privateMap.get(CONTROLLER_STATE_PATH);
  const parsed = JSON.parse(
    persisted instanceof Uint8Array
      ? new TextDecoder().decode(persisted)
      : JSON.stringify(persisted),
  );
  assert(parsed.catalog.length === 0, "PENDING_VERIFIER is never accepted");
});

Deno.test("orchestration: corrupt verifier receipt is never accepted or pruned", async () => {
  const fixture = generationFixture(12, WINDOW_START);
  const corruptReceipt = JSON.stringify({
    ...fixture.receipt,
    generation: `generation-${uuidFor(99)}`,
  });
  const receiptSha256 = sha256HexSync(new TextEncoder().encode(corruptReceipt));
  const status = verifierAcceptedStatus(fixture, INVOCATION_B, receiptSha256);
  const state = stateWithJob(fixture, "VERIFIER_RUNNING", {
    verifierInvocationId: INVOCATION_B,
    verifierStatus: status,
  });
  const gate = {
    ...deriveVerifierGate(fixture.request, fixture.requestSha256),
    unitName: verifyUnitName(fixture.generation),
    unitInvocationId: INVOCATION_B,
  };
  const h = harness({
    now: new Date(WINDOW_START + 60_000),
    gateValue: gate,
    observed: () => terminalObserved(status),
    rootResponder: (script) =>
      !isSweepScript(script) && script.includes("receipt.json")
        ? { code: 0, stdout: corruptReceipt, stderr: "" }
        : undefined,
    seedPrivate: (map) => {
      map.set(
        `${PIP_JOB_EVIDENCE_PATH}/${fixture.jobId}/result.json`,
        new TextEncoder().encode(JSON.stringify(fixture.workerResult)),
      );
    },
  });
  await h.deps.private.write(CONTROLLER_STATE_PATH, state);
  const report = await runBackblazeCycle(h.deps, 4);
  assert(report.status.startsWith("B2_BACKUP_FAILED"));
  assert(h.store.removed.length === 0, "No prune may run without acceptance");
  const persisted = h.privateMap.get(CONTROLLER_STATE_PATH);
  const after = JSON.parse(
    persisted instanceof Uint8Array
      ? new TextDecoder().decode(persisted)
      : JSON.stringify(persisted),
  );
  assert(after.catalog.length === 0);
  assert(after.job.phase === "FAILED");
});

Deno.test("legacy acceptance preserves the full catalog and delegates all cloud retirement", async () => {
  const fixtures = [1, 2, 3, 4, 5].map((seed) =>
    generationFixture(seed, WINDOW_START + seed * 3_600_000)
  );
  const catalog = fixtures.map((fixture, i) =>
    catalogEntry(fixture, WINDOW_START + i * 1000)
  );
  const current = fixtures[4];
  const state = validateControllerState({
    schemaVersion: 1,
    catalog,
    job: {
      ...stateWithJob(current, "ACCEPTED").job!,
      workerStatus: workerPendingStatus(current, INVOCATION_A),
      resultSha256: "77".repeat(32),
    },
  });
  const h = harness({
    now: new Date(WINDOW_START + 60_000),
    versions: inventoryFor(fixtures),
  });
  h.store.versions = () =>
    Promise.reject(new Error("Legacy cloud inventory must not run"));
  let final = state;
  for (let step = 0; step < 6; step++) {
    final = await stepBackupController(final, h.deps, h.deps.now());
    if (final.job!.phase === "COMPLETE") break;
  }
  assert(final.job!.phase === "COMPLETE");
  assert(final.catalog.length === catalog.length);
  assert(h.store.removed.length === 0);
});

Deno.test("installed controller starts read-only maintenance against a settled historical catalog", async () => {
  for (const mode of ["scheduled", "plan", "verify-catalog"] as const) {
    const old = generationFixture(1, WINDOW_START + 1000);
    const sourceBootId = "10000000-0000-4000-8000-000000000000";
    let gate: BackupV2Gate | null = null;
    let launched = false;
    const originalHealth =
      '{  "status": "B2_RETENTION_BLOCKED", "healthy": false }\n';
    const trap = {
      ensure() {
        return Promise.reject(
          Error("Maintenance must never open the verifier bridge"),
        );
      },
      close() {
        return Promise.reject(
          Error("Maintenance must never close the verifier bridge"),
        );
      },
    };
    const h = harness({
      now: new Date(WINDOW_START + 6 * 3_600_000),
      seedPrivate(map) {
        map.set(B2_REPORT_PATH, originalHealth);
        map.set(CONTROLLER_STATE_PATH, {
          schemaVersion: 1,
          catalog: [catalogEntry(old, WINDOW_START + 5 * 3_600_000)],
        });
        map.set(`.private/file-backup/retention/${old.jobId}.json`, {
          schemaVersion: 2,
          phase: "COMPLETE",
        });
        if (mode === "verify-catalog") {
          map.set(B2_RETENTION_POLICY_PATH, { execute: true });
        }
        if (mode === "verify-catalog") {
          map.set(B2_RETENTION_KEY_PATH, {
            accessKeyId: "retention-test-key",
            secretAccessKey: "retention-fixture",
            bucketId: "bucket",
            bucketName: "pavlovcik-arch-vps-backups",
          });
        }
      },
      rootResponder(script) {
        const ok = (stdout = "") => ({ code: 0, stdout, stderr: "" });
        if (script.includes("echo SOURCE_IDLE")) return ok("SOURCE_IDLE");
        if (script.includes("discoverBackupV2SourceGates")) {
          assert(mode !== "verify-catalog");
          return ok(
            JSON.stringify({ sourceBootId, gates: [], unresolvedPuts: [] }),
          );
        }
        if (script.includes("observeBackupV2Kernel")) {
          assert(!launched || gate);
          const identity = launched
            ? {
              unitName: gate!.unitName,
              invocationId: INVOCATION_A,
              mainPid: 123,
              mainStartTicks: "456",
              cgroup: `${GATE_BACKUP_CGROUP_ROOT}/${gate!.unitName}`,
            }
            : null;
          return ok(JSON.stringify({
            sourceBootId,
            unit: launched ? "RUNNING" : "ABSENT",
            identity,
            status: null,
            resultBytes: null,
            tree: null,
          }));
        }
        if (script.includes("systemd-run")) {
          assert(
            !launched && script.includes("-prune-") &&
              script.includes(REVISION),
          );
          launched = true;
        }
        return ok();
      },
    });
    h.deps.remote.source = () =>
      Promise.resolve({ code: 0, stdout: sourceBootId, stderr: "" });
    const write = h.deps.private.write.bind(h.deps.private);
    h.deps.private.write = async (path, value) => {
      if (path === GATE_PATH) gate = value as BackupV2Gate;
      await write(path, value);
    };
    h.deps.verifyRetentionCredential = (settings) => {
      assert(
        settings.accessKeyId ===
          (mode === "verify-catalog" ? "retention-test-key" : "key"),
      );
      return Promise.resolve();
    };
    const report = await runBackupV2ControllerCycle(h.deps, trap, mode);
    if (mode === "scheduled") {
      assert(
        report.status === `B2_BACKUP_CURRENT:${old.jobId}` && report.healthy,
        report.status,
      );
      assert(
        report.maintenance?.retention?.status === "B2_RETENTION_PLAN_RUNNING",
      );
      assert(
        (await h.deps.private.read<WatchdogAssessment>(B2_REPORT_PATH))
          ?.healthy,
      );
    } else {
      assert(report.status === "B2_RETENTION_PLAN_RUNNING", report.status);
      assert(report.reason === "B2_RETENTION_RECONCILIATION_PENDING");
      assert(backblazeOperatorExitCode(report, mode) === 75);
      assert(h.privateMap.get(B2_REPORT_PATH) === originalHealth);
      const reportPath = mode === "verify-catalog"
        ? B2_CATALOG_REPORT_PATH
        : B2_RETENTION_REPORT_PATH;
      const persisted = await h.deps.private.read<WatchdogAssessment>(
        reportPath,
      );
      assert(persisted?.status === report.status);
      assert(
        persisted.reason === report.reason &&
          persisted.message === report.message,
      );
    }
    const directory = mode !== "verify-catalog"
      ? B2_RETENTION_CONTROL_PATH
      : B2_CATALOG_CONTROL_PATH;
    const control = await h.deps.private.read<BackupV2RetentionControl>(
      directory,
    );
    assert(
      control?.phase === "RUNNING" && control.gate.kind === "prune" &&
        control.gate.custody,
    );
    assert(
      control.input.stage === "PLAN" && !control.input.snapshot.policy.execute,
    );
    assert(control.gate.envelope.request.sourceRevision === REVISION);
    assert(control.gate.envelope.request.jobId !== old.jobId);
    assert(
      control.input.snapshot.verifyCatalogOnly ===
        (mode === "verify-catalog" ? true : undefined),
    );
    assert(control.input.scratchCleanupRequestSha256 === null);
    assert(!JSON.stringify(control).includes("retention-fixture"));
    assert(
      h.installs.length === 1 && h.launches.length === 0 &&
        h.store.removed.length === 0,
    );
    assert(
      h.privateMap.has(`.private/file-backup/retention/${old.jobId}.json`),
    );
    if (mode === "scheduled") {
      h.privateMap.delete(GATE_PATH);
      await h.deps.private.write(directory, {
        ...control,
        phase: "PLAN_BLOCKED",
        cancellationBlockedReason: "SOURCE_STATUS_CANCELLATION_BLOCKED",
      });
      const root = h.deps.remote.root;
      h.deps.remote.root = () =>
        Promise.resolve({ code: 1, stdout: "", stderr: "" });
      const next = await runBackupV2ControllerCycle(h.deps, trap);
      assert(next.healthy);
      const refused = next.maintenance?.retention;
      assert(refused?.reason === "B2_RETENTION_CUSTODY_UNPROVED");
      assert(refused.retentionTransactionId === undefined);
      launched = false;
      gate = null;
      h.deps.remote.root = root;
      const retry = await runBackupV2ControllerCycle(h.deps, trap);
      const fresh = await h.deps.private.read<BackupV2RetentionControl>(
        directory,
      );
      assert(
        retry.maintenance?.retention?.status === "B2_RETENTION_PLAN_RUNNING",
      );
      assert(fresh?.input.stage === "PLAN" && fresh.anchor === control.anchor);
      assert(fresh.input.transactionId !== control.input.transactionId);
      assert(
        fresh.gate.unitName !== control.gate.unitName &&
          !fresh.input.snapshot.policy.execute,
      );
    }
  }
});

Deno.test("retention credential refusals are safe and scheduled backup health is rebuilt from acceptance", async () => {
  const current = generationFixture(1, WINDOW_START + 1000);
  const protectedValue = "synthetic-provider-response-and-key";
  const trap = {
    ensure: () => Promise.reject(Error("maintenance started a bridge")),
    close: () => Promise.reject(Error("maintenance closed a bridge")),
  };
  for (
    const [fault, expected] of [
      ["missing", "B2_CREDENTIAL_SETTINGS_INVALID"],
      ["malformed", "B2_RETENTION_CREDENTIAL_INVALID"],
      ["insufficient", "B2_CREDENTIAL_SCOPE_REJECTED"],
      ["exception", "B2_RETENTION_STEP_FAILED"],
      ["policy", "B2_RETENTION_POLICY_INVALID"],
    ] as const
  ) {
    const h = harness({
      now: new Date(WINDOW_START + 6 * 3_600_000),
      seedPrivate(map) {
        map.set(CONTROLLER_STATE_PATH, {
          schemaVersion: 1,
          catalog: [catalogEntry(current, WINDOW_START + 5 * 3_600_000)],
        });
        map.set(B2_REPORT_PATH, {
          status: "B2_RETENTION_BLOCKED",
          healthy: false,
        });
        if (fault === "missing") map.delete(B2_CONFIG_PATH_KEY);
        if (fault === "malformed") {
          map.set(B2_RETENTION_KEY_PATH, protectedValue);
        }
        if (fault === "policy") {
          map.set(B2_RETENTION_POLICY_PATH, { execute: protectedValue });
        }
      },
      rootResponder(script) {
        if (script.includes("echo SOURCE_IDLE")) {
          return { code: 0, stdout: "SOURCE_IDLE", stderr: "" };
        }
        throw new Error(protectedValue);
      },
    });
    h.deps.verifyRetentionCredential = () => {
      throw fault === "insufficient"
        ? new B2CredentialError("B2_CREDENTIAL_SCOPE_REJECTED", protectedValue)
        : new Error(protectedValue);
    };
    const report = await runBackupV2ControllerCycle(h.deps, trap);
    assert(report.status === `B2_BACKUP_CURRENT:${current.jobId}`);
    assert(report.healthy);
    const maintenance = report.maintenance?.retention;
    assert(maintenance?.status === "B2_RETENTION_BLOCKED");
    assert(maintenance.reason === expected, `${fault}: ${maintenance.reason}`);
    assert(maintenance.message && !maintenance.message.includes("\n"));
    const saved = await h.deps.private.read<WatchdogAssessment>(
      B2_RETENTION_REPORT_PATH,
    );
    assert(saved?.reason === expected && saved.message === maintenance.message);
    assert(!JSON.stringify({ report, saved }).includes(protectedValue));
    assert(h.installs.length === 0 && h.store.removed.length === 0);
    h.clock.current = new Date(h.clock.current.getTime() + 60_000);
    const next = await runBackupV2ControllerCycle(h.deps, trap);
    assert(
      next.healthy && next.status === report.status &&
        next.generation === report.generation,
    );
    assert(next.maintenance?.retention?.reason === expected);
    assert(
      (await h.deps.private.read<WatchdogAssessment>(B2_REPORT_PATH))
        ?.status === report.status,
    );
  }
});

Deno.test({
  name:
    "operator preflight refuses safely and preserves the backup health and sibling report bytes",
  ignore: !canUseBackupTestFixtures,
  async fn() {
    await withBackupTestFixture("report-isolation", async (directory) => {
      for (const mode of ["plan", "verify-catalog"] as const) {
        const h = harness({ now: new Date(WINDOW_START + 6 * 3_600_000) });
        const original =
          '{   "status": "B2_BACKUP_CURRENT:fixture", "healthy": true }\n';
        const sibling = '{"sibling":true}\n';
        const chosen = mode === "plan"
            ? B2_RETENTION_REPORT_PATH
            : B2_CATALOG_REPORT_PATH,
          other = mode === "plan"
            ? B2_CATALOG_REPORT_PATH
            : B2_RETENTION_REPORT_PATH;
        const path = (file: string) => `${directory}/${file.split("/").at(-1)}`;
        await Deno.writeTextFile(path(B2_REPORT_PATH), original, {
          mode: 0o600,
        });
        await Deno.writeTextFile(path(other), sibling, { mode: 0o600 });
        const privateIO = realPrivateSeam();
        h.deps.private = {
          ...h.deps.private,
          read: <T>(file: string): Promise<T | undefined> => {
            if (file === CONTROLLER_STATE_PATH) {
              throw new Deno.errors.PermissionDenied(
                "synthetic secret in an exception",
              );
            }
            return privateIO.read<T>(path(file));
          },
          write: (file, value) => privateIO.write(path(file), value),
        };
        const report = await runBackblazePiController(
          mode,
          h.deps,
          () => Promise.resolve(PI_CONTROLLER_CWD),
        );
        const saved = await privateIO.read<WatchdogAssessment>(path(chosen));
        assert(report.reason === "B2_CONTROLLER_STATE_UNREADABLE");
        assert(
          saved?.reason === report.reason && saved.message === report.message,
        );
        assert(backblazeOperatorExitCode(report, mode) === 1);
        assert(!JSON.stringify({ report, saved }).includes("synthetic secret"));
        const cwdFailure = await runBackblazePiController(
          mode,
          h.deps,
          () => Promise.resolve(directory),
        );
        assert(cwdFailure.reason === "B2_CONTROLLER_CWD_INVALID");
        assert(cwdFailure.reportWriteError === "B2_REPORT_WRITE_FAILED");
        assert(await Deno.readTextFile(path(B2_REPORT_PATH)) === original);
        assert(await Deno.readTextFile(path(other)) === sibling);
      }
    });
  },
});

Deno.test("the scheduled Backblaze producer binds an early report before returning", async () => {
  const h = harness({ now: new Date(WINDOW_START) });
  const invocationId = "a".repeat(32);
  h.deps.private.read = () => {
    throw new Error("private controller state");
  };
  const writes: { path: string; value: unknown }[] = [];
  h.deps.private.write = (path, value) => {
    writes.push({ path, value });
    return Promise.resolve();
  };
  const report = await runBackblazePiController(
    "scheduled",
    h.deps,
    () => Promise.resolve(PI_CONTROLLER_CWD),
    invocationId,
  );
  assert(report.reason === "B2_CONTROLLER_STATE_UNREADABLE");
  assert(writes.length === 1 && writes[0].path === B2_REPORT_PATH);
  const saved = writes[0].value as Record<string, unknown>;
  assert(saved.producer === "backblaze-scheduled");
  assert(saved.invocationId === invocationId);
  assert(saved.reason === report.reason);
  assert(!JSON.stringify(saved).includes("private controller state"));
});

Deno.test("a scheduled B2 failure survives interruption and watchdog replacement of shared health", async () => {
  const h = harness({ now: new Date(WINDOW_START) });
  const invocationId = "a".repeat(32);
  const watchdogId = "b".repeat(32);
  const diagnostic = ".private/reports/backblaze-scheduled-diagnostic.json";
  h.deps.private.read = () => {
    throw new Error("private controller state");
  };
  const files = new Map<string, unknown>();
  const writes: string[] = [];
  h.deps.private.write = (path, value) => {
    writes.push(path);
    if (path === B2_REPORT_PATH) {
      files.set(path, {
        producer: "backblaze-watchdog",
        invocationId: watchdogId,
        status: "B2_PERIOD_MISSED",
        healthy: false,
        reason: "B2_PERIOD_MISSED",
      });
      return Promise.reject(new Error("scheduled process interrupted"));
    }
    files.set(path, value);
    return Promise.resolve();
  };
  const report = await runBackblazePiController(
    "scheduled",
    h.deps,
    () => Promise.resolve(PI_CONTROLLER_CWD),
    invocationId,
    (report, write) =>
      saveBackblazeScheduledDiagnostic(report, invocationId, write),
  );
  assert(report.reportWriteError === "B2_REPORT_WRITE_FAILED");
  assert(writes.join() === [diagnostic, B2_REPORT_PATH].join());
  const read = <T>(path: string) => Promise.resolve(files.get(path) as T);
  const exact = await scheduledStopPostObservation(
    "backblaze-scheduled",
    invocationId,
    read,
  );
  assert(exact.reportReason === "B2_CONTROLLER_STATE_UNREADABLE");
  const watchdog = await scheduledStopPostObservation(
    "backblaze-scheduled",
    watchdogId,
    read,
  );
  assert(watchdog.outcome === "SCHEDULED_BACKUP_FAILED");
  assert(watchdog.reportReason === undefined);
  assert(
    !JSON.stringify(files.get(diagnostic)).includes("private controller state"),
  );
});

Deno.test("an unfinished legacy deletion intent cannot resume outside the new policy", async () => {
  const oldest = generationFixture(1, WINDOW_START),
    current = generationFixture(2, WINDOW_START + 1000);
  const catalog = [
    catalogEntry(oldest, WINDOW_START),
    catalogEntry(current, WINDOW_START + 1000),
  ];
  const startedAtUtc = new Date(WINDOW_START + 2000).toISOString();
  const state = validateControllerState({
    schemaVersion: 1,
    catalog,
    job: {
      ...stateWithJob(current, "PRUNING").job!,
      prune: {
        plan: [{
          generation: oldest.generation,
          fileIds: [oldest.publishedIndex.object.fileId],
        }],
        startedAtUtc,
      },
    },
  });
  const h = harness({
    now: new Date(WINDOW_START + 60_000),
    versions: inventoryFor([oldest, current]),
  });
  h.store.versions = () =>
    Promise.reject(new Error("Legacy cloud inventory must not run"));
  const next = await stepBackupController(state, h.deps, h.deps.now());
  assert(next.job?.phase === "PRUNING");
  assert(JSON.stringify(next.job.prune) === JSON.stringify(state.job?.prune));
  assert(
    next.catalog.length === catalog.length && h.store.removed.length === 0,
  );
});

Deno.test("Pi journals the exact catalog retirement but retains fallback until confirmed completion", async () => {
  const fixtures = [1, 2, 3].map((seed) =>
    generationFixture(seed, WINDOW_START + seed * 3_600_000)
  );
  const catalog = fixtures.map((fixture, i) =>
    catalogEntry(fixture, WINDOW_START + i * 1000)
  );
  const h = harness({ now: new Date(WINDOW_START + 60_000) });
  const transactionId = "61d5c174-45ff-4d7d-baec-57d06da81e89";
  const categories = Object.fromEntries(
    B2_RETENTION_CATEGORIES.map((
      name,
    ) => [name, { objects: 0, bytes: 0, plannedObjects: 0, plannedBytes: 0 }]),
  ) as BackupV2RetentionSummary["categories"];
  const before = { schemaVersion: 1 as const, catalog };
  await h.deps.private.write(CONTROLLER_STATE_PATH, before);
  const policy = { ...DEFAULT_BACKUP_V2_RETENTION_POLICY, execute: true };
  const control = {
    input: {
      snapshot: {
        policy,
        catalog: catalog.map((entry) => ({
          schemaVersion: 1,
          format: "backup-v1",
          entry,
        })),
      },
      transactionId,
    },
    plannedResult: {
      plan: { sha256: "a".repeat(64) },
      retainedCaptureIds: [fixtures[2].generation, fixtures[1].generation],
      retiredCaptureIds: [fixtures[0].generation],
      summary: {
        blockReason: null,
        damagedCaptureIds: [],
        categories,
      },
    },
  } as unknown as BackupV2RetentionControl;
  let persisted = 0;
  const caps = {
    async persist(next) {
      persisted++;
      await h.deps.private.write(CONTROLLER_STATE_PATH, next);
    },
  } as Pick<
    BackupV2ControllerCapabilities,
    "persist"
  > as BackupV2ControllerCapabilities;
  await authorizeCatalogRetirement(h.deps, caps, control);
  const evidence = retentionTransactionPath(transactionId, "retirement");
  assert(await h.deps.private.read(evidence));
  assert(
    persisted === 0 &&
      (await h.deps.private.read<ControllerState>(CONTROLLER_STATE_PATH))!
          .catalog.length === 3,
  );
  await h.deps.private.write(CONTROLLER_STATE_PATH, {
    ...before,
    catalog: catalog.slice(0, 2),
  });
  let rejected = false;
  try {
    await authorizeCatalogRetirement(h.deps, caps, control, true);
  } catch {
    rejected = true;
  }
  assert(rejected);
  await h.deps.private.write(CONTROLLER_STATE_PATH, before);
  await authorizeCatalogRetirement(h.deps, caps, control, true);
  await authorizeCatalogRetirement(h.deps, caps, control, true);
  assert(Number(persisted) === 1);
  assert(
    (await h.deps.private.read<ControllerState>(CONTROLLER_STATE_PATH))!.catalog
      .length === 2,
  );
});

Deno.test("orchestration: completed or failed period never creates a replacement", async () => {
  const fixture = generationFixture(13, WINDOW_START);
  for (const phase of ["COMPLETE", "FAILED"] as const) {
    const state = stateWithJob(fixture, phase);
    const h = harness({ now: new Date(WINDOW_START + 60_000) });
    const next = await stepBackupController(state, h.deps, h.deps.now());
    assert(next.job!.envelope.request.jobId === fixture.jobId);
    assert(next.job!.phase === phase);
    assert(h.launches.length === 0);
  }
});

// ---------------------------------------------------------------------------
// Production wiring
// ---------------------------------------------------------------------------

Deno.test("wiring: fixed launch unit properties and transport installer", async () => {
  const fixture = generationFixture(14, WINDOW_START);
  const calls: { command: string; args: string[]; input?: Uint8Array }[] = [];
  const runner: RemoteRunner = (command, args, input) => {
    calls.push({ command, args, input });
    return Promise.resolve({ code: 0, stdout: "", stderr: "" });
  };
  const seam = realRemoteSeam(runner);
  await seam.root("true");
  const rootCall = calls.at(-1)!;
  assert(rootCall.command === "ssh");
  assert(rootCall.args.includes(SOURCE_HOST));
  assert(rootCall.args.includes("sudo"));
  await seam.launchUnit({
    unitName: workerUnitNameOf(fixture.generation),
    runtimeDir: `${JOBS_RUNTIME_ROOT}/${fixture.jobId}`,
    remainingSec: 12345,
    args: [
      "/usr/local/bin/deno",
      "run",
      "--allow-read",
      "--allow-write",
      "--allow-run",
      "--allow-env",
      "--allow-net",
      "entry-worker.ts",
    ],
  });
  const script = new TextDecoder().decode(calls.at(-1)!.input);
  assert(script.includes("systemd-run"));
  assert(
    script.includes(`arch-vps-b2-worker-${uuidFor(14)}.service`),
    script,
  );
  assert(script.includes("Type=exec"));
  assert(script.includes("RemainAfterExit=yes"));
  assert(script.includes("RuntimeMaxSec=12345"), script);
  assert(script.includes("MemoryMax=6G"));
  assert(script.includes("CPUQuota=100%"));
  assert(!script.includes("CPUQuota=25%"), script);
  // Half of the two-core host is one full core. IO budgets apply the
  // volume's half maximum independently to read and write directions.
  assert(script.includes("CPUWeight=1"), script);
  assert(script.includes("IOReadBandwidthMax=/ 36M"), script);
  assert(script.includes("IOWriteBandwidthMax=/ 36M"), script);
  assert(script.includes("IOReadIOPSMax=/ 4500"), script);
  assert(script.includes("IOWriteIOPSMax=/ 4500"), script);
  assert(
    script.includes(
      "IOReadBandwidthMax=/dev/disk/by-id/scsi-3608cae23d6ea4b84be48c40d288c890e 12M",
    ),
    script,
  );
  assert(
    script.includes(
      "IOWriteIOPSMax=/dev/disk/by-id/scsi-3608cae23d6ea4b84be48c40d288c890e 1500",
    ),
    script,
  );
  // A 2M write cap was measured to blow the then-6h capture deadline.
  assert(!script.includes("IOWriteBandwidthMax=/ 2M"), script);
  // MemoryHigh=768M was removed after it stalled a real upload: the worker's
  // natural peak is ~1,078 MB, so a soft limit below that throttled it
  // continuously (194,527 events) and it stopped making progress.
  assert(script.includes("MemoryHigh=infinity"), script);
  assert(!script.includes("MemoryHigh=768M"), script);
  assert(script.includes("Slice=weekly-backup.slice"), script);
  assert(script.includes("MemoryMax=6G"), script);
  assert(script.includes("MemorySwapMax=0"), script);
  assert(script.includes("Nice=19"), script);
  assert(script.includes("IOSchedulingClass=idle"), script);
  assert(script.includes("IOSchedulingPriority=7"), script);
  assert(!script.includes("IOWeight=100"), script);
  assert(
    script.includes("WorkingDirectory=") &&
      script.includes(`${JOBS_RUNTIME_ROOT}/${fixture.jobId}`),
  );
  assert(script.includes("entry-worker.ts"));
  // Worker and verifier share the same dedicated backup resource budget.
  await seam.launchUnit({
    unitName: verifyUnitName(fixture.generation),
    runtimeDir: `${JOBS_RUNTIME_ROOT}/${fixture.jobId}`,
    remainingSec: 12345,
    args: [
      "/usr/local/bin/deno",
      "run",
      "--allow-read",
      "--allow-write",
      "--allow-run",
      "--allow-env",
      "--allow-net",
      "entry-verify.ts",
    ],
  });
  const verifyScript = new TextDecoder().decode(calls.at(-1)!.input);
  assert(
    verifyScript.includes(`arch-vps-b2-verify-${uuidFor(14)}.service`),
    verifyScript,
  );
  assert(verifyScript.includes("IOReadBandwidthMax=/ 36M"), verifyScript);
  assert(!verifyScript.includes("IOReadBandwidthMax=/ 30M"), verifyScript);
  assert(verifyScript.includes("IOWriteBandwidthMax=/ 36M"), verifyScript);
  assert(verifyScript.includes("IOReadIOPSMax=/ 4500"), verifyScript);
  assert(verifyScript.includes("IOWriteIOPSMax=/ 4500"), verifyScript);
  assert(verifyScript.includes("RuntimeMaxSec=12345"), verifyScript);
  assert(verifyScript.includes("entry-verify.ts"), verifyScript);
  await seam.installer({
    jobId: fixture.jobId,
    sourceRevision: REVISION,
    files: [],
  });
  const installCall = calls.at(-1)!;
  assert(installCall.input !== undefined);
  const payload = JSON.parse(new TextDecoder().decode(installCall.input));
  assert(payload.jobId === fixture.jobId);
  assert(installCall.args.join(" ").includes("deno eval"));
  assert(installCall.args.includes(`/usr/bin/env`));
  assert(
    installCall.args.includes(
      `DENO_DIR=${JOBS_RUNTIME_ROOT}/control-cache-${fixture.jobId}`,
    ),
  );
  assert(
    !installCall.args.includes(
      `DENO_DIR=${JOBS_RUNTIME_ROOT}/${fixture.jobId}/control-cache`,
    ),
  );
  const previousCalls = calls.length;
  let rejected = false;
  try {
    await seam.installer({ jobId: "../foreign", files: [] });
  } catch {
    rejected = true;
  }
  assert(rejected && calls.length === previousCalls);
});

Deno.test("wiring: installer source is quoted so the real ssh command survives remote-shell parsing", async () => {
  if (!(await fsPermissionsGranted())) {
    console.log("installer quoting: skipped without write/run permissions");
    return;
  }
  const fixture = generationFixture(29, WINDOW_START);
  const calls: { command: string; args: string[] }[] = [];
  const seam = realRemoteSeam((command, args) => {
    calls.push({ command, args });
    return Promise.resolve({ code: 0, stdout: "", stderr: "" });
  });
  await seam.installer({
    jobId: fixture.jobId,
    sourceRevision: REVISION,
    files: [],
  });
  const installCall = calls.at(-1)!;
  assert(installCall.command === "ssh");
  assert(
    installCall.args.at(-1)!.startsWith("'"),
    "the installer source must be a single-quoted remote-shell argument",
  );
  // ssh joins its argv with spaces and the remote login shell parses the
  // result: prove that exact command line is valid shell syntax and that
  // the eval argument survives as one exact argv element.
  const remoteLine = installCall.args
    .slice(installCall.args.indexOf(SOURCE_HOST) + 1)
    .join(" ");
  const syntax = await new Deno.Command("/bin/bash", {
    args: ["-n", "-c", remoteLine],
  }).output();
  assert(syntax.success, new TextDecoder().decode(syntax.stderr));
  const dir = await Deno.makeTempDir({ prefix: "m09-ssh-argv-" });
  try {
    await Deno.writeTextFile(
      `${dir}/sudo`,
      '#!/bin/bash\nprintf "%s\\000" "$@" > "$RECORD"\n',
    );
    await Deno.chmod(`${dir}/sudo`, 0o755);
    const record = `${dir}/argv.bin`;
    const exec = await new Deno.Command("/bin/bash", {
      args: ["-c", remoteLine],
      env: { ...Deno.env.toObject(), PATH: dir, RECORD: record },
      stdout: "null",
      stderr: "piped",
    }).output();
    assert(exec.success, new TextDecoder().decode(exec.stderr));
    const parts = new TextDecoder().decode(await Deno.readFile(record))
      .split("\0");
    const argv = parts.at(-1) === "" ? parts.slice(0, -1) : parts;
    assert(
      argv.length === 6,
      `the remote shell must produce the sudo argv, got ${
        JSON.stringify(argv)
      }`,
    );
    assert(argv[0] === "-n");
    assert(argv[1] === "/usr/bin/env");
    assert(
      argv[2] ===
        `DENO_DIR=${JOBS_RUNTIME_ROOT}/control-cache-${fixture.jobId}`,
    );
    assert(argv[3] === "/usr/local/bin/deno");
    assert(argv[4] === "eval");
    assert(
      argv[5].startsWith("const payload") && argv[5].includes("\n") &&
        argv[5].includes("installed: true") && argv[5].endsWith("}));"),
      "the installer source must survive as one exact eval argument",
    );
  } finally {
    await Deno.remove(dir, { recursive: true }).catch(() => {});
  }
});

Deno.test("wiring: agent socket setup prepares only the exact codex home before gpgconf", async () => {
  const fixture = generationFixture(30, WINDOW_START);
  const publicHome = `${PUBLIC_HOME_BASE}/${fixture.generation}`;
  const customSocket = "/run/user/1002/gnupg/verifier/S.gpg-agent";
  const defaultSocket = "/run/user/1002/gnupg/S.gpg-agent";
  const calls: { args: string[]; input?: Uint8Array }[] = [];
  const seam = realRemoteSeam((command, args, input) => {
    if (command !== "ssh") throw new Error("unexpected command");
    calls.push({ args, input });
    return Promise.resolve({
      code: 0,
      stdout: `socket=${customSocket}\ndefault=${defaultSocket}\n`,
      stderr: "",
    });
  });
  const resolved = await seam.resolveAgentSocket(publicHome);
  assert(resolved.socket === customSocket);
  assert(resolved.defaultSocket === defaultSocket);
  const rootCall = calls.at(-1)!;
  const script = new TextDecoder().decode(rootCall.input);
  const mkdirAt = script.indexOf("mkdir -p");
  const createAt = script.indexOf("--create-socketdir");
  const listAt = script.indexOf("--list-dirs");
  assert(mkdirAt !== -1 && createAt !== -1 && listAt !== -1, script);
  assert(
    mkdirAt < createAt && createAt < listAt,
    `prepare, validate and create-socketdir must precede resolution: ${script}`,
  );
  assert(
    script.includes("home=") && script.includes(PUBLIC_HOME_BASE),
    `only the exact validated home is prepared: ${script}`,
  );
  assert(
    script.includes(
      'sudo -n -u codex gpgconf --homedir "$home" --create-socketdir',
    ),
    "the socket directory is created as codex for the exact home",
  );
  assert(script.includes("AGENT_HOME_SYMLINK"), script);
  assert(script.includes("AGENT_HOME_NOT_CANONICAL"), script);
  assert(script.includes("AGENT_HOME_NOT_CODEX"), script);
  assert(script.includes("AGENT_HOME_MODE"), script);
  assert(
    script.includes("private-keys-v1.d") && script.includes("secring.gpg"),
    "private key entries must be rejected",
  );
  for (
    const bad of [
      "/home/evil",
      `${PUBLIC_HOME_BASE}/..`,
      `${PUBLIC_HOME_BASE}/generation-zz`,
      `${PUBLIC_HOME_BASE}/${fixture.generation}/nested`,
    ]
  ) {
    let threw = false;
    try {
      await seam.resolveAgentSocket(bad);
    } catch {
      threw = true;
    }
    assert(threw, `strict path rejection must refuse: ${bad}`);
  }
});

Deno.test("wiring: gate and catalog validation reject identity drift", () => {
  const fixture = generationFixture(16, WINDOW_START);
  const gate = deriveVerifierGate(fixture.request, fixture.requestSha256);
  assert(gate.unitName.startsWith("arch-vps-b2-verify-"));
  const entry = catalogEntry(fixture, WINDOW_START + 1000);
  validateControllerState({ schemaVersion: 1, catalog: [entry] });
  let threw = false;
  try {
    validateControllerState({
      schemaVersion: 1,
      catalog: [{
        ...entry,
        receipt: { ...entry.receipt, recipientSha256: "99".repeat(32) },
      }],
    });
  } catch {
    threw = true;
  }
  assert(threw, "A catalog entry with a different recipient must be rejected");
});

Deno.test("orchestration: end-to-end legacy weekly generation is accepted and settled", async () => {
  const oracleState = {
    policy: {
      source: {
        instanceId: "11111111-1111-1111-1111-111111111111",
        bootVolumeId: "22222222-2222-2222-2222-222222222222",
        rootVolumeId: "33333333-3333-3333-3333-333333333333",
        compartmentId: "44444444-4444-4444-4444-444444444444",
        region: "us-ashburn-1",
      },
      standingApproval: {
        approvedAtUtc: "2026-09-05T00:00:00.000Z",
        exactOperation: "weekly paired backup rotation",
        source: {
          instanceId: "11111111-1111-1111-1111-111111111111",
          bootVolumeId: "22222222-2222-2222-2222-222222222222",
          rootVolumeId: "33333333-3333-3333-3333-333333333333",
          compartmentId: "44444444-4444-4444-4444-444444444444",
          region: "us-ashburn-1",
        },
      },
      acceptedPair: {
        suffix: "20260830T000000Z",
        bootId: "55555555-5555-5555-5555-555555555555",
        rootId: "66666666-6666-6666-6666-666666666666",
      },
      retainPreviousPair: true,
      allowFifthSlot: false,
    },
    cycle: {
      source: {
        instanceId: "11111111-1111-1111-1111-111111111111",
        bootVolumeId: "22222222-2222-2222-2222-222222222222",
        rootVolumeId: "33333333-3333-3333-3333-333333333333",
        compartmentId: "44444444-4444-4444-4444-444444444444",
        region: "us-ashburn-1",
      },
      previousPair: {
        suffix: "20260830T000000Z",
        bootId: "55555555-5555-5555-5555-555555555555",
        rootId: "66666666-6666-6666-6666-666666666666",
      },
      suffix: "20260906T000000Z",
      phase: "complete",
      createdAtUtc: "2026-09-05T00:00:00.000Z",
      updatedAtUtc: "2026-09-05T03:00:00.000Z",
      sourceAcceptedAtUtc: "2026-09-05T03:00:00.000Z",
    },
  };
  const scheduledClaim = {
    windowId: "2026-09-06@America/New_York",
    status: "complete",
    updatedAtUtc: "2026-09-05T03:00:00.000Z",
  };
  const options: HarnessOptions = {
    now: new Date(WINDOW_START + 1000),
    seedPrivate: (map) => {
      map.set(".private/backup-runtime.json", oracleState);
      map.set(".private/backup-scheduled-window.json", scheduledClaim);
    },
  };
  const h = harness(options);
  const script = {
    fixture: undefined as GenerationFixture | undefined,
    workerStatus: undefined as Record<string, unknown> | undefined,
    verifierStatus: undefined as Record<string, unknown> | undefined,
    resultText: undefined as string | undefined,
    receiptText: undefined as string | undefined,
  };
  options.observed = (unitName) =>
    unitName.startsWith("arch-vps-b2-worker-")
      ? terminalObserved(script.workerStatus!)
      : terminalObserved(script.verifierStatus!);
  options.rootResponder = (remoteScript) => {
    if (isSweepScript(remoteScript)) return undefined;
    if (remoteScript.includes("result.json")) {
      return { code: 0, stdout: script.resultText!, stderr: "" };
    }
    if (remoteScript.includes("receipt.json")) {
      return { code: 0, stdout: script.receiptText!, stderr: "" };
    }
    return undefined;
  };
  const created = await stepBackupController(undefined, h.deps, h.deps.now());
  const envelope = created.job!.envelope;
  script.fixture = generationFixtureFor(
    envelope.request.jobId.slice("job-".length),
    Date.parse(envelope.request.requestedAtUtc),
  );
  script.resultText = JSON.stringify(script.fixture.workerResult);
  script.receiptText = JSON.stringify(script.fixture.receipt);
  h.store.versionsList.push(...inventoryFor([script.fixture]));
  script.workerStatus = workerPendingStatus(script.fixture, "3".repeat(32));
  script.workerStatus.resultSha256 = sha256HexSync(
    new TextEncoder().encode(script.resultText),
  );
  const receiptSha256 = sha256HexSync(
    new TextEncoder().encode(script.receiptText),
  );
  script.verifierStatus = verifierAcceptedStatus(
    script.fixture,
    "4".repeat(32),
    receiptSha256,
  );
  h.clock.current = new Date(WINDOW_START + 60_000);
  let final = created;
  for (let step = 0; step < 40; step += 1) {
    final = await stepBackupController(final, h.deps, h.deps.now());
    if (["COMPLETE", "FAILED"].includes(final.job!.phase)) break;
  }
  assert(final.job!.phase === "COMPLETE", `phase=${final.job!.phase}`);
  const persisted = h.privateMap.get(CONTROLLER_STATE_PATH);
  const parsed = JSON.parse(
    persisted instanceof Uint8Array
      ? new TextDecoder().decode(persisted)
      : JSON.stringify(persisted),
  );
  assert(parsed.catalog.length === 1);
  assert(parsed.catalog[0].receipt.machineBootRestoreProved === false);
  assert(parsed.catalog[0].index.generation === script.fixture!.generation);
  assert(h.launches.length === 2, "One worker and one verifier unit launch");
  assert(h.gate.value === null, "Gates must be cleared after terminal proof");
  assert(h.tunnels.length === 1);
  assert(
    h.store.removed.length === 0,
    "A single generation has nothing to prune",
  );
});

// ---------------------------------------------------------------------------
// Review regressions: GPG pumping, tunnel lifetime, recurrence, retention
// revalidation, cleanup scope and service permission flags
// ---------------------------------------------------------------------------

const ORACLE_STATE_FIXTURE = {
  policy: {
    source: {
      instanceId: "11111111-1111-1111-1111-111111111111",
      bootVolumeId: "22222222-2222-2222-2222-222222222222",
      rootVolumeId: "33333333-3333-3333-3333-333333333333",
      compartmentId: "44444444-4444-4444-4444-444444444444",
      region: "us-ashburn-1",
    },
    standingApproval: {
      approvedAtUtc: "2026-09-05T00:00:00.000Z",
      exactOperation: "weekly paired backup rotation",
      source: {
        instanceId: "11111111-1111-1111-1111-111111111111",
        bootVolumeId: "22222222-2222-2222-2222-222222222222",
        rootVolumeId: "33333333-3333-3333-3333-333333333333",
        compartmentId: "44444444-4444-4444-4444-444444444444",
        region: "us-ashburn-1",
      },
    },
    acceptedPair: {
      suffix: "20260830T000000Z",
      bootId: "55555555-5555-5555-5555-555555555555",
      rootId: "66666666-6666-6666-6666-666666666666",
    },
    retainPreviousPair: true,
    allowFifthSlot: false,
  },
  cycle: {
    source: {
      instanceId: "11111111-1111-1111-1111-111111111111",
      bootVolumeId: "22222222-2222-2222-2222-222222222222",
      rootVolumeId: "33333333-3333-3333-3333-333333333333",
      compartmentId: "44444444-4444-4444-4444-444444444444",
      region: "us-ashburn-1",
    },
    previousPair: {
      suffix: "20260830T000000Z",
      bootId: "55555555-5555-5555-5555-555555555555",
      rootId: "66666666-6666-6666-6666-666666666666",
    },
    suffix: "20260906T000000Z",
    phase: "complete",
    createdAtUtc: "2026-09-05T00:00:00.000Z",
    updatedAtUtc: "2026-09-05T03:00:00.000Z",
    sourceAcceptedAtUtc: "2026-09-05T03:00:00.000Z",
  },
};

const SCHEDULED_CLAIM_FIXTURE = {
  windowId: "2026-09-06@America/New_York",
  status: "complete",
  updatedAtUtc: "2026-09-05T03:00:00.000Z",
};

async function fsPermissionsGranted(): Promise<boolean> {
  const [write, run] = await Promise.all([
    Deno.permissions.query({ name: "write" }),
    Deno.permissions.query({ name: "run" }),
  ]);
  return write.state === "granted" && run.state === "granted";
}

Deno.test("gpg: stdout pump writes real FsFile bytes across the stream boundary", async () => {
  if (!(await fsPermissionsGranted())) {
    console.log("gpg pump: skipped without write/run permissions");
    return;
  }
  const dir = await Deno.makeTempDir({ prefix: "m09-gpg-pump-" });
  let file: Deno.FsFile | null = null;
  try {
    const path = `${dir}/plain.zst`;
    file = await Deno.open(path, {
      createNew: true,
      write: true,
      mode: 0o600,
    });
    const payload = new TextEncoder().encode(
      "plaintext-chunk-".repeat(2048),
    );
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(payload.subarray(0, 137));
        controller.enqueue(payload.subarray(137, 4096));
        controller.enqueue(payload.subarray(4096));
        controller.close();
      },
    });
    const total = await pumpGpgStdout(stream, file);
    await file.sync();
    const info = await file.stat();
    assert(total === payload.byteLength, "pumped byte count must match");
    assert(
      info.size === payload.byteLength,
      "the file must not stay zero bytes after sync/stat",
    );
    file.close();
    file = null;
    const onDisk = await Deno.readFile(path);
    assert(onDisk.byteLength === payload.byteLength);
    for (let i = 0; i < payload.byteLength; i += 1) {
      if (onDisk[i] !== payload[i]) throw new Error("bytes differ on disk");
    }
  } finally {
    if (file !== null) {
      try {
        file.close();
      } catch {
        // Already closed by the pump path.
      }
    }
    await Deno.remove(dir, { recursive: true }).catch(() => {});
  }
});

Deno.test("tunnel: forward argv drops -N and awaits the remote readiness acknowledgement", async () => {
  const remoteSocket = "/run/user/1002/gnupg/custom/S.gpg-agent";
  const localSocket =
    "/home/pi/ops/weekly-backup-controller/.private/file-backup/gnupg/S.gpg-agent.extra";
  const args = tunnelForwardArgs(remoteSocket, localSocket);
  assert(args.includes("ExitOnForwardFailure=yes"), args.join(" "));
  assert(
    !args.includes("-N"),
    "no -N: stdin-held lifetime and natural EOF close",
  );
  const rIndex = args.indexOf("-R");
  assert(
    rIndex !== -1 && args[rIndex + 1] === `${remoteSocket}:${localSocket}`,
  );
  assert(args.includes(SOURCE_HOST));
  const remoteCommand = args.at(-1)!;
  assert(remoteCommand.includes("TUNNEL_READY"), remoteCommand);
  assert(remoteCommand.includes("cat"), remoteCommand);
  assert(
    remoteCommand.includes(
      `trap ${shellQuote(`rm -f -- ${shellQuote(remoteSocket)}`)} EXIT`,
    ),
    `the EXIT trap must remove exactly the custom source socket: ${remoteCommand}`,
  );
  if (await fsPermissionsGranted()) {
    // The trap body + path must survive remote-shell parsing even with
    // punctuation in the socket path.
    const quoted = tunnelForwardArgs(
      `/run/user/1002/gnupg/ve'rif/ier/S.gpg-agent`,
      localSocket,
    ).at(-1)!;
    const syntax = await new Deno.Command("/bin/bash", {
      args: ["-n", "-c", quoted],
    }).output();
    assert(syntax.success, new TextDecoder().decode(syntax.stderr));
  }
  let threw = false;
  try {
    tunnelForwardArgs("", localSocket);
  } catch {
    threw = true;
  }
  assert(threw, "an empty remote socket must be rejected");
});

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

/** A small synthetic ssh child: the readiness acknowledgement (or silence),
 * a stderr line, and a status that settles only when stdin is closed, like
 * the real remote `cat` exiting on EOF. `streamError` makes the readiness
 * stream reject instead of delivering the acknowledgement. `manualExit`
 * leaves the status settlement to the caller (`settleStatus`) so a test can
 * reproduce a natural child exit after readiness. */
function syntheticTunnelChild(opts: {
  ack: boolean;
  statusError?: Error;
  streamError?: Error;
  manualExit?: boolean;
}): {
  factory: TunnelChildFactory;
  argv: string[];
  stdinClosed: Promise<void>;
  status: Promise<Deno.CommandStatus>;
  statusSettled: () => boolean;
  settleStatus: (code: number) => void;
} {
  const stdinClosed = deferred<void>();
  const argv: string[] = [];
  let settled = false;
  let settle: ((code: number) => void) | undefined;
  const status = new Promise<Deno.CommandStatus>((resolve, reject) => {
    settle = (code) => {
      settled = true;
      if (opts.statusError !== undefined) {
        reject(opts.statusError);
      } else {
        resolve({
          success: code === 0,
          code,
          signal: null,
        } as Deno.CommandStatus);
      }
    };
  });
  if (!opts.manualExit) {
    void stdinClosed.promise.then(() => settle?.(0));
  }
  const factory: TunnelChildFactory = (args) => {
    argv.push(...args);
    const stdin = new WritableStream<Uint8Array>({
      write() {},
      close() {
        stdinClosed.resolve();
      },
      abort() {
        stdinClosed.resolve();
      },
    });
    const stdout = new ReadableStream<Uint8Array>({
      start(controller) {
        if (opts.streamError !== undefined) {
          controller.error(opts.streamError);
        } else if (opts.ack) {
          controller.enqueue(new TextEncoder().encode("TUNNEL_READY\n"));
        }
      },
    });
    const stderr = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("warning: synthetic\n"));
        controller.close();
      },
    });
    return { stdin, stdout, stderr, status };
  };
  return {
    factory,
    argv,
    stdinClosed: stdinClosed.promise,
    status,
    statusSettled: () => settled,
    settleStatus: (code) => settle!(code),
  };
}

Deno.test("tunnel: close proves the natural exit and the EXIT trap owns the exact socket cleanup", async () => {
  if (!(await fsPermissionsGranted())) {
    console.log("tunnel close: skipped without write/run permissions");
    return;
  }
  const remoteSocket = "/run/user/1002/gnupg/verifier/S.gpg-agent";
  const runner: RemoteRunner = (command, args) => {
    if (command !== "gpgconf") throw new Error("unexpected command");
    const text = args.join(" ");
    if (text.includes("--launch")) {
      return Promise.resolve({ code: 0, stdout: "", stderr: "" });
    }
    if (text.includes("agent-extra-socket")) {
      return Promise.resolve({
        code: 0,
        stdout: "/home/pi/keyring/S.gpg-agent.extra\n",
        stderr: "",
      });
    }
    return Promise.resolve({
      code: 0,
      stdout: "/home/pi/keyring/S.gpg-agent\n",
      stderr: "",
    });
  };
  const childFixture = syntheticTunnelChild({ ack: true });
  const dir = await Deno.makeTempDir({ prefix: "m09-tunnel-" });
  try {
    const seam = realTunnelSeam(
      runner,
      `${dir}/keyring`,
      childFixture.factory,
    );
    const started = Date.now();
    const handle = await seam.open(remoteSocket);
    assert(
      Date.now() - started < 5_000,
      "the acknowledgement must clear the readiness timer",
    );
    if (seam.current() !== handle) {
      throw new Error("the acknowledged handle must be the active one");
    }
    const remoteCommand = childFixture.argv.at(-1)!;
    assert(
      remoteCommand.includes(
        `trap ${shellQuote(`rm -f -- ${shellQuote(remoteSocket)}`)} EXIT`,
      ),
      remoteCommand,
    );
    assert(!remoteCommand.includes("sudo"), remoteCommand);
    assert(remoteCommand.includes("TUNNEL_READY"));
    assert(remoteCommand.includes("cat"));
    await seam.close();
    assert(
      childFixture.statusSettled(),
      "close must await the natural ssh exit, not a timer race",
    );
    if (seam.current() !== null) {
      throw new Error("one final close leaves no active handle");
    }
  } finally {
    await Deno.remove(dir, { recursive: true }).catch(() => {});
  }
});

Deno.test("tunnel: a close failure propagates instead of silently claiming cleanup", async () => {
  if (!(await fsPermissionsGranted())) {
    console.log("tunnel close failure: skipped without write/run permissions");
    return;
  }
  const remoteSocket = "/run/user/1002/gnupg/verifier/S.gpg-agent";
  const runner: RemoteRunner = (command, args) => {
    if (command !== "gpgconf") {
      return Promise.resolve({ code: 0, stdout: "", stderr: "" });
    }
    const text = args.join(" ");
    return Promise.resolve({
      code: 0,
      stdout: text.includes("agent-extra-socket")
        ? "/home/pi/keyring/S.gpg-agent.extra\n"
        : "/home/pi/keyring/S.gpg-agent\n",
      stderr: "",
    });
  };
  const childFixture = syntheticTunnelChild({
    ack: true,
    statusError: new Error("ssh hung on exit"),
  });
  const dir = await Deno.makeTempDir({ prefix: "m09-tunnel-fail-" });
  try {
    const seam = realTunnelSeam(
      runner,
      `${dir}/keyring`,
      childFixture.factory,
    );
    const handle = await seam.open(remoteSocket);
    assert(seam.current() === handle);
    let threw = false;
    try {
      await seam.close();
    } catch {
      threw = true;
    }
    assert(threw, "a failed tunnel exit must never be swallowed");
  } finally {
    await Deno.remove(dir, { recursive: true }).catch(() => {});
  }
});

Deno.test("tunnel: a natural child exit after readiness invalidates only its own handle and the next open creates a new tunnel", async () => {
  if (!(await fsPermissionsGranted())) {
    console.log("tunnel natural exit: skipped without write/run permissions");
    return;
  }
  const remoteSocket = "/run/user/1002/gnupg/verifier/S.gpg-agent";
  const runner: RemoteRunner = (command, args) => {
    if (command !== "gpgconf") {
      return Promise.resolve({ code: 0, stdout: "", stderr: "" });
    }
    const text = args.join(" ");
    return Promise.resolve({
      code: 0,
      stdout: text.includes("agent-extra-socket")
        ? "/home/pi/keyring/S.gpg-agent.extra\n"
        : "/home/pi/keyring/S.gpg-agent\n",
      stderr: "",
    });
  };
  const dead = syntheticTunnelChild({ ack: true, manualExit: true });
  const replacement = syntheticTunnelChild({ ack: true });
  const dir = await Deno.makeTempDir({ prefix: "m09-tunnel-exit-" });
  try {
    let spawned = 0;
    const seam = realTunnelSeam(runner, `${dir}/keyring`, (args) => {
      spawned += 1;
      return (spawned === 1 ? dead : replacement).factory(args);
    });
    const handle = await seam.open(remoteSocket);
    assert(seam.current() === handle, "the acknowledged handle is active");
    // The owned SSH transport dies after readiness (a disconnected SSH
    // exits 255 without any stdin close or signal).
    dead.settleStatus(255);
    const deadline = Date.now() + 5_000;
    while (seam.current() !== null && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 2));
    }
    assert(
      seam.current() === null,
      "a terminal child exit must invalidate the dead active handle",
    );
    const reopened = await seam.open(remoteSocket);
    assert(
      spawned === 2,
      "a later open must create a second child after the terminal exit",
    );
    assert(
      replacement.statusSettled() === false,
      "the replacement is still connected before the explicit close",
    );
    assert(seam.current() === reopened, "the replacement handle is active");
    await new Promise((resolve) => setTimeout(resolve, 25));
    assert(
      seam.current() === reopened,
      "a live tunnel stays open until an explicit close",
    );
    await seam.close();
    assert(seam.current() === null);
    assert(
      replacement.statusSettled(),
      "the explicit close proves the replacement natural exit",
    );
  } finally {
    await Deno.remove(dir, { recursive: true }).catch(() => {});
  }
});

Deno.test("tunnel: readiness rejection closes stdin, awaits the natural exit and leaves no active handle", async () => {
  if (!(await fsPermissionsGranted())) {
    console.log(
      "tunnel readiness rejection: skipped without write/run permissions",
    );
    return;
  }
  const remoteSocket = "/run/user/1002/gnupg/verifier/S.gpg-agent";
  const runner: RemoteRunner = (command, args) => {
    if (command !== "gpgconf") {
      return Promise.resolve({ code: 0, stdout: "", stderr: "" });
    }
    const text = args.join(" ");
    return Promise.resolve({
      code: 0,
      stdout: text.includes("agent-extra-socket")
        ? "/home/pi/keyring/S.gpg-agent.extra\n"
        : "/home/pi/keyring/S.gpg-agent\n",
      stderr: "",
    });
  };
  const streamError = new Error("ssh closed the readiness stream");
  const childFixture = syntheticTunnelChild({
    ack: false,
    streamError,
  });
  const dir = await Deno.makeTempDir({ prefix: "m09-tunnel-reject-" });
  try {
    const seam = realTunnelSeam(
      runner,
      `${dir}/keyring`,
      childFixture.factory,
    );
    let threw: unknown = null;
    try {
      await seam.open(remoteSocket);
    } catch (error) {
      threw = error;
    }
    assert(
      threw instanceof Error && threw.message.includes("readiness stream"),
      `the original readiness stream error must propagate: ${String(threw)}`,
    );
    await childFixture.stdinClosed;
    await Promise.race([
      childFixture.status,
      new Promise((_resolve) => setTimeout(() => {}, 10_000)),
    ]).catch(() => {});
    assert(
      childFixture.statusSettled(),
      "the owned child must be closed (stdin EOF) and awaited before the throw",
    );
    if (seam.current() !== null) {
      throw new Error("a rejected open leaves no active handle");
    }
  } finally {
    await Deno.remove(dir, { recursive: true }).catch(() => {});
  }
});

Deno.test("tunnel: readiness precedes launch and the handle survives poll steps", async () => {
  const fixture = generationFixture(17, WINDOW_START);
  const state = stateWithJob(fixture, "WORKER_TERMINAL", {
    workerStatus: workerPendingStatus(fixture, INVOCATION_A),
    resultSha256: "77".repeat(32),
  });
  const h = harness({ now: new Date(WINDOW_START + 60_000) });
  const next = await stepBackupController(state, h.deps, h.deps.now());
  assert(next.job!.phase === "VERIFIER_LAUNCHED");
  const openAt = h.events.findIndex((entry) =>
    entry.startsWith("tunnel:open:")
  );
  const launchAt = h.events.findIndex((entry) => entry.startsWith("launch:"));
  assert(openAt !== -1 && launchAt !== -1 && openAt < launchAt);
  assert(h.tunnelOpen(), "the tunnel must stay open after a detached launch");
  assert(
    h.tunnelCloses() === 0,
    "no immediate close after the verifier launch",
  );
  const running = await stepBackupController(next, h.deps, h.deps.now());
  assert(running.job!.phase === "VERIFIER_RUNNING");
  assert(h.tunnelOpen());
  assert(h.tunnelCloses() === 0);
  assert(h.tunnels.length === 1, "one tunnel for the same verifier invocation");
});

Deno.test("tunnel: controller exit closes the handle before returning", async () => {
  const fixture = generationFixture(18, WINDOW_START);
  const state = stateWithJob(fixture, "FAILED", {
    failure: { code: "X", atUtc: iso(WINDOW_START + 1000) },
  });
  const h = harness({ now: new Date(WINDOW_START + 60_000) });
  await h.deps.private.write(CONTROLLER_STATE_PATH, state);
  await h.deps.tunnel.open("/run/user/1002/gnupg/custom/S.gpg-agent");
  assert(h.tunnelOpen());
  const report = await runBackblazeCycle(h.deps, 3);
  assert(report.status.startsWith("B2_BACKUP_FAILED"));
  assert(h.tunnelCloses() === 1, "exactly one final close");
  assert(!h.tunnelOpen());
});

Deno.test("tunnel: controller cleanup failure rejects a healthy completed run", async () => {
  const fixture = generationFixture(19, WINDOW_START);
  const state = {
    ...stateWithJob(fixture, "COMPLETE"),
    catalog: [catalogEntry(fixture, WINDOW_START + 1000)],
  };
  const h = harness({ now: new Date(WINDOW_START + 60_000) });
  await h.deps.private.write(CONTROLLER_STATE_PATH, state);
  const before = JSON.stringify(state);
  const closeError = new Error("ssh failure with SECRET_TUNNEL_DETAIL");
  h.deps.tunnel.close = () => Promise.reject(closeError);
  let thrown: unknown;
  try {
    await runBackblazeCycle(h.deps, 1);
  } catch (error) {
    thrown = error;
  }
  assert(
    thrown instanceof Error &&
      thrown.message === "Task tunnel closure could not be proved",
    "cleanup failure must reach the CLI boundary without raw SSH details",
  );
  const report = h.privateMap.get(
    ".private/reports/backblaze-file-backup.json",
  ) as WatchdogAssessment;
  assert(
    report.healthy === false,
    "cleanup failure must replace healthy status",
  );
  assert(report.status.includes("TUNNEL_CLOSE_FAILED"), report.status);
  assert(
    JSON.stringify(h.privateMap.get(CONTROLLER_STATE_PATH)) === before,
    "the accepted job and receipt catalog must remain unchanged",
  );
  assert(h.launches.length === 0 && h.store.removed.length === 0);
  assert(!h.logs.some((message) => message.includes("SECRET_TUNNEL_DETAIL")));
});

Deno.test("tunnel: controller cleanup failure preserves an existing cycle error", async () => {
  const fixture = generationFixture(20, WINDOW_START);
  const state = stateWithJob(fixture, "COMPLETE");
  const h = harness({ now: new Date(WINDOW_START + 60_000) });
  await h.deps.private.write(CONTROLLER_STATE_PATH, state);
  const cycleError = new Error("primary report write failure");
  h.deps.private.write = () => Promise.reject(cycleError);
  h.deps.tunnel.close = () => Promise.reject(new Error("SECRET_TUNNEL_DETAIL"));
  let thrown: unknown;
  try {
    await runBackblazeCycle(h.deps, 1);
  } catch (error) {
    thrown = error;
  }
  assert(
    thrown === cycleError,
    "the cleanup error must not mask the cycle error",
  );
  assert(!h.logs.some((message) => message.includes("SECRET_TUNNEL_DETAIL")));
});

Deno.test("cycle: a step error after a durable bind resumes instead of failing", async () => {
  const fixture = generationFixture(22, WINDOW_START);
  const state = stateWithJob(fixture, "WORKER_LAUNCHED");
  const observed = (): ObservedUnit => ({
    props: new Map<string, string>([
      ["LoadState", "loaded"],
      ["ActiveState", "active"],
      ["SubState", "running"],
      ["Result", "success"],
      ["MainPID", "123"],
      ["ControlPID", "0"],
      ["InvocationID", INVOCATION_A],
    ]),
    status: null,
    lockFree: false,
    reachable: true,
  });
  const runningStatus = {
    ...workerPendingStatus(fixture, INVOCATION_A),
    state: "CAPTURING",
    finishedAtUtc: null,
    updatedAtUtc: iso(WINDOW_START + 20_000),
    heartbeatAtUtc: iso(WINDOW_START + 20_000),
  };
  const h = harness({
    now: new Date(WINDOW_START + 60_000),
    gateValue: {
      ...deriveVerifierGate(fixture.request, fixture.requestSha256),
      unitName: workerUnitName(fixture.generation),
      unitInvocationId: null,
    },
    observed,
    rootResponder: (script) =>
      script.includes("status.json")
        ? { code: 0, stdout: JSON.stringify(runningStatus), stderr: "" }
        : undefined,
  });
  await h.deps.private.write(CONTROLLER_STATE_PATH, state);
  // Commit the gate-binding persist, then fail the step as the controller
  // would on an IO error AFTER the durable write.
  const originalWrite = h.deps.private.write.bind(h.deps.private);
  let failedOnce = false;
  h.deps.private.write = (path, value) => {
    const record = value as Record<string, unknown>;
    const job = record?.job as Record<string, unknown> | undefined;
    if (
      !failedOnce && path === CONTROLLER_STATE_PATH &&
      job?.workerInvocationId === INVOCATION_A
    ) {
      failedOnce = true;
      return originalWrite(path, value).then(() => {
        throw new Error("io error after durable commit");
      });
    }
    return originalWrite(path, value);
  };
  const report = await runBackblazeCycle(h.deps, 4);
  assert(
    report.status.startsWith("B2_BACKUP_INCOMPLETE"),
    `${report.status} events=${h.events.join("|")}`,
  );
  const persisted = h.privateMap.get(CONTROLLER_STATE_PATH);
  const stateAfter = JSON.parse(
    persisted instanceof Uint8Array
      ? new TextDecoder().decode(persisted)
      : JSON.stringify(persisted),
  );
  assert(
    stateAfter.job.workerInvocationId === INVOCATION_A,
    "the saved gate binding must survive the step error",
  );
  assert(stateAfter.job.phase === "WORKER_RUNNING");
  assert(
    stateAfter.job.failure === undefined,
    "no terminal FAILED on uncertainty",
  );
  assert(h.tunnels.length === 0);
});

Deno.test("acceptance: idempotent replay keeps one catalog entry and the accepted state", async () => {
  const fixture = generationFixture(19, WINDOW_START);
  const receiptText = JSON.stringify(fixture.receipt);
  const receiptSha256 = sha256HexSync(new TextEncoder().encode(receiptText));
  const status = verifierAcceptedStatus(fixture, INVOCATION_B, receiptSha256);
  const base = stateWithJob(fixture, "VERIFIER_RUNNING", {
    verifierInvocationId: INVOCATION_B,
    verifierStatus: status,
  });
  // The durable catalog already holds this generation: a crash after the
  // accept persisted but before the ACCEPTED phase transition.
  const state = validateControllerState({
    schemaVersion: 1,
    catalog: [catalogEntry(fixture, WINDOW_START + 1000)],
    job: base.job,
  });
  const gate = {
    ...deriveVerifierGate(fixture.request, fixture.requestSha256),
    unitName: verifyUnitName(fixture.generation),
    unitInvocationId: INVOCATION_B,
  };
  const options: HarnessOptions = {
    now: new Date(WINDOW_START + 60_000),
    gateValue: gate,
    observed: () => terminalObserved(status),
    rootResponder: (script) =>
      !isSweepScript(script) && script.includes("receipt.json")
        ? { code: 0, stdout: receiptText, stderr: "" }
        : undefined,
    seedPrivate: (map) => {
      map.set(
        `${PIP_JOB_EVIDENCE_PATH}/${fixture.jobId}/result.json`,
        new TextEncoder().encode(JSON.stringify(fixture.workerResult)),
      );
    },
  };
  const h = harness(options);
  const accepted = await stepBackupController(state, h.deps, h.deps.now());
  assert(accepted.job!.phase === "ACCEPTED");
  assert(accepted.catalog.length === 1, "the replay must not duplicate");
  assert(
    accepted.catalog[0].index.generation === fixture.generation,
    "the original accepted generation is preserved",
  );
});

/** A failed systemd proof observation (failed/failed with exit-code). */
function failedTerminalObserved(
  status: Record<string, unknown>,
): ObservedUnit {
  const props = new Map<string, string>([
    ["LoadState", "loaded"],
    ["ActiveState", "failed"],
    ["SubState", "failed"],
    ["Result", "exit-code"],
    ["MainPID", "0"],
    ["ControlPID", "0"],
    ["ControlGroup", ""],
    ["InvocationID", String(status.invocationId)],
  ]);
  return { props, status, lockFree: true, reachable: true };
}

/** The live expiry shape: the immutable deadline passed, systemd stopped the
 * unit with Result=timeout, and the source status is preserved in a known
 * nonterminal state with the original null finishedAtUtc. */
function workerUploadingStatus(
  fixture: GenerationFixture,
  invocationId: string,
): Record<string, unknown> {
  const request = fixture.request;
  const started = Date.parse(request.requestedAtUtc) + 1000;
  const lastBeat = Date.parse(request.deadlineAtUtc) - 60_000;
  return {
    schemaVersion: 1,
    jobId: request.jobId,
    periodKey: request.periodKey,
    generation: request.generation,
    requestSha256: fixture.requestSha256,
    requestedAtUtc: request.requestedAtUtc,
    deadlineAtUtc: request.deadlineAtUtc,
    invocationId,
    state: "UPLOADING",
    startedAtUtc: iso(started),
    updatedAtUtc: iso(lastBeat),
    heartbeatAtUtc: iso(lastBeat - 1_000),
    finishedAtUtc: null,
  };
}

/** Exact authoritative unit death: timed out, failed/failed, zero PIDs, an
 * empty control group with unset tasks, and a free source lock. */
function timeoutObserved(
  invocationId: string,
  overrides: Record<string, string> = {},
): ObservedUnit {
  const props = new Map<string, string>([
    ["LoadState", "loaded"],
    ["ActiveState", "failed"],
    ["SubState", "failed"],
    ["Result", "timeout"],
    ["MainPID", "0"],
    ["ControlPID", "0"],
    ["ControlGroup", ""],
    ["TasksCurrent", "[not set]"],
    ["InvocationID", invocationId],
  ]);
  for (const [key, value] of Object.entries(overrides)) props.set(key, value);
  return { props, status: null, lockFree: true, reachable: true };
}

function orphanedWorkerGate(
  fixture: GenerationFixture,
  reason: OrphanReason = "TERMINAL_PROOF_MISSING",
): BackupControllerGate {
  return {
    ...deriveVerifierGate(fixture.request, fixture.requestSha256),
    unitName: workerUnitName(fixture.generation),
    unitInvocationId: INVOCATION_A,
    state: "orphaned",
    orphanReason: reason,
  };
}

/** The durable FAILED state left behind after the deadline orphaning. */
function failedDeadlineState(
  fixture: GenerationFixture,
  workerStatus: Record<string, unknown>,
): ControllerState {
  return validateControllerState({
    schemaVersion: 1,
    catalog: [],
    job: {
      ...stateWithJob(fixture, "FAILED", {
        workerStatus,
        workerInvocationId: INVOCATION_A,
        failure: {
          code: "ORPHANED_TERMINAL_PROOF_MISSING",
          atUtc: iso(Date.parse(fixture.request.deadlineAtUtc) + 30_000),
        },
      }).job!,
    },
  });
}

Deno.test("orchestration: a surviving worker gate after the WORKER_TERMINAL persist is revalidated and cleared before the verifier launch", async () => {
  const fixture = generationFixture(40, WINDOW_START);
  const workerStatus = workerPendingStatus(fixture, INVOCATION_A);
  // The state the controller persisted BEFORE removing the worker gate:
  // a crash in that exact window resumes here.
  const state = stateWithJob(fixture, "WORKER_TERMINAL", {
    workerStatus,
    workerInvocationId: INVOCATION_A,
    resultSha256: "77".repeat(32),
  });
  const gate = {
    ...deriveVerifierGate(fixture.request, fixture.requestSha256),
    unitName: workerUnitName(fixture.generation),
    unitInvocationId: INVOCATION_A,
  };
  const h = harness({
    now: new Date(WINDOW_START + 60_000),
    gateValue: gate,
    observed: () => terminalObserved(workerStatus),
  });
  const next = await stepBackupController(state, h.deps, h.deps.now());
  assert(
    next.job!.phase === "VERIFIER_LAUNCHED",
    `phase=${next.job!.phase}`,
  );
  assert(next.job!.failure === undefined, "no false failure on resume");
  const clearAt = h.events.indexOf("gate:clear");
  const createAt = h.events.indexOf("gate:create");
  const launchAt = h.events.findIndex((entry) => entry.startsWith("launch:"));
  assert(
    clearAt !== -1 && clearAt < createAt && createAt < launchAt,
    `fresh proof clears the surviving gate before the verifier is created: ${
      h.events.join("|")
    }`,
  );
  assert(h.launches.length === 1, "the worker unit is never relaunched");
  assert(
    h.launches[0].unitName.startsWith("arch-vps-b2-verify-"),
    h.launches[0].unitName,
  );
  assert(h.tunnels.length === 1);
});

Deno.test("orchestration: a transient verifier setup transport failure stays resumable in WORKER_TERMINAL with its exact gate", async () => {
  const fixture = generationFixture(45, WINDOW_START);
  const state = stateWithJob(fixture, "WORKER_TERMINAL", {
    workerStatus: workerPendingStatus(fixture, INVOCATION_A),
    resultSha256: "77".repeat(32),
  });
  let resolves = 0;
  const h = harness({
    now: new Date(WINDOW_START + 60_000),
    socketResolver: () => {
      resolves += 1;
      if (resolves === 1) return Promise.reject(new Error("transport down"));
      return Promise.resolve({
        socket: "/run/user/1002/gnupg/custom/S.gpg-agent",
        defaultSocket: "/run/user/1002/gnupg/S.gpg-agent",
      });
    },
  });
  const launches = h.launches;
  const assertLaunchCount = (expected: number, message: string): void => {
    if (launches.length !== expected) throw new Error(message);
  };
  const first = await stepBackupController(state, h.deps, h.deps.now());
  assert(
    first.job!.phase === "WORKER_TERMINAL",
    `a transient failure stays on the same phase: ${first.job!.phase}`,
  );
  assert(
    first.job!.failure === undefined,
    "no false FAILED on a transient setup transport failure",
  );
  assertLaunchCount(0, "no verifier launch before a resolved transport");
  assert(
    h.gate.value !== null && h.gate.value.jobId === fixture.request.jobId &&
      h.gate.value.unitName === verifyUnitName(fixture.generation) &&
      h.gate.value.state === "active",
    "the exact verifier gate survives the transient failure",
  );
  const second = await stepBackupController(first, h.deps, h.deps.now());
  assert(
    second.job!.phase === "VERIFIER_LAUNCHED",
    `the restored transport completes setup: ${second.job!.phase}`,
  );
  assert(second.job!.failure === undefined);
  assert(second.job!.envelope.request.jobId === fixture.request.jobId);
  assertLaunchCount(
    1,
    "exactly one verifier invocation, never a worker relaunch",
  );
  assert(
    launches[0].unitName === verifyUnitName(fixture.generation),
    launches[0].unitName,
  );
  assert(
    h.tunnels.length === 1,
    "the tunnel opens only after the transport returns",
  );
  // The run-level view must never produce a B2_BACKUP_FAILED report either.
  const report = await runBackblazeCycle(h.deps, 2);
  assert(
    report.status.startsWith("B2_BACKUP_INCOMPLETE") &&
      !report.status.includes("FAILED"),
    `no false FAILED report: ${report.status}`,
  );
  assertLaunchCount(1, "the resume never relaunches the verifier");
});

Deno.test("orchestration: an absent verifier invocation (empty or missing InvocationID) behind an already-open tunnel still launches exactly once", async () => {
  const fixture = generationFixture(33, WINDOW_START);
  // REAL VPS observation: a named but absent unit answers reachable=true
  // with LoadState=not-found and either an empty InvocationID or the
  // property missing entirely. Neither is a running invocation: the open
  // tunnel reconcile must not claim VERIFIER_LAUNCHED and skip the launch.
  const absentProps: Map<string, string>[] = [
    new Map<string, string>([
      ["LoadState", "not-found"],
      ["ActiveState", "inactive"],
      ["SubState", "dead"],
      ["Result", ""],
      ["MainPID", "0"],
      ["ControlPID", "0"],
      ["InvocationID", ""],
    ]),
    new Map<string, string>([
      ["LoadState", "not-found"],
      ["ActiveState", "inactive"],
      ["SubState", "dead"],
      ["Result", ""],
      ["MainPID", "0"],
      ["ControlPID", "0"],
    ]),
  ];
  for (const props of absentProps) {
    const state = stateWithJob(fixture, "WORKER_TERMINAL", {
      workerStatus: workerPendingStatus(fixture, INVOCATION_A),
      resultSha256: "77".repeat(32),
    });
    const h = harness({
      now: new Date(WINDOW_START + 60_000),
      gateValue: deriveVerifierGate(fixture.request, fixture.requestSha256),
      observed: (unitName) =>
        unitName.startsWith("arch-vps-b2-verify-")
          ? { props, status: null, lockFree: false, reachable: true }
          : {
            props: new Map(),
            status: null,
            lockFree: false,
            reachable: false,
          },
    });
    await h.deps.tunnel.open("/run/user/1002/gnupg/custom/S.gpg-agent");
    const next = await stepBackupController(state, h.deps, h.deps.now());
    assert(
      next.job!.phase === "VERIFIER_LAUNCHED",
      `the intended launch proceeds, never a false resume: ${next.job!.phase}`,
    );
    assert(next.job!.failure === undefined, "no false failure on the absence");
    assert(
      h.launches.length === 1,
      "the intended verifier launch happens exactly once",
    );
    assert(
      h.launches[0].unitName === verifyUnitName(fixture.generation),
      h.launches[0].unitName,
    );
    assert(
      h.gate.value !== null &&
        h.gate.value.state === "active" &&
        h.gate.value.jobId === fixture.request.jobId &&
        h.gate.value.unitName === verifyUnitName(fixture.generation) &&
        h.gate.value.unitInvocationId === null,
      "the exact saved verifier gate survives unbound",
    );
    assert(
      !h.events.includes("gate:create"),
      "the saved gate is never replaced",
    );
  }
});

Deno.test("orchestration: a real existing verifier invocation behind an already-open tunnel resumes with no new launch and binds the same id", async () => {
  const fixture = generationFixture(34, WINDOW_START);
  const state = stateWithJob(fixture, "WORKER_TERMINAL", {
    workerStatus: workerPendingStatus(fixture, INVOCATION_A),
    resultSha256: "77".repeat(32),
  });
  const h = harness({
    now: new Date(WINDOW_START + 60_000),
    gateValue: deriveVerifierGate(fixture.request, fixture.requestSha256),
    observed: (unitName) =>
      unitName.startsWith("arch-vps-b2-verify-")
        ? {
          props: new Map<string, string>([
            ["LoadState", "loaded"],
            ["ActiveState", "active"],
            ["SubState", "running"],
            ["Result", "success"],
            ["MainPID", "123"],
            ["ControlPID", "0"],
            ["InvocationID", INVOCATION_B],
          ]),
          status: null,
          lockFree: false,
          reachable: true,
        }
        : {
          props: new Map(),
          status: null,
          lockFree: false,
          reachable: false,
        },
  });
  await h.deps.tunnel.open("/run/user/1002/gnupg/custom/S.gpg-agent");
  const first = await stepBackupController(state, h.deps, h.deps.now());
  assert(
    first.job!.phase === "VERIFIER_LAUNCHED",
    `a real existing unit resumes as launched: ${first.job!.phase}`,
  );
  assert(h.launches.length === 0, "no new launch for a real invocation");
  assert(
    h.gate.value !== null && h.gate.value.state === "active",
    "the exact verifier gate is never replaced or cleared",
  );
  const second = await stepBackupController(first, h.deps, h.deps.now());
  assert(
    second.job!.phase === "VERIFIER_RUNNING",
    `phase=${second.job!.phase}`,
  );
  assert(
    second.job!.verifierInvocationId === INVOCATION_B,
    "the exact existing invocation binds",
  );
  assert(
    h.launches.length === 0,
    "the reconcile must never assume a second launch is needed",
  );
});

Deno.test("orchestration: a malformed nonempty verifier invocation fails closed without any launch or bind", async () => {
  const fixture = generationFixture(35, WINDOW_START);
  const state = stateWithJob(fixture, "WORKER_TERMINAL", {
    workerStatus: workerPendingStatus(fixture, INVOCATION_A),
    resultSha256: "77".repeat(32),
  });
  const h = harness({
    now: new Date(WINDOW_START + 60_000),
    gateValue: deriveVerifierGate(fixture.request, fixture.requestSha256),
    observed: (unitName) =>
      unitName.startsWith("arch-vps-b2-verify-")
        ? {
          props: new Map<string, string>([
            ["LoadState", "loaded"],
            ["ActiveState", "active"],
            ["SubState", "running"],
            ["Result", "success"],
            ["MainPID", "123"],
            ["ControlPID", "0"],
            ["InvocationID", "not-a-real-invocation-id"],
          ]),
          status: null,
          lockFree: false,
          reachable: true,
        }
        : {
          props: new Map(),
          status: null,
          lockFree: false,
          reachable: false,
        },
  });
  await h.deps.tunnel.open("/run/user/1002/gnupg/custom/S.gpg-agent");
  let threw = false;
  try {
    await stepBackupController(state, h.deps, h.deps.now());
  } catch {
    threw = true;
  }
  assert(threw, "a malformed nonempty invocation must fail closed");
  assert(h.launches.length === 0, "no launch may follow a malformed identity");
  assert(
    h.gate.value !== null && h.gate.value.unitInvocationId === null,
    "the gate is never silently bound to a malformed identity",
  );
});

Deno.test("orchestration: a lost verifier launch transport response reconciles the exact unit before any second launch", async () => {
  const fixture = generationFixture(47, WINDOW_START);
  const state = stateWithJob(fixture, "WORKER_TERMINAL", {
    workerStatus: workerPendingStatus(fixture, INVOCATION_A),
    resultSha256: "77".repeat(32),
  });
  let launchesAttempted = 0;
  const verifierObservation: ObservedUnit = {
    props: new Map<string, string>([
      ["LoadState", "loaded"],
      ["ActiveState", "active"],
      ["SubState", "running"],
      ["Result", "success"],
      ["MainPID", "123"],
      ["ControlPID", "0"],
      ["InvocationID", INVOCATION_B],
    ]),
    status: null,
    lockFree: false,
    reachable: true,
  };
  const h = harness({
    now: new Date(WINDOW_START + 60_000),
    observed: (unitName) =>
      unitName.startsWith("arch-vps-b2-verify-")
        ? verifierObservation
        : { props: new Map(), status: null, lockFree: false, reachable: false },
    launchUnitOverride: () => {
      launchesAttempted += 1;
      return Promise.reject(new Error("launch response lost"));
    },
  });
  const first = await stepBackupController(state, h.deps, h.deps.now());
  assert(
    first.job!.phase === "VERIFIER_LAUNCHED",
    `a confirmed existing unit resumes as launched: ${first.job!.phase}`,
  );
  assert(
    first.job!.failure === undefined,
    "no false FAILED on launch uncertainty",
  );
  assert(launchesAttempted === 1, "one launch attempt");
  assert(
    h.gate.value !== null &&
      h.gate.value.unitName === verifyUnitName(fixture.generation) &&
      h.gate.value.state === "active",
    "the exact verifier gate is never replaced or cleared",
  );
  const second = await stepBackupController(first, h.deps, h.deps.now());
  assert(
    second.job!.phase === "VERIFIER_RUNNING",
    `phase=${second.job!.phase}`,
  );
  assert(
    second.job!.verifierInvocationId === INVOCATION_B,
    "the exact existing named unit binds the invocation",
  );
  assert(
    launchesAttempted === 1,
    "the reconcile must never assume a second launch is needed",
  );
});

Deno.test("orchestration: a surviving verifier gate after the ACCEPTED persist is revalidated and cleared before pruning", async () => {
  const fixture = generationFixture(41, WINDOW_START);
  const receiptText = JSON.stringify(fixture.receipt);
  const receiptSha256 = sha256HexSync(new TextEncoder().encode(receiptText));
  const status = verifierAcceptedStatus(fixture, INVOCATION_B, receiptSha256);
  // The single recoverable acceptance state: catalog + ACCEPTED in one
  // durable write, with the verifier gate still alive (crash before clear).
  const state = validateControllerState({
    schemaVersion: 1,
    catalog: [catalogEntry(fixture, WINDOW_START + 1000)],
    job: {
      ...stateWithJob(fixture, "ACCEPTED", {
        verifierStatus: status,
        verifierInvocationId: INVOCATION_B,
        workerInvocationId: INVOCATION_A,
      }).job!,
    },
  });
  const gate = {
    ...deriveVerifierGate(fixture.request, fixture.requestSha256),
    unitName: verifyUnitName(fixture.generation),
    unitInvocationId: INVOCATION_B,
  };
  const h = harness({
    now: new Date(WINDOW_START + 60_000),
    gateValue: gate,
    observed: () => terminalObserved(status),
    versions: inventoryFor([fixture]),
    seedPrivate: (map) => {
      map.set(
        `${PIP_JOB_EVIDENCE_PATH}/${fixture.jobId}/result.json`,
        new TextEncoder().encode(JSON.stringify(fixture.workerResult)),
      );
    },
  });
  let final = state;
  for (let step = 0; step < 8; step += 1) {
    final = await stepBackupController(final, h.deps, h.deps.now());
    if (["COMPLETE", "FAILED"].includes(final.job!.phase)) break;
  }
  assert(final.job!.phase === "COMPLETE", `phase=${final.job!.phase}`);
  assert(final.job!.failure === undefined, "no false failure on resume");
  assert(final.catalog.length === 1, "exactly one catalog entry stays");
  assert(
    final.catalog[0].index.generation === fixture.generation,
    "the accepted generation is preserved, never duplicated",
  );
  assert(h.gate.value === null, "the surviving gate is cleared before prune");
  const clearAt = h.events.indexOf("gate:clear");
  const firstRemoval = h.events.findIndex((entry) =>
    entry.startsWith("remove:")
  );
  assert(
    clearAt !== -1 && (firstRemoval === -1 || clearAt < firstRemoval),
    "the gate is cleared before any prune removal",
  );
  assert(h.store.removed.length === 0, "nothing pruned for one generation");
});

Deno.test("orchestration: a foreign or mismatched surviving gate never clears and blocks the resume", async () => {
  const fixture = generationFixture(42, WINDOW_START);
  const foreign = generationFixture(43, WINDOW_START + 1000);
  const workerStatus = workerPendingStatus(fixture, INVOCATION_A);
  const state = stateWithJob(fixture, "WORKER_TERMINAL", {
    workerStatus,
    workerInvocationId: INVOCATION_A,
    resultSha256: "77".repeat(32),
  });
  // The gate carries the foreign job identity but claims this worker unit.
  const foreignGate = {
    ...deriveVerifierGate(foreign.request, foreign.requestSha256),
    unitName: workerUnitName(fixture.generation),
    unitInvocationId: INVOCATION_A,
  };
  const h = harness({
    now: new Date(WINDOW_START + 60_000),
    gateValue: foreignGate,
    observed: () => terminalObserved(workerStatus),
  });
  let threw = false;
  try {
    await stepBackupController(state, h.deps, h.deps.now());
  } catch {
    threw = true;
  }
  assert(threw, "a foreign gate must fail closed");
  assert(h.gate.value !== null, "the foreign gate is never cleared");
  assert(!h.events.includes("gate:clear"));
  assert(h.launches.length === 0, "no launch may follow a foreign gate");
});

Deno.test("orchestration: a failed terminal unit resume revalidates and clears its surviving gate without losing failure evidence", async () => {
  const fixture = generationFixture(44, WINDOW_START);
  const raw = workerPendingStatus(fixture, INVOCATION_A);
  delete raw.resultSha256;
  const failedStatus = {
    ...raw,
    state: "FAILED",
    errorCode: "CAPTURE_FAILED",
  };
  const state = validateControllerState({
    schemaVersion: 1,
    catalog: [],
    job: {
      ...stateWithJob(fixture, "FAILED", {
        workerStatus: failedStatus,
        workerInvocationId: INVOCATION_A,
        failure: {
          code: "CAPTURE_FAILED",
          atUtc: iso(WINDOW_START + 60_000),
        },
      }).job!,
    },
  });
  const gate = {
    ...deriveVerifierGate(fixture.request, fixture.requestSha256),
    unitName: workerUnitName(fixture.generation),
    unitInvocationId: INVOCATION_A,
  };
  const h = harness({
    now: new Date(WINDOW_START + 60_000),
    gateValue: gate,
    observed: () => failedTerminalObserved(failedStatus),
  });
  const after = await stepBackupController(state, h.deps, h.deps.now());
  assert(after.job!.phase === "FAILED");
  assert(
    after.job!.failure!.code === "CAPTURE_FAILED",
    "the original failure evidence is preserved",
  );
  assert(
    h.gate.value === null,
    "the failed terminal gate is cleared on resume",
  );
  assert(h.events.includes("gate:clear"));
  assert(h.launches.length === 0);
});

Deno.test("orchestration: an expired timeout orphaned gate reconciles with the preserved nonterminal status and no receipt", async () => {
  const fixture = generationFixture(46, WINDOW_START);
  const status = workerUploadingStatus(fixture, INVOCATION_A);
  const now = new Date(Date.parse(fixture.request.deadlineAtUtc) + 60_000);
  const state = failedDeadlineState(fixture, status);
  const h = harness({
    now,
    gateValue: orphanedWorkerGate(fixture),
    observed: () => timeoutObserved(INVOCATION_A),
  });
  const after = await stepBackupController(state, h.deps, h.deps.now());
  assert(after.job!.phase === "FAILED", `phase=${after.job!.phase}`);
  assert(
    after.job!.failure!.code === "ORPHANED_TERMINAL_PROOF_MISSING",
    `failure=${after.job!.failure!.code}`,
  );
  assert(
    after.catalog.length === 0,
    "reconciliation never invents an accepted receipt",
  );
  assert(h.gate.value === null, "the orphaned gate is reconciled and removed");
  assert(h.events.includes("gate:clear"), h.events.join("|"));
  assert(
    h.logs.some((line) => line.includes("Reconciled expired-timeout gate")),
    `the reconciliation is classified in the log: ${h.logs.join("|")}`,
  );
  assert(h.launches.length === 0, "reconciliation never launches a unit");
  assert(h.store.removed.length === 0, "no cloud object is touched");
  assert(
    JSON.stringify(after.job!.workerStatus) === JSON.stringify(status),
    "the original nonterminal source status is preserved verbatim",
  );
  assert(
    after.job!.envelope.requestSha256 === state.job!.envelope.requestSha256 &&
      after.job!.envelope.request.deadlineAtUtc ===
        state.job!.envelope.request.deadlineAtUtc,
    "the immutable request hash and deadline are preserved",
  );
});

Deno.test("orchestration: expired reconciliation rejects signal, unreachable, foreign orphan, busy lock and running-unit shapes", async () => {
  const fixture = generationFixture(47, WINDOW_START);
  const status = workerUploadingStatus(fixture, INVOCATION_A);
  const now = new Date(Date.parse(fixture.request.deadlineAtUtc) + 60_000);
  const failed = (): ControllerState => failedDeadlineState(fixture, status);
  const cases: {
    name: string;
    gate: BackupControllerGate;
    observed: (unitName: string, jobId: string) => ObservedUnit;
  }[] = [
    {
      name: "operator-kill signal result",
      gate: orphanedWorkerGate(fixture),
      observed: () => timeoutObserved(INVOCATION_A, { Result: "signal" }),
    },
    {
      name: "unreachable unit",
      gate: orphanedWorkerGate(fixture),
      observed: () => ({
        props: new Map(),
        status: null,
        lockFree: false,
        reachable: false,
      }),
    },
    {
      name: "foreign orphan reason",
      gate: orphanedWorkerGate(fixture, "UNIT_IDENTITY_MISMATCH"),
      observed: () => timeoutObserved(INVOCATION_A),
    },
    {
      name: "busy source lock",
      gate: orphanedWorkerGate(fixture),
      observed: () => ({ ...timeoutObserved(INVOCATION_A), lockFree: false }),
    },
    {
      name: "still-running unit",
      gate: orphanedWorkerGate(fixture),
      observed: () =>
        timeoutObserved(INVOCATION_A, {
          ActiveState: "active",
          SubState: "running",
          Result: "success",
        }),
    },
  ];
  for (const entry of cases) {
    const h = harness({
      now,
      gateValue: entry.gate,
      observed: entry.observed,
    });
    const after = await stepBackupController(failed(), h.deps, h.deps.now());
    assert(after.job!.phase === "FAILED", entry.name);
    assert(h.gate.value !== null, `${entry.name}: the gate must survive`);
    assert(
      !h.events.includes("gate:clear"),
      `${entry.name}: no clear may occur`,
    );
    assert(h.launches.length === 0, entry.name);
  }
  // A saved terminal status on an orphaned gate keeps the previous strict
  // rejection; only the preserved-nonterminal expiry shape is reconcilable.
  const terminalStatus = workerPendingStatus(fixture, INVOCATION_A);
  const terminalState = validateControllerState({
    schemaVersion: 1,
    catalog: [],
    job: {
      ...stateWithJob(fixture, "FAILED", {
        workerStatus: terminalStatus,
        workerInvocationId: INVOCATION_A,
        failure: {
          code: "ORPHANED_TERMINAL_PROOF_MISSING",
          atUtc: iso(now.getTime() - 30_000),
        },
      }).job!,
    },
  });
  const terminal = harness({
    now,
    gateValue: orphanedWorkerGate(fixture),
    observed: () => failedTerminalObserved(terminalStatus),
  });
  await stepBackupController(terminalState, terminal.deps, terminal.deps.now());
  assert(terminal.gate.value !== null, "terminal-status orphan stays strict");
  assert(!terminal.events.includes("gate:clear"));
});

Deno.test("orchestration: current-period accepted catch-up capture prevents another job", async () => {
  const fixture = generationFixture(24, WINDOW_START - 30 * 60_000);
  const closed = validateControllerState({
    schemaVersion: 1,
    catalog: [catalogEntry(fixture, WINDOW_START + 3_600_000)],
    job: {
      ...stateWithJob(fixture, "COMPLETE").job!,
      envelope: buildRequestEnvelope({
        jobUuid: fixture.generation.slice("generation-".length),
        periodKey: "2026-08-30",
        requestedAtUtc: fixture.request.requestedAtUtc,
        recipientSha256: RECIPIENT_SHA256,
        recipientFingerprint: RECIPIENT_FINGERPRINT,
        sourceRevision: REVISION,
        sourceConfigSha256: SOURCE_CONFIG_SHA256,
      }),
    },
  });
  const h = harness({
    now: new Date(WINDOW_START + 2 * 3_600_000),
    seedPrivate: (map) => {
      map.set(".private/backup-runtime.json", ORACLE_STATE_FIXTURE);
      map.set(".private/backup-scheduled-window.json", SCHEDULED_CLAIM_FIXTURE);
    },
  });
  assert(assessBackblazeWatchdog(closed, null, h.deps.now()).healthy);
  const next = await stepBackupController(closed, h.deps, h.deps.now());
  assert(
    next.job!.phase === "COMPLETE",
    "a capture completed in this period is enough",
  );
  assert(next.job!.envelope.request.jobId === fixture.jobId);
  assert(h.launches.length === 0 && h.installs.length === 0);
  assert(
    !h.privateMap.has(CONTROLLER_STATE_PATH),
    "no new identity is persisted",
  );
});

Deno.test("cycle proof: recovered current capture preserves failed history and reports healthy", async () => {
  const fixture = priorPeriodFixture(81, WINDOW_START - 30 * 60_000);
  fixture.receipt.verifiedAtUtc = iso(WINDOW_START + 3 * 3_600_000);
  const entry = catalogEntry(fixture, WINDOW_START + 4 * 3_600_000);
  const { resultSha256: _unused, ...pending } = workerPendingStatus(
    fixture,
    INVOCATION_A,
  );
  const failureAt = iso(WINDOW_START + 2 * 3_600_000);
  const state = validateControllerState({
    schemaVersion: 1,
    catalog: [entry],
    job: {
      ...stateWithJob(fixture, "FAILED").job!,
      workerStatus: {
        ...pending,
        state: "FAILED",
        errorCode: "UPLOAD_FAILED",
        updatedAtUtc: failureAt,
        heartbeatAtUtc: failureAt,
        finishedAtUtc: failureAt,
      },
      failure: { code: "UPLOAD_FAILED", atUtc: failureAt },
      operatorRecovery: {
        provenanceSha256: "aa".repeat(32),
        invocationId: INVOCATION_B,
        receiptSha256: sha256HexSync(
          new TextEncoder().encode(
            `${JSON.stringify(fixture.receipt, null, 2)}\n`,
          ),
        ),
        indexSha256: fixture.publishedIndex.indexSha256,
        acceptedAtUtc: entry.acceptedAtUtc,
      },
    },
  });
  const h = harness({ now: new Date(WINDOW_START + 5 * 3_600_000) });
  await h.deps.private.write(CONTROLLER_STATE_PATH, state);
  const before = JSON.stringify(state);
  const report = await runBackblazeCycle(h.deps, 1);
  assert(
    report.healthy && report.status === `B2_BACKUP_CURRENT:${fixture.jobId}`,
  );
  assert(JSON.stringify(h.privateMap.get(CONTROLLER_STATE_PATH)) === before);
  assert(h.launches.length === 0 && h.store.removed.length === 0);
});

Deno.test("cycle proof: verifier completion during observation uses fresh acceptance time", async () => {
  const fixture = priorPeriodFixture(82, WINDOW_START - 30 * 60_000);
  const stepNow = WINDOW_START + 2 * 3_600_000;
  const finish = stepNow + 1000;
  fixture.receipt.verifiedAtUtc = iso(finish);
  const receiptText = JSON.stringify(fixture.receipt);
  const receiptSha256 = sha256HexSync(new TextEncoder().encode(receiptText));
  const status = {
    ...verifierAcceptedStatus(fixture, INVOCATION_B, receiptSha256),
    startedAtUtc: iso(WINDOW_START + 3_600_000),
    updatedAtUtc: iso(finish),
    heartbeatAtUtc: iso(finish),
    finishedAtUtc: iso(finish),
  };
  const state = stateWithJob(fixture, "VERIFIER_RUNNING", {
    verifierInvocationId: INVOCATION_B,
  });
  const gate = {
    ...deriveVerifierGate(fixture.request, fixture.requestSha256),
    unitName: verifyUnitName(fixture.generation),
    unitInvocationId: INVOCATION_B,
  };
  const h = harness({
    now: new Date(stepNow),
    gateValue: gate,
    observed: () => {
      h.clock.current = new Date(stepNow + 2000);
      return terminalObserved(status);
    },
    rootResponder: (script) =>
      !isSweepScript(script) && script.includes("receipt.json")
        ? { code: 0, stdout: receiptText, stderr: "" }
        : undefined,
    seedPrivate: (map) =>
      map.set(
        `${PIP_JOB_EVIDENCE_PATH}/${fixture.jobId}/result.json`,
        new TextEncoder().encode(JSON.stringify(fixture.workerResult)),
      ),
  });
  const accepted = await stepBackupController(state, h.deps, h.deps.now());
  assert(accepted.job!.phase === "ACCEPTED");
  assert(
    Date.parse(accepted.catalog[0].acceptedAtUtc) >= finish,
    "acceptance is sampled after receipt validation",
  );
  const complete = validateControllerState({
    ...accepted,
    job: { ...accepted.job!, phase: "COMPLETE" },
  });
  assert(assessBackblazeWatchdog(complete, null, h.deps.now()).healthy);
  const next = await stepBackupController(complete, h.deps, h.deps.now());
  assert(
    next.job!.phase === "COMPLETE" &&
      next.job!.envelope.request.jobId === fixture.jobId,
  );
});

Deno.test("cycle proof: cached acceptance before the boundary still credits the completed capture", async () => {
  const fixture = priorPeriodFixture(83, WINDOW_START - 3_600_000 - 119_000);
  const state = validateControllerState({
    schemaVersion: 1,
    catalog: [catalogEntry(fixture, WINDOW_START - 1000)],
    job: stateWithJob(fixture, "COMPLETE").job,
  });
  const h = harness({ now: new Date(WINDOW_START + 3 * 60_000) });
  assert(assessBackblazeWatchdog(state, null, h.deps.now()).healthy);
  const next = await stepBackupController(state, h.deps, h.deps.now());
  assert(
    next.job!.phase === "COMPLETE" &&
      next.job!.envelope.request.jobId === fixture.jobId,
  );
  assert(!h.privateMap.has(CONTROLLER_STATE_PATH));
});

Deno.test("orchestration: prior period closes allow a fresh next Sunday job", async () => {
  const fixture = generationFixture(20, WINDOW_START);
  const catalog = [catalogEntry(fixture, WINDOW_START + 1000)];
  const nextSunday = WINDOW_START + 7 * 86_400_000;
  for (const phase of ["COMPLETE", "FAILED"] as const) {
    const closed = validateControllerState({
      schemaVersion: 1,
      catalog,
      job: {
        ...stateWithJob(fixture, phase).job!,
        ...(phase === "FAILED"
          ? { failure: { code: "X", atUtc: iso(WINDOW_START + 1000) } }
          : {}),
      },
    });
    const h = harness({
      now: new Date(nextSunday + 1000),
      seedPrivate: (map) => {
        map.set(".private/backup-runtime.json", ORACLE_STATE_FIXTURE);
        map.set(
          ".private/backup-scheduled-window.json",
          SCHEDULED_CLAIM_FIXTURE,
        );
      },
    });
    const created = await stepBackupController(closed, h.deps, h.deps.now());
    assert(created.job!.phase === "REQUESTED", `phase=${phase}`);
    assert(created.job!.envelope.request.periodKey === "2026-09-13", phase);
    assert(created.job!.envelope.request.jobId !== fixture.jobId, phase);
    assert(created.catalog.length === 1, "catalog is preserved across periods");
    // Same period: never a replacement.
    const sameHarness = harness({ now: new Date(WINDOW_START + 60_000) });
    const same = await stepBackupController(
      closed,
      sameHarness.deps,
      sameHarness.deps.now(),
    );
    assert(same.job!.phase === phase, "same period is never replaced");
    assert(sameHarness.launches.length === 0);
    // Clock rollback: never create an earlier-period replacement.
    const laterEnvelope = buildRequestEnvelope({
      jobUuid: uuidFor(21),
      periodKey: "2026-09-13",
      requestedAtUtc: iso(nextSunday),
      recipientSha256: RECIPIENT_SHA256,
      recipientFingerprint: RECIPIENT_FINGERPRINT,
      sourceRevision: REVISION,
      sourceConfigSha256: SOURCE_CONFIG_SHA256,
    });
    const rolledBack = validateControllerState({
      schemaVersion: 1,
      catalog,
      job: {
        ...newJobState(laterEnvelope, new Date(nextSunday)),
        phase,
        ...(phase === "FAILED"
          ? { failure: { code: "X", atUtc: iso(nextSunday + 1000) } }
          : {}),
      },
    });
    const rollbackHarness = harness({ now: new Date(WINDOW_START + 60_000) });
    const kept = await stepBackupController(
      rolledBack,
      rollbackHarness.deps,
      rollbackHarness.deps.now(),
    );
    assert(kept.job!.envelope.request.periodKey === "2026-09-13");
    assert(rollbackHarness.launches.length === 0);
  }
  // An active/orphaned gate blocks the replacement.
  const closed = validateControllerState({
    schemaVersion: 1,
    catalog,
    job: stateWithJob(fixture, "COMPLETE").job,
  });
  const blockingGate: BackupControllerGate = {
    ...deriveVerifierGate(fixture.request, fixture.requestSha256),
    unitName: workerUnitName(fixture.generation),
    state: "orphaned",
    orphanReason: "TERMINAL_PROOF_MISSING",
  };
  const blocked = harness({
    now: new Date(nextSunday + 1000),
    gateValue: blockingGate,
    seedPrivate: (map) => {
      map.set(".private/backup-runtime.json", ORACLE_STATE_FIXTURE);
      map.set(".private/backup-scheduled-window.json", SCHEDULED_CLAIM_FIXTURE);
    },
  });
  // Regression: a next-due period behind an active/orphaned gate must
  // report blocked, never return the old COMPLETE as a healthy current
  // week.
  let blockedError: string | undefined;
  try {
    await stepBackupController(closed, blocked.deps, blocked.deps.now());
  } catch (error) {
    blockedError = error instanceof Error ? error.message : String(error);
  }
  assert(
    blockedError !== undefined,
    "an active gate must block the next-period replacement",
  );
  assert(
    blockedError!.includes("gate is active"),
    `blocked detail=${blockedError}`,
  );
  assert(
    blocked.launches.length === 0,
    "an active gate must block replacement",
  );
});

Deno.test("cycle: a closed previous-week job must not cut the fresh next-Sunday run short", async () => {
  // Regression: runBackblazeCycle computed the deadline bound from the
  // PRE-step job, so a previous-week COMPLETE/FAILED (whose own deadline
  // long passed) made the cycle break immediately after the step allocated
  // the new REQUESTED next-Sunday job, returning B2_BACKUP_INCOMPLETE with
  // "Request deadline reached" before the new job was even installed or
  // launched. The bound must come from the resulting/current immutable job
  // identity, and the same run must continue through allocation to work.
  const nextSunday = WINDOW_START + 7 * 86_400_000;
  const workerInvocation = "3".repeat(32);
  const verifierInvocation = "4".repeat(32);
  for (const phase of ["COMPLETE", "FAILED"] as const) {
    const previous = generationFixture(72, WINDOW_START);
    const closed = validateControllerState({
      schemaVersion: 1,
      catalog: [catalogEntry(previous, WINDOW_START + 1000)],
      job: {
        ...stateWithJob(previous, phase).job!,
        ...(phase === "FAILED"
          ? { failure: { code: "X", atUtc: iso(WINDOW_START + 1000) } }
          : {}),
      },
    });
    let current: GenerationFixture | undefined;
    let resultText: string | undefined;
    let receiptText: string | undefined;
    const ensureFixture = (): GenerationFixture => {
      if (current === undefined) {
        const envelope =
          (h.privateMap.get(CONTROLLER_STATE_PATH) as ControllerState)
            .job!.envelope;
        const base = generationFixtureFor(
          envelope.request.jobId.slice("job-".length),
          Date.parse(envelope.request.requestedAtUtc),
        );
        current = {
          ...base,
          request: envelope.request,
          requestSha256: envelope.requestSha256,
          workerResult: {
            envelope,
            capture: base.capture,
            upload: base.upload,
            publishedIndex: base.publishedIndex,
          },
        };
        h.store.versionsList.push(...inventoryFor([current]));
        resultText = JSON.stringify(current.workerResult);
        receiptText = JSON.stringify(current.receipt);
      }
      return current;
    };
    const h: Harness = harness({
      now: new Date(nextSunday + 1000),
      observed: (unitName) => {
        // The allocation step runs at nextSunday+1000 with the terminal
        // status timestamps relative to the requested instant; poll the
        // work of the fresh job from a slightly later instant.
        h.clock.current = new Date(nextSunday + 60_000);
        const fixture = ensureFixture();
        if (unitName.startsWith("arch-vps-b2-worker-")) {
          const status = workerPendingStatus(fixture, workerInvocation);
          status.resultSha256 = sha256HexSync(
            new TextEncoder().encode(resultText!),
          );
          return terminalObserved(status);
        }
        return terminalObserved(verifierAcceptedStatus(
          fixture,
          verifierInvocation,
          sha256HexSync(new TextEncoder().encode(receiptText!)),
        ));
      },
      rootResponder: (script) => {
        if (isSweepScript(script)) return undefined;
        if (script.includes("result.json")) {
          return { code: 0, stdout: resultText!, stderr: "" };
        }
        if (script.includes("receipt.json")) {
          return { code: 0, stdout: receiptText!, stderr: "" };
        }
        return undefined;
      },
      seedPrivate: (map) => {
        map.set(".private/backup-runtime.json", ORACLE_STATE_FIXTURE);
        map.set(
          ".private/backup-scheduled-window.json",
          SCHEDULED_CLAIM_FIXTURE,
        );
      },
    });
    h.store.versionsList.push(...inventoryFor([previous]));
    await h.deps.private.write(CONTROLLER_STATE_PATH, closed);
    const report = await runBackblazeCycle(h.deps);
    assert(
      report.status.startsWith("B2_BACKUP_COMPLETE"),
      `phase=${phase} status=${report.status} detail=${
        report.detail ?? "none"
      }`,
    );
    assert(report.jobId !== previous.jobId, `phase=${phase}`);
    const persisted = h.privateMap.get(
      CONTROLLER_STATE_PATH,
    ) as ControllerState;
    assert(
      persisted.job!.envelope.request.periodKey === "2026-09-13",
      `phase=${phase} fresh job period`,
    );
    assert(persisted.job!.phase === "COMPLETE", `phase=${phase}`);
    assert(
      persisted.catalog.some((entry) =>
        entry.index.generation === persisted.job!.envelope.request.generation
      ),
      `phase=${phase} the fresh generation is accepted`,
    );
    assert(
      persisted.catalog.some((entry) =>
        entry.index.generation === previous.generation
      ),
      `phase=${phase} the previous catalog entry is preserved`,
    );
    assert(
      h.launches.length === 2,
      `phase=${phase} the same run installs/launches the fresh job (launches=${h.launches.length})`,
    );
    assert(
      !report.status.includes("INCOMPLETE") &&
        !report.status.includes("FAILED"),
      `phase=${phase} report=${report.status}`,
    );
  }
});

Deno.test("v2 scheduled admission reports the exact Oracle or source custody blocker", async () => {
  for (const incompleteOracle of [true, false]) {
    const oracle = structuredClone(ORACLE_STATE_FIXTURE);
    if (incompleteOracle) oracle.cycle.phase = "failed";
    const h = harness({
      now: new Date(WINDOW_START + 1000),
      seedPrivate(map) {
        map.set(".private/backup-runtime.json", oracle);
      },
      rootResponder() {
        return { code: 1, stdout: "", stderr: "private provider string" };
      },
    });
    const report = await runBackupV2ControllerCycle(h.deps, {
      ensure: () => Promise.reject(new Error("Unexpected bridge use")),
      close: () => Promise.reject(new Error("Unexpected bridge use")),
    });
    assert(report.status === "B2_BACKUP_FAILED" && !report.healthy);
    assert(
      report.reason ===
        (incompleteOracle
          ? "B2_BACKUP_ORACLE_CYCLE_INCOMPLETE"
          : "B2_BACKUP_SOURCE_CUSTODY_UNPROVED"),
    );
    assert(!JSON.stringify(report).includes("private provider string"));
    assert(h.launches.length === 0 && h.installs.length === 0);
    assert(
      h.events.filter((event) => event.startsWith("root:")).length ===
        (incompleteOracle ? 0 : 1),
    );
  }
});

Deno.test("November 30 staged terminal recovery and two normal B2 dispatches preserve the prior catalog", async () => {
  const jobUuid = "410e8074-6064-44d7-8d5c-73351a012076",
    gateId = "06b0749c-c1ec-4e3e-9413-1bb166090d48",
    sourceBootId = "54fdf4ff-6c62-47a7-a70b-c5d4f5dc07c4",
    sourceRevision = "892a524d1c2a1a40cba7973579b967e8a734fc7a",
    invocationId = "0ead44f72aea4cbba6bf405597265805",
    requestedAtUtc = "2026-11-30T16:45:29.342Z",
    failedAt = "2026-11-30T19:03:51.529Z",
    before = catalogEntry(
      generationFixture(1, Date.parse("2026-11-22T08:05:00Z")),
      Date.parse("2026-11-22T10:42:20Z"),
    ),
    nativeDigest = "e".repeat(64);
  const captureSettings: CaptureSettings = {
    generation: "generation-" + jobUuid,
    sources: sourceConfig(),
    exclusionsText: EXCLUSIONS_TEXT,
    recipientFile: JOBS_RUNTIME_ROOT + "/job-" + jobUuid + "/recipient.asc",
    recipientFingerprint: RECIPIENT_FINGERPRINT,
    recipientSha256: RECIPIENT_SHA256,
  };
  const request: BackupV2Request = {
    schemaVersion: 2,
    format: "backup-v2",
    profile: BACKUP_V2_PROFILE_ID,
    jobId: "job-" + jobUuid,
    captureId: captureSettings.generation,
    periodKey: "2026-11-29",
    requestedAtUtc,
    sourceRevision,
    sourceConfigSha256: backupV2SourceConfigSha256(captureSettings),
    recipientSha256: RECIPIENT_SHA256,
    recipientFingerprint: RECIPIENT_FINGERPRINT,
  };
  const requestSha256 = backupV2RequestSha256(request);
  const envelope = { request, requestSha256 };
  const pendingGate = (kind: "worker" | "verify", id: string) =>
    validateBackupV2Gate({
      schemaVersion: 2,
      format: "backup-v2",
      owner: GATE_OWNER,
      envelope,
      gateId: id,
      sourceBootId,
      kind,
      unitName: ["arch-vps-b2-v2", kind, jobUuid, id].join("-") + ".service",
      state: "PENDING",
      custody: null,
      remoteHost: GATE_REMOTE_HOST,
      sourceLockPath: GATE_SOURCE_LOCK_PATH,
      createdAtUtc: requestedAtUtc,
      updatedAtUtc: requestedAtUtc,
    });
  const pending = pendingGate("worker", gateId),
    verifierGate = pendingGate(
      "verify",
      "54fdf4ff-6c62-47a7-a70b-c5d4f5dc07c5",
    ),
    gate = validateBackupV2Gate({
      ...pending,
      state: "ACTIVE",
      custody: {
        unitName: pending.unitName,
        invocationId,
        mainPid: 3233028,
        mainStartTicks: "343005275",
        cgroup: GATE_BACKUP_CGROUP_ROOT + "/" + pending.unitName,
      },
      updatedAtUtc: "2026-11-30T16:45:37.938Z",
    }),
    requestStatus: BackupV2Status = {
      schemaVersion: 2,
      format: "backup-v2",
      envelope,
      gateId,
      sourceBootId,
      kind: "worker",
      custody: gate.custody!,
      phase: "CANCELLATION_BLOCKED",
      activeRoleAttempt: {
        role: "root",
        attemptId: "98ed423f-9269-41c1-a063-5bf049af05c9",
      },
      startedAtUtc: "2026-11-30T16:45:36.678Z",
      updatedAtUtc: failedAt,
      finishedAtUtc: null,
      progress: {
        phase: "CANCELLATION_BLOCKED",
        observedMonotonicMs: 8295663.579478,
        sourceBytes: 54_410_567_680,
        compressionInputBytes: 54_410_567_680,
        verifiedChunks: 264,
        decryptedBytes: 0,
        decodedBytes: 0,
        inventoryMembers: 0,
      },
      lease: {
        observedMonotonicMs: 8295663.579478,
        usefulProgressAtMs: 8295597.304965,
        usefulProgressExpiresAtMs: 8595597.304965,
        retryEpisode: null,
      },
      resultSha256: null,
    };
  const source: BackupV2ControllerObservation = {
    sourceBootId,
    identity: gate.custody,
    status: requestStatus,
    statusSha256: backupV2ArtifactSha256(
      backupV2ArtifactBytes(validateBackupV2Status(requestStatus)),
    ),
    unit: "FAILED",
    nativeCustodySha256: nativeDigest,
    managerNamespaceReferences: null,
    resultBytes: null,
    tree: {
      identity: gate.custody!,
      observedMonotonicMs: 50,
      mainPid: 0,
      controlPid: 0,
      cgroupPopulated: null,
      descendants: null,
      escapedProcesses: null,
      namespaceReferences: null,
      openPipelineHandles: null,
      pendingOperations: null,
      sourceLockFree: true,
    },
  };
  const trap = {
    ensure: () => Promise.reject(new Error("No verifier setup expected")),
    close: () => Promise.reject(new Error("No verifier close expected")),
  };
  const binding = {
    kind: "worker" as const,
    jobId: request.jobId,
    requestSha256,
    sourceRevision,
    gateId,
    invocationId,
  };
  const path = PIP_JOB_EVIDENCE_PATH + "/" + request.jobId + "/v2-" +
    gateId + "-" + invocationId + "-cleared.json";
  for (
    const entry of [
      "staged-held",
      "staged-clear",
      "scheduled-clear",
      "unproved-clear",
    ] as const
  ) {
    const oldGateCleared = entry !== "staged-held";
    const state: BackupV2ControllerState = {
      schemaVersion: 2,
      format: "backup-v2-controller",
      legacy: { schemaVersion: 1, catalog: [before] },
      catalog: [{ schemaVersion: 1, format: "backup-v1", entry: before }],
      job: {
        settings: {
          schemaVersion: 2,
          format: "backup-v2",
          envelope,
          captureSettings,
          B2Settings: {
            accessKeyId: "test",
            secretAccessKey: "test",
            bucketId: "bucket",
            bucketName: "pavlovcik-arch-vps-backups",
          },
          workerGate: pending,
          verifierGate,
          publicationAttemptId: "98ed423f-9269-41c1-a063-5bf049af05c9",
        },
        activeKind: "worker",
        phase: oldGateCleared ? "FAILED" : "CANCELLATION_BLOCKED",
        ...(!oldGateCleared
          ? { cancellationBlockedReason: "SOURCE_STATUS_CANCELLATION_BLOCKED" }
          : {}),
        predecessor: { format: "backup-v1", jobId: null, sha256: nativeDigest },
        workerGate: gate,
        verifierGate,
        workerStatus: requestStatus,
        verifierStatus: null,
        workerResult: null,
        workerResultBytes: null,
        verified: null,
        updatedAtUtc: "2026-11-30T19:20:09.000Z",
      },
    };
    let nativeStops = 0, resets = 0, launches = 0, retired = false;
    let busyDryCheck = false;
    let activeGate: BackupV2Gate | null = oldGateCleared ? null : gate;
    const h = harness({
      now: new Date("2026-11-30T19:20:10Z"),
      seedPrivate(map) {
        map.set(CONTROLLER_STATE_PATH, state);
        if (entry === "unproved-clear") return;
        if (oldGateCleared) {
          map.set(path, {
            gate,
            proof: source,
            cancellation: true,
            recordedAtUtc: "2026-11-30T19:19:40.674Z",
            exactStop: {
              unitName: gate.unitName,
              invocationId,
              sourceBootId,
              completed: true,
              code: 0,
            },
          });
        } else map.set(GATE_PATH, gate);
      },
      rootResponder(script) {
        const ok = (stdout = "") => ({ code: 0, stdout, stderr: "" });
        if (script.includes("systemctl reset-failed")) {
          if (!retired) resets++;
          retired = true;
          assert(
            script.includes(gate.unitName) && script.includes(invocationId),
          );
          assert(!script.includes("systemctl stop --"));
          return ok();
        }
        if (script.includes("systemctl stop --")) {
          assert(!oldGateCleared && script.includes(invocationId));
          nativeStops++;
          return ok();
        }
        if (script.includes('printf "%s %s')) {
          assert(script.includes(gate.unitName));
          return retired ? { code: 1, stdout: "", stderr: "" } : ok(
            "timeout " + nativeDigest + "\n",
          );
        }
        if (script.includes("observeBackupV2Kernel")) {
          if (script.includes(sourceRevision)) {
            assert(script.includes(gateId) && !script.includes(REVISION));
            const stopped = script.includes("cancellationStopProof");
            const readOnly = script.includes("observeReadOnly");
            if (readOnly) {
              assert(
                retired && stopped && script.includes("DENO_DIR='/proc/self'"),
              );
              assert(
                script.includes("/proc/locks") &&
                  !script.includes("--allow-write"),
              );
              assert(!script.split("--allow-run=")[1].includes("flock"));
            }
            return ok(JSON.stringify(
              stopped
                ? {
                  ...source,
                  unit: "ABSENT",
                  managerNamespaceReferences: 0,
                  tree: {
                    ...source.tree,
                    cgroupPopulated: false,
                    descendants: 0,
                    escapedProcesses: 0,
                    namespaceReferences: 0,
                    openPipelineHandles: 0,
                    pendingOperations: 0,
                    sourceLockFree: !(readOnly && busyDryCheck),
                  },
                }
                : source,
            ));
          }
          assert(script.includes(REVISION));
          if (launches === 0) {
            return ok(JSON.stringify({
              sourceBootId,
              unit: "ABSENT",
              identity: null,
              status: null,
              resultBytes: null,
              tree: null,
            }));
          }
          const active = activeGate!;
          const custody = {
            unitName: active.unitName,
            invocationId: INVOCATION_A,
            mainPid: 123,
            mainStartTicks: "456",
            cgroup: GATE_BACKUP_CGROUP_ROOT + "/" + active.unitName,
          };
          const status = {
            ...requestStatus,
            envelope: active.envelope,
            gateId: active.gateId,
            custody,
            phase: "PREFLIGHT",
            startedAtUtc: active.createdAtUtc,
            updatedAtUtc: active.createdAtUtc,
            activeRoleAttempt: null,
            progress: { ...requestStatus.progress, phase: "PREFLIGHT" },
          };
          return ok(JSON.stringify({
            sourceBootId,
            unit: "RUNNING",
            identity: custody,
            status,
            resultBytes: null,
            tree: null,
          }));
        }
        if (script.includes("echo SOURCE_IDLE")) {
          assert(retired, "The old loaded failed unit must be retired first");
          return ok("SOURCE_IDLE\n");
        }
        if (script.includes("systemd-run")) {
          assert(activeGate?.envelope.request.sourceRevision === REVISION);
          assert(!script.includes(jobUuid));
          launches++;
        }
        return ok();
      },
    });
    h.deps.remote.source = () =>
      Promise.resolve({ code: 0, stdout: sourceBootId, stderr: "" });
    const write = h.deps.private.write.bind(h.deps.private);
    h.deps.private.write = (key, value) => {
      if (key === GATE_PATH) activeGate = value as BackupV2Gate;
      return write(key, value);
    };
    const caps = realBackupV2ControllerCapabilities(h.deps, trap, (key) => {
      activeGate = null;
      h.privateMap.delete(key);
      return Promise.resolve();
    });
    if (entry === "unproved-clear") {
      assert(
        await previewBackupV2Failure(state, h.deps, binding).then(
          () => false,
          () => true,
        ),
      );
      const alone = await runBackupV2ControllerCycle(h.deps, trap);
      assert(
        alone.status === "B2_BACKUP_FAILED" &&
          alone.reason === "B2_BACKUP_SOURCE_CUSTODY_UNPROVED" &&
          alone.captureRetry === undefined && !retired && launches === 0,
      );
      assert(!h.privateMap.has(path));
      assert(!h.privateMap.has(B2_RETENTION_CONTROL_PATH));
      continue;
    }
    if (entry !== "scheduled-clear") {
      assert(
        await previewBackupV2Failure(state, h.deps, binding) ===
          "B2_FAILURE_BINDING_PROVED",
      );
      const failed = await reconcileBackupV2Failure(state, caps, binding);
      assert(failed.job?.phase === "FAILED" && failed.job.verified === null);
      assert(!h.privateMap.has(GATE_PATH) && retired);
      assert(h.privateMap.has(path) && h.store.removed.length === 0);
      assert(h.installs.length === 0 && launches === 0);
      assert(
        await previewBackupV2Failure(failed, h.deps, binding) ===
          "B2_FAILURE_BINDING_PROVED",
      );
      const refused = await previewBackupV2Failure(failed, h.deps, {
        ...binding,
        invocationId: "f".repeat(32),
      }).then(() => false, () => true);
      assert(refused);
      busyDryCheck = true;
      assert(
        await previewBackupV2Failure(failed, h.deps, binding).then(
          () => false,
          () => true,
        ),
      );
      busyDryCheck = false;
    }
    const first = await runBackupV2ControllerCycle(h.deps, trap);
    const second = await runBackupV2ControllerCycle(h.deps, trap);
    const next = await h.deps.private.read<BackupV2ControllerState>(
      CONTROLLER_STATE_PATH,
    );
    assert(first.status === "WORKER" && second.status === "WORKER");
    assert(nativeStops === (oldGateCleared ? 0 : 1) && resets === 1);
    assert(first.jobId === second.jobId && first.jobId !== request.jobId);
    assert(first.generation !== request.captureId && Number(launches) === 1);
    assert(next?.job?.settings.envelope.request.sourceRevision === REVISION);
    assert(next?.job?.workerGate.gateId !== gateId);
    assert(next?.job?.verifierGate.gateId !== verifierGate.gateId);
    assert(JSON.stringify(next?.catalog) === JSON.stringify(state.catalog));
    assert(h.privateMap.has(path) && h.store.removed.length === 0);

    if (entry === "scheduled-clear") {
      const retained = h.privateMap.get(path);
      assert([...h.privateMap.keys()].some((key) =>
        key.startsWith(
          path + ".prior-",
        )
      ));
      const attemptId = requestStatus.activeRoleAttempt!.attemptId,
        putId = "98ed423f-9269-41c1-a063-5bf049af05c1",
        intent = {
          captureId: request.captureId,
          role: "root",
          attemptId,
          kind: "data",
          ordinal: 0,
          offset: 0,
          putId,
          createdAtUtc: failedAt,
          name: backupV2ObjectName(
            request.captureId,
            attemptId,
            "data",
            0,
            putId,
          ),
          slot: {
            index: 0,
            path: "/var/tmp/arch-vps-file-backup/" + request.captureId +
              "/slot",
            device: 1,
            inode: 2,
            bytes: 17,
            sha1: "a".repeat(40),
            sha256: nativeDigest,
            uid: 0,
            mode: 384,
            links: 1,
          },
        };
      let pruneRunning = false;
      const census = harness({
        now: new Date("2026-12-04T20:00:00Z"),
        seedPrivate(map) {
          map.set(path, retained);
        },
        rootResponder(script) {
          let stdout = "";
          if (script.includes("echo SOURCE_IDLE")) stdout = "SOURCE_IDLE";
          if (script.includes("discoverBackupV2UnresolvedPuts")) {
            stdout = JSON.stringify({
              sourceBootId,
              gates: [gate],
              unresolvedPuts: [intent],
            });
          }
          if (script.includes("systemd-run")) pruneRunning = true;
          if (script.includes("observeBackupV2Kernel")) {
            const pruneGate = census.privateMap.get(GATE_PATH) as
              | BackupV2Gate
              | undefined;
            stdout = JSON.stringify(
              script.includes(gateId)
                ? {
                  ...source,
                  unit: "ABSENT",
                  managerNamespaceReferences: 0,
                  tree: {
                    ...source.tree,
                    cgroupPopulated: false,
                    descendants: 0,
                    escapedProcesses: 0,
                    namespaceReferences: 0,
                    openPipelineHandles: 0,
                    pendingOperations: 0,
                  },
                }
                : {
                  sourceBootId,
                  unit: pruneRunning ? "RUNNING" : "ABSENT",
                  identity: pruneRunning && pruneGate
                    ? {
                      unitName: pruneGate.unitName,
                      invocationId: INVOCATION_A,
                      mainPid: 123,
                      mainStartTicks: "456",
                      cgroup: GATE_BACKUP_CGROUP_ROOT + "/" +
                        pruneGate.unitName,
                    }
                    : null,
                  status: null,
                  resultBytes: null,
                  tree: null,
                },
            );
          }
          return { code: 0, stdout, stderr: "" };
        },
      });
      census.deps.remote.source = h.deps.remote.source;
      await runBackupV2RetentionCycle(
        { ...next!, job: null },
        census.deps,
        realBackupV2ControllerCapabilities(census.deps, trap),
        "plan",
        {
          proveIdle: () => Promise.resolve(),
          installRuntime: () => Promise.resolve(),
          readPlan: () => Promise.resolve(),
        },
      );
      const maintenance = await census.deps.private.read<
        BackupV2RetentionControl
      >(
        B2_RETENTION_CONTROL_PATH,
      );
      assert(
        maintenance?.input.snapshot.jobs.some((job) =>
          job.captureId === request.captureId &&
          job.custody === "SETTLED_UNACCEPTED"
        ),
      );
      assert(
        maintenance?.input.snapshot.protection.unresolvedPuts[0].name ===
          intent.name,
      );
      assert(
        JSON.stringify(maintenance?.input.snapshot.catalog) ===
            JSON.stringify(state.catalog) && census.store.removed.length === 0,
      );

      // Drive the installed scheduled selector with a just-failed job and
      // with a FAILED state persisted just before its gate could be removed.
      const now = Date.parse("2026-11-30T19:21:00.000Z");
      const current = generationFixture(2, now - 3_600_000);
      const currentEntry = catalogEntry(current, now - 1000);
      const settledCaps = realBackupV2ControllerCapabilities(
        census.deps,
        trap,
        (key) => {
          census.privateMap.delete(key);
          return Promise.resolve();
        },
      );
      const scheduled = () =>
        runBackupV2ControllerCycle(
          census.deps,
          trap,
          "scheduled",
          settledCaps,
        );
      const prior = generationFixture(1, Date.parse("2026-11-22T08:05:00Z"));
      const candidate = {
        fileId: "proved-failed-v2-orphan",
        fileName: backupV2ObjectName(
          request.captureId,
          attemptId,
          "data",
          0,
          uuidFor(42),
        ),
        contentLength: 17,
        contentSha1: "a".repeat(40),
        uploadTimestamp: Date.parse(failedAt),
        action: "upload" as const,
      };
      const plan = (control: BackupV2RetentionControl) =>
        planBackupV2Retention(
          control.input.snapshot,
          {
            validateLegacy: validateCatalogEntry,
            references: () => Promise.reject(Error("Unplanned v2 root")),
            roleReferences: () => Promise.reject(Error("Unplanned v2 role")),
            bucketVersionsPage: () =>
              Promise.resolve({
                items: [
                  ...inventoryFor([prior, current]).map((value) => ({
                    ...value,
                    action: "upload" as const,
                  })),
                  candidate,
                  {
                    ...candidate,
                    fileName: intent.name,
                    fileId: "unresolved-v2",
                  },
                ],
                next: null,
              }),
            unfinishedFilesPage: () =>
              Promise.resolve({ items: [], next: null }),
            unfinishedPartsPage: () =>
              Promise.resolve({ items: [], next: null }),
          },
        );
      for (const phase of ["CANCELLATION_BLOCKED", "FAILED"] as const) {
        const satisfied = phase === "FAILED";
        const input: BackupV2ControllerState = {
          ...state,
          legacy: {
            ...state.legacy,
            catalog: [
              ...state.legacy.catalog,
              ...(satisfied ? [currentEntry] : []),
            ],
          },
          catalog: [
            ...state.catalog,
            ...(satisfied
              ? [{
                schemaVersion: 1 as const,
                format: "backup-v1" as const,
                entry: currentEntry,
              }]
              : []),
          ],
          job: {
            ...state.job!,
            phase,
            ...(satisfied ? {} : {
              cancellationBlockedReason: "SOURCE_STATUS_CANCELLATION_BLOCKED",
            }),
          },
        };
        pruneRunning = false;
        census.clock.current = new Date(now);
        census.privateMap.delete(B2_RETENTION_CONTROL_PATH);
        census.privateMap.set(GATE_PATH, gate);
        await census.deps.private.write(CONTROLLER_STATE_PATH, input);
        let first = await scheduled();
        assert(first.status === "FAILED" && first.jobId === request.jobId);
        if (satisfied) {
          // The first dispatch finishes an interrupted failed-gate clear and
          // intentionally defers maintenance to the next scheduled run.
          assert(!census.privateMap.has(GATE_PATH));
          assert(!census.privateMap.has(B2_RETENTION_CONTROL_PATH));
          assert(first.captureRetry?.attempts === undefined);
          first = await scheduled();
          assert(first.status === "FAILED" && first.jobId === request.jobId);
        }
        assert(
          first.maintenance?.retention?.status === "B2_RETENTION_PLAN_RUNNING",
        );
        assert(first.captureRetry?.attempts === (satisfied ? undefined : 1));
        const young = (await census.deps.private.read<BackupV2RetentionControl>(
          B2_RETENTION_CONTROL_PATH,
        ))!;
        assert(
          young.input.snapshot.jobs.some((job) =>
            job.captureId === request.captureId &&
            job.custody === "SETTLED_UNACCEPTED"
          ),
        );
        assert((await plan(young)).candidates.length === 0);
        if (!satisfied) continue;

        pruneRunning = false;
        census.privateMap.delete(GATE_PATH);
        await census.deps.private.write(B2_RETENTION_CONTROL_PATH, {
          ...young,
          phase: "PLAN_ONLY",
        });
        const grace = DEFAULT_BACKUP_V2_RETENTION_POLICY.orphanGraceHours *
          3_600_000;
        census.clock.current = new Date(now + grace - 1);
        const reused = await scheduled();
        assert(
          reused.maintenance?.retention?.retentionTransactionId ===
            young.input.transactionId,
        );
        census.clock.current = new Date(now + grace);
        const old = await scheduled();
        assert(
          old.maintenance?.retention?.status === "B2_RETENTION_PLAN_RUNNING",
        );
        const fresh = (await census.deps.private.read<BackupV2RetentionControl>(
          B2_RETENTION_CONTROL_PATH,
        ))!;
        assert(
          fresh.anchor === young.anchor &&
            fresh.input.transactionId !== young.input.transactionId,
        );
        const aged = await plan(fresh);
        assert(
          aged.candidates.length === 1 &&
            aged.candidates[0].object.fileId === candidate.fileId,
        );
        assert(
          aged.candidates[0].reason === "UNACCEPTED_V2" &&
            aged.retainedCaptureIds.length === 2,
        );
        assert(census.store.removed.length === 0);
      }
    }
  }
});

Deno.test("cycle: a blocked next-period launch preserves the closed predecessor and the next run retries the same period", async () => {
  // Regression: job creation for the next due period can fail (Oracle
  // authority or scheduled claim blocked) while the durable state is still
  // the closed previous-period COMPLETE with no new job. The cycle must
  // report an unhealthy retryable skip and never failJob over the prior
  // terminal evidence; the next invocation must create the same due-period
  // job.
  const nextSunday = WINDOW_START + 7 * 86_400_000;
  const fixture = generationFixture(20, WINDOW_START);
  const closed = validateControllerState({
    schemaVersion: 1,
    catalog: [catalogEntry(fixture, WINDOW_START + 1000)],
    job: stateWithJob(fixture, "COMPLETE").job,
  });
  const blockedRuns: {
    name: string;
    seedPrivate: NonNullable<HarnessOptions["seedPrivate"]>;
  }[] = [
    {
      name: "absent Oracle state",
      seedPrivate: (map) => map.delete(".private/backup-runtime.json"),
    },
    {
      name: "started scheduled claim",
      seedPrivate: (map) => {
        map.set(".private/backup-runtime.json", ORACLE_STATE_FIXTURE);
        map.set(".private/backup-scheduled-window.json", {
          windowId: "2026-09-13@America/New_York",
          status: "started",
          updatedAtUtc: "2026-09-05T03:00:00.000Z",
        });
      },
    },
  ];
  for (const blockedCase of blockedRuns) {
    const h = harness({
      now: new Date(nextSunday + 1000),
      seedPrivate: blockedCase.seedPrivate,
    });
    await h.deps.private.write(CONTROLLER_STATE_PATH, closed);
    const report = await runBackblazeCycle(h.deps, 4);
    assert(
      report.status.startsWith("B2_SKIPPED"),
      `${blockedCase.name} report=${report.status}`,
    );
    assert(!report.healthy, blockedCase.name);
    const preserved = h.privateMap.get(
      CONTROLLER_STATE_PATH,
    ) as ControllerState;
    assert(
      preserved.job!.envelope.request.jobId === fixture.jobId,
      blockedCase.name,
    );
    assert(
      preserved.job!.phase === "COMPLETE",
      `${blockedCase.name} phase=${preserved.job!.phase}`,
    );
    assert(preserved.job!.failure === undefined, blockedCase.name);
    assert(h.launches.length === 0, blockedCase.name);
  }
  // A later invocation with authority again creates the same due period.
  const allowed = harness({
    now: new Date(nextSunday + 60_000),
    seedPrivate: (map) => {
      map.set(".private/backup-runtime.json", ORACLE_STATE_FIXTURE);
      map.set(
        ".private/backup-scheduled-window.json",
        SCHEDULED_CLAIM_FIXTURE,
      );
    },
  });
  await allowed.deps.private.write(CONTROLLER_STATE_PATH, closed);
  const nextReport = await runBackblazeCycle(allowed.deps, 4);
  const next = allowed.privateMap.get(CONTROLLER_STATE_PATH) as ControllerState;
  assert(
    next.job!.envelope.request.periodKey === "2026-09-13",
    `period=${next.job!.envelope.request.periodKey}`,
  );
  assert(next.job!.envelope.request.jobId !== fixture.jobId);
  assert(
    !["COMPLETE", "FAILED"].includes(next.job!.phase),
    `phase=${next.job!.phase}`,
  );
  assert(
    allowed.launches.length === 1,
    `launches=${allowed.launches.length}`,
  );
  assert(!nextReport.status.startsWith("B2_BACKUP_FAILED"), nextReport.status);
});

Deno.test("retention: resume revalidates plan IDs and trims a zero-remaining plan", () => {
  const fixtures = [1, 2, 3, 4, 5, 6].map((seed) =>
    generationFixture(seed, WINDOW_START + seed * 3_600_000)
  );
  const inventory = inventoryFor(fixtures);
  const oldest = fixtures[0];
  const oldestIds = new Set(
    oldest.upload.archives.flatMap((archive) =>
      archive.chunks.map((c) => c.fileId)
    )
      .concat([oldest.publishedIndex.object.fileId]),
  );
  const plan = [{
    generation: oldest.generation,
    fileIds: [...oldestIds, "ffffffff-0000-0000-0000-000000000000"],
  }];
  const eligible = [oldest.generation];
  // A normal resume returns the still-present planned versions.
  const checked = revalidatePruneDeletions(inventory, plan, eligible, []);
  assert(checked.violation === null);
  assert(checked.pending.length === oldestIds.size);
  assert(checked.removed.includes("ffffffff-0000-0000-0000-000000000000"));
  // The plan is never trusted ID-only: a retained id is a violation.
  const retainedPlan = revalidatePruneDeletions(
    inventory,
    plan,
    eligible,
    [oldest.publishedIndex.object.fileId],
  );
  assert(retainedPlan.violation !== null);
  assert(retainedPlan.violation!.includes("retained"));
  // A foreign namespace/start action is a violation.
  const foreign = inventory.map((object) =>
    object.fileId === oldest.publishedIndex.object.fileId
      ? {
        ...object,
        fileName: `${generationPrefixes(fixtures[1].generation)[0]}other`,
        action: "start" as const,
      }
      : object
  );
  const foreignCheck = revalidatePruneDeletions(foreign, plan, eligible, []);
  assert(foreignCheck.violation !== null);
  // No eligible generation: the plan is entirely ineligible.
  const staleEligible = revalidatePruneDeletions(
    inventory,
    plan,
    [fixtures[1].generation],
    [],
  );
  assert(staleEligible.violation !== null);
});

Deno.test("retention: missing legacy inventory requires the new catalog check", async () => {
  const fixtures = [1, 2, 3, 4, 5, 6].map((seed) =>
    generationFixture(seed, WINDOW_START + seed * 3_600_000)
  );
  const catalog = fixtures.map((fixture, i) =>
    catalogEntry(fixture, WINDOW_START + i * 1000)
  );
  const oldestIds = new Set(
    fixtures[0].upload.archives.flatMap((archive) =>
      archive.chunks.map((chunk) => chunk.fileId)
    ).concat([fixtures[0].publishedIndex.object.fileId]),
  );
  const freshWithoutOldest = inventoryFor(fixtures).filter((object) =>
    !oldestIds.has(object.fileId)
  );
  const current = fixtures[5];
  const state = validateControllerState({
    schemaVersion: 1,
    catalog,
    job: stateWithJob(current, "ACCEPTED").job,
  });
  const h = harness({
    now: new Date(WINDOW_START + 60_000),
    versions: freshWithoutOldest,
  });
  let final = state;
  for (let step = 0; step < 12; step += 1) {
    final = await stepBackupController(final, h.deps, h.deps.now());
    if (final.job!.phase === "COMPLETE" || final.job!.phase === "FAILED") break;
  }
  assert(final.job!.phase === "COMPLETE", `phase=${final.job!.phase}`);
  assert(
    final.catalog.length === fixtures.length,
    "legacy acceptance preserves historical catalog evidence",
  );
  assert(h.store.removed.length === 0, "no independent cloud deletion");
});

Deno.test("cleanup: allowed names derive from the output contracts and reject foreign entries", () => {
  for (const role of UPLOAD_ROLE_ORDER) {
    const format = role === "recovery" ? "json.zst" : "tar.zst";
    assert(cleanupAllowedName(`${role}.${format}.gpg`, false), role);
    assert(cleanupAllowedName(`${role}.${format}.gpg.partial`, false), role);
    assert(cleanupAllowedName(`${role}.${format}`, false), role);
    assert(cleanupAllowedName(`${role}.${format}.partial`, false), role);
    assert(cleanupAllowedName(`${role}.du.txt`, false), role);
    assert(cleanupAllowedName(`capture-${role}.stderr.log`, false), role);
    assert(cleanupAllowedName(`space-${role}.stderr.log`, false), role);
    assert(cleanupAllowedName(`encrypt-${role}.stderr.log`, false), role);
    assert(cleanupAllowedName(`hash-${role}.stderr.log`, false), role);
  }
  assert(cleanupAllowedName("exclusions.txt", false));
  assert(cleanupAllowedName("recipient.asc", false));
  assert(cleanupAllowedName("manifest.json", false));
  assert(cleanupAllowedName("oracle-root.swapfile.stat", false));
  assert(cleanupAllowedName("lvm-ocivolume.vg", false));
  assert(cleanupAllowedName("capture-error.txt", false));
  assert(cleanupAllowedName("sample.root.Image", false));
  assert(
    cleanupAllowedName("sample.staging-boot.arch-initrd.img.partial", false),
  );
  for (const label of CLEANUP_LABELS) {
    assert(cleanupAllowedName(`${label}.stderr.log`, false), label);
  }
  // Uploader contract (backblaze-upload.ts).
  assert(cleanupAllowedName("upload-journal.json", false));
  // Index publisher contract (backblaze-index.ts).
  assert(cleanupAllowedName("recovery-index.json", false));
  assert(cleanupAllowedName("recovery-index.json.gpg", false));
  assert(cleanupAllowedName("recovery-index.json.gpg.partial", false));
  assert(cleanupAllowedName("recovery-index-receipt.json", false));
  assert(cleanupAllowedName("recovery-index-state.json", false));
  assert(cleanupAllowedName("index-recipient.asc", false));
  // Atomic temp convention of both modules (`.<name>.<v4 uuid>.tmp`).
  assert(
    cleanupAllowedName(
      `.upload-journal.json.${crypto.randomUUID()}.tmp`,
      false,
    ),
  );
  assert(
    cleanupAllowedName(
      `.recovery-index.json.${crypto.randomUUID()}.tmp`,
      false,
    ),
  );
  assert(
    cleanupAllowedName(
      `.recovery-index-receipt.json.${crypto.randomUUID()}.tmp`,
      false,
    ),
  );
  assert(
    cleanupAllowedName(
      `.recovery-index-state.json.${crypto.randomUUID()}.tmp`,
      false,
    ),
  );
  assert(
    cleanupAllowedName(
      `.index-recipient.asc.${crypto.randomUUID()}.tmp`,
      false,
    ),
  );
  assert(cleanupAllowedName("gpg-public-home", true));
  assert(cleanupAllowedName("index-public-home", true));
  assert(cleanupGpgHomeAllowedName("pubring.kbx"));
  assert(cleanupGpgHomeAllowedName("trustdb.gpg"));
  assert(cleanupGpgHomeAllowedName("S.gpg-agent.extra"));
  assert(cleanupGpgHomeAllowedName("private-keys-v1.d"));
  assert(!cleanupAllowedName("root.tar.zst.gpg.extra", false));
  assert(!cleanupAllowedName("root.tar.zst.gpg.partial.bak", false));
  assert(!cleanupAllowedName("evil", false));
  assert(!cleanupAllowedName("nested", true));
  assert(!cleanupAllowedName(".upload-journal.json.tmp", false));
  assert(
    !cleanupAllowedName(
      `.upload-journal.json.${crypto.randomUUID()}.bak`,
      false,
    ),
  );
  assert(
    !cleanupAllowedName(`.upload-journal.json.${"0".repeat(32)}.tmp`, false),
  );
  assert(!cleanupAllowedName(".secret.tmp", false));
  assert(!cleanupGpgHomeAllowedName("id_rsa"));
  assert(!cleanupGpgHomeAllowedName("private-keys-v1.d/key"));
});

Deno.test("cleanup: the three source-worker stage receipts are accepted, foreign result.json stays rejected", () => {
  const fixture = generationFixture(25, WINDOW_START);
  // Regression: a successful worker run persists exactly one receipt per
  // phase (capture, upload, index) into the generation stage, so omitting
  // them aborts the final scratch cleanup on UNEXPECTED_FILE.
  for (
    const name of [
      CAPTURE_RESULT_FILE,
      UPLOAD_RESULT_FILE,
      INDEX_RESULT_FILE,
    ]
  ) {
    assert(cleanupAllowedName(name, false), `worker stage receipt ${name}`);
  }
  // Only the exact producer names are whitelisted; an arbitrary foreign
  // `*-result.json` receipt must never be accepted.
  assert(!cleanupAllowedName("foreign-result.json", false));
  assert(!cleanupAllowedName("capture-result.json.bak", false));
  assert(!cleanupAllowedName("upload-result.json.extra", false));
  assert(!cleanupAllowedName("index-result.json.partial", false));
  const script = buildCleanupScript(fixture.generation);
  for (
    const name of [
      CAPTURE_RESULT_FILE,
      UPLOAD_RESULT_FILE,
      INDEX_RESULT_FILE,
    ]
  ) {
    assert(
      script.includes(name),
      `the emitted cleanup pattern includes ${name}`,
    );
  }
});

Deno.test("cleanup: script rejects mounts at/below, symlinks and unknown descendants", () => {
  const fixture = generationFixture(24, WINDOW_START);
  const script = buildCleanupScript(fixture.generation);
  assert(script.includes('substr($2, 1, length(p) + 1) == p "/"'));
  assert(script.includes("MOUNT_AT_OR_BELOW"));
  assert(script.includes("UNEXPECTED_ENTRY"));
  assert(script.includes("UNEXPECTED_SYMLINK"));
  assert(script.includes("UNEXPECTED_GPG_SYMLINK"));
  assert(script.includes("UNEXPECTED_FILE"));
  assert(script.includes("UNEXPECTED_DIR"));
  assert(script.includes("GPG_PRIVATE_KEYS"));
  assert(script.includes("UNEXPECTED_GPG_FILE"));
  assert(script.includes('rm -rf --one-file-system -- "$dir"'));
  assert(script.includes("gpg-public-home"));
  assert(script.includes("index-public-home"));
  assert(script.includes("root.tar.zst.gpg"));
  assert(script.includes("capture-root.stderr.log"));
  assert(script.includes("sample.root.Image"));
  assert(!script.includes("jobs/"), "only generation directories are removed");
  assert(script.includes("NOT_0700_BASE"));
  assert(script.includes("NOT_CANONICAL"));
  assert(
    script.includes('test -d "$dir"'),
    "a regular file at the generation path is rejected",
  );
  assert(script.includes("NOT_DIRECTORY"));
  assert(
    script.includes("-mindepth 1 -maxdepth 1 -printf"),
    "only direct children of the generation directory are validated",
  );
  assert(
    script.includes("upload-journal.json"),
    "the uploader resume journal is a known producer output",
  );
  assert(
    script.includes("recovery-index-receipt.json"),
    "the index publisher outputs are known producer outputs",
  );
  assert(
    script.includes(".upload-journal.json.") === false ||
      script.includes(".recovery-index.json."),
    "atomic temp names use the exact producer prefix convention",
  );
});

Deno.test("cleanup: a normal capture/upload/index directory is accepted; foreign, nested, symlink and private-key entries stay rejected", () => {
  const fixture = generationFixture(23, WINDOW_START);
  // Every output a fully successful capture + upload + index + verify run
  // leaves in its generation scratch directory.
  const normal: string[] = [
    "exclusions.txt",
    "recipient.asc",
    "oracle-root.swapfile.stat",
    "staging-boot.sha.before",
    "staging-boot.sha.after",
    "lvm-ocivolume.vg",
    "manifest.json",
    "capture-error.txt",
    ...CLEANUP_LABELS.map((label) => `${label}.stderr.log`),
    "sample.root.Image",
    "sample.root.initramfs-linux.img",
    "sample.staging-boot.arch-vmlinuz",
    "sample.staging-boot.arch-initrd.img",
    "sample.root.Image.partial",
    "upload-journal.json",
    "recovery-index.json",
    "recovery-index.json.gpg",
    "recovery-index.json.gpg.partial",
    "recovery-index-receipt.json",
    "recovery-index-state.json",
    "index-recipient.asc",
    `.upload-journal.json.${crypto.randomUUID()}.tmp`,
    `.recovery-index.json.${crypto.randomUUID()}.tmp`,
    `.recovery-index-receipt.json.${crypto.randomUUID()}.tmp`,
    `.recovery-index-state.json.${crypto.randomUUID()}.tmp`,
    `.index-recipient.asc.${crypto.randomUUID()}.tmp`,
  ];
  for (const role of UPLOAD_ROLE_ORDER) {
    const format = role === "recovery" ? "json.zst" : "tar.zst";
    normal.push(`${role}.${format}.gpg`);
    normal.push(`${role}.${format}.gpg.partial`);
    normal.push(`${role}.${format}`);
    normal.push(`${role}.${format}.partial`);
    normal.push(`${role}.du.txt`);
    normal.push(`space-${role}.stderr.log`);
    normal.push(`encrypt-${role}.stderr.log`);
    normal.push(`hash-${role}.stderr.log`);
  }
  for (const name of normal) {
    assert(cleanupAllowedName(name, false), `normal producer output ${name}`);
  }
  assert(cleanupAllowedName("gpg-public-home", true));
  assert(cleanupAllowedName("index-public-home", true));
  // A normal public-only home (capture and index key homes).
  for (
    const name of [
      "pubring.kbx",
      "pubring.kbx.lock",
      "trustdb.gpg",
      "trustdb.gpg.lock",
      "random_seed",
      "S.gpg-agent.extra",
      "private-keys-v1.d",
      "crls.d",
    ]
  ) {
    assert(cleanupGpgHomeAllowedName(name), `public home entry ${name}`);
  }
  // Foreign, nested, symlink and private-key contents are never a normal
  // accepted directory.
  assert(!cleanupAllowedName("id_rsa", false));
  assert(!cleanupAllowedName("jobs", true));
  assert(!cleanupAllowedName("nested-dir", true));
  assert(!cleanupAllowedName("notes.txt", false));
  assert(!cleanupAllowedName("private-keys-v1.d", false));
  assert(!cleanupAllowedName("recovery-index.json.gpg.old", false));
  assert(!cleanupGpgHomeAllowedName("secret-keys-v1.d"));
  assert(!cleanupGpgHomeAllowedName("secring.gpg"));
  // The script's direct-child and separate-home enumeration is generated
  // from those contracts.
  const script = buildCleanupScript(fixture.generation);
  assert(script.includes('find "$dir" -mindepth 1 -maxdepth 1'));
  assert(
    script.includes(
      "for publicName in gpg-public-home index-public-home; do",
    ),
  );
  assert(
    script.includes('test -z "$(find "$home/$name" -mindepth 1'),
    "nonempty private-keys-v1.d must stay rejected",
  );
});

Deno.test("cleanup: stale scratch sweep targets other generations under the source lock with the cleanup whitelist", () => {
  const fixture = generationFixture(47, WINDOW_START);
  const script = buildScratchSweepScript(fixture.generation);
  // Serialized against any active unit through the source lock.
  assert(script.includes("flock -n 9"));
  assert(script.includes("SWEEP_SKIP lock-busy"));
  // Only the three canonical bases, and only generation directories.
  for (
    const base of [
      "/var/tmp/arch-vps-file-backup",
      "/var/tmp/arch-vps-file-recovery",
      "/var/tmp/arch-vps-file-verification",
    ]
  ) {
    assert(script.includes(base), `base ${base}`);
  }
  assert(
    script.includes(
      'find "$base" -mindepth 1 -maxdepth 1 -type d -name "generation-*" -print0',
    ),
  );
  // The active generation and anything inside the grace period stay.
  assert(script.includes('if test "$name" = "$active"; then return 0; fi'));
  assert(script.includes(`${SCRATCH_SWEEP_MIN_AGE_SECONDS}`));
  assert(
    script.includes('if test "$mt" -ge "$cutoff"; then return 0; fi'),
  );
  // Guarded removal: canonical root-owned 0700 checks, no mounts, the
  // producer whitelist, then one exact directory removal.
  assert(script.includes("SWEEP_SKIP_NOT_0700"));
  assert(script.includes("SWEEP_SKIP_NONCANONICAL"));
  assert(script.includes("SWEEP_SKIP_MOUNT"));
  assert(script.includes("SWEEP_SKIP_UNEXPECTED"));
  assert(script.includes('rm -rf --one-file-system -- "$dir"'));
  assert(script.includes("root.tar.zst.gpg"));
  assert(script.includes("upload-journal.json"));
  assert(script.includes("SWEPT "));
  assert(script.includes("SWEEP_DONE"));
  // Unknown or malformed active generations never produce a script.
  let threw = false;
  try {
    buildScratchSweepScript("not-a-generation");
  } catch {
    threw = true;
  }
  assert(threw, "a malformed active generation is rejected");
});

Deno.test("cleanup: the emitted stale sweep reclaims only old non-active generations and skips unexpected content", async () => {
  if (!(await fsPermissionsGranted())) {
    console.log("stale sweep: skipped without write/run permissions");
    return;
  }
  const fixture = generationFixture(48, WINDOW_START);
  const stale = generationFixture(49, WINDOW_START);
  const fresh = generationFixture(50, WINDOW_START);
  const unexpected = generationFixture(51, WINDOW_START);
  const dir = await Deno.makeTempDir({ prefix: "m09-stale-sweep-" });
  const stubDir = `${dir}/stubs`;
  const base = `${dir}/base-backup`;
  await Deno.mkdir(stubDir, { recursive: true });
  await Deno.mkdir(`${base}/${stale.generation}`, { recursive: true });
  await Deno.mkdir(`${base}/${fresh.generation}`, { recursive: true });
  await Deno.mkdir(`${base}/${unexpected.generation}`, { recursive: true });
  await Deno.mkdir(`${base}/${fixture.generation}`, { recursive: true });
  const genPaths = `${dir}/gen.paths`;
  const normalRecords = `${dir}/normal.records`;
  const unexpectedRecords = `${dir}/unexpected.records`;
  const rmLog = `${dir}/rm.log`;
  try {
    await Deno.writeFile(
      genPaths,
      encodeNulRecords([
        `${base}/${stale.generation}`,
        `${base}/${fresh.generation}`,
        `${base}/${unexpected.generation}`,
        `${base}/${fixture.generation}`,
      ]),
    );
    await Deno.writeFile(
      normalRecords,
      encodeNulRecords(["f exclusions.txt"]),
    );
    await Deno.writeFile(
      unexpectedRecords,
      encodeNulRecords(["f id_rsa"]),
    );
    // The parser under test is the EXACT emitted sweep; only the
    // hardcoded deployment bases are redirected into the sandbox, and
    // find/stat/readlink/flock/rm are stubs so synthetic records drive
    // the enumeration and the deletion is observed instead of executed.
    const sandboxed = buildScratchSweepScript(fixture.generation)
      .replaceAll("/var/tmp/arch-vps-file-backup", base)
      .replaceAll("/var/tmp/arch-vps-file-recovery", `${dir}/base-recovery`)
      .replaceAll(
        "/var/tmp/arch-vps-file-verification",
        `${dir}/base-verification`,
      );
    await Deno.writeTextFile(
      `${stubDir}/stat`,
      [
        "#!/bin/sh",
        'case "$2" in',
        "  %u) echo 0 ;;",
        "  %a) echo 700 ;;",
        "  %Y)",
        '    case "$3" in',
        `      *${stale.generation}*) echo 1 ;;`,
        `      *${unexpected.generation}*) echo 1 ;;`,
        "      *) echo 9999999999 ;;",
        "    esac ;;",
        "  *) exit 1 ;;",
        "esac",
      ].join("\n"),
    );
    await Deno.writeTextFile(
      `${stubDir}/readlink`,
      ["#!/bin/sh", 'echo "$2"'].join("\n"),
    );
    await Deno.writeTextFile(
      `${stubDir}/flock`,
      ["#!/bin/sh", "exit 0"].join("\n"),
    );
    await Deno.writeTextFile(
      `${stubDir}/find`,
      [
        "#!/bin/sh",
        'mode=""',
        'for arg in "$@"; do',
        '  case "$arg" in',
        "    -print0) mode=print0 ;;",
        "    -printf) mode=printf ;;",
        "  esac",
        "done",
        'if [ "$mode" = "print0" ]; then',
        `  cat ${shellQuote(genPaths)}`,
        "  exit 0",
        "fi",
        'if [ "$mode" = "printf" ]; then',
        '  case "$1" in',
        `    *${unexpected.generation}*) cat ${
          shellQuote(unexpectedRecords)
        } ;;`,
        `    *) cat ${shellQuote(normalRecords)} ;;`,
        "  esac",
        "  exit 0",
        "fi",
        "exit 0",
      ].join("\n"),
    );
    await Deno.writeTextFile(
      `${stubDir}/rm`,
      ["#!/bin/sh", `printf '%s\\n' "$*" >> ${shellQuote(rmLog)}`].join(
        "\n",
      ),
    );
    await Deno.remove(rmLog).catch(() => {});
    for (const name of ["stat", "readlink", "flock", "find", "rm"]) {
      await Deno.chmod(`${stubDir}/${name}`, 0o755);
    }
    await Deno.writeTextFile(`${dir}/sweep.sh`, sandboxed);
    const child = new Deno.Command("/bin/bash", {
      args: ["sweep.sh"],
      cwd: dir,
      env: { PATH: `${stubDir}:/usr/bin:/bin` },
      stdout: "piped",
      stderr: "piped",
    });
    const output = await child.output();
    const stdout = new TextDecoder().decode(output.stdout);
    const stderr = new TextDecoder().decode(output.stderr);
    assert(output.code === 0, `sweep exit ${output.code}: ${stderr}`);
    assert(
      stdout.includes(`SWEPT ${base}/${stale.generation}`),
      "the old generation was reclaimed",
    );
    assert(
      stdout.includes(
        `SWEEP_SKIP_UNEXPECTED ${base}/${unexpected.generation} id_rsa`,
      ),
      "unexpected contents are preserved",
    );
    assert(!stdout.includes(fresh.generation), "recent scratch stays");
    assert(!stdout.includes(fixture.generation), "the active generation stays");
    assert(stdout.includes("SWEEP_DONE"));
    let rmLogText = "";
    try {
      rmLogText = await Deno.readTextFile(rmLog);
    } catch {
      // No removal was attempted.
    }
    assert(rmLogText.includes(stale.generation));
    assert(!rmLogText.includes(fresh.generation));
    assert(!rmLogText.includes(unexpected.generation));
    assert(!rmLogText.includes(fixture.generation));
  } finally {
    await Deno.remove(dir, { recursive: true }).catch(() => {});
  }
});

/** NUL-separated synthetic `find -printf "%y %P\0"` records. */
function encodeNulRecords(records: string[]): Uint8Array {
  const parts = records.map((record) =>
    new TextEncoder().encode(`${record}\0`)
  );
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

Deno.test("cleanup: the emitted parser executes synthetic NUL records, accepting normal names and rejecting foreign whitespace/newline names", async () => {
  if (!(await fsPermissionsGranted())) {
    console.log("cleanup parser: skipped without write/run permissions");
    return;
  }
  const fixture = generationFixture(46, WINDOW_START);
  const emitted = buildCleanupScript(fixture.generation);
  const dir = await Deno.makeTempDir({ prefix: "m09-cleanup-parser-" });
  const stubDir = `${dir}/stubs`;
  await Deno.mkdir(`${dir}/base-backup`, { recursive: true });
  await Deno.mkdir(`${dir}/base-backup/${fixture.generation}`, {
    recursive: true,
  });
  await Deno.mkdir(
    `${dir}/base-backup/${fixture.generation}/gpg-public-home`,
    { recursive: true },
  );
  await Deno.mkdir(
    `${dir}/base-backup/${fixture.generation}/index-public-home`,
    { recursive: true },
  );
  try {
    // The parser under test is the EXACT emitted code; only the hardcoded
    // deployment bases are redirected into the sandbox, and find/stat/
    // readlink/flock/rm are stubs so synthetic NUL records drive the loop.
    const sandboxed = emitted
      .replaceAll("/var/tmp/arch-vps-file-backup", `${dir}/base-backup`)
      .replaceAll("/var/tmp/arch-vps-file-recovery", `${dir}/base-recovery`)
      .replaceAll(
        "/var/tmp/arch-vps-file-verification",
        `${dir}/base-verification`,
      );
    await Deno.mkdir(stubDir, { recursive: true });
    await Deno.writeTextFile(
      `${stubDir}/stat`,
      [
        "#!/bin/sh",
        'case "$2" in',
        "  %u) echo 0 ;;",
        "  %a) echo 700 ;;",
        "  *) exit 1 ;;",
        "esac",
      ].join("\n"),
    );
    await Deno.writeTextFile(
      `${stubDir}/readlink`,
      [
        "#!/bin/sh",
        'echo "$2"',
      ].join("\n"),
    );
    await Deno.writeTextFile(
      `${stubDir}/flock`,
      ["#!/bin/sh", "exit 0"].join("\n"),
    );
    for (const name of ["stat", "readlink", "flock"]) {
      await Deno.chmod(`${stubDir}/${name}`, 0o755);
    }
    const run = async (
      genRecords: string[],
      gpgRecords: string[],
    ): Promise<
      { code: number; stdout: string; stderr: string; rmLog: string }
    > => {
      const genPath = `${dir}/gen.records`;
      const gpgPath = `${dir}/gpg.records`;
      const rmLog = `${dir}/rm.log`;
      await Deno.writeFile(genPath, encodeNulRecords(genRecords));
      await Deno.writeFile(gpgPath, encodeNulRecords(gpgRecords));
      await Deno.writeTextFile(
        `${stubDir}/find`,
        [
          "#!/bin/sh",
          'case "$1" in',
          "  *private-keys-v1.d) exit 0 ;;",
          `  */gpg-public-home|*/index-public-home) cat ${
            shellQuote(gpgPath)
          } ;;`,
          `  *) cat ${shellQuote(genPath)} ;;`,
          "esac",
        ].join("\n"),
      );
      await Deno.writeTextFile(
        `${stubDir}/rm`,
        [
          "#!/bin/sh",
          `printf '%s\\n' "$*" >> ${shellQuote(rmLog)}`,
        ].join("\n"),
      );
      await Deno.remove(rmLog).catch(() => {});
      await Deno.chmod(`${stubDir}/find`, 0o755);
      await Deno.chmod(`${stubDir}/rm`, 0o755);
      await Deno.writeTextFile(`${dir}/cleanup.sh`, sandboxed);
      const child = new Deno.Command("/bin/bash", {
        args: ["cleanup.sh"],
        cwd: dir,
        env: { PATH: `${stubDir}:/usr/bin:/bin` },
        stdout: "piped",
        stderr: "piped",
      }).spawn();
      const output = await child.output();
      const status = await child.status;
      let rmLogText = "";
      try {
        rmLogText = await Deno.readTextFile(rmLog);
      } catch {
        // No removal was attempted.
      }
      return {
        code: status.code,
        stdout: new TextDecoder().decode(output.stdout),
        stderr: new TextDecoder().decode(output.stderr),
        rmLog: rmLogText,
      };
    };
    const normalGen = [
      "f exclusions.txt",
      "f recipient.asc",
      "f oracle-root.swapfile.stat",
      "f staging-boot.sha.before",
      "f staging-boot.sha.after",
      "f lvm-ocivolume.vg",
      "f manifest.json",
      "f capture-error.txt",
      "f boot-before.stderr.log",
      "f sample.root.Image",
      "f sample.root.Image.partial",
      "f root.tar.zst.gpg",
      "f root.tar.zst.gpg.partial",
      "f upload-journal.json",
      "f recovery-index.json",
      "f recovery-index.json.gpg",
      "f recovery-index.json.gpg.partial",
      "f recovery-index-receipt.json",
      "f recovery-index-state.json",
      "f index-recipient.asc",
      `f .upload-journal.json.${crypto.randomUUID()}.tmp`,
      "d gpg-public-home",
      "d index-public-home",
    ];
    const normalGpg = [
      "f pubring.kbx",
      "f pubring.kbx.lock",
      "f pubring.gpg",
      "f pubring.gpg.lock",
      "f trustdb.gpg",
      "f trustdb.gpg.lock",
      "f gpg.conf",
      "f common.conf",
      "f random_seed",
      "s S.gpg-agent",
      "s S.gpg-agent.extra",
      "f S.gpg-agent.lock",
      "f S.gpg-agent.bak",
      "d private-keys-v1.d",
    ];
    // A completely normal generation directory is accepted and removed.
    const accepted = await run(normalGen, normalGpg);
    assert(
      accepted.code === 0,
      `normal records must be accepted: ${accepted.stdout}${accepted.stderr}`,
    );
    assert(accepted.stdout.includes("CLEANUP_OK"), accepted.stdout);
    assert(
      accepted.rmLog.includes(fixture.generation),
      "the exact generation directory is the removal target",
    );
    assert(
      accepted.rmLog.split("\n").filter((line) => line !== "").length === 1,
      "only the one generation directory may be removed",
    );
    // Foreign plain, whitespace, newline and symlink names must each fail
    // the parser BEFORE any removal.
    const foreign = await run(
      ["f root.tar.zst.gpg", "f foreign.txt"],
      normalGpg,
    );
    assert(
      foreign.code === 9,
      `foreign.txt must be rejected: ${foreign.stdout}`,
    );
    assert(foreign.stdout.includes("UNEXPECTED_FILE"));
    assert(foreign.stdout.includes("foreign.txt"));
    assert(foreign.rmLog === "", "no removal after a foreign rejection");
    const spaced = await run(
      ["f root.tar.zst.gpg", "f evil name with spaces.txt"],
      normalGpg,
    );
    assert(
      spaced.code === 9 &&
        spaced.stdout.includes("evil name with spaces.txt"),
      `a whitespace-containing foreign name must be rejected whole: ${spaced.stdout}`,
    );
    assert(spaced.rmLog === "");
    const newlined = await run(
      ["f root.tar.zst.gpg", "f evil\nnewline.txt"],
      normalGpg,
    );
    assert(
      newlined.code === 9 && newlined.stdout.includes("UNEXPECTED_FILE") &&
        newlined.stdout.includes("evil\nnewline.txt"),
      `a newline-containing foreign name must be rejected whole: ${newlined.stdout}`,
    );
    assert(newlined.rmLog === "");
    const symlinked = await run(
      ["f root.tar.zst.gpg", "l sneaky-link"],
      normalGpg,
    );
    assert(
      symlinked.code === 9 &&
        symlinked.stdout.includes("UNEXPECTED_SYMLINK") &&
        symlinked.stdout.includes("sneaky-link"),
      symlinked.stdout,
    );
    assert(symlinked.rmLog === "");
    // The public-home loop uses the same NUL parser: a foreign gpg file
    // inside gpg-public-home is rejected too.
    const gpgForeign = await run(
      ["f root.tar.zst.gpg", "d gpg-public-home", "d index-public-home"],
      ["f pubring.kbx", "f secret.key"],
    );
    assert(
      gpgForeign.code === 9 &&
        gpgForeign.stdout.includes("UNEXPECTED_GPG_FILE") &&
        gpgForeign.stdout.includes("secret.key"),
      gpgForeign.stdout,
    );
    assert(gpgForeign.rmLog === "");
  } finally {
    await Deno.remove(dir, { recursive: true }).catch(() => {});
  }
});

Deno.test("source config: the public exclusions read accepts 0644 while credentials stay strict", async () => {
  if (!(await fsPermissionsGranted())) {
    console.log(
      "source config permissions: skipped without write/run permissions",
    );
    return;
  }
  const dir = await Deno.makeTempDir({ prefix: "m09-source-config-" });
  const previous = Deno.cwd();
  try {
    await Deno.mkdir(`${dir}/config`, { recursive: true });
    await Deno.mkdir(`${dir}/.private`, { recursive: true });
    await Deno.writeTextFile(`${dir}/config/restic-excludes.txt`, "/tmp\n");
    await Deno.chmod(`${dir}/config/restic-excludes.txt`, 0o644);
    const oversized = "/".repeat(64 * 1024 + 1);
    await Deno.writeTextFile(`${dir}/config/oversized.txt`, oversized);
    await Deno.chmod(`${dir}/config/oversized.txt`, 0o644);
    await Deno.writeTextFile(`${dir}/config/group-writable.txt`, "/tmp\n");
    await Deno.chmod(`${dir}/config/group-writable.txt`, 0o664);
    await Deno.writeTextFile(`${dir}/config/target.txt`, "/target\n");
    await Deno.writeTextFile(`${dir}/.private/cred.txt`, "s3cret");
    await Deno.chmod(`${dir}/.private/cred.txt`, 0o644);
    Deno.chdir(dir);
    const seam = realPrivateSeam();
    const exclusions = await seam.readText(
      "config/restic-excludes.txt",
      64 * 1024,
    );
    assert(
      exclusions === "/tmp\n",
      `a 0644 public exclusions file must read: ${exclusions}`,
    );
    let threw = false;
    try {
      await seam.readBytes("config/restic-excludes.txt", 64 * 1024);
    } catch {
      threw = true;
    }
    assert(
      threw,
      "the strict private readBytes path still rejects the 0644 exclusions",
    );
    threw = false;
    try {
      await seam.readText(".private/cred.txt", 64 * 1024);
    } catch {
      threw = true;
    }
    assert(threw, "0644 credentials must stay rejected by the strict path");
    threw = false;
    try {
      await seam.readText("config/oversized.txt", 64 * 1024);
    } catch {
      threw = true;
    }
    assert(threw, "an oversized public exclusions file must stay bounded");
    threw = false;
    try {
      await seam.readText("config/group-writable.txt", 64 * 1024);
    } catch {
      threw = true;
    }
    assert(threw, "group/world-writable public exclusions must be rejected");
    await Deno.remove("config/restic-excludes.txt");
    await Deno.symlink("target.txt", "config/restic-excludes.txt");
    threw = false;
    try {
      await seam.readText("config/restic-excludes.txt", 64 * 1024);
    } catch {
      threw = true;
    }
    assert(threw, "a symlinked public exclusions file must be rejected");
  } finally {
    Deno.chdir(previous);
    await Deno.remove(dir, { recursive: true }).catch(() => {});
  }
});

Deno.test("service: permission flags grant the controller reads and host validation stays in B2Store", async () => {
  if (!(await fsPermissionsGranted())) {
    console.log("service permission: skipped without write/run permissions");
    return;
  }
  const dir = await Deno.makeTempDir({ prefix: "m09-service-" });
  try {
    await Deno.mkdir(`${dir}/.private`, { recursive: true });
    await Deno.mkdir(`${dir}/config`, { recursive: true });
    await Deno.writeTextFile(`${dir}/.private/f.json`, "secret");
    await Deno.writeTextFile(`${dir}/config/restic-excludes.txt`, "/tmp\n");
    const probe = [
      'await Deno.realPath(".");',
      'await Deno.readTextFile("config/restic-excludes.txt");',
      'await Deno.readTextFile(".private/f.json");',
      'await Deno.writeTextFile(".private/out.json", "{\\"ok\\":true}");',
      'console.log("PROBE_OK");',
    ].join("\n");
    await Deno.writeTextFile(`${dir}/probe.ts`, probe);
    const run = async (flags: string[]): Promise<
      Deno.CommandStatus & {
        stdout: string;
        stderr: string;
      }
    > => {
      const child = new Deno.Command("deno", {
        args: ["run", ...flags, "probe.ts"],
        cwd: dir,
        stdout: "piped",
        stderr: "piped",
      }).spawn();
      const output = await child.output();
      return {
        ...(await child.status),
        stdout: new TextDecoder().decode(output.stdout),
        stderr: new TextDecoder().decode(output.stderr),
      };
    };
    const oldFlags = [
      "--allow-read=.private",
      "--allow-write=.private",
      "--allow-run",
      "--allow-net=api.backblazeb2.com,backblazeb2.com,backblaze.com",
    ];
    const oldResult = await run(oldFlags);
    assert(oldResult.code !== 0, "old flags must deny the controller reads");
    const newFlags = [
      "--allow-read=.,.private",
      "--allow-write=.private",
      "--allow-run",
      "--allow-net",
    ];
    const newResult = await run(newFlags);
    assert(
      newResult.code === 0,
      `new flags must grant the controller reads: ${newResult.stderr}`,
    );
    const service = await Deno.readTextFile(
      "config/backblaze-file-backup.service",
    );
    assert(service.includes("--allow-read=.,.private"));
    assert(service.includes("--allow-net "), service);
    assert(!/scp|rsync|git clone|curl |wget /.test(service), service);
  } finally {
    await Deno.remove(dir, { recursive: true }).catch(() => {});
  }
});

// ---------------------------------------------------------------------------
// Final review regressions: verifier headroom, run-loop lifetime, expired
// WORKER_TERMINAL launch prevention and prune inventory retries
// ---------------------------------------------------------------------------

Deno.test("verifier: headroom requirement derives from the validated index and fails closed on overflow", () => {
  const fixture = generationFixture(61, WINDOW_START);
  const total = fixture.upload.totalBytes;
  assert(total > 0, "fixture ciphertext total must be positive");
  assert(
    verifierCiphertextTotal(fixture.index) === total,
    "the index archive byte totals equal the upload ciphertext total",
  );
  // Another complete ciphertext copy + plaintext bound + scratch allowance
  // before reconstruction; after reconstruction only the remaining
  // plaintext/scratch requirement (the copy is already subtracted by df).
  assert(
    verifierHeadroomRequirement(fixture.index, false) === 3 * total,
    "before reconstruction three ciphertext-sized allowances are required",
  );
  assert(
    verifierHeadroomRequirement(fixture.index, true) === 2 * total,
    "after reconstruction the copy is not counted twice",
  );
  const overflow = {
    ...fixture.index,
    archives: [
      { ...fixture.index.archives[0], bytes: Number.MAX_SAFE_INTEGER },
      { ...fixture.index.archives[1], bytes: 2 },
    ],
  };
  let threw = false;
  try {
    verifierCiphertextTotal(overflow);
  } catch {
    threw = true;
  }
  assert(threw, "overflowing ciphertext totals must fail closed");
  const nonPositive = {
    ...fixture.index,
    archives: [{ ...fixture.index.archives[0], bytes: 0 }],
  };
  threw = false;
  try {
    verifierCiphertextTotal(nonPositive);
  } catch {
    threw = true;
  }
  assert(threw, "non-positive archive byte totals must fail closed");
});

Deno.test("verifier: the real df availability read is strict and the capacity gate keeps the 5 GiB + 512 MiB reserve", async () => {
  if (!(await fsPermissionsGranted())) {
    console.log("verifier headroom: skipped without write/run permissions");
    return;
  }
  const dir = await Deno.makeTempDir({ prefix: "m09-verifier-headroom-" });
  try {
    const recoveryDir = `${dir}/recovery`;
    const verificationDir = `${dir}/verification`;
    await Deno.mkdir(recoveryDir);
    await Deno.mkdir(verificationDir);
    const dfPath = `${dir}/df`;
    const writeDf = async (body: string, exitCode?: number): Promise<void> => {
      const lines = body.split("\n").map((line) => `printf '%s\\n' ${line}`)
        .join("\n");
      await Deno.writeTextFile(
        dfPath,
        `#!/bin/sh\n${lines}\n${
          exitCode === undefined ? "" : `exit ${exitCode}\n`
        }`,
      );
      await Deno.chmod(dfPath, 0o755);
    };
    const previousPath = Deno.env.get("PATH") ?? "";
    try {
      Deno.env.set("PATH", `${dir}:${previousPath}`);
      await writeDf("Avail\n123456789", 0);
      assert(
        await readVerifierAvailBytes(recoveryDir) === 123456789,
        "the GNU df avail column parses to bytes",
      );
      await writeDf("Avail\n0", 0);
      let threw = false;
      try {
        await readVerifierAvailBytes(recoveryDir);
      } catch {
        threw = true;
      }
      assert(threw, "a zero avail value must fail closed");
      await writeDf("Avail\nnot-a-number", 0);
      threw = false;
      try {
        await readVerifierAvailBytes(recoveryDir);
      } catch {
        threw = true;
      }
      assert(threw, "a non-numeric avail value must fail closed");
      await writeDf("Avail\n10\n20", 0);
      threw = false;
      try {
        await readVerifierAvailBytes(recoveryDir);
      } catch {
        threw = true;
      }
      assert(threw, "multiple filesystem rows must fail closed");
      await writeDf("Avail\n5", 3);
      threw = false;
      try {
        await readVerifierAvailBytes(recoveryDir);
      } catch {
        threw = true;
      }
      assert(threw, "a failing df must fail closed");
      const fixture = generationFixture(62, WINDOW_START);
      const requirement = verifierHeadroomRequirement(fixture.index, false);
      const reserve = 5 * 1024 ** 3 + 512 * 1024 ** 2;
      await writeDf(`Avail\n${requirement + reserve - 1}`, 0);
      threw = false;
      try {
        await assertVerifierHeadroom(
          recoveryDir,
          verificationDir,
          requirement,
        );
      } catch {
        threw = true;
      }
      assert(threw, "one byte below the requirement plus reserve must reject");
      await writeDf(`Avail\n${requirement + reserve + 1}`, 0);
      await assertVerifierHeadroom(recoveryDir, verificationDir, requirement);
    } finally {
      Deno.env.set("PATH", previousPath);
    }
  } finally {
    await Deno.remove(dir, { recursive: true }).catch(() => {});
  }
});

Deno.test("orchestration: an expired WORKER_TERMINAL launches no verifier and reuses the deadline orphan", async () => {
  const fixture = generationFixture(63, WINDOW_START);
  const state = stateWithJob(fixture, "WORKER_TERMINAL", {
    workerStatus: workerPendingStatus(fixture, INVOCATION_A),
    resultSha256: "77".repeat(32),
  });
  const expired = () =>
    new Date(Date.parse(fixture.request.deadlineAtUtc) + 1000);

  // No existing gate: the expiry orphans the job without any verifier gate,
  // tunnel or launch (no RuntimeMaxSec workaround either).
  const h = harness({ now: expired() });
  const next = await stepBackupController(state, h.deps, h.deps.now());
  assert(next.job!.phase === "FAILED", `phase=${next.job!.phase}`);
  assert(
    next.job!.failure!.code === "ORPHANED_SOURCE_UNREACHABLE_AT_DEADLINE",
    `code=${next.job!.failure!.code}`,
  );
  assert(h.launches.length === 0, "expired work is never launched");
  assert(h.tunnels.length === 0, "expired work never opens a tunnel");
  assert(!h.events.includes("gate:create"), "expired work creates no gate");
  assert(h.gate.value === null, "no gate is invented for expired work");

  // A matching existing verifier gate is orphaned, never cleared without
  // proof, and never launched through.
  const matching = harness({
    now: expired(),
    gateValue: deriveVerifierGate(
      fixture.request,
      fixture.requestSha256,
    ),
  });
  const orphaned = await stepBackupController(
    state,
    matching.deps,
    matching.deps.now(),
  );
  assert(orphaned.job!.phase === "FAILED");
  assert(
    matching.gate.value !== null &&
      (matching.gate.value.state as string) === "orphaned",
    "the exact matching gate is orphaned",
  );
  assert(
    matching.gate.orphaned.includes("SOURCE_UNREACHABLE_AT_DEADLINE"),
    matching.gate.orphaned.join(","),
  );
  assert(!matching.events.includes("gate:clear"));
  assert(matching.launches.length === 0);
  assert(matching.tunnels.length === 0);

  // A foreign gate is never touched: the step fails closed and the gate
  // stays active.
  const foreign = harness({
    now: expired(),
    gateValue: {
      ...deriveVerifierGate(fixture.request, fixture.requestSha256),
      jobId: "job-ffffffff-ffff-ffff-ffff-ffffffffffff",
    },
  });
  let threw = false;
  try {
    await stepBackupController(state, foreign.deps, foreign.deps.now());
  } catch {
    threw = true;
  }
  assert(threw, "a foreign gate at expiry must fail closed");
  assert(
    foreign.gate.value !== null &&
      (foreign.gate.value.state as string) === "active",
    "a foreign gate is never cleared or orphaned",
  );
  assert(!foreign.events.includes("gate:clear"));
});

Deno.test("cycle: the default step budget follows the request deadline past 400 polls and keeps the tunnel", async () => {
  const fixture = generationFixture(64, WINDOW_START);
  const receiptText = JSON.stringify(fixture.receipt);
  const receiptSha256 = sha256HexSync(new TextEncoder().encode(receiptText));
  const accepted = verifierAcceptedStatus(
    fixture,
    INVOCATION_B,
    receiptSha256,
  );
  const { receiptSha256: _receipt, ...acceptedBase } = accepted;
  const verifying = {
    ...acceptedBase,
    state: "VERIFYING",
    finishedAtUtc: null,
  };
  const runningProps = new Map<string, string>([
    ["LoadState", "loaded"],
    ["ActiveState", "active"],
    ["SubState", "running"],
    ["Result", "success"],
    ["MainPID", "123"],
    ["ControlPID", "0"],
    ["InvocationID", INVOCATION_B],
  ]);
  const state = stateWithJob(fixture, "VERIFIER_RUNNING", {
    workerInvocationId: INVOCATION_A,
    workerStatus: workerPendingStatus(fixture, INVOCATION_A),
    verifierInvocationId: INVOCATION_B,
    verifierStatus: verifying,
  });
  let verifierPolls = 0;
  const h = harness({
    // Beyond the old 400 * 30s default (200 min) but before the 12 h
    // immutable deadline: the default lifetime must keep polling.
    now: new Date(WINDOW_START + 3.5 * 3_600_000),
    gateValue: {
      ...deriveVerifierGate(fixture.request, fixture.requestSha256),
      unitInvocationId: INVOCATION_B,
    },
    versions: inventoryFor([fixture]),
    observed: (unitName) => {
      if (!unitName.startsWith("arch-vps-b2-verify-")) {
        throw new Error(`unexpected observed unit ${unitName}`);
      }
      verifierPolls += 1;
      if (verifierPolls > 406) return terminalObserved(accepted);
      return {
        props: runningProps,
        status: verifying,
        lockFree: false,
        reachable: true,
      };
    },
    rootResponder: (script) =>
      !isSweepScript(script) && script.includes("receipt.json")
        ? { code: 0, stdout: receiptText, stderr: "" }
        : undefined,
    seedPrivate: (map) => {
      map.set(
        `${PIP_JOB_EVIDENCE_PATH}/${fixture.jobId}/result.json`,
        new TextEncoder().encode(JSON.stringify(fixture.workerResult)),
      );
    },
  });
  await h.deps.private.write(CONTROLLER_STATE_PATH, state);
  const report = await runBackblazeCycle(h.deps);
  assert(
    report.status.startsWith("B2_BACKUP_COMPLETE"),
    `status=${report.status}`,
  );
  assert(
    verifierPolls > 406,
    `the loop polled beyond the old 400-step cap (polls=${verifierPolls})`,
  );
  assert(
    h.tunnelCloses() === 1,
    `the tunnel closes exactly once at the end (closes=${h.tunnelCloses()})`,
  );
  assert(h.tunnels.length === 1, "one decrypt tunnel for the whole run");
});

Deno.test("cycle: an explicit small step budget still bounds the run before the deadline", async () => {
  const fixture = generationFixture(65, WINDOW_START);
  const {
    receiptSha256: _receipt,
    ...acceptedBase
  } = verifierAcceptedStatus(fixture, INVOCATION_B, "aa".repeat(32));
  const verifying = {
    ...acceptedBase,
    state: "VERIFYING",
    finishedAtUtc: null,
  };
  const state = stateWithJob(fixture, "VERIFIER_RUNNING", {
    verifierInvocationId: INVOCATION_B,
    verifierStatus: verifying,
  });
  const h = harness({
    now: new Date(WINDOW_START + 60_000),
    gateValue: {
      ...deriveVerifierGate(fixture.request, fixture.requestSha256),
      unitInvocationId: INVOCATION_B,
    },
  });
  await h.deps.private.write(CONTROLLER_STATE_PATH, state);
  const report = await runBackblazeCycle(h.deps, 3);
  assert(report.status.startsWith("B2_BACKUP_INCOMPLETE"), report.status);
  assert(
    report.detail === "Step budget exhausted",
    `detail=${report.detail}`,
  );
  assert(!report.status.includes("FAILED"));
});

Deno.test("cycle: the default run stays bounded at the request deadline with a persistently retrying job", async () => {
  const fixture = generationFixture(66, WINDOW_START);
  const state = validateControllerState({
    schemaVersion: 1,
    catalog: [catalogEntry(fixture, WINDOW_START + 1000)],
    job: {
      ...stateWithJob(fixture, "PRUNING", {
        workerStatus: workerPendingStatus(fixture, INVOCATION_A),
        verifierStatus: verifierAcceptedStatus(
          fixture,
          INVOCATION_B,
          "aa".repeat(32),
        ),
        resultSha256: "77".repeat(32),
      }).job!,
      prune: {
        plan: [{
          generation: fixture.generation,
          fileIds: [fixture.publishedIndex.object.fileId],
        }],
        startedAtUtc: new Date(WINDOW_START + 3000).toISOString(),
      },
    },
  });
  let versionsCalls = 0;
  const h = harness({
    now: new Date(Date.parse(fixture.request.deadlineAtUtc) + 1000),
  });
  h.store.versions = () => {
    versionsCalls += 1;
    return Promise.reject(new Error("inventory transport down"));
  };
  await h.deps.private.write(CONTROLLER_STATE_PATH, state);
  const report = await runBackblazeCycle(h.deps);
  assert(report.status.startsWith("B2_BACKUP_INCOMPLETE"), report.status);
  assert(
    report.detail === "Request deadline reached",
    `detail=${report.detail}`,
  );
  assert(
    versionsCalls === 0,
    `no legacy cloud requests (calls=${versionsCalls})`,
  );
  const persisted = h.privateMap.get(CONTROLLER_STATE_PATH);
  const after = JSON.parse(
    persisted instanceof Uint8Array
      ? new TextDecoder().decode(persisted)
      : JSON.stringify(persisted),
  );
  assert(after.job.phase === "PRUNING", "no durable state is rewritten stale");
  assert(
    JSON.stringify(after.job.prune) === JSON.stringify(state.job?.prune),
    "unchanged old intent",
  );
  assert(after.catalog.length === 1, "the catalog is preserved");
});

Deno.test({
  name:
    "wiring: large root control scripts stream without argv limits or stdin/output deadlock",
  ignore: (await Deno.permissions.query({ name: "run" })).state !== "granted",
  async fn() {
    const script = "head -c 262144 /dev/zero\n#" + "padding".repeat(40000) +
      "\nif read -r unexpected; then exit 91; fi\nprintf 'done\\n'\n";
    const seam = realRemoteSeam((command, args, input) => {
      assert(command === "ssh");
      const remoteLine = args.slice(args.indexOf(SOURCE_HOST) + 1).join(" ");
      return realRemoteRunner("/usr/bin/timeout", [
        "10s",
        "/bin/bash",
        "-c",
        'sudo() { shift; "$@"; }; ' + remoteLine,
      ], input);
    });
    const result = await seam.root(script);
    assert(result.code === 0, result.stderr);
    assert(result.stdout.length === 262149);
    assert(result.stdout.endsWith("done\n"));
  },
});
Deno.test("managed retention publishes exact source PLAN before EXECUTE and trims only after intact completion", async () => {
  for (const scenario of ["execute", "damage", "legacy-plan-only"]) {
    const damage = scenario === "damage",
      planOnly = scenario === "legacy-plan-only";
    const generations = (planOnly ? [1, 2, 3, 4] : [1, 2, 3]).map((seed) =>
      generationFixture(seed, WINDOW_START + seed * 3_600_000)
    );
    const entries = generations.map((generation, index) =>
      catalogEntry(
        generation,
        WINDOW_START + index * 1000,
      )
    );
    const legacy = generationFixture(6, WINDOW_START);
    const legacyInvocation = "9".repeat(32);
    const { resultSha256: _pendingResult, ...pending } = workerPendingStatus(
      legacy,
      legacyInvocation,
    );
    const old = validateControllerState({
      schemaVersion: 1 as const,
      catalog: entries,
      ...(planOnly
        ? {
          job: {
            ...newJobState({
              request: legacy.request,
              requestSha256: legacy.requestSha256,
            }, new Date(legacy.request.requestedAtUtc)),
            phase: "FAILED",
            workerInvocationId: legacyInvocation,
            workerStatus: {
              ...pending,
              state: "FAILED",
              errorCode: "UPLOAD_FAILED",
            },
            failure: { code: "UPLOAD_FAILED", atUtc: pending.updatedAtUtc },
          },
        }
        : {}),
    });
    const state: BackupV2ControllerState = {
      schemaVersion: 2,
      format: "backup-v2-controller",
      legacy: old,
      job: null,
      catalog: entries.map((entry) => ({
        schemaVersion: 1,
        format: "backup-v1",
        entry,
      })),
    };
    const now = new Date(WINDOW_START + 10 * 86_400_000);
    const h = harness({ now });
    await h.deps.private.write(CONTROLLER_STATE_PATH, old);
    const policy = {
      keepAccepted: 2,
      orphanGraceHours: 72,
      maxDeleteFraction: 0.5,
      cleanLegacyOrphans: false,
      execute: !planOnly,
    };
    if (!planOnly) await h.deps.private.write(B2_RETENTION_POLICY_PATH, policy);
    await h.deps.private.write(B2_RETENTION_KEY_PATH, {
      accessKeyId: "isolated-fixture-key",
      secretAccessKey: "synthetic",
      bucketId: "bucket",
      bucketName: "pavlovcik-arch-vps-backups",
    });
    const uid = "00000000-0000-4000-8000-000000000099";
    const boot = "00000000-0000-4000-8000-000000000098";
    const date = now.toISOString();
    const captureSettings: CaptureSettings = {
      generation: "generation-" + uid,
      sources: sourceConfig(),
      recipientFile: "/fixture/recipient.asc",
      recipientSha256: RECIPIENT_SHA256,
      recipientFingerprint: RECIPIENT_FINGERPRINT,
      exclusionsText: EXCLUSIONS_TEXT,
    };
    const cloud = new Map<string, BackupV2ListedVersion>(
      inventoryFor(generations).map(
        (object) => [object.fileId, { ...object, action: "upload" }],
      ),
    );
    cloud.set("old-index-version", {
      fileId: "old-index-version",
      fileName: generations[2].publishedIndex.object.fileName,
      contentLength: 256 * 1024 * 1024,
      contentSha1: "a".repeat(40),
      action: "upload",
      uploadTimestamp: 1,
    });
    const externallyRemoved: string[] = [];
    if (planOnly) {
      for (let i = 0; i < 11; i++) {
        const capture = "generation-" + (i === 0 ? uid : crypto.randomUUID());
        const fileId = "unaccepted-" + i;
        externallyRemoved.push(fileId);
        cloud.set(fileId, {
          ...cloud.get("old-index-version")!,
          fileId,
          fileName: i < 7
            ? backupV2ObjectName(capture, uid, "data", 0, uid)
            : generationChunkName(capture, "root", 0),
          contentLength: 1,
        });
      }
    }
    const journal: BackupV2RetentionJournalEntry[] = [];
    const mutations: string[] = [];
    let sourcePlan: Uint8Array | undefined, piPlan: Uint8Array | undefined;
    let live: BackupV2Gate | null = null;
    let sourceBootstraps = 0;
    let observed: BackupV2ControllerObservation | null = null;
    const cleared = new Set<string>();
    const historicalGates: BackupV2Gate[] = [];
    const nativeDigest = "a".repeat(64);
    const current = async () =>
      (await h.deps.private.read<BackupV2RetentionControl>(
        B2_RETENTION_CONTROL_PATH,
      ))!;
    const absent = (): BackupV2ControllerObservation => ({
      sourceBootId: boot,
      unit: "ABSENT",
      identity: null,
      status: null,
      resultBytes: null,
      tree: null,
    });
    h.deps.remote.root = (script) => {
      if (script.includes("discoverBackupV2UnresolvedPuts")) {
        return Promise.resolve({
          code: 0,
          stdout: JSON.stringify({
            sourceBootId: boot,
            gates: historicalGates,
            unresolvedPuts: [],
          }),
          stderr: "",
        });
      }
      if (script.includes("echo SOURCE_IDLE")) {
        assert(script.includes('ln -T -- "$staged" "$lock"'));
        if (planOnly) {
          assert(script.includes(workerUnitName(legacy.generation)));
          assert(script.includes(legacyInvocation));
          assert(script.includes(legacy.jobId + "/status.json"));
        }
        sourceBootstraps++;
        return Promise.resolve({
          code: 0,
          stdout: "SOURCE_IDLE\n",
          stderr: "",
        });
      }
      if (
        script.includes("systemd-run") &&
        script.includes("BACKUP_V2_PRUNE_GATE_ID")
      ) {
        assert(live !== null && script.includes(live.gateId));
        assert(script.includes(REVISION + "/scripts/backup-v2-worker.ts"));
        observed = {
          ...absent(),
          unit: "RUNNING",
          identity: {
            unitName: live.unitName,
            invocationId: "a".repeat(32),
            mainPid: 123,
            mainStartTicks: "456",
            cgroup: GATE_BACKUP_CGROUP_ROOT + "/" + live.unitName,
          },
        };
      }
      return Promise.resolve({ code: 0, stdout: "", stderr: "" });
    };
    const caps = {
      create(periodKey: string) {
        const request: BackupV2Request = {
          schemaVersion: 2,
          format: "backup-v2",
          profile: BACKUP_V2_PROFILE_ID,
          jobId: "job-" + uid,
          captureId: captureSettings.generation,
          requestedAtUtc: date,
          periodKey,
          sourceRevision: REVISION,
          sourceConfigSha256: backupV2SourceConfigSha256(captureSettings),
          recipientSha256: RECIPIENT_SHA256,
          recipientFingerprint: RECIPIENT_FINGERPRINT,
        };
        const envelope = {
          request,
          requestSha256: backupV2RequestSha256(request),
        };
        const gate = (kind: "worker" | "verify", gateId: string) =>
          validateBackupV2Gate({
            schemaVersion: 2,
            format: "backup-v2",
            owner: GATE_OWNER,
            envelope,
            gateId,
            sourceBootId: boot,
            kind,
            unitName: ["arch-vps-b2-v2", kind, uid, gateId].join("-") +
              ".service",
            state: "PENDING",
            custody: null,
            remoteHost: GATE_REMOTE_HOST,
            sourceLockPath: GATE_SOURCE_LOCK_PATH,
            createdAtUtc: date,
            updatedAtUtc: date,
          });
        return Promise.resolve({
          schemaVersion: 2,
          format: "backup-v2",
          envelope,
          captureSettings,
          B2Settings: {
            accessKeyId: "fixture-current-writer",
            secretAccessKey: "synthetic",
            bucketId: "bucket",
            bucketName: "pavlovcik-arch-vps-backups",
          },
          workerGate: gate("worker", crypto.randomUUID()),
          verifierGate: gate("verify", crypto.randomUUID()),
          publicationAttemptId: crypto.randomUUID(),
        });
      },
      gate: {
        read: () => Promise.resolve(live),
        replace(
          expected: BackupV2Gate | null,
          next: BackupV2Gate | null,
        ) {
          assert(JSON.stringify(expected) === JSON.stringify(live));
          live = next;
          if (!next && expected) {
            cleared.add(expected.gateId);
            observed = null;
          }
          return Promise.resolve();
        },
        cleared: (gate: BackupV2Gate) =>
          Promise.resolve(cleared.has(gate.gateId)),
        abandon: (gate: BackupV2Gate) => {
          assert(JSON.stringify(gate) === JSON.stringify(live));
          live = null;
          cleared.add(gate.gateId);
          return Promise.resolve();
        },
      },
      observe() {
        return Promise.resolve(observed ?? absent());
      },
      async acknowledge() {},
      async stop() {},
      async persist(next: BackupV2ControllerState) {
        await h.deps.private.write(CONTROLLER_STATE_PATH, next);
      },
    } as unknown as BackupV2ControllerCapabilities;
    const cycle = () =>
      runBackupV2RetentionCycle(state, h.deps, caps, "scheduled", {
        async proveIdle() {},
        async installRuntime() {},
        readPlan(control, _deps, fetch) {
          const ref = (control.plannedResult ?? control.result)!.plan;
          if (fetch) {
            assert(sourcePlan && !piPlan);
            piPlan = sourcePlan.slice();
          }
          assert(piPlan && backupV2ArtifactSha256(piPlan) === ref.sha256);
          return Promise.resolve();
        },
      });
    const finishSource = async () => {
      const control = await current(), gate = control.gate;
      assert(gate.custody && observed);
      const input = { ...control.input, gate };
      const result = {
        ...await runBackupV2SourcePruner(input, {
          exactStore: {
            bucketVersionsPage: (_cursor, prefix) =>
              Promise.resolve({
                items: [...cloud.values()].filter((object) =>
                  !prefix || object.fileName.startsWith(prefix)
                ),
                next: null,
              }),
            unfinishedFilesPage: () =>
              Promise.resolve({ items: [], next: null }),
            unfinishedPartsPage: () =>
              Promise.resolve({ items: [], next: null }),
            async removeRetentionVersion(object) {
              assert(piPlan);
              assert(
                await h.deps.private.read(
                  retentionTransactionPath(input.transactionId, "report"),
                ),
              );
              assert(
                await h.deps.private.read(
                  retentionTransactionPath(input.transactionId, "retirement"),
                ),
              );
              assert(
                (await h.deps.private.read<ControllerState>(
                  CONTROLLER_STATE_PATH,
                ))!.catalog.length === 3,
              );
              assert(cloud.delete(object.fileId));
              mutations.push(object.fileId);
            },
          },
          readGraphManifest: () => Promise.reject(Error("unexpected graph")),
          readGraphPage: () => Promise.reject(Error("unexpected page")),
          readPlan: () => Promise.resolve(sourcePlan!),
          writePlanDurable(_id, bytes) {
            sourcePlan = bytes.slice();
            return Promise.resolve();
          },
          loadJournal: () => Promise.resolve(structuredClone(journal)),
          appendDurable(_id, entry) {
            journal.push(entry);
            return Promise.resolve();
          },
          observeFresh: () => Promise.resolve(input),
          validateLegacy: validateCatalogEntry,
          now: () => now,
          progress: () => Promise.resolve(),
        }),
        nativeCustodySha256: nativeDigest,
      };
      const resultBytes = backupV2ArtifactBytes(result);
      observed = {
        ...observed,
        unit: "EXITED",
        nativeCustodySha256: nativeDigest,
        managerNamespaceReferences: 0,
        resultBytes,
        status: {
          schemaVersion: 2,
          format: "backup-v2",
          envelope: gate.envelope,
          gateId: gate.gateId,
          sourceBootId: boot,
          custody: gate.custody,
          kind: "prune",
          phase: "CLEANED",
          activeRoleAttempt: null,
          startedAtUtc: date,
          updatedAtUtc: date,
          finishedAtUtc: date,
          resultSha256: backupV2ArtifactSha256(resultBytes),
          progress: {
            phase: "CLEANED",
            observedMonotonicMs: 10,
            sourceBytes: 0,
            compressionInputBytes: 0,
            verifiedChunks: 0,
            decryptedBytes: 0,
            inventoryMembers: 1,
          },
          lease: {
            observedMonotonicMs: 10,
            usefulProgressAtMs: 10,
            usefulProgressExpiresAtMs: 120010,
            retryEpisode: null,
          },
        },
        tree: {
          identity: gate.custody,
          observedMonotonicMs: 10,
          mainPid: 0,
          controlPid: 0,
          cgroupPopulated: false,
          descendants: 0,
          escapedProcesses: 0,
          namespaceReferences: 0,
          openPipelineHandles: 0,
          pendingOperations: 0,
          sourceLockFree: true,
        },
      };
      return result;
    };
    await cycle(); // Plan launch from a settled old-format catalog.
    assert(sourceBootstraps === 1);
    await cycle(); // Bind and acknowledge.
    const source = await finishSource();
    assert(
      source.state === "PLAN_PROVED" && source.summary.blockReason === null,
      source.summary.blockReason ?? source.state,
    );
    await cycle(); // Accept bound plan result.
    if (!damage) {
      // On upgrade f179be4 has already cleared the gate and saved PLAN_BLOCKED.
      const settled = await current();
      const summary = {
        ...source.summary,
        maxDeleteBytes: Math.floor(source.summary.bucketBytes / 2),
        blockReason: "CAP_EXCEEDED",
      };
      assert(
        summary.categories.NONCURRENT_VERSION.plannedBytes >
          summary.maxDeleteBytes,
      );
      const legacyResult = { ...source, summary };
      const head = entries.at(-1)!;
      const anchor = backupV2ArtifactSha256(backupV2ArtifactBytes({
        accepted: [head.index.generation, head.acceptedAtUtc],
        job: null,
        policy,
      }));
      await caps.gate.replace(settled.gate, null);
      await h.deps.private.write(B2_RETENTION_CONTROL_PATH, {
        ...settled,
        phase: "PLAN_BLOCKED",
        anchor,
        input: {
          ...settled.input,
          snapshot: { ...settled.input.snapshot, policy },
        },
        result: legacyResult,
        resultSha256: backupV2ArtifactSha256(
          backupV2ArtifactBytes(legacyResult),
        ),
        plannedResult: legacyResult,
      });
      await h.deps.private.write(B2_RETENTION_REPORT_PATH, {
        schemaVersion: 1,
        format: "backblaze-retention-report",
        status: "B2_RETENTION_PLAN_BLOCKED",
        healthy: false,
        reason: "CAP_EXCEEDED",
        observedAtUtc: legacyResult.finishedAtUtc,
        transactionId: legacyResult.transactionId,
        plan: {
          ...legacyResult.plan,
          path: retentionTransactionPath(legacyResult.transactionId, "plan"),
        },
        retainedCaptureIds: legacyResult.retainedCaptureIds,
        summary,
        policy,
      });
      const { reports } = await readBackblazeMaintenance(h.deps.private, now);
      assert(reports.retention?.status === "B2_RETENTION_PLAN_BLOCKED");
      assert(reports.retention.reason === "PLAN_CHANGED");
      assert(
        reports.retention.retention &&
          !("maxDeleteBytes" in reports.retention.retention),
      );
      if (planOnly) {
        assert(source.summary.categories.PROTECTED.objects === 11);
        for (const fileId of externallyRemoved) assert(cloud.delete(fileId));
        // One gone v2 job still has local gate history but no Pi clear proof.
        const worker = settled.settings.workerGate;
        historicalGates.push({
          ...worker,
          state: "ACTIVE",
          custody: {
            ...settled.gate.custody!,
            unitName: worker.unitName,
            cgroup: GATE_BACKUP_CGROUP_ROOT + "/" + worker.unitName,
          },
        });
      }
      await cycle();
      const fresh = await current();
      assert(fresh.input.transactionId !== legacyResult.transactionId);
      assert(
        fresh.input.stage === "PLAN" &&
          fresh.input.snapshot.policy.execute === !planOnly,
      );
      assert(!("maxDeleteFraction" in fresh.input.snapshot.policy));
      if (planOnly) {
        assert(
          fresh.input.snapshot.jobs.some((job) =>
            job.captureId === "generation-" + uid && job.custody === "PROTECTED"
          ),
        );
      }
      await cycle(); // Bind the new plan's gate.
      const replanned = await finishSource();
      assert(replanned.summary.blockReason === null);
      assert(replanned.summary.categories.PROTECTED.objects === 0);
      await cycle(); // Accept the new plan result.
    }
    await cycle(); // Publish exact bytes and private report.
    assert(piPlan && mutations.length === 0);
    if (planOnly) {
      assert((await current()).phase === "PLAN_ONLY");
      assert(
        (await h.deps.private.read<ControllerState>(CONTROLLER_STATE_PATH))
          ?.catalog.length === 4,
      );
      continue;
    }
    assert(
      (await current()).input.stage === "EXECUTE",
      (await current()).phase,
    );
    await cycle(); // Publish retirement intent, then launch.
    await cycle(); // Bind and acknowledge.
    if (damage) cloud.delete(generations[2].publishedIndex.object.fileId);
    assert((await finishSource()).state === (damage ? "PARTIAL" : "COMPLETE"));
    await cycle(); // Accept the bound CLEANED status even if result is PARTIAL.
    const result = await cycle(); // Trim only after source final integrity proof.
    const final = await h.deps.private.read<ControllerState>(
      CONTROLLER_STATE_PATH,
    );
    assert(final?.catalog.length === (damage ? 3 : 2));
    assert(
      result?.status ===
        (damage
          ? "B2_RETENTION_CATALOG_DAMAGED"
          : "B2_RETENTION_EXECUTE_COMPLETE"),
    );
    if (damage) {
      assert(
        result.retention!.damagedCaptureIds[0] === generations[2].generation,
      );
      assert(mutations.length === 0);
      assert(result.reason === "DAMAGED_ACCEPTED_GENERATION" && result.message);
      const { damaged } = await readBackblazeMaintenance(h.deps.private, now);
      assert(damaged.length === 1 && damaged[0] === generations[2].generation);
      const later = new Date(now.getTime() + 60_000);
      await publishMaintenanceReport(
        h.deps.private,
        "scheduled",
        maintenanceFailure("scheduled", later, "B2_CREDENTIAL_SCOPE_REJECTED"),
        later,
      );
      const latest = await readBackblazeMaintenance(h.deps.private, later);
      assert(latest.damaged[0] === generations[2].generation);
      assert(
        latest.reports.retention?.reason === "B2_CREDENTIAL_SCOPE_REJECTED",
      );
    } else {
      assert(Number(mutations.length) === UPLOAD_ROLE_ORDER.length + 2);
      assert(mutations.includes("old-index-version"));
      const control = await current();
      const finished = (await h.deps.private.read<BackupV2PiRetentionReport>(
        B2_RETENTION_REPORT_PATH,
      ))!;
      const newer = new Date(now.getTime() + 60_000).toISOString();
      const damageId = "00000000-0000-4000-8000-000000000097";
      await h.deps.private.write(B2_CATALOG_REPORT_PATH, {
        ...finished,
        transactionId: damageId,
        status: B2_CATALOG_DAMAGED_ALERT,
        observedAtUtc: newer,
        healthy: false,
        plan: {
          ...finished.plan,
          path: retentionTransactionPath(damageId, "plan"),
        },
        summary: {
          ...finished.summary,
          blockReason: "DAMAGED_ACCEPTED_GENERATION",
          damagedCaptureIds: [generations[2].generation],
        },
      });
      // Controller reached COMPLETE before its report publication settled.
      h.privateMap.delete(
        retentionTransactionPath(control.input.transactionId, "report"),
      );
      h.privateMap.delete(B2_RETENTION_REPORT_PATH);
      h.clock.current = new Date(now.getTime() + 120_000);
      const replay = await cycle();
      assert(replay?.observedAtUtc === control.result!.finishedAtUtc);
      const rebuilt = await h.deps.private.read<BackupV2PiRetentionReport>(
        B2_RETENTION_REPORT_PATH,
      );
      const detected = await h.deps.private.read<BackupV2PiRetentionReport>(
        B2_CATALOG_REPORT_PATH,
      );
      assert(
        rebuilt && detected && rebuilt.observedAtUtc < detected.observedAtUtc,
      );
    }
  }
});
