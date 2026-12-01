import { createHash } from "node:crypto";
import type { CaptureResult } from "../scripts/backblaze-capture.ts";
import {
  buildRequestEnvelope,
  CONTROLLER_STATE_PATH,
  type ControllerJob,
  type ControllerState,
  PIP_JOB_EVIDENCE_PATH,
  validateControllerState,
  validateVerifierStatus,
  type VerifierStatus,
  verifyUnitName,
} from "../scripts/backblaze-file-backup.ts";
import {
  buildRecoveryIndex,
  type IndexRecipient,
  type PublishedIndex,
  type RecoveryIndex,
} from "../scripts/backblaze-index.ts";
import type { DecryptedVerification } from "../scripts/backblaze-verifier.ts";
import {
  generationChunkName,
  UPLOAD_ROLE_ORDER,
  type UploadResult,
} from "../scripts/backblaze-upload.ts";
import {
  REQUEST_PROPERTY_ORDER,
  type WorkerRequest,
  type WorkerRequestEnvelope,
  type WorkerStatus,
  workerUnitName,
} from "../scripts/backblaze-source-worker.ts";
import { proveBackupRetrySourceIdle } from "../scripts/backup-runtime.ts";
import type { CommandResult } from "../scripts/oci.ts";

const UUID = "58885a03-6dec-4c4d-b097-000000000001";
const JOB_ID = `job-${UUID}`;
const GENERATION = `generation-${UUID}`;
const REQUESTED_AT_UTC = "2026-09-22T02:23:16.600Z";
const RECIPIENT_SHA256 = "a".repeat(64);
const RECIPIENT_FINGERPRINT = "B".repeat(40);
const SOURCE_REVISION = "c".repeat(40);
const HOUR_MS = 3_600_000;
const encoder = new TextEncoder();

function sha256(value: string | Uint8Array): string {
  return createHash("sha256").update(value).digest("hex");
}

function prettyBytes(value: unknown): Uint8Array {
  return encoder.encode(`${JSON.stringify(value, null, 2)}\n`);
}

function assert(value: unknown): asserts value {
  if (!value) throw new Error("Assertion failed");
}

async function rejects(call: () => Promise<unknown>): Promise<boolean> {
  try {
    await call();
    return false;
  } catch {
    return true;
  }
}

function rejectsSync(call: () => unknown): boolean {
  try {
    call();
    return false;
  } catch {
    return true;
  }
}

function canonicalRequest(request: WorkerRequest): string {
  const ordered: Record<string, unknown> = {};
  for (const key of REQUEST_PROPERTY_ORDER) ordered[key] = request[key];
  return JSON.stringify(ordered);
}

function requestEnvelope(deadlineHours: number): WorkerRequestEnvelope {
  const base = buildRequestEnvelope({
    jobUuid: UUID,
    periodKey: "2026-09-20",
    requestedAtUtc: REQUESTED_AT_UTC,
    recipientSha256: RECIPIENT_SHA256,
    recipientFingerprint: RECIPIENT_FINGERPRINT,
    sourceRevision: SOURCE_REVISION,
    sourceConfigSha256: RECIPIENT_SHA256,
  });
  const request: WorkerRequest = {
    ...base.request,
    deadlineAtUtc: new Date(
      Date.parse(REQUESTED_AT_UTC) + deadlineHours * HOUR_MS,
    ).toISOString(),
  };
  return {
    request,
    requestSha256: sha256(canonicalRequest(request)),
  };
}

function checkpoint(deadlineHours: number): ControllerState {
  const envelope = requestEnvelope(deadlineHours);
  const { request, requestSha256 } = envelope;
  const captureStarted = Date.parse(request.requestedAtUtc) + HOUR_MS;
  const captureFinished = captureStarted + 120_000;
  const uploadStarted = captureFinished + 30_000;
  const uploadFinished = uploadStarted + 90_000;
  const receiptVerified = uploadFinished + 5_000;
  const acceptedAt = receiptVerified + 1_000;
  const cleanupAt = acceptedAt + 1_000;
  const stage = `/var/tmp/arch-vps-file-backup/${GENERATION}`;

  const captureArchives: CaptureResult["archives"] = [];
  const uploadArchives: UploadResult["archives"] = [];
  let totalBytes = 0;
  for (let index = 0; index < UPLOAD_ROLE_ORDER.length; index += 1) {
    const role = UPLOAD_ROLE_ORDER[index];
    const format = role === "recovery" ? "json.zst.gpg" : "tar.zst.gpg";
    const bytes = 4096 + index;
    const archiveSha256 = sha256(encoder.encode(`${GENERATION}:${role}`));
    const path = `${stage}/${role}.${format}`;
    const name = generationChunkName(GENERATION, role, 0);
    const contentSha1 = createHash("sha1").update(name).digest("hex");
    const fileId = `file-${index}`.padEnd(20, "0");
    const uploadTimestamp = uploadStarted + index;
    captureArchives.push({
      role,
      path,
      bytes,
      sha256: archiveSha256,
      format,
    });
    uploadArchives.push({
      role,
      format,
      path,
      bytes,
      sha256: archiveSha256,
      chunks: [{
        role,
        index: 0,
        name,
        size: bytes,
        sha256: archiveSha256,
        sha1: contentSha1,
        fileId,
        uploadTimestamp,
        verifiedAtUtc: new Date(uploadTimestamp).toISOString(),
        reused: false,
        versions: [{
          fileId,
          fileName: name,
          contentLength: bytes,
          contentSha1,
          action: "upload" as const,
          uploadTimestamp,
        }],
      }],
      verifiedAtUtc: new Date(uploadTimestamp).toISOString(),
    });
    totalBytes += bytes;
  }
  const capture: CaptureResult = {
    generation: GENERATION,
    stageDirectory: stage,
    archives: captureArchives,
    startedAtUtc: new Date(captureStarted).toISOString(),
    finishedAtUtc: new Date(captureFinished).toISOString(),
    consistency: "live-file-copy",
    sourceShutdown: false,
  };
  const upload: UploadResult = {
    generation: GENERATION,
    stageDirectory: stage,
    archives: uploadArchives,
    chunkCount: uploadArchives.length,
    totalBytes,
    duplicateVersions: [],
    startedAtUtc: new Date(uploadStarted).toISOString(),
    finishedAtUtc: new Date(uploadFinished).toISOString(),
    uploadVerified: true,
    decryptedRestoreProved: false,
    machineBootRestoreProved: false,
  };
  const recipient: IndexRecipient = {
    recipientFile: "/tmp/recipient.asc",
    recipientSha256: RECIPIENT_SHA256,
    recipientFingerprint: RECIPIENT_FINGERPRINT,
  };
  const index: RecoveryIndex = buildRecoveryIndex(capture, upload, recipient);
  const indexSha256 = sha256(JSON.stringify(index));
  const publishedIndex: PublishedIndex = {
    generation: GENERATION,
    object: {
      fileId: "index-file".padEnd(20, "0"),
      fileName: `restic/direct-v1/indexes/${GENERATION}/index.json.gpg`,
      contentLength: 2048,
      contentSha1: "1".repeat(40),
      action: "upload",
      uploadTimestamp: uploadFinished + 1,
    },
    ciphertextBytes: 2048,
    ciphertextSha256: "2".repeat(64),
    indexSha256,
    uploadVerified: true,
    decryptedRestoreProved: false,
    machineBootRestoreProved: false,
  };
  const receipt: DecryptedVerification = {
    schemaVersion: 1,
    generation: GENERATION,
    indexSha256,
    recipientFingerprint: RECIPIENT_FINGERPRINT,
    recipientSha256: RECIPIENT_SHA256,
    verifiedAtUtc: new Date(receiptVerified).toISOString(),
    archives: uploadArchives.map((archive) => ({
      role: archive.role,
      format: archive.format,
      ciphertextBytes: archive.bytes,
      ciphertextSha256: archive.sha256,
      compressedBytes: 64,
      compressedSha256: "3".repeat(64),
      ...(archive.role === "recovery" ? {} : { entries: 1 }),
    })),
    metadataSha256: "4".repeat(64),
    bootSamples: [
      {
        role: "root",
        member: "./boot/Image",
        bytes: 4096,
        sha256: "5".repeat(64),
      },
      {
        role: "root",
        member: "./boot/initramfs-linux.img",
        bytes: 8192,
        sha256: "6".repeat(64),
      },
      {
        role: "staging-boot",
        member: "./arch-vmlinuz",
        bytes: 4096,
        sha256: "5".repeat(64),
      },
      {
        role: "staging-boot",
        member: "./arch-initrd.img",
        bytes: 8192,
        sha256: "6".repeat(64),
      },
    ],
    decryptedRestoreProved: true,
    machineBootRestoreProved: false,
  };
  const result = { envelope, capture, upload, publishedIndex };
  const resultSha256 = sha256(prettyBytes(result));
  const workerStatus: WorkerStatus = {
    schemaVersion: 1,
    jobId: request.jobId,
    periodKey: request.periodKey,
    generation: request.generation,
    requestSha256,
    requestedAtUtc: request.requestedAtUtc,
    deadlineAtUtc: request.deadlineAtUtc,
    invocationId: "7".repeat(32),
    state: "PENDING_VERIFIER",
    startedAtUtc: capture.startedAtUtc,
    updatedAtUtc: upload.finishedAtUtc,
    heartbeatAtUtc: upload.finishedAtUtc,
    finishedAtUtc: upload.finishedAtUtc,
    resultSha256,
  };
  const verifierStatus: VerifierStatus = {
    schemaVersion: 1,
    jobId: request.jobId,
    periodKey: request.periodKey,
    generation: request.generation,
    requestSha256,
    requestedAtUtc: request.requestedAtUtc,
    deadlineAtUtc: request.deadlineAtUtc,
    invocationId: "8".repeat(32),
    state: "ACCEPTED",
    startedAtUtc: new Date(uploadFinished + 1_000).toISOString(),
    updatedAtUtc: receipt.verifiedAtUtc,
    heartbeatAtUtc: receipt.verifiedAtUtc,
    finishedAtUtc: receipt.verifiedAtUtc,
    receiptSha256: sha256(prettyBytes(receipt)),
  };
  const job: ControllerJob = {
    envelope,
    phase: "COMPLETE",
    updatedAtUtc: new Date(cleanupAt).toISOString(),
    heartbeatAtUtc: new Date(cleanupAt).toISOString(),
    workerInvocationId: workerStatus.invocationId,
    verifierInvocationId: verifierStatus.invocationId,
    workerStatus,
    verifierStatus,
    resultSha256,
    cleanup: { status: "DONE", atUtc: new Date(cleanupAt).toISOString() },
  };
  return {
    schemaVersion: 1,
    job,
    catalog: [{
      index,
      publishedIndex,
      receipt,
      acceptedAtUtc: new Date(acceptedAt).toISOString(),
    }],
  };
}

function result(code: number, stdout = ""): CommandResult {
  return { code, stdout, stderr: "" };
}

function proofRequired(unit: string): CommandResult {
  return result(75, `LEGACY_UNIT_EVIDENCE_REQUIRED ${unit}\n`);
}

function archivePath(): string {
  return `${PIP_JOB_EVIDENCE_PATH}/${JOB_ID}/settled-controller.json`;
}

function baseOptions(
  current: () => Promise<ControllerState>,
  archive: ControllerState,
  scripts: string[],
  archiveReads: number[] = [],
) {
  return {
    async read<T>(path: string): Promise<T> {
      if (path === CONTROLLER_STATE_PATH) return await current() as T;
      if (path === archivePath()) {
        archiveReads.push(archiveReads.length);
        return archive as T;
      }
      throw new Deno.errors.NotFound(path);
    },
    readGate: () => Promise.resolve(null),
    remote: {
      root(script: string): Promise<CommandResult> {
        scripts.push(script);
        return Promise.resolve(
          scripts.length === 1
            ? proofRequired(workerUnitName(GENERATION))
            : result(0, "SOURCE_IDLE\n"),
        );
      },
    },
  };
}

Deno.test(
  "loaded V1 units admit their retained six-hour completed checkpoint",
  async () => {
    const archived = checkpoint(6);
    const scripts: string[] = [];
    const archiveReads: number[] = [];
    const prove = () =>
      proveBackupRetrySourceIdle(
        { initializeMissingLock: true },
        baseOptions(
          () => Promise.resolve({ schemaVersion: 1, catalog: [] }),
          archived,
          scripts,
          archiveReads,
        ),
      );

    await prove();
    assert(scripts.length === 2);
    assert(archiveReads.length === 1);
    assert(scripts[1].includes(workerUnitName(GENERATION)));
    assert(scripts[1].includes(verifyUnitName(GENERATION)));
  },
);

Deno.test(
  "unreadable current controller state disables historical checkpoint admission",
  async () => {
    for (
      const current of [
        () => Promise.reject(new Error("controller bytes unavailable")),
        () =>
          Promise.resolve({ schemaVersion: 2 } as unknown as ControllerState),
      ]
    ) {
      const archived = checkpoint(12);
      const scripts: string[] = [];
      const archiveReads: number[] = [];
      const failed = await rejects(() =>
        proveBackupRetrySourceIdle(
          { initializeMissingLock: true },
          baseOptions(current, archived, scripts, archiveReads),
        )
      );
      assert(failed);
      assert(scripts.length === 1);
      assert(archiveReads.length === 0);
      assert(!scripts[0].includes('ln -T -- "$staged" "$lock"'));
      assert(scripts[0].includes('test -f "$lock"'));
    }
  },
);

Deno.test(
  "an absent current controller still admits a retained historical checkpoint",
  async () => {
    const archived = checkpoint(12);
    const scripts: string[] = [];
    const archiveReads: number[] = [];
    await proveBackupRetrySourceIdle(
      { initializeMissingLock: true },
      baseOptions(
        () => Promise.reject(new Deno.errors.NotFound(CONTROLLER_STATE_PATH)),
        archived,
        scripts,
        archiveReads,
      ),
    );
    assert(scripts.length === 2);
    assert(archiveReads.length === 1);
    assert(scripts[0].includes('ln -T -- "$staged" "$lock"'));
  },
);

Deno.test(
  "the historical six-hour allowance does not relax current validators",
  () => {
    const archived = checkpoint(6);
    assert(rejectsSync(() => validateControllerState(archived)));
    assert(
      rejectsSync(() => validateVerifierStatus(archived.job!.verifierStatus)),
    );
  },
);
