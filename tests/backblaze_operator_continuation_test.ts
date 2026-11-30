import { createHash } from "node:crypto";
import {
  canonicalRequestString,
  deriveWorkerGate,
  validateStatus,
} from "../scripts/backblaze-source-worker.ts";
import {
  type GateClearProof,
  validateGateClearProof,
} from "../scripts/backblaze-controller-contract.ts";
import {
  assessBackblazeWatchdog,
  B2_CONFIG_PATH,
  BACKUP_BASE,
  buildRequestEnvelope,
  CONTROLLER_STATE_PATH,
  type ControllerState,
  DEPLOYMENT_PATH,
  deriveVerifierGate,
  type PiDeps,
  PIP_JOB_EVIDENCE_PATH,
  SOURCE_LOCK_PATH,
  validateControllerState,
  validateVerifierStatus,
} from "../scripts/backblaze-file-backup.ts";
import {
  buildRecoveryIndex,
  type PublishedIndex,
} from "../scripts/backblaze-index.ts";
import {
  generationChunkName,
  UPLOAD_ROLE_ORDER,
  type UploadResult,
} from "../scripts/backblaze-upload.ts";
import type { CaptureResult } from "../scripts/backblaze-capture.ts";
import type { DecryptedVerification } from "../scripts/backblaze-verifier.ts";
import {
  executeOperatorPayload,
  importOperatorRecovery,
  operatorHash,
  type OperatorStatus,
  readOperatorSourceIdleEvidence,
  validateOperatorIntent,
  validateOperatorProvenance,
  validateOperatorStatus,
} from "../scripts/backblaze-operator-continuation.ts";
import { proveBackupRetrySourceIdle } from "../scripts/backup-runtime.ts";
import {
  normalizeBackupV2ControllerState,
  realBackupV2ControllerCapabilities,
  runBackupV2RetentionCycle,
} from "../scripts/backup-v2-controller.ts";
import { BackblazeReportError } from "../scripts/backup-v2-report-reasons.ts";
import { defaultRunner } from "../scripts/oci.ts";

const uuid = "8ffc28a8-fc35-4a98-8328-5490a713725f";
const generation = `generation-${uuid}`;
const jobId = `job-${uuid}`;
const oldInvocation = "1".repeat(32);
const invocationId = "2".repeat(32);
const sha = "a".repeat(64);
const encoder = new TextEncoder();
const bytes = (input: unknown) =>
  encoder.encode(`${JSON.stringify(input, null, 2)}\n`);
function assert(value: unknown): asserts value {
  if (!value) throw new Error("Assertion failed");
}
function rejects(call: () => unknown): void {
  let failed = false;
  try {
    call();
  } catch {
    failed = true;
  }
  assert(failed);
}
async function rejectsAsync(call: () => Promise<unknown>): Promise<void> {
  let failed = false;
  try {
    await call();
  } catch {
    failed = true;
  }
  assert(failed);
}
function fixture(jobUuid = uuid) {
  const jobId = "job-" + jobUuid;
  const generation = "generation-" + jobUuid;
  const envelope = buildRequestEnvelope({
    jobUuid,
    periodKey: "2026-09-27",
    requestedAtUtc: "2026-10-03T04:21:00.000Z",
    recipientSha256: sha,
    recipientFingerprint: "B".repeat(40),
    sourceRevision: "1".repeat(40),
    sourceConfigSha256: sha,
  });
  const predecessorStatus = validateStatus({
    schemaVersion: 1,
    jobId,
    periodKey: envelope.request.periodKey,
    generation,
    requestSha256: envelope.requestSha256,
    invocationId: oldInvocation,
    requestedAtUtc: envelope.request.requestedAtUtc,
    deadlineAtUtc: envelope.request.deadlineAtUtc,
    state: "FAILED",
    startedAtUtc: "2026-10-03T04:21:00.000Z",
    updatedAtUtc: "2026-10-03T08:02:50.460Z",
    heartbeatAtUtc: "2026-10-03T08:02:50.460Z",
    finishedAtUtc: "2026-10-03T08:02:50.460Z",
    errorCode: "UPLOAD_FAILED",
  });
  const predecessorProof: GateClearProof = {
    checkedAtUtc: "2026-10-03T08:30:00.000Z",
    unitName:
      deriveWorkerGate(envelope.request, envelope.requestSha256).unitName,
    unitInvocationId: oldInvocation,
    unitLoadState: "loaded",
    unitActiveState: "active",
    unitSubState: "exited",
    unitResult: "success",
    mainPid: 0,
    controlPid: 0,
    controlGroup: "",
    tasksCurrent: null,
    statusPath: `/var/tmp/arch-vps-file-backup/jobs/${jobId}/status.json`,
    statusState: "FAILED",
    statusJobId: jobId,
    statusPeriodKey: envelope.request.periodKey,
    statusGeneration: generation,
    statusRequestSha256: envelope.requestSha256,
    statusInvocationId: oldInvocation,
    statusUpdatedAtUtc: predecessorStatus.updatedAtUtc,
    statusHeartbeatAtUtc: predecessorStatus.heartbeatAtUtc,
    statusFinishedAtUtc: predecessorStatus.finishedAtUtc,
    sourceLockPath: "/var/tmp/arch-vps-file-backup/source.lock",
    sourceLockFree: true,
    clearBasis: "terminal",
  };
  const intent = validateOperatorIntent({
    schemaVersion: 1,
    envelope,
    predecessorStatus,
    predecessorProof,
    originalStatusSha256: operatorHash(bytes(predecessorStatus)),
    originalRequestSha256: envelope.requestSha256,
    captureSha256: sha,
    settingsSha256: sha,
    executorRevision: "3".repeat(40),
    executorManifestSha256: sha,
    preparedAtUtc: predecessorProof.checkedAtUtc,
  });
  const provenance = validateOperatorProvenance({
    schemaVersion: 1,
    intent,
    intentSha256: operatorHash(bytes(intent)),
    invocationId,
    startedAtUtc: "2026-10-03T08:31:00.000Z",
  }, intent);
  const provenanceSha256 = operatorHash(bytes(provenance));
  const stageDirectory = `/var/tmp/arch-vps-file-backup/${generation}`;
  const capture = {
    generation,
    stageDirectory,
    consistency: "live-file-copy",
    sourceShutdown: false,
    startedAtUtc: "2026-10-03T04:22:00.000Z",
    finishedAtUtc: "2026-10-03T05:00:00.000Z",
    archives: UPLOAD_ROLE_ORDER.map((role) => {
      const format = role === "recovery"
        ? "json.zst.gpg" as const
        : "tar.zst.gpg" as const;
      return {
        role,
        format,
        path: `${stageDirectory}/${role}.${format}`,
        bytes: 64,
        sha256: sha,
      };
    }),
  } satisfies CaptureResult;
  const upload: UploadResult = {
    generation,
    stageDirectory,
    archives: capture.archives.map((archive, index) => {
      const name = generationChunkName(generation, archive.role, 0);
      const sha1 = createHash("sha1").update(name).digest("hex");
      const fileId = `fixture-file-${index}`;
      const uploadTimestamp = Date.parse("2026-10-03T09:00:00.000Z") + index;
      return {
        ...archive,
        verifiedAtUtc: "2026-10-03T09:01:00.000Z",
        chunks: [{
          role: archive.role,
          index: 0,
          name,
          size: archive.bytes,
          sha256: archive.sha256,
          sha1,
          fileId,
          uploadTimestamp,
          verifiedAtUtc: "2026-10-03T09:01:00.000Z",
          reused: true,
          versions: [{
            fileId,
            fileName: name,
            contentLength: archive.bytes,
            contentSha1: sha1,
            action: "upload" as const,
            uploadTimestamp,
          }],
        }],
      };
    }),
    chunkCount: 7,
    totalBytes: 448,
    duplicateVersions: [],
    startedAtUtc: "2026-10-03T05:01:00.000Z",
    finishedAtUtc: "2026-10-03T09:01:00.000Z",
    uploadVerified: true,
    decryptedRestoreProved: false,
    machineBootRestoreProved: false,
  };
  const recipient = {
    recipientFile: "/tmp/recipient.asc",
    recipientSha256: sha,
    recipientFingerprint: "B".repeat(40),
  };
  const index = buildRecoveryIndex(capture, upload, recipient);
  const indexSha256 = operatorHash(encoder.encode(JSON.stringify(index)));
  const ciphertext = encoder.encode("fixture encrypted index");
  const publishedIndex: PublishedIndex = {
    generation,
    object: {
      fileId: "fixture-index",
      fileName: `arch-direct/indexes/${generation}/index.json.gpg`,
      contentLength: ciphertext.length,
      contentSha1: createHash("sha1").update(ciphertext).digest("hex"),
      action: "upload",
      uploadTimestamp: Date.parse(upload.finishedAtUtc),
    },
    ciphertextBytes: ciphertext.length,
    ciphertextSha256: operatorHash(ciphertext),
    indexSha256,
    uploadVerified: true,
    decryptedRestoreProved: false,
    machineBootRestoreProved: false,
  };
  const receipt: DecryptedVerification = {
    schemaVersion: 1,
    generation,
    indexSha256,
    recipientSha256: sha,
    recipientFingerprint: recipient.recipientFingerprint,
    verifiedAtUtc: "2026-10-03T10:00:00.000Z",
    metadataSha256: sha,
    archives: capture.archives.map((archive) => ({
      role: archive.role,
      format: archive.format,
      ciphertextBytes: archive.bytes,
      ciphertextSha256: archive.sha256,
      compressedBytes: 32,
      compressedSha256: sha,
      ...(archive.role === "recovery" ? {} : { entries: 1 }),
    })),
    bootSamples: [{
      role: "root",
      member: "./boot/Image",
      bytes: 1,
      sha256: sha,
    }, {
      role: "root",
      member: "./boot/initramfs-linux.img",
      bytes: 1,
      sha256: sha,
    }, {
      role: "staging-boot",
      member: "./arch-vmlinuz",
      bytes: 1,
      sha256: sha,
    }, {
      role: "staging-boot",
      member: "./arch-initrd.img",
      bytes: 1,
      sha256: sha,
    }],
    decryptedRestoreProved: true,
    machineBootRestoreProved: false,
  };
  const result = { index, publishedIndex, receipt };
  const status: OperatorStatus = {
    schemaVersion: 1,
    jobId,
    requestSha256: envelope.requestSha256,
    invocationId,
    provenanceSha256,
    state: "ACCEPTED",
    phase: "complete",
    startedAtUtc: provenance.startedAtUtc,
    updatedAtUtc: receipt.verifiedAtUtc,
    heartbeatAtUtc: receipt.verifiedAtUtc,
    finishedAtUtc: receipt.verifiedAtUtc,
    resultSha256: operatorHash(bytes(result)),
  };
  const state: ControllerState = validateControllerState({
    schemaVersion: 1,
    catalog: [],
    job: {
      envelope,
      phase: "FAILED",
      updatedAtUtc: predecessorStatus.updatedAtUtc,
      heartbeatAtUtc: predecessorStatus.heartbeatAtUtc,
      workerInvocationId: oldInvocation,
      verifierInvocationId: null,
      workerStatus: predecessorStatus,
      failure: { code: "UPLOAD_FAILED", atUtc: predecessorStatus.updatedAtUtc },
    },
  });
  return {
    intent,
    provenance,
    provenanceSha256,
    capture,
    upload,
    recipient,
    index,
    publishedIndex,
    ciphertext,
    receipt,
    result,
    status,
    state,
  };
}

Deno.test("operator continuation refuses active or non-upload predecessor and identity drift", () => {
  const f = fixture();
  rejects(() =>
    validateOperatorIntent({
      ...f.intent,
      predecessorStatus: {
        ...f.intent.predecessorStatus,
        state: "UPLOADING",
        errorCode: undefined,
        finishedAtUtc: null,
      },
    })
  );
  rejects(() =>
    validateOperatorIntent({
      ...f.intent,
      predecessorProof: { ...f.intent.predecessorProof, mainPid: 123 },
    })
  );
  rejects(() =>
    validateOperatorIntent({
      ...f.intent,
      predecessorProof: { ...f.intent.predecessorProof, sourceLockFree: false },
    })
  );
  rejects(() =>
    validateOperatorProvenance(
      { ...f.provenance, invocationId: oldInvocation },
      f.intent,
    )
  );
  rejects(() =>
    validateOperatorProvenance({
      ...f.provenance,
      intentSha256: "b".repeat(64),
    }, f.intent)
  );
  rejects(() =>
    validateOperatorProvenance({
      ...f.provenance,
      intent: { ...f.intent, captureSha256: "b".repeat(64) },
    }, f.intent)
  );
  rejects(() =>
    validateOperatorStatus(
      { ...f.status, requestSha256: sha },
      f.provenance,
      f.provenanceSha256,
    )
  );
});

Deno.test("operator separate status cannot clear ordinary gate or accept wrong provenance", () => {
  const f = fixture();
  const gate = {
    ...deriveVerifierGate(
      f.intent.envelope.request,
      f.intent.envelope.requestSha256,
    ),
    unitInvocationId: invocationId,
  };
  const proof = {
    ...f.intent.predecessorProof,
    checkedAtUtc: f.status.finishedAtUtc,
    unitName: gate.unitName,
    unitInvocationId: invocationId,
    statusPath:
      `/var/tmp/arch-vps-file-backup/jobs/${jobId}/operator-status.json`,
    statusState: "ACCEPTED",
    statusInvocationId: invocationId,
    statusUpdatedAtUtc: f.status.updatedAtUtc,
    statusHeartbeatAtUtc: f.status.heartbeatAtUtc,
    statusFinishedAtUtc: f.status.finishedAtUtc,
    operatorProvenanceSha256: f.provenanceSha256,
  };
  const binding = {
    jobId,
    requestSha256: f.intent.envelope.requestSha256,
    invocationId,
    provenanceSha256: f.provenanceSha256,
  };
  rejects(() =>
    validateGateClearProof(proof, gate, new Date(f.status.finishedAtUtc!))
  );
  rejects(() =>
    validateGateClearProof(proof, gate, new Date(f.status.finishedAtUtc!), {
      ...binding,
      provenanceSha256: sha,
    })
  );
  validateGateClearProof(
    proof,
    gate,
    new Date(f.status.finishedAtUtc!),
    binding,
  );
});

Deno.test("operator payload preserves capture and old upload start, releases only after cloud proof", async () => {
  const f = fixture();
  const original = JSON.stringify(f.capture);
  const phases: string[] = [];
  let uploadCalls = 0;
  const result = await executeOperatorPayload(f.capture, f.recipient, {
    checkpoint: (phase) => {
      phases.push(phase);
      return Promise.resolve();
    },
    upload: (capture) => {
      assert(capture === f.capture);
      uploadCalls++;
      return Promise.resolve(f.upload);
    },
    publish: (_capture, upload) => {
      assert(upload.startedAtUtc === f.upload.startedAtUtc);
      return Promise.resolve(f.publishedIndex);
    },
    get: () => {
      phases.push("cloud-readback");
      return Promise.resolve(f.ciphertext);
    },
    release: () => {
      assert(phases.includes("cloud-readback"));
      phases.push("released");
      return Promise.resolve();
    },
    reconstruct: () =>
      Promise.resolve(
        {
          generation,
          indexSha256: f.publishedIndex.indexSha256,
          directory: "/tmp/reconstruction",
          archives: [],
        } as unknown as import("../scripts/backblaze-recovery.ts").ReconstructedGeneration,
      ),
    verify: () => Promise.resolve(f.receipt),
  });
  assert(uploadCalls === 1 && original === JSON.stringify(f.capture));
  assert(
    result.receipt.decryptedRestoreProved &&
      phases.indexOf("cloud-readback") < phases.indexOf("released"),
  );
});

Deno.test("operator cloud mismatch prevents source release and catalog mutation", async () => {
  const f = fixture();
  let released = false;
  await rejectsAsync(() =>
    executeOperatorPayload(f.capture, f.recipient, {
      checkpoint: () => Promise.resolve(),
      upload: () => Promise.resolve(f.upload),
      publish: () => Promise.resolve(f.publishedIndex),
      get: () => Promise.resolve(new Uint8Array()),
      release: () => {
        released = true;
        return Promise.resolve();
      },
      reconstruct: () => Promise.reject(new Error("unreachable")),
      verify: () => Promise.resolve(f.receipt),
    })
  );
  assert(!released);
});

Deno.test("operator import preserves failed snapshot, requires genuine bound receipt, fixes current health", () => {
  const f = fixture();
  const before = JSON.stringify(f.state);
  const accepted = importOperatorRecovery(
    f.state,
    f.provenance,
    f.provenanceSha256,
    f.status,
    bytes(f.result),
  );
  assert(JSON.stringify(f.state) === before);
  assert(
    JSON.stringify(accepted.job!.workerStatus) ===
      JSON.stringify(f.state.job!.workerStatus),
  );
  assert(
    accepted.job!.phase === "FAILED" &&
      accepted.job!.failure?.code === "UPLOAD_FAILED",
  );
  assert(
    accepted.catalog.length === 1 &&
      accepted.job!.operatorRecovery?.invocationId === invocationId,
  );
  assert(
    assessBackblazeWatchdog(
      accepted,
      null,
      new Date("2026-10-03T10:01:00.000Z"),
    ).healthy,
  );
  rejects(() =>
    importOperatorRecovery(
      f.state,
      f.provenance,
      f.provenanceSha256,
      f.status,
      bytes({ ...f.result, receipt: { ...f.receipt, indexSha256: sha } }),
    )
  );
  rejects(() =>
    importOperatorRecovery(f.state, f.provenance, f.provenanceSha256, {
      ...f.status,
      invocationId: oldInvocation,
    }, bytes(f.result))
  );
  assert(JSON.stringify(f.state) === before);
});

function recoveryFixture() {
  const f = fixture();
  const accepted = importOperatorRecovery(
    f.state,
    f.provenance,
    f.provenanceSha256,
    f.status,
    bytes(f.result),
  );
  const files = new Map<string, unknown>([
    ["operator-intent.json", f.intent],
    ["operator-provenance.json", f.provenance],
    ["operator-status.json", f.status],
    ["operator-result.json", f.result],
  ]);
  const read = <T>(path: string): Promise<T | undefined> =>
    Promise.resolve(files.get(path.slice(path.lastIndexOf("/") + 1)) as T);
  const failed = { ...f.status, state: "FAILED" as const, phase: "failed" };
  delete failed.resultSha256;
  const now = new Date("2026-11-14T00:00:00.000Z");
  return { f, accepted, failed, files, read, now };
}

Deno.test("operator lock recovery requires exact terminal evidence and the protected catalog entry", async () => {
  const { f, accepted, files, read, now, failed } = recoveryFixture();
  const before = JSON.stringify(accepted);
  const prove = (state = accepted) =>
    readOperatorSourceIdleEvidence(state, { read }, now);
  const exact = await prove();
  assert(exact && "invocation" in exact && exact.invocation === invocationId);
  assert(exact.artifacts.length === 4 && exact.state === "ACCEPTED");
  assert(JSON.stringify(accepted) === before);
  for (const [file, value] of [...files]) {
    files.delete(file);
    await rejectsAsync(prove);
    files.set(file, value);
  }
  files.set("operator-result.json", { ...f.result, receipt: {} });
  await rejectsAsync(prove);
  files.set("operator-result.json", f.result);
  await rejectsAsync(() => prove(f.state));
  const differentCatalog = structuredClone(accepted);
  differentCatalog.catalog[0].publishedIndex.object.fileId = "wrong-version";
  await rejectsAsync(() => prove(differentCatalog));

  files.delete("operator-result.json");
  files.set("operator-status.json", failed);
  const failure = await prove(f.state);
  assert(failure && "state" in failure && failure.state === "FAILED");
  await rejectsAsync(prove);
  files.set("operator-status.json", {
    ...failed,
    state: "RUNNING",
    finishedAtUtc: null,
  });
  await rejectsAsync(() => prove(f.state));
  files.delete("operator-status.json");
  files.delete("operator-provenance.json");
  await rejectsAsync(() => prove(f.state));
});

const shellAccess = (await Promise.all([
  Deno.permissions.query({ name: "read", path: "/tmp" }),
  Deno.permissions.query({ name: "write", path: "/tmp" }),
  Deno.permissions.query({ name: "run", command: "/bin/bash" }),
])).every((permission) => permission.state === "granted");

Deno.test({
  name:
    "operator evidence admits Oracle and Backblaze through exact native source custody",
  ignore: !shellAccess,
  async fn() {
    const { f, accepted, failed, files, read, now } = recoveryFixture();
    const dir = await Deno.makeTempDir({ prefix: "operator-source-idle-" });
    const source = `${dir}/source`, lock = `${source}/source.lock`;
    const jobDirectory = `${source}/jobs/${jobId}`;
    const slice = `${dir}/cgroup/weekly.slice/weekly-backup.slice`;
    const write = (path: string, content: string, mode = 0o600) =>
      Deno.writeTextFile(path, content, { mode });
    const writeArtifact = (name: string, value: unknown) =>
      write(`${jobDirectory}/${name}`, new TextDecoder().decode(bytes(value)));
    const unit = deriveVerifierGate(
      f.intent.envelope.request,
      f.intent.envelope.requestSha256,
    ).unitName;
    const props = [
      `Id=${unit}`,
      "LoadState=loaded",
      `InvocationID=${invocationId}`,
      "ActiveState=active",
      "SubState=exited",
      "RemainAfterExit=yes",
      "Result=success",
      "MainPID=0",
      "ControlPID=0",
      "ControlGroup=",
      "TasksCurrent=[not set]",
    ].join("\n") + "\n";
    const root = (script: string) =>
      defaultRunner("/bin/bash", [
        "-c",
        `export PATH='${dir}:/usr/bin:/bin';\n` + script
          .replaceAll(SOURCE_LOCK_PATH, lock)
          .replaceAll(BACKUP_BASE, source)
          .replaceAll("0:700:directory", '"$(id -u):700:directory"')
          .replace("0:600:1", '"$(id -u):600:1"')
          .replaceAll("/proc/[0-9]+", `/proc/${Deno.pid}`)
          .replaceAll("/sys/fs/cgroup", `${dir}/cgroup`),
      ]);
    const proveRetry = (state = accepted, initializeMissingLock = true) =>
      proveBackupRetrySourceIdle({ initializeMissingLock }, {
        async read<T>(path: string): Promise<T> {
          if (path === CONTROLLER_STATE_PATH) return state as T;
          const value = await read<T>(path);
          if (value !== undefined) return value;
          throw new Deno.errors.NotFound(path);
        },
        readGate: () => Promise.resolve(null),
        remote: { root },
      });
    const oracleSource = {
      instanceId: "instance",
      bootVolumeId: "boot",
      rootVolumeId: "root",
      compartmentId: "tenancy",
      region: "us-ashburn-1",
    };
    const atUtc = "2026-10-03T00:00:00.000Z";
    const previousPair = {
      suffix: "20260927T000000Z",
      bootId: "old-boot",
      rootId: "old-root",
    };
    const oracle = {
      policy: {
        source: oracleSource,
        standingApproval: {
          approvedAtUtc: atUtc,
          exactOperation: "weekly paired backup rotation",
          source: oracleSource,
        },
        acceptedPair: previousPair,
        retainPreviousPair: false,
        allowFifthSlot: false,
      },
      cycle: {
        source: oracleSource,
        previousPair,
        phase: "complete",
        suffix: "20261003T000000Z",
        createdAtUtc: atUtc,
        updatedAtUtc: atUtc,
        sourceAcceptedAtUtc: atUtc,
      },
    };
    const recipient = bytes("fixture public recipient");
    const privateSettings = new Map<string, unknown>([
      [".private/backup-runtime.json", oracle],
      [B2_CONFIG_PATH, {
        accessKeyId: "fixture-key",
        secretAccessKey: "synthetic",
        bucketId: "bucket",
        bucketName: "pavlovcik-arch-vps-backups",
        sources: [],
      }],
      [DEPLOYMENT_PATH, {
        sourceRevision: f.intent.executorRevision,
        recipientSha256: operatorHash(recipient),
        recipientFingerprint: f.intent.envelope.request.recipientFingerprint,
      }],
    ]);
    const pi = {
      now: () => now,
      private: {
        read: <T>(path: string) =>
          privateSettings.has(path)
            ? Promise.resolve(privateSettings.get(path) as T)
            : read<T>(path),
        readBytes: () => Promise.resolve(recipient),
        readText: () => Promise.resolve("fixture exclusions"),
      },
      remote: { root },
    } as unknown as PiDeps;
    const caps = realBackupV2ControllerCapabilities(pi, {
      ensure: () => Promise.reject(new Error("unexpected bridge")),
      close: () => Promise.reject(new Error("unexpected bridge")),
    });
    const checkFreshRetention = async (settled: boolean) => {
      const state = normalizeBackupV2ControllerState(accepted);
      let reason: string | undefined;
      try {
        await runBackupV2RetentionCycle(state, pi, {
          ...caps,
          create: () =>
            Promise.reject(new Error("stop after source admission")),
        }, "plan");
      } catch (error) {
        assert(error instanceof BackblazeReportError);
        reason = error.reason;
      }
      assert(
        reason === (settled
          ? "B2_RETENTION_SOURCE_PREFLIGHT_FAILED"
          : "B2_RETENTION_CUSTODY_UNPROVED"),
      );
    };
    try {
      await Deno.mkdir(jobDirectory, { recursive: true, mode: 0o700 });
      await Deno.mkdir(slice, { recursive: true });
      await write(`${dir}/cgroup/cgroup.controllers`, "cpu io memory\n");
      await write(`${slice}/cgroup.events`, "populated 0\n");
      await write(
        `${dir}/ps`,
        "#!/bin/sh\nprintf '1 systemd systemd\\n'\n",
        0o700,
      );
      await write(
        `${dir}/systemctl`,
        `#!/bin/sh
if [ "$1" = show ]; then cat '${dir}/props'
elif [ "$1" = list-units ] && [ "$2" = --all ]; then cat '${dir}/units'
fi
`,
        0o700,
      );
      await write(`${dir}/units`, unit + " loaded active exited\n");
      const propsPath = `${dir}/props`;
      await write(propsPath, props);
      await write(
        `${jobDirectory}/request.json`,
        canonicalRequestString(f.intent.envelope.request),
      );
      await writeArtifact("status.json", f.intent.predecessorStatus);
      for (const [file, value] of files) await writeArtifact(file, value);

      await proveRetry();
      const inode = (await Deno.stat(lock)).ino;
      await proveRetry(accepted, false);
      await caps.admit(accepted);
      await checkFreshRetention(true);
      await write(propsPath, props.replace("[not set]", "0"));
      await caps.admit(accepted);
      assert((await Deno.stat(lock)).ino === inode);
      for (
        const changed of [
          props.replace(invocationId, oldInvocation),
          props.replace("MainPID=0", "MainPID=10"),
          props.replace("ControlGroup=", "ControlGroup=/wrong"),
          props.replace("TasksCurrent=[not set]", "TasksCurrent=1"),
        ]
      ) {
        await write(propsPath, changed);
        await rejectsAsync(() => caps.admit(accepted));
        await rejectsAsync(proveRetry);
        await checkFreshRetention(false);
      }
      await write(propsPath, props);
      await write(
        `${dir}/units`,
        "arch-vps-b2-unknown.service loaded active exited\n",
      );
      await rejectsAsync(() => caps.admit(accepted));
      await rejectsAsync(proveRetry);
      await checkFreshRetention(false);
      await write(`${dir}/units`, unit + " loaded active exited\n");
      await Deno.remove(`${jobDirectory}/operator-result.json`);
      await rejectsAsync(proveRetry);
      await checkFreshRetention(false);
      await write(`${dir}/units`, "");
      await proveRetry();
      await checkFreshRetention(true);
      assert((await Deno.stat(lock)).ino === inode);
      const evidence = [...files];
      files.clear();
      await proveRetry();
      await checkFreshRetention(true);
      for (const [path, value] of evidence) files.set(path, value);
      await write(`${dir}/units`, unit + " loaded active exited\n");
      await Deno.remove(lock);
      await rejectsAsync(() => proveRetry(accepted, false));
      await rejectsAsync(() => Deno.stat(lock));
      await writeArtifact("operator-result.json", { ...f.result, receipt: {} });
      await rejectsAsync(proveRetry);
      await rejectsAsync(() => Deno.stat(lock));
      await writeArtifact("operator-result.json", f.result);
      await caps.admit(accepted, true);
      assert((await Deno.stat(lock)).isFile);

      await Deno.remove(lock);
      files.clear();
      await write(`${dir}/units`, "");
      await rejectsAsync(() => proveRetry(f.state));
      await rejectsAsync(() => Deno.stat(lock));
      files.set("operator-intent.json", f.intent);
      files.set("operator-provenance.json", f.provenance);
      files.set("operator-status.json", failed);
      await writeArtifact("operator-status.json", failed);
      await write(`${dir}/units`, unit + " loaded failed failed\n");
      await write(
        propsPath,
        props.replace("ActiveState=active", "ActiveState=failed")
          .replace("SubState=exited", "SubState=failed")
          .replace("Result=success", "Result=exit-code"),
      );
      await proveRetry(f.state);
      await caps.admit(f.state);
      assert(f.state.catalog.length === 0 && accepted.catalog.length === 1);
    } finally {
      await Deno.remove(dir, { recursive: true });
    }
  },
});

function completedLegacyFixture(jobUuid: string) {
  const f = fixture(jobUuid);
  const { envelope } = f.intent;
  const { request, requestSha256 } = envelope;
  const acceptedAtUtc = "2026-10-03T10:01:00.000Z";
  const catalog = [{ ...f.result, acceptedAtUtc }];
  const receipt = validateControllerState({ schemaVersion: 1, catalog })
    .catalog[0].receipt;
  const result = {
    envelope,
    capture: f.capture,
    upload: f.upload,
    publishedIndex: f.publishedIndex,
  };
  const resultSha256 = operatorHash(bytes(result));
  const { errorCode: _errorCode, ...predecessor } = f.intent.predecessorStatus;
  const workerFinished = f.upload.finishedAtUtc;
  const workerStatus = validateStatus({
    ...predecessor,
    invocationId: operatorHash(bytes(["worker", jobUuid])).slice(0, 32),
    state: "PENDING_VERIFIER",
    resultSha256,
    updatedAtUtc: workerFinished,
    heartbeatAtUtc: workerFinished,
    finishedAtUtc: workerFinished,
  });
  const verifierStatus = validateVerifierStatus({
    schemaVersion: 1,
    jobId: request.jobId,
    periodKey: request.periodKey,
    generation: request.generation,
    requestSha256,
    requestedAtUtc: request.requestedAtUtc,
    deadlineAtUtc: request.deadlineAtUtc,
    invocationId: operatorHash(bytes(["verify", jobUuid])).slice(0, 32),
    state: "ACCEPTED",
    startedAtUtc: workerFinished,
    updatedAtUtc: receipt.verifiedAtUtc,
    heartbeatAtUtc: receipt.verifiedAtUtc,
    finishedAtUtc: receipt.verifiedAtUtc,
    receiptSha256: operatorHash(bytes(receipt)),
  });
  const checkpoint = validateControllerState({
    schemaVersion: 1,
    catalog,
    job: {
      envelope,
      phase: "COMPLETE",
      updatedAtUtc: acceptedAtUtc,
      heartbeatAtUtc: acceptedAtUtc,
      workerInvocationId: workerStatus.invocationId,
      verifierInvocationId: verifierStatus.invocationId,
      workerStatus,
      verifierStatus,
      resultSha256,
      cleanup: { status: "DONE", atUtc: acceptedAtUtc },
    },
  });
  return { checkpoint, envelope, receipt, result, verifierStatus };
}

Deno.test({
  name:
    "older loaded legacy units require their own retained accepted checkpoints and exact source proof",
  ignore: !shellAccess,
  async fn() {
    const dir = await Deno.makeTempDir({ prefix: "legacy-source-idle-" });
    const source = dir + "/source", lock = source + "/source.lock";
    const slice = dir + "/cgroup/weekly.slice/weekly-backup.slice";
    const history = Array.from(
      { length: 9 },
      (_, index) =>
        completedLegacyFixture(
          "58885a03-6dec-4c4d-b097-" +
            index.toString(16).padStart(12, "0"),
        ),
    );
    const current = normalizeBackupV2ControllerState(
      completedLegacyFixture(uuid).checkpoint,
    );
    const before = JSON.stringify(current);
    const records = new Map<string, unknown>([[
      CONTROLLER_STATE_PATH,
      current,
    ]]);
    const write = (path: string, value: string, mode = 0o600) =>
      Deno.writeTextFile(path, value, { mode });
    const root = (script: string) =>
      defaultRunner("/bin/bash", [
        "-c",
        `export PATH='${dir}:/usr/bin:/bin';\n` + script
          .replaceAll(SOURCE_LOCK_PATH, lock)
          .replaceAll(BACKUP_BASE, source)
          .replaceAll("0:700:directory", '"$(id -u):700:directory"')
          .replaceAll("0:600:1", '"$(id -u):600:1"')
          .replaceAll("/proc/[0-9]+", `/proc/${Deno.pid}`)
          .replaceAll("/sys/fs/cgroup", dir + "/cgroup"),
      ]);
    let sourceProofs = 0;
    const prove = () =>
      proveBackupRetrySourceIdle({ initializeMissingLock: false }, {
        read: <T>(path: string) =>
          records.has(path)
            ? Promise.resolve(records.get(path) as T)
            : Promise.reject(new Deno.errors.NotFound(path)),
        readGate: () => Promise.reject(new Error("Unexpected gate read")),
        remote: {
          root: (script) => {
            sourceProofs++;
            return root(script);
          },
        },
      });
    try {
      await Deno.mkdir(slice, { recursive: true });
      await write(dir + "/cgroup/cgroup.controllers", "cpu io memory\n");
      await write(slice + "/cgroup.events", "populated 0\n");
      await write(
        dir + "/ps",
        "#!/bin/sh\nprintf '1 systemd systemd\\n'\n",
        0o700,
      );
      await write(
        dir + "/systemctl",
        `#!/bin/bash
if [[ "$1" = show ]]; then
  for unit; do :; done
  cat '${dir}/'"$unit".properties
elif [[ "$1" = list-units && "$2" = --all ]]; then cat '${dir}/units'
fi
`,
        0o700,
      );
      const loaded: string[] = [];
      const propPaths: string[] = [];
      const evidencePaths: string[] = [];
      for (
        const { checkpoint, envelope, receipt, result, verifierStatus }
          of history
      ) {
        const { request, requestSha256 } = envelope;
        const jobDir = source + "/jobs/" + request.jobId;
        await Deno.mkdir(jobDir, { recursive: true, mode: 0o700 });
        await write(jobDir + "/request.json", canonicalRequestString(request));
        await Deno.writeFile(jobDir + "/result.json", bytes(result), {
          mode: 0o600,
        });
        await Deno.writeFile(jobDir + "/status.json", bytes(verifierStatus), {
          mode: 0o600,
        });
        await Deno.writeFile(jobDir + "/receipt.json", bytes(receipt), {
          mode: 0o600,
        });
        const path =
          `${PIP_JOB_EVIDENCE_PATH}/${request.jobId}/settled-controller.json`;
        records.set(path, checkpoint);
        evidencePaths.push(path);
        for (
          const [unit, invocation] of [
            [
              deriveWorkerGate(request, requestSha256).unitName,
              checkpoint.job!.workerInvocationId,
            ],
            [
              deriveVerifierGate(request, requestSha256).unitName,
              checkpoint.job!.verifierInvocationId,
            ],
          ]
        ) {
          const path = `${dir}/${unit}.properties`;
          loaded.push(`${unit} loaded active exited`);
          propPaths.push(path);
          await write(
            path,
            [
              `Id=${unit}`,
              "LoadState=loaded",
              `InvocationID=${invocation}`,
              "ActiveState=active",
              "SubState=exited",
              "RemainAfterExit=yes",
              "Result=success",
              "MainPID=0",
              "ControlPID=0",
              "ControlGroup=",
              "TasksCurrent=[not set]",
            ].join("\n"),
          );
        }
      }
      await write(dir + "/units", loaded.join("\n"));
      await rejectsAsync(prove);
      await rejectsAsync(() => Deno.stat(lock));
      await write(lock, "");
      const inode = (await Deno.stat(lock)).ino;
      sourceProofs = 0;
      await prove();
      assert(sourceProofs === 2);
      await write(dir + "/units", "");
      sourceProofs = 0;
      await prove();
      assert(sourceProofs === 1);
      await write(dir + "/units", loaded.join("\n"));

      const prior = history[1].checkpoint;
      records.delete(evidencePaths[1]);
      await rejectsAsync(prove);
      records.set(evidencePaths[1], history[0].checkpoint);
      await rejectsAsync(prove);
      const forged = structuredClone(prior);
      forged.catalog[0].receipt.metadataSha256 = "e".repeat(64);
      records.set(evidencePaths[1], forged);
      await rejectsAsync(prove);
      records.set(evidencePaths[1], prior);

      const props = await Deno.readTextFile(propPaths[2]);
      for (
        const changed of [
          props.replace(prior.job!.workerInvocationId!, "e".repeat(32)),
          props.replace("MainPID=0", "MainPID=12"),
          props.replace("SubState=exited", "SubState=running"),
        ]
      ) {
        await write(propPaths[2], changed);
        await rejectsAsync(prove);
      }
      await write(propPaths[2], props);
      const receiptPath = source + "/jobs/" +
        history[1].envelope.request.jobId +
        "/receipt.json";
      await Deno.remove(receiptPath);
      await rejectsAsync(prove);
      await Deno.writeFile(receiptPath, bytes(history[1].receipt), {
        mode: 0o600,
      });
      await prove();
      assert((await Deno.stat(lock)).ino === inode);
      assert(JSON.stringify(current) === before);
    } finally {
      await Deno.remove(dir, { recursive: true });
    }
  },
});
