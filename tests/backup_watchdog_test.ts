import {
  acceptedBackupRuntimeCapture,
  assessBackblazeMaintenanceUpdate,
  assessBackupV2Retention,
  assessBackupV2Watchdog,
  assessHourlyProgress,
  assessOracleBootDrillEvidence,
  assessOracleRetry,
  retainFreshHealthyMaintenance,
} from "../scripts/backup-watchdog.ts";
import {
  type BackupAlertObservation,
  backupRetentionAlert,
  notifyBackupAlerts,
} from "../scripts/backup-mac-alert.ts";
import {
  type BackupV2Gate,
  type BackupV2Request,
  backupV2RequestSha256,
  validateBackupV2Gate,
  validateBackupV2Status,
} from "../scripts/backup-v2-runtime-contract.ts";
import {
  type BackupV2ControllerCapabilities,
  type BackupV2ControllerObservation,
  type BackupV2ControllerState,
  type BackupV2RetentionControl,
  backupV2RetentionPolicy,
  BackupV2SourceObservationError,
  runBackupV2RetentionCycle,
  validateBackupV2ControllerState,
} from "../scripts/backup-v2-controller.ts";
import {
  backupV2ArtifactBytes,
  backupV2ArtifactSha256,
  type BackupV2PruneWorkerResult,
  validateBackupV2WorkerSettings,
} from "../scripts/backup-v2-worker.ts";
import { BACKUP_V2_PROFILE_ID } from "../scripts/backup-v2-profile.ts";
import {
  BACKUP_V2_BOOT_SAMPLES,
  BACKUP_V2_ROLES,
  backupV2ObjectName,
} from "../scripts/backup-v2-contract.ts";
import { createBackupV2InventorySummary } from "../scripts/backup-v2-inventory.ts";
import {
  type CaptureSettings,
  REQUIRED_EXCLUSIONS,
  ROLE_ORDER,
} from "../scripts/backblaze-capture.ts";
import {
  requestSha256Of,
  sourceConfigSha256,
} from "../scripts/backblaze-source-worker.ts";
import {
  type BackblazeRunReport,
  CONTROLLER_STATE_PATH,
  newJobState,
  type PiDeps,
} from "../scripts/backblaze-file-backup.ts";
import {
  GATE_BACKUP_CGROUP_ROOT,
  GATE_OWNER,
  GATE_REMOTE_HOST,
  GATE_SOURCE_LOCK_PATH,
} from "../scripts/backblaze-controller-contract.ts";
import {
  type GroupRestorePlan,
  groupRestorePlanDigest,
} from "../scripts/oci-group-restore-drill.ts";
import type { GroupRestoreAcceptanceReceipt } from "../scripts/oci-group-restore-executor.ts";
import type { OnlineBackupRetry } from "../scripts/online-backup-contract.ts";
import {
  type BackupV2RetentionSummary,
  DEFAULT_BACKUP_V2_RETENTION_POLICY,
} from "../scripts/backup-v2-retention.ts";
import {
  B2_RETENTION_CATEGORIES,
  B2_RETENTION_CONTROL_PATH,
  B2_RETENTION_POLICY_PATH,
  readBackblazeMaintenance,
} from "../scripts/backup-v2-retention-report.ts";
import { runScheduledBackblaze } from "../scripts/scheduled-backblaze-file-backup.ts";
import { readPrivateJson } from "../scripts/oci.ts";
import {
  canUseBackupTestFixtures,
  withBackupTestFixture,
} from "./backup-test-fixtures.ts";

const now = new Date("2026-09-06T23:00:00Z");
const retry: OnlineBackupRetry = {
  disposition: "retryable",
  resumePhase: "backing-up",
  attempts: 1,
  firstFailureAtUtc: "2026-09-06T22:55:00Z",
  nextAttemptAtUtc: "2026-09-06T23:10:00Z",
  deadlineAtUtc: "2026-09-07T02:55:00Z",
};
function assertStatus(value: OnlineBackupRetry, expected: string) {
  const result = assessOracleRetry({ phase: "failed", retry: value }, now);
  if (result?.status !== expected || result.healthy !== false) {
    throw new Error(`Expected visible unresolved ${expected}`);
  }
}
Deno.test("retry watchdog distinguishes waiting, due, cooldown and ambiguity", () => {
  assertStatus(retry, "BACKUP_RETRY_WAITING");
  assertStatus(
    { ...retry, nextAttemptAtUtc: now.toISOString() },
    "BACKUP_RETRY_DUE",
  );
  assertStatus(
    { ...retry, nextAttemptAtUtc: "2026-09-07T23:00:00Z" },
    "BACKUP_RETRY_COOLDOWN",
  );
  assertStatus(
    { ...retry, disposition: "blocked" },
    "BACKUP_BLOCKED_RECONCILIATION",
  );
});

Deno.test("Oracle retry watchdog exposes its durable cause through fixed text", () => {
  const blocked = {
    phase: "failed",
    retry: { ...retry, disposition: "blocked" as const },
  };
  const reason = assessOracleRetry({
    ...blocked,
    failure:
      "Source service is not active with a bound invocation: user:codex-remote-daemon.service",
  }, now);
  if (
    !reason || !("reason" in reason) ||
    reason.reason !== "ORACLE_SOURCE_REMOTE_DAEMON_UNPROVED" ||
    !reason.message?.includes("codex-remote-daemon.service")
  ) throw new Error("Expected the allowlisted source service reason");
  for (
    const failure of [
      "Two free backup slots are unavailable at initial creation check",
      "Backup allowance changed before group creation",
      "Two free backup slots are unavailable at final creation check",
    ]
  ) {
    const capacity = assessOracleRetry({ ...blocked, failure }, now);
    if (
      !capacity || !("reason" in capacity) ||
      capacity.reason !== "ORACLE_BACKUP_SLOTS_UNAVAILABLE" ||
      !capacity.message?.includes("two free backup slots") ||
      JSON.stringify(capacity).includes(failure)
    ) throw new Error("Expected the fixed Oracle capacity reason");
  }
  const unknown = assessOracleRetry(
    { ...blocked, failure: "private error" },
    now,
  );
  if (
    !unknown || !("reason" in unknown) ||
    unknown.reason !== "ORACLE_RETRY_CAUSE_UNCLASSIFIED" ||
    JSON.stringify(unknown).includes("private error")
  ) throw new Error("Raw errors must stay in the private journal");
});
Deno.test("retry watchdog refuses malformed or future evidence", () => {
  assertStatus({ ...retry, attempts: -1 }, "INVALID_RETRY_STATE");
  assertStatus(
    { ...retry, nextAttemptAtUtc: "invalid" },
    "INVALID_RETRY_STATE",
  );
  assertStatus(
    { ...retry, firstFailureAtUtc: "2026-09-07T00:00:00Z" },
    "INVALID_RETRY_STATE",
  );
});
Deno.test("retry watchdog does not overwrite accepted or legacy failure assessments", () => {
  if (
    assessOracleRetry({ phase: "complete", retry }, now) !== undefined ||
    assessOracleRetry({ phase: "failed" }, now) !== undefined
  ) {
    throw new Error("Unexpected retry assessment");
  }
});

async function oracleProof() {
  const plan: GroupRestorePlan = {
    source: {
      instanceId: "source-instance",
      bootVolumeId: "source-boot",
      rootVolumeId: "source-root",
      compartmentId: "tenancy",
      region: "us-ashburn-1",
    },
    availabilityDomain: "AD-1",
    volumeGroupId: "source-group",
    volumeGroupBackupId: "accepted-group",
    bootMemberBackupId: "boot-member",
    rootMemberBackupId: "root-member",
    productionSubnetId: "production-subnet",
    productionVcnId: "production-vcn",
    productionReservedIpId: "production-ip",
    isolatedSubnetId: "clone-subnet",
    isolatedVcnId: "clone-vcn",
    isolatedCidrBlock: "10.77.0.0/28",
    controllerIpv4: "192.0.2.1",
    suffix: "20260906T200000Z",
    maxDurationHours: 4,
    spendingCapUsd: 0.5,
  };
  const acceptance: GroupRestoreAcceptanceReceipt = {
    status: "RESTORE_DRILL_PROVED",
    observedAtUtc: "2026-09-06T22:00:00.000Z",
    suffix: plan.suffix,
    planSha256: await groupRestorePlanDigest(plan),
    checks: {
      productionOnline: true,
      targetBooted: true,
      ssh: true,
      mounts: true,
      bootParity: true,
      representativeData: true,
      applications: true,
      desktop: true,
      isolation: true,
      metadataBlocked: true,
      duplicateJobsMasked: true,
    },
    rootUuid: "11111111-1111-4111-8111-111111111111",
    stagingUuid: "22222222-2222-4222-8222-222222222222",
    rootPartitionStartSector: 1050624,
    kernelSha256: "a".repeat(64),
    initramfsSha256: "b".repeat(64),
    grubSha256: "c".repeat(64),
  };
  return { plan, acceptance };
}

Deno.test("Oracle watchdog keeps dated group proof separate from a later capture", async () => {
  const proof = await oracleProof();
  for (
    const [current, expected] of [
      ["accepted-group", true],
      ["new-group", false],
      [undefined, null],
    ] as const
  ) {
    const result = await assessOracleBootDrillEvidence(proof, now, current);
    if (
      result.status !== "RESTORE_DRILL_PROVED" ||
      result.generation !== "accepted-group" ||
      result.bootMemberBackupId !== "boot-member" ||
      result.rootMemberBackupId !== "root-member" ||
      result.currentCaptureProved !== expected
    ) throw Error("Dated proof was lost or transferred to another capture");
  }
});

Deno.test("Oracle watchdog rejects substituted group/member bindings and incomplete proof", async () => {
  const original = await oracleProof();
  const mutations = [
    (p: typeof original) => {
      p.plan.volumeGroupBackupId = "other-group";
    },
    (p: typeof original) => {
      p.plan.rootMemberBackupId = "other-root";
    },
    (p: typeof original) => {
      p.acceptance.checks.desktop = false;
    },
    (p: typeof original) => {
      p.acceptance.observedAtUtc = "2026-09-07T00:00:00.000Z";
    },
  ];
  for (const mutate of mutations) {
    const proof = structuredClone(original);
    mutate(proof);
    let rejected = false;
    try {
      await assessOracleBootDrillEvidence(proof, now);
    } catch {
      rejected = true;
    }
    if (!rejected) throw Error("Invalid Oracle proof accepted");
  }
});

Deno.test("hourly progress alarms require a fresh matching source invocation", () => {
  const observed = new Date("2026-10-02T22:00:00.000Z");
  const report = {
    schemaVersion: 1,
    jobId: "job-current",
    observedAtUtc: observed.toISOString(),
    state: "STALLED",
    detail: "No observed progress",
    sample: { invocationId: "current" },
  };
  const alarm = assessHourlyProgress(
    report,
    "job-current",
    "current",
    observed,
  );
  if (
    alarm?.healthy !== false ||
    alarm?.status !== "B2_PROGRESS_STALLED:job-current"
  ) {
    throw new Error("Expected matching stall alarm");
  }
  for (
    const candidate of [
      { ...report, state: "PROGRESSING" },
      { ...report, jobId: "job-previous" },
      { ...report, sample: { invocationId: "previous" } },
      { ...report, observedAtUtc: "2026-10-02T20:00:00.000Z" },
      { ...report, observedAtUtc: "2026-10-02T23:00:00.000Z" },
    ]
  ) {
    if (assessHourlyProgress(candidate, "job-current", "current", observed)) {
      throw new Error("Unbound or stale progress must not alert");
    }
  }
});

const V2_ID = "00000000-0000-4000-8000-000000000001",
  V2_GATE = "00000000-0000-4000-8000-000000000002",
  V2_VERIFY = "00000000-0000-4000-8000-000000000003";
const V2_START = "2026-10-18T04:05:00.000Z",
  V2_NOW = new Date("2026-10-18T05:00:00.000Z"),
  V2_HASH = "b".repeat(64);
function v2Fixture() {
  const capture: CaptureSettings = {
    generation: `generation-${V2_ID}`,
    recipientFile: "/fixture/recipient.asc",
    recipientSha256: V2_HASH,
    recipientFingerprint: "A".repeat(40),
    exclusionsText: REQUIRED_EXCLUSIONS.join("\n"),
    sources: ROLE_ORDER.map((name, i) => ({
      name,
      uuid: `aaaaaaa${i}-1111-2222-3333-444444444444`,
      filesystem: name === "root"
        ? "ext4" as const
        : name.includes("efi")
        ? "vfat" as const
        : "xfs" as const,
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
    jobId: `job-${V2_ID}`,
    captureId: capture.generation,
    periodKey: "2026-10-18",
    requestedAtUtc: V2_START,
    sourceRevision: "a".repeat(40),
    sourceConfigSha256: sourceConfigSha256(capture),
    recipientSha256: V2_HASH,
    recipientFingerprint: "A".repeat(40),
  };
  const envelope = { request, requestSha256: backupV2RequestSha256(request) };
  const unitName = `arch-vps-b2-v2-worker-${V2_ID}.service`,
    custody = {
      unitName,
      invocationId: "1".repeat(32),
      mainPid: 123,
      mainStartTicks: "456",
      cgroup: `/weekly.slice/weekly-backup.slice/${unitName}`,
    };
  const workerGate = validateBackupV2Gate({
    schemaVersion: 2,
    format: "backup-v2",
    owner: GATE_OWNER,
    envelope,
    gateId: V2_GATE,
    sourceBootId: V2_ID,
    kind: "worker",
    unitName,
    custody,
    state: "ACTIVE",
    remoteHost: GATE_REMOTE_HOST,
    sourceLockPath: GATE_SOURCE_LOCK_PATH,
    createdAtUtc: V2_START,
    updatedAtUtc: V2_NOW.toISOString(),
  });
  const verifierGate = validateBackupV2Gate({
    ...workerGate,
    gateId: V2_VERIFY,
    kind: "verify",
    unitName: unitName.replace("worker", "verify"),
    custody: null,
    state: "PENDING",
  });
  const settings = validateBackupV2WorkerSettings({
    schemaVersion: 2,
    format: "backup-v2",
    envelope,
    captureSettings: capture,
    B2Settings: {
      accessKeyId: "fixture-id",
      secretAccessKey: "fixture-secret",
      bucketId: "fixture-bucket",
      bucketName: "pavlovcik-arch-vps-backups",
    },
    workerGate,
    verifierGate,
    publicationAttemptId: V2_VERIFY,
  });
  const status = validateBackupV2Status({
    schemaVersion: 2,
    format: "backup-v2",
    envelope,
    gateId: workerGate.gateId,
    sourceBootId: workerGate.sourceBootId,
    custody,
    kind: "worker",
    phase: "CAPTURING_AND_UPLOADING",
    activeRoleAttempt: { role: "root", attemptId: V2_GATE },
    startedAtUtc: V2_START,
    updatedAtUtc: V2_NOW.toISOString(),
    finishedAtUtc: null,
    progress: {
      phase: "CAPTURING_AND_UPLOADING",
      observedMonotonicMs: 10,
      sourceBytes: 100,
      compressionInputBytes: 100,
      verifiedChunks: 1,
      decryptedBytes: 0,
      inventoryMembers: 2,
    },
    lease: {
      observedMonotonicMs: 10,
      usefulProgressAtMs: 9,
      usefulProgressExpiresAtMs: 120009,
      retryEpisode: null,
    },
    resultSha256: null,
  }, workerGate);
  const state = validateBackupV2ControllerState({
    schemaVersion: 2,
    format: "backup-v2-controller",
    legacy: { schemaVersion: 1, catalog: [] },
    catalog: [],
    job: {
      settings,
      phase: "WORKER",
      activeKind: "worker",
      predecessor: { format: "backup-v1", jobId: null, sha256: V2_HASH },
      workerGate,
      verifierGate,
      workerStatus: status,
      verifierStatus: null,
      workerResult: null,
      workerResultBytes: null,
      verified: null,
      updatedAtUtc: V2_NOW.toISOString(),
    },
  });
  const source: BackupV2ControllerObservation = {
    sourceBootId: V2_ID,
    unit: "RUNNING",
    identity: custody,
    status,
    resultBytes: null,
    tree: null,
  };
  const progress = {
    schemaVersion: 1,
    jobId: request.jobId,
    observedAtUtc: V2_NOW.toISOString(),
    state: "PROGRESSING",
    sample: { format: "backup-v2", processBound: true, v2Status: status },
  };
  return { request, envelope, workerGate, state, source, progress };
}
function acceptedV2Entry(oldCapture = false) {
  const { envelope } = v2Fixture(), r = envelope.request;
  const reference = (ordinal = 0, kind = "manifest") => ({
    object: {
      fileId: `file-${kind}-${ordinal}`,
      fileName: backupV2ObjectName(
        r.captureId,
        V2_GATE,
        kind as "manifest" | "receipt",
        ordinal,
        V2_VERIFY,
      ),
      contentLength: 17,
      contentSha1: "1".repeat(40),
      uploadTimestamp: 1,
      action: "upload",
      sha256: V2_HASH,
    },
    plaintextSha256: V2_HASH,
  });
  const captured = oldCapture
      ? "2026-10-11T04:10:00.000Z"
      : "2026-10-18T04:10:00.000Z",
    started = oldCapture
      ? "2026-10-11T04:06:00.000Z"
      : "2026-10-18T04:06:00.000Z";
  const inventory = createBackupV2InventorySummary();
  inventory.add({ path: new TextEncoder().encode("./etc/os-release") });
  const summary = inventory.finish();
  return {
    schemaVersion: 2,
    format: "backup-v2",
    envelope,
    resultSha256: V2_HASH,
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
          attemptId: V2_GATE,
          manifest: reference(i),
          captureStartedAtUtc: started,
          captureFinishedAtUtc: captured,
        })),
        metadata: [],
      },
    },
    receipt: {
      schemaVersion: 2,
      format: "backup-v2",
      captureId: r.captureId,
      root: reference(),
      verifiedAtUtc: "2026-10-18T04:20:00.000Z",
      recipientSha256: r.recipientSha256,
      recipientFingerprint: r.recipientFingerprint,
      verifierRevision: r.sourceRevision,
      configurationSha256: r.sourceConfigSha256,
      tools: { tar: "1.35", zstd: "1.5.7", gpg: "2.4.9" },
      archives: BACKUP_V2_ROLES.map((role) => ({
        role,
        format: role === "recovery" ? "json.zst.gpg" : "tar.zst.gpg",
        ciphertextBytes: 17,
        ciphertextSha256: V2_HASH,
        compressedBytes: 1,
        compressedSha256: V2_HASH,
        inventory: role === "recovery" ? null : summary,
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
        sha256: V2_HASH,
      })),
      metadataSha256: V2_HASH,
      sourceIndependent: true,
      decryptedRestoreProved: true,
      machineBootRestoreProved: false,
    },
    receiptReference: reference(0, "receipt"),
    acceptedAtUtc: "2026-10-18T04:30:00.000Z",
  };
}
Deno.test("v2 watchdog requires actual advancing work and exact live custody beyond a twelve-hour request age", () => {
  const f = v2Fixture();
  if (
    !assessBackupV2Watchdog(f.state, f.workerGate, V2_NOW, f.source, f.progress)
      .healthy
  ) throw Error("Useful work should be visible");
  const reordered = Object.fromEntries(
    Object.entries(f.source.identity!).reverse(),
  ) as typeof f.source.identity;
  if (
    !assessBackupV2Watchdog(f.state, f.workerGate, V2_NOW, {
      ...f.source,
      identity: reordered,
    }, f.progress).healthy
  ) throw Error("Property order is not process identity");
  const later = new Date(V2_NOW.getTime() + 13 * 3600000),
    state = structuredClone(f.state),
    source = structuredClone(f.source),
    progress = structuredClone(f.progress);
  state.job!.workerStatus!.updatedAtUtc = later.toISOString();
  source.status = state.job!.workerStatus;
  progress.sample.v2Status.updatedAtUtc = later.toISOString();
  progress.observedAtUtc = later.toISOString();
  if (
    !assessBackupV2Watchdog(state, f.workerGate, later, source, progress)
      .healthy
  ) throw Error("No invented v1 whole-job deadline");
  for (
    const p of [undefined, { ...f.progress, state: "BASELINE" }, {
      ...f.progress,
      state: "UNKNOWN",
    }, { ...f.progress, sample: { ...f.progress.sample, processBound: false } }]
  ) {
    if (
      assessBackupV2Watchdog(f.state, f.workerGate, V2_NOW, f.source, p).healthy
    ) throw Error("Unknown work became healthy");
  }
  if (
    assessBackupV2Watchdog(f.state, f.workerGate, V2_NOW, {
      ...f.source,
      sourceBootId: V2_VERIFY,
    }, f.progress).healthy
  ) throw Error("Wrong boot accepted");
  if (
    assessBackupV2Watchdog(
      f.state,
      { ...f.workerGate, state: "CANCELLATION_BLOCKED" },
      V2_NOW,
      f.source,
      f.progress,
    ).healthy
  ) throw Error("Blocked gate became healthy");
});
Deno.test("v2 watchdog preserves stall, missing identity and old report failures", () => {
  const f = v2Fixture();
  for (
    const p of [
      { ...f.progress, state: "STALLED" },
      { ...f.progress, observedAtUtc: "2026-10-18T03:00:00.000Z" },
      { ...f.progress, jobId: "other" },
      {
        ...f.progress,
        sample: {
          ...f.progress.sample,
          v2Status: { ...f.progress.sample.v2Status, gateId: V2_VERIFY },
        },
      },
    ]
  ) {
    if (
      assessBackupV2Watchdog(f.state, f.workerGate, V2_NOW, f.source, p).healthy
    ) throw Error("Unproved progress accepted");
  }
  if (
    assessBackupV2Watchdog(f.state, null, V2_NOW, f.source, f.progress).healthy
  ) throw Error("Missing gate became healthy");
});
Deno.test("v2 due-period proof uses capture interval, not new acceptance or verification of an old capture", () => {
  const original = v2Fixture().state;
  const state = { ...original, job: null, catalog: [acceptedV2Entry()] };
  if (
    !acceptedBackupRuntimeCapture(state, V2_NOW).current ||
    !assessBackupV2Watchdog(state, null, V2_NOW).healthy
  ) throw Error("Accepted capture is missing");
  if (
    !assessBackupV2Watchdog(
      {
        ...state,
        catalog: [{ ...acceptedV2Entry(), acceptedAtUtc: V2_START }],
      },
      null,
      V2_NOW,
    ).healthy
  ) throw Error("Cross-host acceptance ordering was invented");
  const entry = acceptedV2Entry();
  const root = entry.selectedRoot.root;
  const invalidInterval = {
    ...entry,
    selectedRoot: {
      ...entry.selectedRoot,
      root: {
        ...root,
        roles: root.roles.map((role) => ({
          ...role,
          captureStartedAtUtc: role.captureFinishedAtUtc,
        })),
      },
    },
  };
  let intervalRefused = false;
  try {
    acceptedBackupRuntimeCapture(
      { ...state, catalog: [invalidInterval] },
      V2_NOW,
    );
  } catch {
    intervalRefused = true;
  }
  if (!intervalRefused) {
    throw Error("Invalid same-source capture interval became current");
  }
  if (
    assessBackupV2Watchdog(
      {
        ...state,
        catalog: [{
          ...acceptedV2Entry(),
          acceptedAtUtc: "2026-10-19T04:30:00.000Z",
        }],
      },
      null,
      V2_NOW,
    ).status !== "B2_BACKUP_ACCEPTANCE_UNKNOWN"
  ) throw Error("Future acceptance became missing or healthy");
  const old = { ...state, catalog: [acceptedV2Entry(true)] };
  if (
    acceptedBackupRuntimeCapture(old, V2_NOW).current ||
    assessBackupV2Watchdog(old, null, V2_NOW).healthy
  ) throw Error("Old capture was refreshed by verification");
  const legacyRequest = {
    schemaVersion: 1 as const,
    jobId: original.job!.settings.envelope.request.jobId,
    generation: original.job!.settings.envelope.request.captureId,
    periodKey: "2026-10-18",
    requestedAtUtc: V2_START,
    deadlineAtUtc: "2026-10-18T16:05:00.000Z",
    recipientSha256: V2_HASH,
    recipientFingerprint: "A".repeat(40),
    sourceRevision: "a".repeat(40),
    sourceConfigSha256:
      original.job!.settings.envelope.request.sourceConfigSha256,
  };
  const failed = {
    ...newJobState({
      request: legacyRequest,
      requestSha256: requestSha256Of(legacyRequest),
    }, V2_NOW),
    phase: "FAILED" as const,
    failure: { code: "CAPTURE_FAILED", atUtc: V2_NOW.toISOString() },
  };
  const preserved = JSON.stringify(failed),
    withFailed = { ...state, legacy: { ...state.legacy, job: failed } };
  if (
    !assessBackupV2Watchdog(withFailed, null, V2_NOW).healthy ||
    JSON.stringify(withFailed.legacy.job) !== preserved
  ) throw Error("Historical failure was rewritten or hid current acceptance");
  if (assessBackupV2Watchdog(state, v2Fixture().workerGate, V2_NOW).healthy) {
    throw Error("Held source gate was ignored");
  }
});

Deno.test("accepted backup retains prune stage reporting until controller cleanup completes", () => {
  const f = v2Fixture(),
    unitName = f.workerGate.unitName.replace("worker", "prune");
  const gate = validateBackupV2Gate({
    ...f.workerGate,
    kind: "prune",
    unitName,
    custody: {
      ...f.workerGate.custody!,
      unitName,
      cgroup: `/weekly.slice/weekly-backup.slice/${unitName}`,
    },
  });
  const status = validateBackupV2Status({
    ...f.source.status as object,
    kind: "prune",
    phase: "PRUNING",
    activeRoleAttempt: null,
    custody: gate.custody,
    progress: { ...f.progress.sample.v2Status.progress, phase: "PRUNING" },
  }, gate);
  const source = { ...f.source, identity: gate.custody, status };
  const accepted = acceptedV2Entry();
  const state = { ...f.state, job: null, catalog: [accepted] };
  const current = assessBackupV2Watchdog(state, gate, V2_NOW);
  if (!current.healthy || !current.status.startsWith("B2_BACKUP_CURRENT:")) {
    throw Error("Maintenance gate changed accepted backup health");
  }
  const damage = assessBackupV2Watchdog(
    state,
    gate,
    V2_NOW,
    undefined,
    undefined,
    [accepted.envelope.request.captureId],
  );
  if (damage.healthy || damage.reason !== "DAMAGED_ACCEPTED_GENERATION") {
    throw Error(
      "Proven cloud damage did not invalidate the only current accepted point",
    );
  }
  const control = {
    schemaVersion: 2,
    format: "backup-v2-retention-controller",
    input: {
      schemaVersion: 2,
      format: "backup-v2-prune",
      gate,
      transactionId: V2_GATE,
      stage: "PLAN",
    },
    gate,
    phase: "RUNNING",
    result: null,
  };
  const running = assessBackupV2Retention(
    f.envelope,
    gate,
    V2_NOW,
    control,
    source,
  );
  if (running.status !== "B2_RETENTION_PLAN_RUNNING" || !running.healthy) {
    throw Error("Prune work was hidden behind final backup status");
  }
  const starting = validateBackupV2Gate({
    ...gate,
    state: "PENDING",
    custody: null,
    createdAtUtc: V2_NOW.toISOString(),
  });
  const firstReport = {
    ...source,
    unit: "STARTING" as const,
    identity: null,
    status: null,
  };
  const startingControl = {
    ...control,
    gate: starting,
    input: { ...control.input, gate: starting },
  };
  const beforeStatus = assessBackupV2Retention(
    f.envelope,
    starting,
    V2_NOW,
    startingControl,
    firstReport,
  );
  if (
    beforeStatus.healthy ||
    beforeStatus.reason !== "B2_RETENTION_RECONCILIATION_PENDING" ||
    backupRetentionAlert(beforeStatus)
  ) {
    throw Error(
      "A bounded pre-status launch emitted a failure or claimed useful progress",
    );
  }
  const pendingGate = validateBackupV2Gate({
    ...gate,
    state: "PENDING",
    custody: null,
  });
  const preflight = validateBackupV2Status({
    ...status,
    phase: "PREFLIGHT",
    progress: { ...status.progress, phase: "PREFLIGHT" },
    finishedAtUtc: null,
    lease: {
      observedMonotonicMs: 10,
      usefulProgressAtMs: 0,
      usefulProgressExpiresAtMs: 0,
      retryEpisode: null,
    },
    resultSha256: null,
  }, gate);
  const startupSource = {
    ...source,
    identity: gate.custody,
    status: preflight,
  };
  const pendingControl = {
    ...startingControl,
    gate: pendingGate,
    input: { ...startingControl.input, gate: pendingGate },
    dispatch: {
      gateId: pendingGate.gateId,
      dispatchedAtUtc: V2_NOW.toISOString(),
    },
  };
  const pendingStarting = assessBackupV2Retention(
    f.envelope,
    pendingGate,
    V2_NOW,
    pendingControl,
    startupSource,
  );
  if (
    pendingStarting.healthy ||
    pendingStarting.reason !== "B2_RETENTION_RECONCILIATION_PENDING" ||
    backupRetentionAlert(pendingStarting)
  ) {
    throw Error("A bound preflight before gate binding alerted as a failure");
  }
  for (
    const [name, value, at] of [
      [
        "unrecorded dispatch",
        { ...pendingControl, dispatch: undefined },
        V2_NOW,
      ],
      [
        "stale preflight",
        pendingControl,
        new Date(V2_NOW.getTime() + 120_000),
      ],
      [
        "expired dispatch",
        {
          ...pendingControl,
          dispatch: {
            gateId: pendingGate.gateId,
            dispatchedAtUtc: new Date(V2_NOW.getTime() - 300_001)
              .toISOString(),
          },
        },
        V2_NOW,
      ],
    ] as const
  ) {
    const unproved = assessBackupV2Retention(
      f.envelope,
      pendingGate,
      at,
      value,
      name === "stale preflight"
        ? { ...startupSource, status: preflight }
        : startupSource,
    );
    if (
      unproved.reason !== "B2_RETENTION_STATUS_UNPROVED" ||
      !backupRetentionAlert(unproved)
    ) throw Error(`${name} was hidden as pending`);
  }
  const youngGate = validateBackupV2Gate({
    ...pendingGate,
    createdAtUtc: new Date(V2_NOW.getTime() - 30_000).toISOString(),
    updatedAtUtc: new Date(V2_NOW.getTime() - 30_000).toISOString(),
  });
  const youngControl = {
    ...pendingControl,
    gate: youngGate,
    input: { ...pendingControl.input, gate: youngGate },
    dispatch: undefined,
  };
  const youngUnproved = assessBackupV2Retention(
    f.envelope,
    youngGate,
    V2_NOW,
    youngControl,
    startupSource,
  );
  if (
    youngUnproved.reason !== "B2_RETENTION_STATUS_UNPROVED" ||
    !backupRetentionAlert(youngUnproved)
  ) throw Error("A young gate without recorded dispatch was hidden as pending");
  const changedInvocation = assessBackupV2Retention(
    f.envelope,
    pendingGate,
    V2_NOW,
    pendingControl,
    {
      ...startupSource,
      identity: { ...gate.custody!, invocationId: "9".repeat(32) },
    },
  );
  if (
    changedInvocation.reason !== "B2_RETENTION_STATUS_UNPROVED" ||
    !backupRetentionAlert(changedInvocation)
  ) throw Error("A preflight from another invocation was accepted");
  for (
    const unknown of [
      assessBackupV2Retention(
        f.envelope,
        starting,
        new Date(V2_NOW.getTime() + 300_001),
        startingControl,
        firstReport,
      ),
      assessBackupV2Retention(f.envelope, starting, V2_NOW, startingControl, {
        ...firstReport,
        sourceBootId: V2_VERIFY,
      }),
      assessBackupV2Retention(f.envelope, gate, V2_NOW, control, firstReport),
      assessBackupV2Retention(f.envelope, starting, V2_NOW, startingControl),
    ]
  ) {
    if (
      unknown.reason !== "B2_RETENTION_STATUS_UNPROVED" ||
      !backupRetentionAlert(unknown)
    ) {
      throw Error("An unproved launch or expired startup was hidden");
    }
  }
  for (
    const phase of [
      "REQUESTED",
      "SETTLED",
      "PARTIAL",
      "CANCELLATION_BLOCKED",
    ] as const
  ) {
    const report = assessBackupV2Retention(f.envelope, null, V2_NOW, {
      ...control,
      phase,
    });
    if (report.status !== `B2_RETENTION_PLAN_${phase}` || report.healthy) {
      throw Error("Incomplete retention became healthy");
    }
  }
  const blocked = assessBackupV2Retention(
    f.envelope,
    { ...gate, state: "CANCELLATION_BLOCKED" },
    V2_NOW,
    control,
    source,
  );
  if (
    blocked.status !== "B2_RETENTION_PLAN_CANCELLATION_BLOCKED" ||
    blocked.healthy
  ) throw Error("Blocked prune became healthy");
  const complete = {
    ...control,
    input: { ...control.input, stage: "EXECUTE" },
    phase: "COMPLETE",
    result: {
      schemaVersion: 2,
      format: "backup-v2-prune-result",
      stage: "EXECUTE",
      state: "COMPLETE",
      gate,
      transactionId: V2_GATE,
      nativeCustodySha256: V2_HASH,
    },
  };
  if (
    !assessBackupV2Retention(f.envelope, null, V2_NOW, complete).healthy ||
    assessBackupV2Retention(f.envelope, gate, V2_NOW, complete).healthy ||
    assessBackupV2Retention(f.envelope, null, V2_NOW, {
      ...complete,
      result: null,
    }).healthy
  ) throw Error("Cleanup completion or held-gate distinction was lost");
  if (
    assessBackupV2Retention(f.envelope, gate, V2_NOW, undefined).healthy ||
    assessBackupV2Retention(f.envelope, gate, V2_NOW, {
        ...control,
        gate: { ...gate, gateId: V2_VERIFY },
      }).status !== "B2_RETENTION_UNKNOWN"
  ) throw Error("Unknown or mismatched retention was accepted");
});

function assert(value: unknown, message = "Assertion failed"): asserts value {
  if (!value) throw new Error(message);
}

function retentionWatchFixture() {
  const f = v2Fixture();
  const unitName = f.workerGate.unitName.replace("-worker-", "-prune-");
  const pending = validateBackupV2Gate({
    ...f.workerGate,
    kind: "prune",
    unitName,
    custody: null,
    state: "PENDING",
    createdAtUtc: V2_NOW.toISOString(),
    updatedAtUtc: V2_NOW.toISOString(),
  });
  const custody = {
    ...f.workerGate.custody!,
    unitName,
    cgroup: `${GATE_BACKUP_CGROUP_ROOT}/${unitName}`,
  };
  const gate = validateBackupV2Gate({
    ...pending,
    state: "ACTIVE",
    custody,
  });
  const control = {
    schemaVersion: 3 as const,
    format: "backup-v2-retention-controller" as const,
    anchor: "a".repeat(64),
    settings: f.state.job!.settings,
    phase: "RUNNING" as const,
    gate,
    result: null,
    dispatch: {
      gateId: gate.gateId,
      dispatchedAtUtc: V2_NOW.toISOString(),
    },
    input: {
      schemaVersion: 2 as const,
      format: "backup-v2-prune" as const,
      gate: pending,
      transactionId: V2_GATE,
      stage: "PLAN" as const,
      plan: null,
      scratchCleanupRequestSha256: null,
      graphs: [],
      snapshot: {
        catalog: [],
        jobs: [],
        plannedAtUtc: V2_NOW.toISOString(),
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
  const source = (
    phase: "PREFLIGHT" | "PRUNING",
    lease: "startup" | "progress",
  ) => {
    const status = validateBackupV2Status({
      schemaVersion: 2,
      format: "backup-v2",
      envelope: pending.envelope,
      gateId: gate.gateId,
      sourceBootId: gate.sourceBootId,
      custody,
      kind: "prune",
      phase,
      activeRoleAttempt: null,
      startedAtUtc: V2_NOW.toISOString(),
      updatedAtUtc: V2_NOW.toISOString(),
      finishedAtUtc: null,
      progress: {
        phase,
        observedMonotonicMs: 10,
        sourceBytes: 0,
        compressionInputBytes: 0,
        verifiedChunks: 0,
        decryptedBytes: 0,
        inventoryMembers: 0,
      },
      lease: lease === "startup"
        ? {
          observedMonotonicMs: 10,
          usefulProgressAtMs: 0,
          usefulProgressExpiresAtMs: 0,
          retryEpisode: null,
        }
        : {
          observedMonotonicMs: 10,
          usefulProgressAtMs: 9,
          usefulProgressExpiresAtMs: 120_009,
          retryEpisode: null,
        },
      resultSha256: null,
    }, gate);
    return {
      sourceBootId: gate.sourceBootId,
      unit: "RUNNING" as const,
      identity: custody,
      status,
      resultBytes: null,
      tree: null,
    };
  };
  return { f, pending, gate, control, source };
}

Deno.test("retention maintenance keeps the scheduled transaction across a watchdog source gap", () => {
  const f = retentionWatchFixture();
  const source = f.source("PRUNING", "progress");
  const previous = {
    ...assessBackupV2Retention(
      f.f.envelope,
      f.gate,
      V2_NOW,
      f.control,
      source,
    ),
    observedAtUtc: new Date(V2_NOW.getTime() - 60_000).toISOString(),
  };
  assert(previous.healthy);
  assert(previous.retentionTransactionId === f.control.input.transactionId);
  assert(
    assessBackblazeMaintenanceUpdate(
      f.f.envelope,
      f.gate,
      new Date(V2_NOW.getTime() + 60_000),
      f.control,
      undefined,
      previous,
    ) === undefined,
  );
});

Deno.test("watchdog accepts fresh preflight and pruning startup without a progress lease", () => {
  const f = retentionWatchFixture();
  for (const phase of ["PREFLIGHT", "PRUNING"] as const) {
    const source = f.source(phase, "startup");
    const update = assessBackblazeMaintenanceUpdate(
      f.f.envelope,
      f.gate,
      V2_NOW,
      f.control,
      source,
      undefined,
    );
    assert(update);
    assert(update.healthy === false);
    assert(update.reason === "B2_RETENTION_RECONCILIATION_PENDING");
    assert(backupRetentionAlert(update) === undefined);
  }
});

function retentionAlertSequenceFixture() {
  const base = retentionWatchFixture();
  const accepted = acceptedV2Entry();
  const captureId = accepted.envelope.request.captureId;
  const policy = {
    ...DEFAULT_BACKUP_V2_RETENTION_POLICY,
    execute: true,
  };
  const summary: BackupV2RetentionSummary = {
    keptGenerations: 1,
    damagedCaptureIds: [],
    bucketBytes: 100,
    categories: Object.fromEntries(
      B2_RETENTION_CATEGORIES.map((category) => [category, {
        objects: 0,
        bytes: 0,
        plannedObjects: 0,
        plannedBytes: 0,
      }]),
    ) as BackupV2RetentionSummary["categories"],
    blockReason: null,
    deletedObjects: 0,
    deletedBytes: 0,
    reconciledAbsentObjects: 0,
    reconciledAbsentBytes: 0,
  };
  const plan = { sha256: V2_HASH, digest: V2_HASH, bytes: 51 };
  const state: BackupV2ControllerState = {
    schemaVersion: 2,
    format: "backup-v2-controller",
    legacy: { schemaVersion: 1, catalog: [] },
    job: null,
    catalog: [
      accepted as unknown as BackupV2ControllerState["catalog"][number],
    ],
  };
  const options = backupV2RetentionPolicy(policy);
  const anchor = backupV2ArtifactSha256(backupV2ArtifactBytes({
    accepted: [captureId, accepted.acceptedAtUtc],
    job: null,
    ...options,
  }));
  const planned: BackupV2PruneWorkerResult = {
    schemaVersion: 2,
    format: "backup-v2-prune-result",
    gate: base.gate,
    transactionId: V2_GATE,
    stage: "PLAN",
    state: "PLAN_PROVED",
    plan,
    retainedCaptureIds: [captureId],
    retiredCaptureIds: [],
    obsoleteLegacyCaptureIds: [],
    summary,
    finishedAtUtc: V2_NOW.toISOString(),
    nativeCustodySha256: V2_HASH,
  };
  const control = {
    ...base.control,
    anchor,
    phase: "RUNNING",
    gate: base.gate,
    result: null,
    input: {
      ...base.control.input,
      stage: "PLAN",
      plan: null,
      snapshot: {
        ...base.control.input.snapshot,
        catalog: [accepted],
        policy,
      },
    },
  } as unknown as BackupV2RetentionControl;
  return {
    envelope: base.f.envelope,
    pending: base.pending,
    gate: base.gate,
    state,
    policy,
    plan,
    planned,
    control,
  };
}

Deno.test({
  name:
    "2026-12-01 healthy retention sequence alerts no blocked state and one completion",
  ignore: !canUseBackupTestFixtures,
  async fn() {
    await withBackupTestFixture(
      "retention-alert-sequence",
      async (stateDir) => {
        const f = retentionAlertSequenceFixture();
        let now = new Date(V2_NOW);
        let live: BackupV2Gate | null = f.gate;
        let failures = 0;
        let observed: BackupV2ControllerObservation = {
          ...retentionWatchFixture().source("PREFLIGHT", "startup"),
          unit: "STARTING",
          status: null,
        };
        const files = new Map<string, unknown>([
          [B2_RETENTION_CONTROL_PATH, structuredClone(f.control)],
          [B2_RETENTION_POLICY_PATH, structuredClone(f.policy)],
          [CONTROLLER_STATE_PATH, structuredClone(f.state)],
        ]);
        function read<T>(path: string): Promise<T | undefined> {
          return Promise.resolve(
            structuredClone(files.get(path)) as T | undefined,
          );
        }
        function write(path: string, value: unknown): Promise<void> {
          files.set(path, structuredClone(value));
          return Promise.resolve();
        }
        const privateIO = { read, write };
        const deps = {
          now: () => now,
          private: privateIO,
          remote: {
            root: () => Promise.resolve({ code: 0, stdout: "", stderr: "" }),
          },
          sleep: async () => {},
        } as unknown as PiDeps;
        const caps = {
          gate: {
            read: () => Promise.resolve(live),
            replace: (_expected: unknown, next: BackupV2Gate | null) => {
              live = next;
              return Promise.resolve();
            },
            cleared: () => Promise.resolve(true),
          },
          observe: () => {
            if (failures) {
              failures--;
              return Promise.reject(
                new BackupV2SourceObservationError("SOURCE_ARTIFACT_CHANGED"),
              );
            }
            return Promise.resolve(structuredClone(observed));
          },
          acknowledge: async () => {},
        } as unknown as BackupV2ControllerCapabilities;
        const control = () =>
          files.get(B2_RETENTION_CONTROL_PATH) as BackupV2RetentionControl;
        const advance = (seconds: number) => {
          now = new Date(now.getTime() + seconds * 1000);
        };
        const request: typeof fetch = (input, init) => {
          const url = new URL(String(input));
          return Promise.resolve(Response.json({
            id: crypto.randomUUID(),
            event: "message",
            topic: url.pathname.slice(1),
            message: init?.body,
          }));
        };
        const notify = (observations: readonly BackupAlertObservation[]) =>
          notifyBackupAlerts(observations, {
            now,
            request,
            stateDirectory: stateDir,
          });
        const scheduled = async () => {
          const report = await runBackupV2RetentionCycle(
            f.state,
            deps,
            caps,
            "scheduled",
            {
              proveIdle: async () => {},
              installRuntime: async () => {},
              readPlan: async () => {},
            },
          );
          assert(report);
          const run: BackblazeRunReport = {
            status: "B2_BACKUP_CURRENT:job-fixture",
            healthy: true,
            observedAtUtc: now.toISOString(),
            maintenance: { retention: structuredClone(report) },
          };
          await runScheduledBackblaze(() => Promise.resolve(run), notify);
          return report;
        };
        const watchdog = async (source?: BackupV2ControllerObservation) => {
          const { reports } = await readBackblazeMaintenance(privateIO, now);
          const update = assessBackblazeMaintenanceUpdate(
            f.envelope,
            f.gate,
            now,
            control(),
            source,
            reports.retention,
          );
          if (update) reports.retention = update;
          const alert = reports.retention
            ? backupRetentionAlert(reports.retention)
            : undefined;
          await notify(alert ? [alert] : []);
        };

        advance(10);
        const dispatched = await scheduled();
        assert(dispatched.status === "B2_RETENTION_PLAN_RUNNING");
        assert(dispatched.healthy);
        await watchdog();

        advance(10);
        observed = retentionWatchFixture().source("PREFLIGHT", "startup");
        const preflight = await scheduled();
        assert(preflight.status === "B2_RETENTION_PLAN_RUNNING");
        assert(preflight.healthy);
        await watchdog(observed);

        advance(10);
        observed = retentionWatchFixture().source("PRUNING", "startup");
        const pruning = await scheduled();
        assert(pruning.status === "B2_RETENTION_PLAN_RUNNING");
        assert(pruning.healthy);
        await watchdog(observed);

        advance(10);
        const executing = control();
        executing.input = {
          ...executing.input,
          stage: "EXECUTE",
          plan: f.planned.plan,
        };
        executing.plannedResult = f.planned;
        files.set(B2_RETENTION_CONTROL_PATH, structuredClone(executing));
        observed = retentionWatchFixture().source("PRUNING", "progress");
        (observed.status as unknown as { updatedAtUtc: string }).updatedAtUtc =
          now.toISOString();
        failures = 1;
        const failedRead = await scheduled();
        assert(failedRead.status === "B2_RETENTION_EXECUTE_RUNNING");
        assert(failedRead.healthy);
        assert(failedRead.reason === "SOURCE_ARTIFACT_CHANGED");
        await watchdog(observed);

        advance(10);
        observed = retentionWatchFixture().source("PRUNING", "progress");
        (observed.status as unknown as { updatedAtUtc: string }).updatedAtUtc =
          now.toISOString();
        const retried = await scheduled();
        assert(retried.status === "B2_RETENTION_EXECUTE_RUNNING");
        assert(retried.healthy);
        await watchdog(observed);

        advance(10);
        const completed = control();
        completed.phase = "COMPLETE";
        completed.result = {
          ...f.planned,
          schemaVersion: 2,
          format: "backup-v2-prune-result",
          stage: "EXECUTE",
          state: "COMPLETE",
          finishedAtUtc: now.toISOString(),
        } as never;
        files.set(B2_RETENTION_CONTROL_PATH, structuredClone(completed));
        live = null;
        const completion = await scheduled();
        assert(completion.status === "B2_RETENTION_EXECUTE_COMPLETE");
        assert(completion.healthy);

        const ledger = await readPrivateJson<{
          records: {
            stream?: string;
            status: string;
            healthy: boolean;
            deliveredAtUtc?: string;
          }[];
        }>(`${stateDir}/backup-alerts.json`);
        assert(
          ledger.records.every((record) =>
            record.status !== "B2_RETENTION_BLOCKED"
          ),
        );
        const reports = ledger.records.filter((record) =>
          record.stream === "backblaze-retention"
        );
        assert(reports.length === 1);
        assert(reports[0].status === "B2_RETENTION_REPORT_AVAILABLE");
        assert(reports[0].healthy);
        assert(reports[0].deliveredAtUtc);
      },
    );
  },
});

Deno.test("a watchdog observation gap retains fresh scheduled retention health", () => {
  const transaction = "61d5c174-45ff-4d7d-baec-57d06da81e89";
  const previous = {
    status: "B2_RETENTION_EXECUTE_RUNNING",
    healthy: true,
    observedAtUtc: new Date(now.getTime() - 60_000).toISOString(),
    retentionTransactionId: transaction,
  };
  const assessed = {
    status: "B2_RETENTION_EXECUTE_RUNNING",
    healthy: false,
    observedAtUtc: now.toISOString(),
    retentionTransactionId: transaction,
    reason: "B2_RETENTION_STATUS_UNPROVED",
  } as const;
  assert(retainFreshHealthyMaintenance(previous, assessed, false, now));
  assert(!retainFreshHealthyMaintenance(previous, assessed, true, now));
  assert(
    !retainFreshHealthyMaintenance(
      { ...previous, healthy: false },
      assessed,
      false,
      now,
    ),
  );
  assert(
    !retainFreshHealthyMaintenance(
      {
        ...previous,
        observedAtUtc: new Date(now.getTime() - 11 * 60_000).toISOString(),
      },
      assessed,
      false,
      now,
    ),
  );
  assert(
    !retainFreshHealthyMaintenance(
      previous,
      {
        ...assessed,
        retentionTransactionId: "71d5c174-45ff-4d7d-baec-57d06da81e89",
      },
      false,
      now,
    ),
  );
});
