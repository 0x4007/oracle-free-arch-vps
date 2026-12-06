/** Shared free-space evidence. The source guard and the Pi report path must
 * agree on the exact bytes; no provider or process text crosses this seam. */
import {
  BACKUP_V2_PRODUCTION_WRITER_MARGIN_BYTES,
  backupV2RequiredFreeBytes,
} from "./backup-v2-profile.ts";

export interface BackupV2FreeSpaceFailure {
  observedAtUtc: string;
  availableBytes: number;
  allocatedWorkspaceBytes: number;
  requiredBytes: number;
}

export interface BackupV2CapacityFailureIdentity {
  unitName: string;
  invocationId: string;
  mainPid: number;
  mainStartTicks: string;
  cgroup: string;
}

function invalid(): never {
  throw new Error("Backup v2 free-space evidence is unproved");
}
function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) invalid();
  return value as Record<string, unknown>;
}
function count(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    invalid();
  }
  return value;
}
function time(value: unknown): string {
  if (
    typeof value !== "string" || !Number.isFinite(Date.parse(value)) ||
    new Date(value).toISOString() !== value
  ) invalid();
  return value;
}

export function validateBackupV2FreeSpaceFailure(
  value: unknown,
): BackupV2FreeSpaceFailure {
  const r = object(value);
  const availableBytes = count(r.availableBytes),
    allocatedWorkspaceBytes = count(r.allocatedWorkspaceBytes),
    requiredBytes = count(r.requiredBytes);
  if (
    requiredBytes !==
      backupV2RequiredFreeBytes(
        allocatedWorkspaceBytes,
        BACKUP_V2_PRODUCTION_WRITER_MARGIN_BYTES,
      ) || availableBytes >= requiredBytes
  ) invalid();
  return {
    observedAtUtc: time(r.observedAtUtc),
    availableBytes,
    allocatedWorkspaceBytes,
    requiredBytes,
  };
}

export function backupV2FreeSpaceFailure(
  value: unknown,
): BackupV2FreeSpaceFailure | undefined {
  if (value === undefined) return undefined;
  return validateBackupV2FreeSpaceFailure(value);
}

const failureIdentityKeys = [
  "unitName",
  "invocationId",
  "mainPid",
  "mainStartTicks",
  "cgroup",
] as const;

function sameIdentity(
  value: unknown,
  expected: BackupV2CapacityFailureIdentity,
): void {
  const identity = object(value);
  if (
    Object.keys(identity).length !== failureIdentityKeys.length ||
    failureIdentityKeys.some((key) => !Object.hasOwn(identity, key)) ||
    identity.unitName !== expected.unitName ||
    identity.invocationId !== expected.invocationId ||
    identity.mainPid !== expected.mainPid ||
    identity.mainStartTicks !== expected.mainStartTicks ||
    identity.cgroup !== expected.cgroup
  ) invalid();
}

/** Parse the source's bounded failure.json. A capacity refusal is accepted
 * only when it is bound to the exact source custody and the same status
 * observation; any other failure remains a generic source failure. */
export function parseBackupV2CapacityGuardFailure(
  value: unknown,
  identity: BackupV2CapacityFailureIdentity,
  statusStartedAtUtc: string,
  statusUpdatedAtUtc: string,
): BackupV2FreeSpaceFailure | null {
  let failure: Record<string, unknown>;
  try {
    failure = object(value);
    sameIdentity(failure.identity, identity);
    if (
      failure.schemaVersion !== 1 ||
      failure.format !== "backup-v2-failure" ||
      failure.reason !== "OBSERVATION_OR_NOTIFICATION_UNPROVED" ||
      failure.stage !== "capacity" ||
      failure.errorClass !== "BackupV2CapacityGuardError" ||
      failure.kind !== "FREE_SPACE"
    ) return null;
    const observedAtUtc = time(failure.observedAtUtc),
      observed = Date.parse(observedAtUtc),
      started = Date.parse(statusStartedAtUtc),
      updated = Date.parse(statusUpdatedAtUtc);
    if (
      !Number.isFinite(observed) || !Number.isFinite(started) ||
      !Number.isFinite(updated) || observed < started ||
      Math.abs(updated - observed) > 60_000
    ) return null;
    const observation = object(failure.observation),
      capacity = object(observation.capacity);
    const availableBytes = count(capacity.availableBytes),
      allocatedWorkspaceBytes = count(capacity.allocatedWorkspaceBytes);
    const requiredBytes = backupV2RequiredFreeBytes(
      allocatedWorkspaceBytes,
      BACKUP_V2_PRODUCTION_WRITER_MARGIN_BYTES,
    );
    if (availableBytes >= requiredBytes) return null;
    return {
      observedAtUtc,
      availableBytes,
      allocatedWorkspaceBytes,
      requiredBytes,
    };
  } catch {
    return null;
  }
}

const KIB = 1024, MIB = KIB * 1024, GIB = MIB * 1024;

/** Fixed-width human units for public alerts; the exact byte count is also
 * reported so an operator can compare it with statfs. */
export function backupV2ByteSize(bytes: number): string {
  if (!Number.isSafeInteger(bytes) || bytes < 0) invalid();
  if (bytes >= GIB) return `${(bytes / GIB).toFixed(2)} GiB`;
  if (bytes >= MIB) return `${(bytes / MIB).toFixed(1)} MiB`;
  if (bytes >= KIB) return `${(bytes / KIB).toFixed(1)} KiB`;
  return `${bytes} bytes`;
}
