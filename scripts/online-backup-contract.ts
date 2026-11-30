/** Shared evidence for the online backup cutover. These records never authorize
 * a resource operation and do not upgrade archive checks into a boot drill.
 */
export type OnlineBackupPhase =
  | "planned"
  | "backing-up"
  | "pair-available"
  | "source-accepted"
  | "retiring"
  | "complete"
  | "failed";

export interface OnlineCaptureIdentity {
  kind: "oci-volume-group";
  volumeGroupId: string;
  volumeGroupBackupId: string;
  captureTimeUtc: string;
  bootBackupId: string;
  rootBackupId: string;
  consistency: "crash-consistent";
}

export interface SourceContinuityEvidence {
  bootId: string;
  serviceInvocations: Record<string, string>;
  observedAtUtc: string;
}

export const BACKUP_SOURCE_SERVICES = [
  {
    scope: "system",
    unit: "docker.service",
    reason: "ORACLE_SOURCE_DOCKER_UNPROVED",
  },
  {
    scope: "system",
    unit: "caddy.service",
    reason: "ORACLE_SOURCE_CADDY_UNPROVED",
  },
  {
    scope: "system",
    unit: "shadowsocksr.service",
    reason: "ORACLE_SOURCE_SHADOWSOCKSR_UNPROVED",
  },
  {
    scope: "system",
    unit: "tailscaled.service",
    reason: "ORACLE_SOURCE_SYSTEM_TAILSCALE_UNPROVED",
  },
  {
    scope: "user",
    unit: "vncserver.service",
    reason: "ORACLE_SOURCE_VNC_UNPROVED",
  },
  {
    scope: "user",
    unit: "tailscaled.service",
    reason: "ORACLE_SOURCE_USER_TAILSCALE_UNPROVED",
  },
] as const;

export const RETIRED_BACKUP_SOURCE_SERVICE_KEY =
  "user:codex-remote-daemon.service";
const sourceFailurePrefix =
  "Source service is not active with a bound invocation: ";

type BackupSourceService = typeof BACKUP_SOURCE_SERVICES[number];

function sourceContinuityFailure(service: BackupSourceService): string {
  return sourceFailurePrefix + `${service.scope}:${service.unit}`;
}

export class SourceServiceContinuityError extends Error {
  constructor(service: BackupSourceService) {
    super(sourceContinuityFailure(service));
  }
}

export function failedBackupSourceService(failure: unknown) {
  // An exact saved failure remains eligible for guarded journal recovery.
  if (failure === sourceFailurePrefix + RETIRED_BACKUP_SOURCE_SERVICE_KEY) {
    return {
      scope: "user",
      unit: "codex-remote-daemon.service",
      reason: "ORACLE_SOURCE_REMOTE_DAEMON_UNPROVED",
    } as const;
  }
  return BACKUP_SOURCE_SERVICES.find((service) =>
    sourceContinuityFailure(service) === failure
  );
}

export interface MachineRestoreProof {
  generation: string;
  indexSha256: string;
  targetIdentity: string;
  extractedAtUtc: string;
  bootedAtUtc?: string;
  status: "FILESYSTEMS_REBUILT" | "RESTORE_DRILL_PROVED";
}

/** A failed operation retains its transaction identity and resumable phase.
 * Unknown identity is blocked; transport failures are retried only after fresh
 * evidence. Exhausting a burst cools down, never authorizes a new capture.
 */
export interface OnlineBackupRetry {
  disposition: "retryable" | "blocked";
  resumePhase: Exclude<OnlineBackupPhase, "failed" | "complete">;
  attempts: number;
  firstFailureAtUtc: string;
  nextAttemptAtUtc: string;
  deadlineAtUtc: string;
}

export const ONLINE_RETRY_POLICY = {
  initialDelayMs: 15 * 60_000,
  maximumDelayMs: 60 * 60_000,
  burstDeadlineMs: 4 * 60 * 60_000,
  maximumAttempts: 6,
  cooldownMs: 24 * 60 * 60_000,
} as const;

/** Only transport/read boundaries may produce this error. Failed policy or
 * identity checks must retain their ordinary error and block mutation. */
export class RetryableObservationError extends Error {}
