import {
  assertCurrentBackupRetryLimits,
  type BackupRuntimeControl,
  main,
  proveBackupRetrySourceIdle,
  type RuntimeConfig,
  type RuntimeState,
} from "./backup-runtime-core.ts";
import { assertBackblazeLaunchAllowed } from "./backblaze-controller-contract.ts";
import { backupControllerEvidence } from "./backup-controller-evidence.ts";
import { backupGuestControl } from "./backup-guest.ts";
import {
  type BackupSchedule,
  currentWindow,
  duePeriod,
  periodAt,
  periodDate,
  validateSchedule,
} from "./backup-schedule.ts";
import {
  failedBackupSourceService,
  ONLINE_RETRY_POLICY,
  type OnlineBackupRetry,
  type OnlineCaptureIdentity,
} from "./online-backup-contract.ts";
import {
  type BackupInventory,
  readBackupInventory,
} from "./oci-backup-inventory.ts";
import { readPrivateJson, redactOcid, writePrivateJson } from "./oci.ts";
import {
  type BackblazeReportReason,
  oracleFailureReportReason,
  ScheduledOracleRetryError,
} from "./backup-v2-report-reasons.ts";
import {
  type BackupJournal,
  type BackupPair,
  type BackupPolicy,
  equalBackupPair,
  equalBackupSource,
  equalStandingBackupApproval,
  hasAcceptedBackupCapture,
  hasNoBackupCaptureEffects,
  hasNoBackupEffects,
  validateBackupPairForPolicy,
} from "./weekly-backup.ts";
import {
  CLAIM_INCIDENT_AGE_MS,
  CLAIM_PATH,
  currentClaimOwner,
  CYCLE_SUFFIX,
  LEGACY_CLAIM_MIN_AGE_MS,
  ScheduledClaimCustodyError,
  type ScheduledClaimOwner,
  scheduledClaimOwnerState,
  validateClaimOwner,
} from "./scheduled-claim-custody.ts";

export type ScheduledClaimStatus =
  | "started"
  | "complete"
  | "failed"
  | "reconciliation-required";

/** Durable operator action recorded when a one-time acceptance claim expires
 * with no recorded OCI capture. Nothing here may allocate a capture identity.
 */
export interface ScheduledClaimReconciliation {
  requiredAtUtc: string;
  /** Exact expiry of the one-time acceptance window that produced the claim. */
  expiredAtUtc: string;
  /** False only when the runtime journal records no create intent or group ID. */
  captureStarted: false;
  /** Bounded read-only instruction; the exact procedure is in
   * 06-TROUBLESHOOTING.md and never names an OCI resource to create. */
  instruction: string;
}

/** The approved schedule authority a claim was planned under. */
export interface ApprovedSchedule {
  approvedAtUtc: string;
  timeZone: string;
  weekday: number; // Sunday = 0
  hour: number;
  minute: number;
  acceptanceWindow?: {
    approvedAtUtc: string;
    startsAtUtc: string;
    expiresAtUtc: string;
    exactOperation: "one online scheduler acceptance capture";
  };
}

export interface WindowClaim {
  /** Kept as windowId for compatibility with existing private claim readers. */
  windowId: string;
  /** Weekly due-period identity, independent of an acceptance-window trigger. */
  periodId?: string;
  previousCycleSuffix?: string;
  status: ScheduledClaimStatus;
  updatedAtUtc: string;
  /** Approved schedule authority the claim was planned under. */
  approvedSchedule?: ApprovedSchedule;
  /** Set only on a terminal reconciliation-required claim. */
  reconciliation?: ScheduledClaimReconciliation;
  /** Bound to one controller attempt. Older live claims omit this record. */
  owner?: ScheduledClaimOwner;
  failure?: {
    reason:
      | "CONTROLLER_EXITED"
      | "LEGACY_CONTROLLER_EXITED"
      | "PREPARATION_FAILED";
    observedAtUtc: string;
  };
}

export interface ScheduledCaptureClaim {
  windowId: string;
  periodId?: string;
  previousCycleSuffix?: string;
  approvedSchedule: ApprovedSchedule;
}

export interface ScheduledCycleState {
  phase?: string;
  suffix?: string;
  createdAtUtc?: string;
  updatedAtUtc?: string;
  sourceAcceptedAtUtc?: string;
  bootId?: string;
  rootId?: string;
  captureIdentity?: Partial<OnlineCaptureIdentity>;
  /** Durable group create intent and returned ID from the runtime journal. */
  volumeGroupBackupIntent?: boolean;
  volumeGroupBackupId?: string;
  retry?: OnlineBackupRetry;
}

export interface ScheduledRuntimeState {
  cycle?: ScheduledCycleState;
  policy?: Pick<BackupPolicy, "volumeGroupId">;
  lastSuccessfulCaptureAtUtc?: string;
}

export type ScheduledDecision =
  | {
    action: "skip";
    reason: string;
    completedClaim?: WindowClaim;
    /** Terminal claim to persist when an operator action is required. */
    reconciliationClaim?: WindowClaim;
  }
  | { action: "run"; claim: WindowClaim };

class Skipped extends Error {}

function isAcceptanceWindowId(value: string): boolean {
  return value.startsWith("acceptance@");
}

function parseTimestamp(value: string | undefined): number | undefined {
  if (!value) return undefined;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : undefined;
}

const TIME_ZONE_PATTERN = /^[A-Za-z_]+(?:\/[A-Za-z_+-]+)*$/;

/** Canonical approved schedule binding stored on a claim. */
export function approvedScheduleOf(
  schedule: BackupSchedule,
): ApprovedSchedule {
  return {
    approvedAtUtc: schedule.approvedAtUtc,
    timeZone: schedule.timeZone,
    weekday: schedule.weekday,
    hour: schedule.hour,
    minute: schedule.minute,
    ...(schedule.acceptanceWindow
      ? { acceptanceWindow: structuredClone(schedule.acceptanceWindow) }
      : {}),
  };
}

function sameApprovedSchedule(
  a: ApprovedSchedule,
  b: ApprovedSchedule,
): boolean {
  if (
    a.approvedAtUtc !== b.approvedAtUtc ||
    a.timeZone !== b.timeZone ||
    a.weekday !== b.weekday ||
    a.hour !== b.hour ||
    a.minute !== b.minute
  ) return false;
  const aw = a.acceptanceWindow;
  const bw = b.acceptanceWindow;
  if ((aw === undefined) !== (bw === undefined)) return false;
  return aw === undefined || (
    aw.approvedAtUtc === bw!.approvedAtUtc &&
    aw.startsAtUtc === bw!.startsAtUtc &&
    aw.expiresAtUtc === bw!.expiresAtUtc &&
    aw.exactOperation === bw!.exactOperation
  );
}

function validateApprovedSchedule(value: ApprovedSchedule): void {
  if (
    !parseTimestamp(value.approvedAtUtc) ||
    !TIME_ZONE_PATTERN.test(value.timeZone) ||
    !Number.isInteger(value.weekday) || value.weekday < 0 ||
    value.weekday > 6 ||
    !Number.isInteger(value.hour) || value.hour < 0 || value.hour > 23 ||
    !Number.isInteger(value.minute) || value.minute < 0 || value.minute > 59
  ) throw new Error("Scheduled claim has an invalid approved schedule binding");
  if (value.acceptanceWindow !== undefined) {
    const window = value.acceptanceWindow;
    const approved = parseTimestamp(window.approvedAtUtc);
    const starts = parseTimestamp(window.startsAtUtc);
    const expires = parseTimestamp(window.expiresAtUtc);
    if (
      window.exactOperation !== "one online scheduler acceptance capture" ||
      approved === undefined || starts === undefined || expires === undefined ||
      approved > starts || expires <= starts ||
      expires - approved > 4 * 3_600_000
    ) throw new Error("Scheduled claim has an invalid acceptance binding");
  }
}

/** Fail closed when a pending capture is no longer authorized by the latest
 * approved schedule: a revoked, malformed or future approval, a changed
 * weekly or one-time authority, or a closed one-time acceptance window.
 */
export function assertCaptureStillAuthorized(
  latest: BackupSchedule,
  claim: WindowClaim,
  now: Date,
): void {
  validateSchedule(latest, now);
  if (!claim.approvedSchedule) {
    throw new Error("Scheduled claim has no approved schedule binding");
  }
  if (
    !sameApprovedSchedule(claim.approvedSchedule, approvedScheduleOf(latest))
  ) {
    throw new Error("Approved schedule changed while the capture was pending");
  }
  if (
    isAcceptanceWindowId(claim.windowId) &&
    currentWindow(latest, now) !== claim.windowId
  ) {
    throw new Error("One-time scheduler acceptance window closed");
  }
}

function captureTimestamp(
  state: ScheduledRuntimeState | undefined,
): number | undefined {
  const cycle = state?.cycle;
  if (cycle?.phase !== "complete") return undefined;
  return parseTimestamp(
    cycle.captureIdentity?.captureTimeUtc ?? cycle.sourceAcceptedAtUtc ??
      state?.lastSuccessfulCaptureAtUtc,
  );
}

function periodIsSatisfied(
  schedule: BackupSchedule,
  due: string,
  state: ScheduledRuntimeState | undefined,
): boolean {
  const captured = captureTimestamp(state);
  if (captured === undefined) return false;
  const capturedPeriod = periodAt(schedule, new Date(captured));
  const dueDate = periodDate(due);
  const capturedDate = periodDate(capturedPeriod);
  return dueDate !== "" && capturedDate !== "" && capturedDate >= dueDate;
}

function retryDecision(
  state: ScheduledRuntimeState | undefined,
  now: Date,
): string | undefined {
  const retry = state?.cycle?.retry;
  if (!retry) return undefined;
  const firstFailure = parseTimestamp(retry.firstFailureAtUtc);
  const nextAttempt = parseTimestamp(retry.nextAttemptAtUtc);
  const deadline = parseTimestamp(retry.deadlineAtUtc);
  if (
    (retry.disposition !== "retryable" && retry.disposition !== "blocked") ||
    ![
      "planned",
      "backing-up",
      "pair-available",
      "source-accepted",
      "retiring",
    ].includes(retry.resumePhase) ||
    !Number.isInteger(retry.attempts) || retry.attempts < 0 ||
    retry.attempts > ONLINE_RETRY_POLICY.maximumAttempts ||
    firstFailure === undefined || nextAttempt === undefined ||
    deadline === undefined || nextAttempt < firstFailure ||
    deadline < firstFailure
  ) return "BACKUP_RETRY_METADATA_INVALID";
  if (retry.disposition === "blocked") return "BACKUP_RETRY_BLOCKED";
  if (now.getTime() < nextAttempt) return "BACKUP_RETRY_NOT_DUE";
  return undefined;
}

function validateClaim(claim: WindowClaim): void {
  if (
    typeof claim.windowId !== "string" || claim.windowId === "" ||
    ![
      "started",
      "complete",
      "failed",
      "reconciliation-required",
    ].includes(claim.status) ||
    !parseTimestamp(claim.updatedAtUtc)
  ) throw new Error("Scheduled claim has an unknown status");
  if (claim.periodId !== undefined && claim.periodId === "") {
    throw new Error("Scheduled claim has no period identity");
  }
  if (claim.approvedSchedule !== undefined) {
    validateApprovedSchedule(claim.approvedSchedule);
  }
  if (claim.owner !== undefined) validateClaimOwner(claim.owner);
  if (claim.status === "reconciliation-required") {
    const reconciliation = claim.reconciliation;
    if (
      !reconciliation || reconciliation.captureStarted !== false ||
      !parseTimestamp(reconciliation.requiredAtUtc) ||
      !parseTimestamp(reconciliation.expiredAtUtc) ||
      typeof reconciliation.instruction !== "string" ||
      reconciliation.instruction === "" ||
      reconciliation.instruction.length > 400
    ) {
      throw new Error("Scheduled reconciliation claim is invalid");
    }
  } else if (claim.reconciliation !== undefined) {
    throw new Error(
      "Scheduled reconciliation marker requires a terminal claim",
    );
  }
}

function captureClaimBinding(claim: WindowClaim): ScheduledCaptureClaim {
  if (!claim.approvedSchedule) {
    throw new Error("Scheduled claim has no approved schedule binding");
  }
  return {
    windowId: claim.windowId,
    periodId: claim.periodId,
    previousCycleSuffix: claim.previousCycleSuffix,
    approvedSchedule: structuredClone(claim.approvedSchedule),
  };
}

function matchesCaptureClaim(
  claim: WindowClaim,
  binding: ScheduledCaptureClaim,
): boolean {
  return claim.windowId === binding.windowId &&
    claim.periodId === binding.periodId &&
    claim.previousCycleSuffix === binding.previousCycleSuffix &&
    claim.approvedSchedule !== undefined &&
    sameApprovedSchedule(claim.approvedSchedule, binding.approvedSchedule);
}

/** True when the runtime journal records a create intent or group ID.
 * Either field means an OCI group backup operation may have occurred and the
 * claim must keep the strict block instead of suggesting removal.
 */
function captureStarted(state: ScheduledRuntimeState | undefined): boolean {
  const cycle = state?.cycle;
  return cycle?.volumeGroupBackupIntent === true ||
    (typeof cycle?.volumeGroupBackupId === "string" &&
      cycle.volumeGroupBackupId !== "");
}

const RECONCILIATION_INSTRUCTION =
  "Verify no OCI volume-group backup was created for this claim, then archive " +
  "the failed runtime journal and this stale scheduler claim under the shared " +
  "controller lock using the read-only steps in 06-TROUBLESHOOTING.md.";

function reconciliationClaimFor(
  existing: WindowClaim,
  now: Date,
): WindowClaim {
  const expiredAtUtc = parseTimestamp(
    existing.approvedSchedule?.acceptanceWindow?.expiresAtUtc,
  );
  if (expiredAtUtc === undefined) {
    throw new Error("Stale claim has no recorded acceptance expiry");
  }
  return {
    ...existing,
    status: "reconciliation-required",
    updatedAtUtc: now.toISOString(),
    reconciliation: {
      requiredAtUtc: now.toISOString(),
      expiredAtUtc: new Date(expiredAtUtc).toISOString(),
      captureStarted: false,
      instruction: RECONCILIATION_INSTRUCTION,
    },
  };
}

/** Return the terminal claim only when a bounded acceptance claim is past its
 * recorded expiry and the runtime proves that OCI creation never started.
 * Keeping this check separate lets it run before a blocked retry can mask the
 * operator-reconciliation state produced by a failed pre-capture guard.
 */
function expiredReconciliationClaim(
  schedule: BackupSchedule,
  now: Date,
  state: ScheduledRuntimeState | undefined,
  existing: WindowClaim | undefined,
): WindowClaim | undefined {
  if (
    !existing || !isAcceptanceWindowId(existing.windowId) ||
    state?.cycle?.phase === "complete" ||
    currentWindow(schedule, now) === existing.windowId
  ) return undefined;
  const expiry = parseTimestamp(
    existing.approvedSchedule?.acceptanceWindow?.expiresAtUtc,
  );
  if (
    expiry === undefined || now.getTime() < expiry || captureStarted(state)
  ) return undefined;
  return reconciliationClaimFor(existing, now);
}

function claimFor(
  triggerId: string,
  due: string,
  now: Date,
  state: ScheduledRuntimeState | undefined,
  existing: WindowClaim | undefined,
  schedule: BackupSchedule,
): WindowClaim {
  const { owner: _owner, failure: _failure, ...prior } = existing ?? {};
  return {
    ...prior,
    windowId: existing?.windowId ?? triggerId,
    periodId: existing?.periodId ?? due,
    previousCycleSuffix: state?.cycle?.phase === "complete"
      ? state.cycle.suffix
      : existing?.previousCycleSuffix,
    approvedSchedule: existing?.approvedSchedule ??
      approvedScheduleOf(schedule),
    status: "started",
    updatedAtUtc: now.toISOString(),
  };
}

/** Decide one scheduler invocation without touching the runtime or OCI.
 *
 * A completed capture is matched to its weekly civil period. A late trigger
 * therefore observes the same due period and skips it, while a missed period
 * starts one current claim. An unfinished cycle always reuses its claim and
 * journal, even when the clock has crossed a later preferred Sunday.
 */
export function planScheduledClaim(
  schedule: BackupSchedule,
  now: Date,
  state: ScheduledRuntimeState | undefined,
  existing: WindowClaim | undefined,
): ScheduledDecision {
  const due = duePeriod(schedule, now);
  const triggerId = currentWindow(schedule, now);
  if (existing) validateClaim(existing);

  if (existing?.status === "reconciliation-required") {
    // The terminal claim is the operator's action surface. It stays distinct
    // until the operator removes only that stale claim; nothing here allocates
    // a capture identity or bypasses the latest schedule approval.
    return {
      action: "skip",
      reason: "SCHEDULE_CLAIM_RECONCILIATION_REQUIRED",
    };
  }

  const cycleComplete = state?.cycle?.phase === "complete";
  const reconciliationClaim = !cycleComplete
    ? expiredReconciliationClaim(schedule, now, state, existing)
    : undefined;
  const acceptanceDue = isAcceptanceWindowId(triggerId) &&
    (captureTimestamp(state) ?? -Infinity) <
      Date.parse(triggerId.slice("acceptance@".length));
  if (
    cycleComplete && !acceptanceDue && periodIsSatisfied(schedule, due, state)
  ) {
    return {
      action: "skip",
      reason: "PERIOD_ALREADY_SATISFIED",
      ...(existing?.status === "started" && state?.cycle?.suffix &&
          state.cycle.suffix !== existing.previousCycleSuffix
        ? {
          completedClaim: {
            ...existing,
            status: "complete" as const,
            updatedAtUtc: now.toISOString(),
          },
        }
        : {}),
    };
  }

  const retry = retryDecision(state, now);
  if (retry) {
    // A pre-capture authorization failure is persisted as a blocked retry.
    // Surface the same terminal no-capture reconciliation state instead of
    // letting the generic retry block permanently hide it.
    if (
      retry === "BACKUP_RETRY_BLOCKED" && reconciliationClaim !== undefined
    ) {
      return {
        action: "skip",
        reason: "SCHEDULE_CLAIM_RECONCILIATION_REQUIRED",
        reconciliationClaim,
      };
    }
    return { action: "skip", reason: retry };
  }

  if (reconciliationClaim !== undefined) {
    return {
      action: "skip",
      reason: "SCHEDULE_CLAIM_RECONCILIATION_REQUIRED",
      reconciliationClaim,
    };
  }

  if (!cycleComplete && existing && isAcceptanceWindowId(existing.windowId)) {
    const cycle = state?.cycle;
    const phase = cycle?.phase === "failed"
      ? cycle.retry?.resumePhase
      : cycle?.phase;
    const accepted = (phase === "source-accepted" || phase === "retiring") &&
      hasAcceptedBackupCapture(cycle, state?.policy?.volumeGroupId, now);
    // The one-time window gates new creation. A capture with a saved source
    // acceptance can finish reconciliation under current standing authority.
    if (!accepted && currentWindow(schedule, now) !== existing.windowId) {
      return { action: "skip", reason: "ACCEPTANCE_WINDOW_EXPIRED" };
    }
  }

  if (!cycleComplete && existing) {
    return {
      action: "run",
      claim: claimFor(
        existing.windowId,
        existing.periodId ?? due,
        now,
        state,
        existing,
        schedule,
      ),
    };
  }

  return {
    action: "run",
    claim: claimFor(triggerId, due, now, state, undefined, schedule),
  };
}

async function readOptional<T>(
  path: string,
  read = readPrivateJson,
): Promise<T | undefined> {
  try {
    return await read<T>(path);
  } catch (error) {
    if (error instanceof Deno.errors.NotFound) return undefined;
    throw error;
  }
}

type ClaimRecoveryCheck =
  | "CLAIM_RECORD"
  | "APPROVED_SCHEDULE"
  | "CLAIM_TIME_BINDING"
  | "OWNER_OBSERVATION"
  | "OWNER_STILL_LIVE"
  | "OWNER_CUSTODY_UNPROVED"
  | "LEGACY_PERIOD_AGE"
  | "RUNTIME_JOURNAL_MISSING"
  | "RUNTIME_JOURNAL_INVALID"
  | "RUNTIME_PREDECESSOR_MISMATCH"
  | "RUNTIME_JOURNAL_IDENTITY"
  | "RUNTIME_PHASE_CUSTODY"
  | "REMOTE_IDLE_PROOF"
  | "SOURCE_POLICY_IDENTITY"
  | "OCI_PREDECESSOR_ACCEPTANCE"
  | "OCI_CONTROLLER_IDLE_BEFORE"
  | "OCI_INVENTORY_READ"
  | "OCI_SOURCE_CUSTODY"
  | "OCI_GROUP_CUSTODY"
  | "OCI_GROUP_NOT_SETTLED"
  | "OCI_PREDECESSOR_GROUP_MISMATCH"
  | "OCI_EXPECTED_GROUP_MISMATCH"
  | "OCI_UNEXPECTED_GROUP"
  | "OCI_PREDECESSOR_GROUP_UNPROVED"
  | "OCI_EXPECTED_GROUP_UNPROVED"
  | "OCI_PRECAPTURE_GROUP_PRESENT"
  | "OCI_PRECAPTURE_PAIR_UNPROVED"
  | "OCI_PRECAPTURE_MEMBER_UNPROVED"
  | "B2_SOURCE_IDLE"
  | "OCI_CONTROLLER_IDLE_AFTER"
  | "CLAIM_ARCHIVE"
  | "CLAIM_SETTLEMENT_WRITE";

class ClaimRecoveryCheckError extends Error {
  constructor(readonly check: ClaimRecoveryCheck) {
    super(check);
  }
}

function logClaimCheckFailure(check: ClaimRecoveryCheck): void {
  console.error("SCHEDULED_CLAIM_CHECK_FAILED", check);
}

interface ClaimRecovery {
  /** The exact known remote operation, if one was already committed. */
  knownGroupId?: string;
  knownGroupSuffix?: string;
  expectedGroupSuffix?: string;
  preCapture?: { suffix: string; pair: BackupPair };
  inventorySince: number;
  status: "failed" | "complete";
}

function reopenedInventoryRecovery(
  cycle: BackupJournal,
): ClaimRecovery | undefined {
  if (cycle.reopenedAttempt === undefined) return undefined;
  const pair = cycle.previousPair;
  const inventorySince = parseTimestamp(
    cycle.reopenedAttempt?.predecessorCaptureAtUtc,
  );
  if (
    !pair.volumeGroupBackupId || inventorySince === undefined ||
    inventorySince >= Date.parse(cycle.createdAtUtc)
  ) throw new ClaimRecoveryCheckError("OCI_PRECAPTURE_PAIR_UNPROVED");
  return {
    status: "failed",
    knownGroupId: pair.volumeGroupBackupId,
    knownGroupSuffix: pair.suffix,
    inventorySince,
    preCapture: { suffix: cycle.suffix, pair },
  };
}

function recoveryFor(
  claim: WindowClaim,
  state: RuntimeState | undefined,
  updated: number,
  now: number,
): ClaimRecovery | ClaimRecoveryCheck {
  const cycle = state?.cycle;
  if (!cycle) {
    return claim.owner?.journalSuffix === null &&
        claim.previousCycleSuffix === undefined
      ? { status: "failed", inventorySince: updated }
      : "RUNTIME_JOURNAL_MISSING";
  }
  const createdAt = parseTimestamp(cycle.createdAtUtc);
  const updatedAt = parseTimestamp(cycle.updatedAtUtc);
  if (
    cycle.mode !== "online" || !CYCLE_SUFFIX.test(cycle.suffix) ||
    createdAt === undefined || updatedAt === undefined ||
    createdAt > updatedAt ||
    updatedAt > now ||
    (cycle.volumeGroupBackupIntent !== undefined &&
      typeof cycle.volumeGroupBackupIntent !== "boolean") ||
    (cycle.volumeGroupBackupId !== undefined &&
      (typeof cycle.volumeGroupBackupId !== "string" ||
        cycle.volumeGroupBackupId === ""))
  ) return "RUNTIME_JOURNAL_INVALID";
  if (
    cycle.phase === "complete" && cycle.suffix === claim.previousCycleSuffix
  ) {
    if (
      updatedAt > updated ||
      (claim.owner !== undefined && claim.owner.journalSuffix !== cycle.suffix)
    ) return "RUNTIME_PREDECESSOR_MISMATCH";
    return {
      status: "failed",
      inventorySince: updatedAt,
      knownGroupId: cycle.captureIdentity?.volumeGroupBackupId ??
        cycle.volumeGroupBackupId,
      knownGroupSuffix: cycle.suffix,
    };
  }
  // Only a new-format claim can bind a crash within a new or resumed
  // journal. Legacy migration is confined to the unchanged predecessor.
  const owner = claim.owner;
  const ownsJournal = owner
    ? owner.journalSuffix === cycle.suffix ||
      (createdAt >= Date.parse(owner.startedAtUtc) &&
        (owner.journalSuffix === null || owner.journalSuffix ===
                claim.previousCycleSuffix &&
            cycle.previousPair.suffix === claim.previousCycleSuffix))
    : cycle.phase === "complete" && createdAt >= updated &&
      cycle.previousPair.suffix === claim.previousCycleSuffix;
  if (!ownsJournal) return "RUNTIME_JOURNAL_IDENTITY";
  if (cycle.phase === "complete") {
    return {
      status: "complete",
      inventorySince: createdAt,
      knownGroupId: cycle.captureIdentity?.volumeGroupBackupId ??
        cycle.volumeGroupBackupId,
      knownGroupSuffix: cycle.suffix,
    };
  }
  if (
    !owner ||
    ![
      "planned",
      "backing-up",
      "pair-available",
      "source-accepted",
      "retiring",
      "failed",
    ].includes(cycle.phase)
  ) return "RUNTIME_PHASE_CUSTODY";
  if (hasNoBackupCaptureEffects(cycle)) {
    const reopen = reopenedInventoryRecovery(cycle);
    if (reopen) return reopen;
  }
  return {
    status: "failed",
    inventorySince: Math.min(createdAt, Date.parse(owner.startedAtUtc)),
    knownGroupId: cycle.volumeGroupBackupId,
    knownGroupSuffix: cycle.suffix,
    ...(captureStarted(state) ? { expectedGroupSuffix: cycle.suffix } : {}),
  };
}

type ClaimStore = {
  read(path: string): Promise<unknown>;
  write(path: string, value: WindowClaim): Promise<void>;
};

interface ClaimRecoveryDeps extends ClaimStore {
  ownerState: typeof scheduledClaimOwnerState;
  proveIdle(recovery: ClaimRecovery): Promise<void>;
}

const claimStore: ClaimStore = {
  read: readOptional,
  write: writePrivateJson,
};

async function archiveClaimEvidence<T>(
  kind: "abandoned" | "pre-capture-retry",
  value: T,
  store: {
    read: ClaimStore["read"];
    write(path: string, value: T): Promise<void>;
  },
): Promise<void> {
  const original = JSON.stringify(value);
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(original),
  );
  const path = `.private/cycles/scheduled-claim-${
    Array.from(new Uint8Array(digest), (byte) =>
      byte.toString(16).padStart(2, "0")).join("")
  }.${kind}.json`;
  const prior = await store.read(path);
  if (prior === undefined) await store.write(path, value);
  else if (JSON.stringify(prior) !== original) {
    throw new ScheduledClaimCustodyError("SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE");
  }
}

/** Called only while the shared controller flock is held. Claim recovery is
 * a durable transition after proof. The runtime journal and remote artifacts
 * stay available to their existing exact-operation reconciliation. */
export async function recoverScheduledClaim(
  claim: WindowClaim | undefined,
  state: RuntimeState | undefined,
  schedule: BackupSchedule,
  now: Date,
  deps: ClaimRecoveryDeps,
): Promise<WindowClaim | undefined> {
  if (claim === undefined) return undefined;
  try {
    validateClaim(claim);
  } catch (error) {
    logClaimCheckFailure("CLAIM_RECORD");
    throw error;
  }
  if (claim.status !== "started") return claim;
  const updated = Date.parse(claim.updatedAtUtc);
  const nowMs = now.getTime();
  const oldPeriod = (ageMs: number) =>
    claim.periodId !== undefined && claim.windowId === claim.periodId &&
    claim.periodId === periodAt(schedule, new Date(updated)) &&
    claim.periodId <= periodAt(schedule, new Date(nowMs - ageMs));
  try {
    validateSchedule(schedule, now);
  } catch (error) {
    logClaimCheckFailure("APPROVED_SCHEDULE");
    throw error;
  }
  if (
    updated > nowMs ||
    (claim.owner !== undefined &&
      claim.owner.startedAtUtc !== claim.updatedAtUtc)
  ) {
    logClaimCheckFailure("CLAIM_TIME_BINDING");
    throw new ScheduledClaimCustodyError("SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE");
  }
  const overdue = claim.owner === undefined
    ? oldPeriod(CLAIM_INCIDENT_AGE_MS) ||
      nowMs - updated >= CLAIM_INCIDENT_AGE_MS
    : nowMs - updated >= CLAIM_INCIDENT_AGE_MS;
  const undecidable = (check: ClaimRecoveryCheck) => {
    logClaimCheckFailure(check);
    return new ScheduledClaimCustodyError(
      overdue
        ? "SCHEDULED_CLAIM_CUSTODY_OVERDUE"
        : "SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE",
    );
  };
  if (
    !claim.approvedSchedule ||
    !sameApprovedSchedule(claim.approvedSchedule, approvedScheduleOf(schedule))
  ) throw undecidable("APPROVED_SCHEDULE");
  if (claim.owner !== undefined) {
    let ownerState;
    try {
      ownerState = await deps.ownerState(claim.owner);
    } catch {
      throw undecidable("OWNER_OBSERVATION");
    }
    if (ownerState === "live") {
      logClaimCheckFailure("OWNER_STILL_LIVE");
      throw new ScheduledClaimCustodyError("SCHEDULED_CLAIM_OWNER_LIVE");
    }
    if (ownerState !== "dead") throw undecidable("OWNER_CUSTODY_UNPROVED");
  } else if (!oldPeriod(LEGACY_CLAIM_MIN_AGE_MS)) {
    throw undecidable("LEGACY_PERIOD_AGE");
  }
  let check: ClaimRecoveryCheck = "RUNTIME_JOURNAL_INVALID";
  try {
    const recovery = recoveryFor(claim, state, updated, nowMs);
    if (typeof recovery === "string") {
      throw new ClaimRecoveryCheckError(recovery);
    }
    check = "REMOTE_IDLE_PROOF";
    await deps.proveIdle(recovery);
    check = "CLAIM_ARCHIVE";
    await archiveClaimEvidence("abandoned", claim, deps);
    const recovered: WindowClaim = {
      ...claim,
      status: recovery.status,
      updatedAtUtc: now.toISOString(),
      ...(recovery.status === "failed"
        ? {
          failure: {
            reason: claim.owner
              ? "CONTROLLER_EXITED"
              : "LEGACY_CONTROLLER_EXITED",
            observedAtUtc: now.toISOString(),
          },
        }
        : {}),
    };
    check = "CLAIM_SETTLEMENT_WRITE";
    await deps.write(CLAIM_PATH, recovered);
    return recovered;
  } catch (error) {
    throw undecidable(
      error instanceof ClaimRecoveryCheckError ? error.check : check,
    );
  }
}

export function assertClaimInventorySettled(
  inventory:
    & Pick<
      BackupInventory,
      | "observedAtUtc"
      | "instance"
      | "sourceAttachmentsProved"
      | "sourceVolumeGroupProved"
      | "sourceVolumeGroup"
      | "volumeGroupBackups"
    >
    & Partial<Pick<BackupInventory, "bootBackups" | "rootBackups">>,
  config: Pick<RuntimeConfig, "policy" | "source">,
  recovery: ClaimRecovery,
): void {
  const groupId = config.policy.volumeGroupId;
  const observedAt = Date.parse(inventory.observedAtUtc);
  if (
    !groupId || inventory.instance["lifecycle-state"] !== "RUNNING" ||
    !inventory.sourceAttachmentsProved || !inventory.sourceVolumeGroupProved ||
    inventory.sourceVolumeGroup?.id !== groupId || !Number.isFinite(observedAt)
  ) throw new ClaimRecoveryCheckError("OCI_SOURCE_CUSTODY");
  let expected = 0;
  let known = 0;
  for (const group of inventory.volumeGroupBackups) {
    const id = group.id;
    const groupSource = group["volume-group-id"];
    const displayName = group["display-name"];
    if (
      recovery.preCapture &&
      displayName === `arch-online-golden-${recovery.preCapture.suffix}`
    ) throw new ClaimRecoveryCheckError("OCI_PRECAPTURE_GROUP_PRESENT");
    const isExpected = recovery.expectedGroupSuffix !== undefined &&
      displayName === `arch-online-golden-${recovery.expectedGroupSuffix}`;
    if (
      groupSource !== groupId && !isExpected && id !== recovery.knownGroupId
    ) {
      if (typeof groupSource === "string" && groupSource !== "") continue;
      throw new ClaimRecoveryCheckError("OCI_GROUP_CUSTODY");
    }
    const created = Date.parse(String(group["time-created"] ?? ""));
    if (
      typeof id !== "string" || id === "" || groupSource !== groupId ||
      group["compartment-id"] !== config.source.compartmentId ||
      group["lifecycle-state"] !== "AVAILABLE" ||
      !Number.isFinite(created) || created > observedAt
    ) throw new ClaimRecoveryCheckError("OCI_GROUP_NOT_SETTLED");
    if (id === recovery.knownGroupId) {
      if (
        group.type !== "FULL" ||
        displayName !== `arch-online-golden-${recovery.knownGroupSuffix}` ||
        (recovery.preCapture && created !== recovery.inventorySince)
      ) throw new ClaimRecoveryCheckError("OCI_PREDECESSOR_GROUP_MISMATCH");
      known++;
    }
    if (isExpected) {
      if (
        group.type !== "FULL" || created < recovery.inventorySince ||
        (recovery.knownGroupId !== undefined && id !== recovery.knownGroupId)
      ) throw new ClaimRecoveryCheckError("OCI_EXPECTED_GROUP_MISMATCH");
      expected++;
    } else if (
      created >= recovery.inventorySince && id !== recovery.knownGroupId
    ) {
      throw new ClaimRecoveryCheckError("OCI_UNEXPECTED_GROUP");
    }
  }
  if (recovery.knownGroupId !== undefined && known !== 1) {
    throw new ClaimRecoveryCheckError("OCI_PREDECESSOR_GROUP_UNPROVED");
  }
  if (recovery.expectedGroupSuffix !== undefined && expected !== 1) {
    throw new ClaimRecoveryCheckError("OCI_EXPECTED_GROUP_UNPROVED");
  }
  if (recovery.preCapture) {
    const { pair } = recovery.preCapture;
    const { bootBackups, rootBackups, volumeGroupBackups } = inventory;
    if (!bootBackups || !rootBackups) {
      throw new ClaimRecoveryCheckError("OCI_PRECAPTURE_PAIR_UNPROVED");
    }
    try {
      validateBackupPairForPolicy(
        { bootBackups, rootBackups, volumeGroupBackups },
        pair,
        config.source,
        config.policy,
      );
    } catch {
      throw new ClaimRecoveryCheckError("OCI_PRECAPTURE_PAIR_UNPROVED");
    }
    for (
      const [items, field, volumeId, acceptedId] of [
        [
          bootBackups,
          "boot-volume-id",
          config.source.bootVolumeId,
          pair.bootId,
        ],
        [rootBackups, "volume-id", config.source.rootVolumeId, pair.rootId],
      ] as const
    ) {
      for (const item of items) {
        if (item.id === acceptedId) continue;
        const volume = item[field];
        if (
          typeof volume === "string" && volume !== "" && volume !== volumeId
        ) {
          continue;
        }
        const created = Date.parse(String(item["time-created"] ?? ""));
        if (
          volume !== volumeId || !Number.isFinite(created) ||
          created >= recovery.inventorySince ||
          item["lifecycle-state"] !== "AVAILABLE"
        ) throw new ClaimRecoveryCheckError("OCI_PRECAPTURE_MEMBER_UNPROVED");
      }
    }
  }
}

function assertClaimPolicyBinding(
  config: RuntimeConfig,
  state: RuntimeState | undefined,
): void {
  if (
    config.action !== "cycle" ||
    !equalBackupSource(config.source, config.policy.source) ||
    config.volumeGroupId !== config.policy.volumeGroupId ||
    (state && (
      !equalBackupSource(state.policy.source, config.source) ||
      state.policy.volumeGroupId !== config.policy.volumeGroupId ||
      !equalStandingBackupApproval(
        state.policy.standingApproval,
        config.policy.standingApproval,
      )
    ))
  ) throw new Error("Claim source or standing approval differs");
}

function realClaimRecovery(
  config: RuntimeConfig,
  state: RuntimeState | undefined,
  proveSourceIdle = proveBackupRetrySourceIdle,
): ClaimRecoveryDeps {
  return {
    ...claimStore,
    ownerState: scheduledClaimOwnerState,
    async proveIdle(recovery) {
      let check: ClaimRecoveryCheck = "SOURCE_POLICY_IDENTITY";
      try {
        assertClaimPolicyBinding(config, state);
        check = "OCI_PREDECESSOR_ACCEPTANCE";
        if (state?.cycle.phase === "complete") {
          assertBackblazeLaunchAllowed(state, undefined);
        }
        check = "OCI_CONTROLLER_IDLE_BEFORE";
        const evidence = backupControllerEvidence(config);
        await evidence.assertNoOtherController();
        check = "OCI_INVENTORY_READ";
        const inventory = await readBackupInventory(config);
        check = "OCI_SOURCE_CUSTODY";
        assertClaimInventorySettled(inventory, config, recovery);
        check = "B2_SOURCE_IDLE";
        await proveSourceIdle({
          initializeMissingLock: recovery.preCapture !== undefined,
        });
        check = "OCI_CONTROLLER_IDLE_AFTER";
        await evidence.assertNoOtherController();
      } catch (error) {
        if (error instanceof ClaimRecoveryCheckError) throw error;
        throw new ClaimRecoveryCheckError(check);
      }
    },
  };
}

/** Fresh Backblaze admission only. The existing gate and Oracle validators
 * still run. A recovery must not bypass the completed-Oracle-source rule. */
export async function readScheduledClaimForBackblaze(
  state: unknown,
  claim: unknown,
  now: Date,
  proveSourceIdle: () => Promise<void>,
): Promise<unknown> {
  if (
    !claim || typeof claim !== "object" ||
    (claim as { status?: unknown }).status !== "started"
  ) return claim;
  const runtime = state as RuntimeState;
  const config = await readPrivateJson<RuntimeConfig>(
    ".private/backup-controller.json",
  );
  const schedule = await readPrivateJson<BackupSchedule>(
    ".private/backup-schedule.json",
  );
  const deps = realClaimRecovery(config, runtime, proveSourceIdle);
  return await recoverScheduledClaim(
    claim as WindowClaim,
    runtime,
    schedule,
    now,
    {
      ...deps,
      proveIdle: (recovery) => {
        assertBackblazeLaunchAllowed(state, undefined);
        return deps.proveIdle(recovery);
      },
    },
  );
}

const scheduledBackupDeps = {
  runtime: main,
  now: () => new Date(),
  read: readPrivateJson,
  write: writePrivateJson,
  recovery: realClaimRecovery,
  owner: currentClaimOwner,
  observeSource: (config: RuntimeConfig) =>
    backupGuestControl(config.guest).observeSource(),
};

/** Reopen only an exact, settled, pre-effect service refusal from the older
 * scheduler. The shared runtime lock spans proof, archive and replacement. */
async function reopenSettledServiceFailure(
  state: RuntimeState | undefined,
  claim: WindowClaim | undefined,
  config: RuntimeConfig,
  schedule: BackupSchedule,
  now: Date,
  deps: typeof scheduledBackupDeps,
): Promise<void> {
  const cycle = state?.cycle, retry = cycle?.retry;
  if (
    !state || !cycle || cycle.phase !== "failed" || !retry ||
    retry.resumePhase !== "planned" ||
    retryDecision(state, now) !== "BACKUP_RETRY_BLOCKED" ||
    !failedBackupSourceService(cycle.failure) ||
    (claim && isAcceptanceWindowId(claim.windowId))
  ) return;

  const refuse = (check: string, reason: BackblazeReportReason): never => {
    console.error("SCHEDULED_RETRY_CHECK_FAILED", check);
    throw new ScheduledOracleRetryError(reason, {
      suffix: cycle.suffix,
      updatedAtUtc: cycle.updatedAtUtc,
    });
  };
  if (!hasNoBackupEffects(cycle) || state.guest !== undefined) {
    return refuse("EFFECT_MARKERS_PRESENT", "ORACLE_RETRY_EFFECTS_RECORDED");
  }
  try {
    assertClaimPolicyBinding(config, state);
    assertCurrentBackupRetryLimits(config.policy, state.policy);
  } catch {
    return refuse(
      "CURRENT_BACKUP_LIMITS",
      "ORACLE_RETRY_POLICY_BINDING_UNPROVED",
    );
  }
  if (!claim || claim.status !== "failed") {
    return refuse(
      "FAILED_CLAIM_BINDING",
      "ORACLE_RETRY_CLAIM_BINDING_UNPROVED",
    );
  }
  const nowMs = now.getTime(), owner = claim.owner, pair = cycle.previousPair;
  const created = parseTimestamp(cycle.createdAtUtc);
  const updated = parseTimestamp(cycle.updatedAtUtc);
  const ownerStarted = parseTimestamp(owner?.startedAtUtc);
  const claimFinished = parseTimestamp(claim.updatedAtUtc);
  const firstFailure = Date.parse(retry.firstFailureAtUtc);
  const lastFailure = Date.parse(retry.nextAttemptAtUtc);
  const previousCapture = parseTimestamp(state.lastSuccessfulCaptureAtUtc);
  if (
    !owner || claim.failure || !pair?.volumeGroupBackupId ||
    created === undefined || updated === undefined ||
    ownerStarted === undefined ||
    claimFinished === undefined || previousCapture === undefined ||
    !CYCLE_SUFFIX.test(pair.suffix) || !CYCLE_SUFFIX.test(cycle.suffix) ||
    cycle.mode !== "online" || cycle.suffix === pair.suffix ||
    cycle.suffix !==
      new Date(created).toISOString().replace(/[-:]/g, "").replace(
        /\.\d{3}Z$/,
        "Z",
      ) ||
    !equalBackupSource(cycle.source, state.policy.source) ||
    !equalBackupPair(pair, state.policy.acceptedPair) ||
    claim.previousCycleSuffix !== pair.suffix ||
    previousCapture >= Math.min(ownerStarted, created) ||
    firstFailure < created || lastFailure < ownerStarted ||
    lastFailure > updated || updated > claimFinished || claimFinished > nowMs ||
    retry.attempts < 1 || Date.parse(retry.deadlineAtUtc) !==
      firstFailure + ONLINE_RETRY_POLICY.burstDeadlineMs ||
    !(owner.journalSuffix === pair.suffix && ownerStarted <= created ||
      owner.journalSuffix === cycle.suffix && created <= ownerStarted)
  ) {
    return refuse(
      "FAILED_CLAIM_BINDING",
      "ORACLE_RETRY_CLAIM_BINDING_UNPROVED",
    );
  }
  const originalStart = owner.journalSuffix === pair.suffix
    ? ownerStarted
    : created;
  try {
    assertCaptureStillAuthorized(schedule, claim, now);
  } catch {
    return refuse("APPROVED_SCHEDULE", "ORACLE_RETRY_SCHEDULE_UNPROVED");
  }
  if (
    claim.windowId !== claim.periodId ||
    claim.periodId !== periodAt(schedule, new Date(originalStart))
  ) {
    return refuse(
      "WEEKLY_CLAIM_BINDING",
      "ORACLE_RETRY_CLAIM_BINDING_UNPROVED",
    );
  }

  const recovery = deps.recovery(config, state);
  const ownerState = await recovery.ownerState(owner).catch(() => "unknown");
  if (ownerState !== "dead") {
    return refuse(
      ownerState === "live" ? "OWNER_STILL_LIVE" : "OWNER_CUSTODY_UNPROVED",
      ownerState === "live"
        ? "SCHEDULED_CLAIM_OWNER_LIVE"
        : "ORACLE_RETRY_OWNER_UNPROVED",
    );
  }
  try {
    await deps.observeSource(config);
  } catch (error) {
    const detail = error instanceof Error ? error.message : undefined;
    return refuse(
      "SOURCE_CONTINUITY",
      oracleFailureReportReason(detail) ??
        "ORACLE_SOURCE_OBSERVATION_UNPROVED",
    );
  }
  try {
    await recovery.proveIdle({
      status: "failed",
      knownGroupId: pair.volumeGroupBackupId,
      knownGroupSuffix: pair.suffix,
      inventorySince: previousCapture,
      preCapture: { suffix: cycle.suffix, pair },
    });
  } catch (error) {
    const check = error instanceof ClaimRecoveryCheckError
      ? error.check
      : "REMOTE_IDLE_PROOF";
    return refuse(
      check,
      oracleFailureReportReason(check) ?? "ORACLE_RETRY_CUSTODY_UNPROVED",
    );
  }
  try {
    const latest = await deps.read<BackupSchedule>(
      ".private/backup-schedule.json",
    );
    assertCaptureStillAuthorized(latest, claim, deps.now());
  } catch {
    return refuse("APPROVED_SCHEDULE", "ORACLE_RETRY_SCHEDULE_UNPROVED");
  }

  const reopenedAtUtc = deps.now().toISOString();
  const replacement: RuntimeState = {
    ...state,
    cycle: {
      ...cycle,
      phase: "planned",
      updatedAtUtc: reopenedAtUtc,
      attemptStartedAtUtc: reopenedAtUtc,
      scheduledClaim: captureClaimBinding(claim),
      reopenedAttempt: {
        startedAtUtc: reopenedAtUtc,
        predecessorCaptureAtUtc: new Date(previousCapture).toISOString(),
      },
      requiresSourceIdleProof: true,
      failure: undefined,
      retry: undefined,
    },
  };
  try {
    await archiveClaimEvidence("pre-capture-retry", { claim, state }, {
      read: (path) => readOptional(path, deps.read),
      write: deps.write,
    });
    await deps.write(".private/backup-runtime.json", replacement);
  } catch {
    return refuse("ARCHIVE_OR_JOURNAL_WRITE", "ORACLE_RETRY_RECORD_UNPROVED");
  }
  state.cycle = replacement.cycle;
}

function assertScheduledJournalBinding(
  cycle: BackupJournal | undefined,
  claim: WindowClaim | undefined,
): void {
  if (!cycle || cycle.phase === "complete") return;
  const binding = cycle.scheduledClaim;
  if (
    (cycle.reopenedAttempt !== undefined && !binding) ||
    binding &&
      (!claim || claim.status === "complete" ||
        !matchesCaptureClaim(claim, binding)) ||
    binding === undefined && cycle.requiresSourceIdleProof === true &&
      (!claim || claim.status === "complete")
  ) throw new Error("Original scheduled capture claim is unproved");
}

async function prepareScheduledBackup(
  state: RuntimeState | undefined,
  config: RuntimeConfig,
  existing: WindowClaim | undefined,
  deps: typeof scheduledBackupDeps,
  afterCycle: (cycle: BackupJournal) => void = () => {},
): Promise<BackupRuntimeControl> {
  // The shared lock serializes capture while source activity stays online.
  if (existing) validateClaim(existing);
  assertScheduledJournalBinding(state?.cycle, existing);
  const now = deps.now();
  const schedule = await deps.read<BackupSchedule>(
    ".private/backup-schedule.json",
  );
  // Preserve the operator path when a legacy one-time claim expires.
  const expiredLegacy = existing?.owner === undefined &&
    existing?.status === "started" &&
    expiredReconciliationClaim(schedule, now, state, existing) !== undefined;
  const reconciled = expiredLegacy ? existing : await recoverScheduledClaim(
    existing,
    state,
    schedule,
    now,
    deps.recovery(config, state),
  );
  await reopenSettledServiceFailure(
    state,
    reconciled,
    config,
    schedule,
    now,
    deps,
  );
  const decision = planScheduledClaim(schedule, now, state, reconciled);
  if (decision.action === "skip") {
    if (decision.completedClaim) {
      await deps.write(CLAIM_PATH, decision.completedClaim);
    }
    if (decision.reconciliationClaim) {
      await deps.write(CLAIM_PATH, decision.reconciliationClaim);
    }
    if (decision.reason === "BACKUP_RETRY_BLOCKED" && state) {
      throw new ScheduledOracleRetryError(
        oracleFailureReportReason(state.cycle.failure) ??
          "ORACLE_RETRY_CAUSE_UNCLASSIFIED",
        { suffix: state.cycle.suffix, updatedAtUtc: state.cycle.updatedAtUtc },
      );
    }
    if (
      [
        "BACKUP_RETRY_METADATA_INVALID",
        "ACCEPTANCE_WINDOW_EXPIRED",
        "SCHEDULE_CLAIM_RECONCILIATION_REQUIRED",
      ].includes(decision.reason)
    ) throw new Error(decision.reason);
    throw new Skipped(decision.reason);
  }
  if (
    existing && !existing.approvedSchedule && state?.cycle.phase !== "complete"
  ) {
    throw new Error("Scheduled claim has no approved schedule binding");
  }
  const binding = captureClaimBinding(decision.claim);
  const claim: WindowClaim = {
    ...decision.claim,
    owner: await deps.owner(
      decision.claim.updatedAtUtc,
      state?.cycle.suffix ?? null,
    ),
  };
  await deps.write(CLAIM_PATH, claim);
  const readOwnedClaim = async () => {
    const current = await readOptional<WindowClaim>(CLAIM_PATH, deps.read);
    if (
      !current || current.status !== "started" ||
      !matchesCaptureClaim(current, binding) ||
      current.updatedAtUtc !== claim.updatedAtUtc ||
      JSON.stringify(current.owner) !== JSON.stringify(claim.owner)
    ) throw new Error("Original scheduled capture claim is unproved");
    validateClaim(current);
    return current;
  };
  return {
    scheduledClaim: binding,
    afterPreparationFailure: async () => {
      await readOwnedClaim();
      const observedAtUtc = deps.now().toISOString();
      await deps.write(
        CLAIM_PATH,
        {
          ...claim,
          status: "failed",
          updatedAtUtc: observedAtUtc,
          failure: { reason: "PREPARATION_FAILED", observedAtUtc },
        } satisfies WindowClaim,
      );
    },
    afterCycle: async (cycle) => {
      await readOwnedClaim();
      await deps.write(CLAIM_PATH, {
        ...claim,
        status: cycle.phase === "complete" ? "complete" : "failed",
        updatedAtUtc: deps.now().toISOString(),
      });
      afterCycle(cycle);
    },
    beforeCapture: async (cycle, inventory) => {
      const reopen = reopenedInventoryRecovery(cycle);
      if (reopen) assertClaimInventorySettled(inventory, config, reopen);
      const current = await readOwnedClaim();
      const latest = await deps.read<BackupSchedule>(
        ".private/backup-schedule.json",
      );
      return () => assertCaptureStillAuthorized(latest, current, deps.now());
    },
  };
}

/** Direct cycle mode joins the same claim path for scheduled work. */
export async function prepareDirectScheduledBackup(
  state: RuntimeState | undefined,
  config: RuntimeConfig,
  overrides: Pick<
    typeof scheduledBackupDeps,
    "read" | "write" | "now" | "owner"
  >,
): Promise<BackupRuntimeControl | undefined> {
  const deps = { ...scheduledBackupDeps, ...overrides };
  const claim = await readOptional<WindowClaim>(CLAIM_PATH, deps.read);
  if (!claim || claim.status === "complete") {
    if (claim) validateClaim(claim);
    assertScheduledJournalBinding(state?.cycle, claim);
    return undefined;
  }
  return await prepareScheduledBackup(state, config, claim, deps);
}

export async function runScheduledBackup(
  overrides: Partial<typeof scheduledBackupDeps> = {},
): Promise<"HEALTHY" | "DEFERRED"> {
  const deps = { ...scheduledBackupDeps, ...overrides };
  let completed = false;
  try {
    await deps.runtime(async (state, config) =>
      await prepareScheduledBackup(
        state,
        config,
        await readOptional<WindowClaim>(CLAIM_PATH, deps.read),
        deps,
        (cycle) => {
          completed = cycle.phase === "complete";
        },
      ), { skipWhenOracleMutationBlocked: true });
  } catch (error) {
    if (error instanceof Skipped) {
      console.log(error.message);
      return error.message === "PERIOD_ALREADY_SATISFIED"
        ? "HEALTHY"
        : "DEFERRED";
    }
    throw error;
  }
  return completed ? "HEALTHY" : "DEFERRED";
}

if (import.meta.main) {
  try {
    await runScheduledBackup();
  } catch (error) {
    console.error(
      redactOcid(error instanceof Error ? error.message : String(error)),
    );
    Deno.exitCode = 1;
  }
}
