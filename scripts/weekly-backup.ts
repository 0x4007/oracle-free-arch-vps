import type {
  OnlineBackupRetry,
  OnlineCaptureIdentity,
  SourceContinuityEvidence,
} from "./online-backup-contract.ts";
import {
  BACKUP_SOURCE_SERVICES,
  ONLINE_RETRY_POLICY,
  RETIRED_BACKUP_SOURCE_SERVICE_KEY,
  SourceServiceContinuityError,
} from "./online-backup-contract.ts";
import type { ScheduledCaptureClaim } from "./backup-scheduled.ts";
import type { BackupInventory } from "./oci-backup-inventory.ts";
import { type JsonRecord, numberField, stringField } from "./oci.ts";

const SUFFIX_PATTERN = /^\d{8}T\d{6}Z$/;
const SOURCE_KEYS = [
  "instanceId",
  "bootVolumeId",
  "rootVolumeId",
  "compartmentId",
  "region",
] as const;

export interface BackupSource {
  instanceId: string;
  bootVolumeId: string;
  rootVolumeId: string;
  compartmentId: string;
  region: string;
}

export interface BackupPair {
  suffix: string;
  bootId: string;
  rootId: string;
  /** Set only when both members came from one OCI volume-group backup. */
  volumeGroupBackupId?: string;
}

export interface BackupPolicy {
  source: BackupSource;
  /** Existing, separately provisioned OCI volume group containing both disks. */
  volumeGroupId: string;
  standingApproval: {
    approvedAtUtc: string;
    exactOperation: "weekly paired backup rotation";
    source: BackupSource;
  };
  acceptedPair: BackupPair;
  // The initial pair stays until the separately recorded restore drill passes.
  retainPreviousPair: boolean;
  allowFifthSlot: boolean;
}

/** New journals use only these phases. Historical outage phases are deliberately
 * absent so they cannot be replayed by the online scheduler. */
export type BackupPhase =
  | "planned"
  | "backing-up"
  | "pair-available"
  | "source-accepted"
  | "retiring"
  | "complete"
  | "failed";

export type ResumableBackupPhase = Exclude<BackupPhase, "failed" | "complete">;

/**
 * The engine accepts retry classification only through typed failures.  OCI
 * and guest adapters must wrap a transport/read failure before it reaches the
 * state machine; arbitrary error messages are deliberately never inspected.
 */
export type OnlineBackupRetryKind = "external-read" | "recorded-operation";

export class OnlineBackupRetryableError extends Error {
  readonly retryable = true as const;

  constructor(
    message: string,
    readonly resumePhase: ResumableBackupPhase | undefined,
    readonly kind: OnlineBackupRetryKind,
  ) {
    super(message);
    this.name = "OnlineBackupRetryableError";
  }
}

export class OnlineBackupBlockedError extends Error {
  readonly blocked = true as const;

  constructor(
    message: string,
    readonly resumePhase?: ResumableBackupPhase,
  ) {
    super(message);
    this.name = "OnlineBackupBlockedError";
  }
}

class RetryNotDueError extends Error {
  constructor(readonly nextAttemptAtUtc: string) {
    super(`Online backup retry is deferred until ${nextAttemptAtUtc}`);
    this.name = "RetryNotDueError";
  }
}

export interface BackupJournal {
  mode: "online";
  source: BackupSource;
  previousPair: BackupPair;
  suffix: string;
  phase: BackupPhase;
  createdAtUtc: string;
  updatedAtUtc: string;
  /** The most recent retry start, independent of generation age. */
  attemptStartedAtUtc?: string;
  /** Null identifies a cycle started with direct standing approval. */
  scheduledClaim?: ScheduledCaptureClaim | null;
  /** Keep the original generation and predecessor cutoff across retries. */
  reopenedAttempt?: { startedAtUtc: string; predecessorCaptureAtUtc: string };

  /** Failed phase remains visible while this metadata controls a safe resume. */
  retry?: OnlineBackupRetry;
  /** Prior retry history carried through a persisted attempt start. A restart
   * before the outcome must keep the same burst, attempt count and deadline. */
  retryHistory?: OnlineBackupRetry;
  /** Pre-create service retries recheck the VPS source lock before effects. */
  requiresSourceIdleProof?: true;

  /** Durable group create intent and returned ID. Intent is saved before the
   * provider call and the ID is saved before any waiter is started. */
  volumeGroupBackupIntent?: boolean;
  volumeGroupBackupId?: string;
  captureIdentity?: OnlineCaptureIdentity;
  sourceContinuityBeforeCapture?: SourceContinuityEvidence;
  sourceContinuityAfterCapture?: SourceContinuityEvidence;

  sourceAcceptedAtUtc?: string;
  failure?: string;

  // Historical fields remain parseable for migration/archive readers. The
  // online engine never calls a stop, start, quiesce, or recovery operation.
  stoppedEpoch?: string;
  bootIntent?: boolean;
  rootIntent?: boolean;
  bootId?: string;
  rootId?: string;
  outageStartedAtUtc?: string;
  recoveryStatus?: "needed" | "running-accepted" | "failed";
}

export interface BackupSnapshot {
  source: BackupSource;
  instanceState: string;
  bootBackups: JsonRecord[];
  rootBackups: JsonRecord[];
  /** Every active member backup in the accounted tenancy. */
  allBackupCount: number;
  /** Every active group-backup wrapper in the accounted tenancy. */
  allVolumeGroupBackupCount?: number;
  freeBackupLimit: number;
  volumeGroups?: JsonRecord[];
  volumeGroupBackups?: JsonRecord[];
  sourceAttachmentsProved: boolean;
  sourceVolumeGroupProved?: boolean;
  /** Provider group-wrapper accounting is a live gate. Unknown is false. */
  groupAccountingProved?: boolean;
  freeEligibilityProved: boolean;
  writersAbsent: boolean;
}

type BackupPairInventory = Pick<
  BackupSnapshot,
  "bootBackups" | "rootBackups" | "volumeGroupBackups"
>;

export type BackupPreCaptureInventory =
  & Pick<
    BackupInventory,
    | "observedAtUtc"
    | "instance"
    | "sourceAttachmentsProved"
    | "sourceVolumeGroupProved"
    | "sourceVolumeGroup"
    | "volumeGroupBackups"
    | "bootBackups"
    | "rootBackups"
  >
  & { totals: Pick<BackupInventory["totals"], "backups"> };

/** A saved baseline or a withdrawn, provably unsent intent allows new proof. */
export function hasNoBackupCaptureEffects(journal: BackupJournal): boolean {
  return (journal.volumeGroupBackupIntent === undefined ||
    journal.volumeGroupBackupIntent === false) &&
    journal.volumeGroupBackupId === undefined &&
    journal.captureIdentity === undefined &&
    journal.sourceContinuityAfterCapture === undefined &&
    journal.sourceAcceptedAtUtc === undefined &&
    journal.bootId === undefined && journal.rootId === undefined &&
    journal.stoppedEpoch === undefined && journal.bootIntent === undefined &&
    journal.rootIntent === undefined &&
    journal.outageStartedAtUtc === undefined &&
    journal.recoveryStatus === undefined;
}

/** The legacy service refusal must predate even the first guest observation. */
export function hasNoBackupEffects(journal: BackupJournal): boolean {
  return hasNoBackupCaptureEffects(journal) &&
    journal.volumeGroupBackupIntent === undefined &&
    journal.sourceContinuityBeforeCapture === undefined;
}

type BackupCaptureRecord =
  & Pick<
    BackupJournal,
    "volumeGroupBackupId" | "bootId" | "rootId" | "sourceAcceptedAtUtc"
  >
  & { captureIdentity?: Partial<OnlineCaptureIdentity> };

export interface BackupRetirement {
  acceptedCycle: BackupCaptureRecord & Pick<BackupJournal, "suffix">;
  authorize?: () => Promise<void>;
}

export interface BackupCreateIntent {
  authorize(inventory: BackupPreCaptureInventory): Promise<void>;
  withdrawUnsent(): void;
}

/** The online provider adapter has no source outage or recovery methods. */
export interface BackupOperations {
  now(): Date;
  snapshot(): Promise<BackupSnapshot>;
  save(journal: BackupJournal): Promise<void>;
  observeSource(): Promise<SourceContinuityEvidence>;
  acceptSource(): Promise<void>;
  /** Reconcile again after prepare durably records the intent. */
  createBackupGroup(
    suffix: string,
    prepare: (
      inventory: BackupPreCaptureInventory,
    ) => Promise<BackupCreateIntent>,
  ): Promise<string>;
  waitBackupGroup(id: string): Promise<void>;
  deleteBackupGroup(
    id: string,
    members: Pick<BackupPair, "bootId" | "rootId">,
    retirement: BackupRetirement,
  ): Promise<void>;
  /** Used only for an old standalone pair. Grouped pairs use the method above. */
  deleteBackup(
    kind: "boot" | "root",
    id: string,
    retirement: BackupRetirement,
  ): Promise<void>;
}

export interface BackupRunControl {
  beforeCapture?: (
    journal: BackupJournal,
    inventory: BackupPreCaptureInventory,
  ) => Promise<void | (() => void)>;
  /** Runtime authority is checked at each provider DELETE, after inventory. */
  authorizeRetirement?: () => Promise<void>;
  proveRetrySourceIdle?: (
    options: { initializeMissingLock: boolean },
  ) => Promise<void>;
  /** Runtime-only hook invoked after the final journal write. */
  afterCycle?: (cycle: BackupJournal) => Promise<void>;
}

export function equalBackupSource(a: BackupSource, b: BackupSource): boolean {
  return Object.keys(a).length === SOURCE_KEYS.length &&
    Object.keys(b).length === SOURCE_KEYS.length &&
    SOURCE_KEYS.every((key) =>
      typeof a[key] === "string" && a[key] !== "" && a[key] === b[key]
    );
}

export function equalStandingBackupApproval(
  current: BackupPolicy["standingApproval"],
  saved: BackupPolicy["standingApproval"],
): boolean {
  return current.exactOperation === saved.exactOperation &&
    Date.parse(current.approvedAtUtc) === Date.parse(saved.approvedAtUtc) &&
    equalBackupSource(current.source, saved.source);
}

export function equalBackupPair(a: BackupPair, b: BackupPair): boolean {
  return a.suffix === b.suffix && a.bootId === b.bootId &&
    a.rootId === b.rootId &&
    a.volumeGroupBackupId === b.volumeGroupBackupId;
}

function parseUtc(value: unknown, label: string): number {
  if (typeof value !== "string") throw new Error(`${label} is not a timestamp`);
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) throw new Error(`${label} is not a timestamp`);
  return parsed;
}

function validId(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

export function validateStandingApproval(
  policy: BackupPolicy,
  now: Date,
): void {
  const approvedAt = parseUtc(
    policy.standingApproval.approvedAtUtc,
    "Standing approval timestamp",
  );
  if (
    policy.standingApproval.exactOperation !==
      "weekly paired backup rotation" ||
    approvedAt > now.getTime() ||
    !equalBackupSource(policy.source, policy.standingApproval.source) ||
    !validId(policy.volumeGroupId)
  ) {
    throw new Error("Standing backup approval does not bind the exact source");
  }
  if (
    !SUFFIX_PATTERN.test(policy.acceptedPair.suffix) ||
    !validId(policy.acceptedPair.bootId) ||
    !validId(policy.acceptedPair.rootId) ||
    policy.acceptedPair.bootId === policy.acceptedPair.rootId ||
    (policy.acceptedPair.volumeGroupBackupId !== undefined &&
      !validId(policy.acceptedPair.volumeGroupBackupId))
  ) {
    throw new Error("Accepted backup pair is not configured");
  }
}

export function newBackupJournal(
  policy: BackupPolicy,
  now: Date,
): BackupJournal {
  validateStandingApproval(policy, now);
  const suffix = now.toISOString().replace(/[-:]/g, "").replace(
    /\.\d{3}Z$/,
    "Z",
  );
  if (suffix === policy.acceptedPair.suffix) {
    throw new Error("Backup suffix collision");
  }
  return {
    mode: "online",
    source: structuredClone(policy.source),
    previousPair: structuredClone(policy.acceptedPair),
    suffix,
    phase: "planned",
    createdAtUtc: now.toISOString(),
    updatedAtUtc: now.toISOString(),
  };
}

function memberFor(
  snapshot: BackupPairInventory,
  id: string,
): { item: JsonRecord; kind: "boot" | "root" } | undefined {
  const boot = (snapshot.bootBackups ?? []).filter((item) => item.id === id);
  const root = (snapshot.rootBackups ?? []).filter((item) => item.id === id);
  if (boot.length + root.length !== 1) {
    if (boot.length + root.length > 1) {
      throw new Error("Backup member ID is duplicated across OCI inventories");
    }
    return undefined;
  }
  return boot.length === 1
    ? { item: boot[0], kind: "boot" }
    : { item: root[0], kind: "root" };
}

function validateMember(
  item: JsonRecord,
  kind: "boot" | "root",
  source: BackupSource,
): void {
  if (stringField(item, "lifecycle-state") !== "AVAILABLE") {
    throw new Error(`The ${kind} backup is not AVAILABLE`);
  }
  if (stringField(item, "type") !== "FULL") {
    throw new Error(`The ${kind} backup is not FULL`);
  }
  if (numberField(item, "size-in-gbs") !== (kind === "boot" ? 50 : 150)) {
    throw new Error(`The ${kind} backup size changed`);
  }
  const sourceKey = kind === "boot" ? "boot-volume-id" : "volume-id";
  const sourceId = kind === "boot" ? source.bootVolumeId : source.rootVolumeId;
  if (
    item[sourceKey] !== sourceId ||
    item["compartment-id"] !== source.compartmentId
  ) {
    throw new Error(`The ${kind} backup source changed`);
  }
  parseUtc(item["time-created"], `${kind} backup time-created`);
}

function exactIds(value: unknown, label: string): string[] {
  if (!Array.isArray(value) || value.some((item) => !validId(item))) {
    throw new Error(`${label} is not a list of IDs`);
  }
  return value as string[];
}

function findGroup(
  snapshot: BackupPairInventory,
  id: string,
): JsonRecord | undefined {
  const matches = (snapshot.volumeGroupBackups ?? []).filter((item) =>
    item.id === id
  );
  if (matches.length > 1) throw new Error("Volume group backup is duplicated");
  return matches[0];
}

function captureIdentityFromSnapshot(
  policy: BackupPolicy,
  snapshot: BackupPairInventory,
  groupBackupId: string,
  expectedSuffix?: string,
): OnlineCaptureIdentity {
  const groupBackup = findGroup(snapshot, groupBackupId);
  if (!groupBackup) {
    throw new Error("Volume group backup is absent from inventory");
  }
  if (
    groupBackup["volume-group-id"] !== policy.volumeGroupId ||
    groupBackup["compartment-id"] !== policy.source.compartmentId ||
    stringField(groupBackup, "type") !== "FULL" ||
    stringField(groupBackup, "lifecycle-state") !== "AVAILABLE"
  ) throw new Error("Volume group backup identity is not approved");
  const captureAt = parseUtc(
    groupBackup["time-created"],
    "Volume group backup time-created",
  );
  if (expectedSuffix && groupBackup["display-name"] !== undefined) {
    // Group display names are supplied as a helpful hint. Member display names
    // are provider generated and are never used for identity.
    const display = groupBackup["display-name"];
    if (
      typeof display === "string" && display.includes("golden-") &&
      !display.endsWith(expectedSuffix)
    ) throw new Error("Volume group backup suffix changed");
  }
  const memberIds = exactIds(
    groupBackup["volume-backup-ids"],
    "Volume group backup member IDs",
  );
  if (memberIds.length !== 2 || new Set(memberIds).size !== 2) {
    throw new Error("Volume group backup must contain exactly two members");
  }
  const first = memberFor(snapshot, memberIds[0]);
  const second = memberFor(snapshot, memberIds[1]);
  if (!first || !second || first.kind === second.kind) {
    throw new Error(
      "Volume group backup members are not one boot and one root",
    );
  }
  const boot = first.kind === "boot" ? first.item : second.item;
  const root = first.kind === "root" ? first.item : second.item;
  validateMember(boot, "boot", policy.source);
  validateMember(root, "root", policy.source);
  for (const member of [boot, root]) {
    if (member["volume-group-backup-id"] !== groupBackupId) {
      throw new Error("Volume group member is not bound to this group backup");
    }
    const memberAt = parseUtc(member["time-created"], "Member time-created");
    if (memberAt + 1000 < captureAt) {
      throw new Error("Volume group member predates its group capture");
    }
  }
  return {
    kind: "oci-volume-group",
    volumeGroupId: policy.volumeGroupId,
    volumeGroupBackupId: groupBackupId,
    captureTimeUtc: new Date(captureAt).toISOString(),
    bootBackupId: String(boot.id),
    rootBackupId: String(root.id),
    consistency: "crash-consistent",
  };
}

/** Validate an accepted pair against current inventory. Grouped pairs are
 * validated by actual group membership; names are never used for members. */
export function validateBackupPairForPolicy(
  snapshot: BackupPairInventory,
  pair: BackupPair,
  source: BackupSource,
  policy?: BackupPolicy,
): void {
  const boot = memberFor(snapshot, pair.bootId);
  const root = memberFor(snapshot, pair.rootId);
  if (!boot || !root || boot.kind !== "boot" || root.kind !== "root") {
    throw new Error("A required backup pair member is missing or mis-typed");
  }
  validateMember(boot.item, "boot", source);
  validateMember(root.item, "root", source);
  if (pair.volumeGroupBackupId !== undefined) {
    if (!policy) throw new Error("Grouped pair lacks its policy binding");
    const identity = captureIdentityFromSnapshot(
      policy,
      snapshot,
      pair.volumeGroupBackupId,
      pair.suffix,
    );
    if (
      identity.bootBackupId !== pair.bootId ||
      identity.rootBackupId !== pair.rootId
    ) throw new Error("Grouped pair member IDs do not match its group capture");
  }
}

export function hasAcceptedBackupCapture(
  cycle: BackupCaptureRecord | undefined,
  volumeGroupId: string | undefined,
  now: Date,
): cycle is BackupCaptureRecord & { captureIdentity: OnlineCaptureIdentity } {
  const identity = cycle?.captureIdentity;
  if (
    !cycle || identity?.kind !== "oci-volume-group" ||
    identity.consistency !== "crash-consistent" ||
    !validId(volumeGroupId) || identity.volumeGroupId !== volumeGroupId ||
    !validId(identity.volumeGroupBackupId) ||
    identity.volumeGroupBackupId !== cycle.volumeGroupBackupId ||
    !validId(identity.bootBackupId) || identity.bootBackupId !== cycle.bootId ||
    !validId(identity.rootBackupId) || identity.rootBackupId !== cycle.rootId ||
    new Set([
        identity.volumeGroupBackupId,
        identity.bootBackupId,
        identity.rootBackupId,
      ]).size !== 3 ||
    typeof identity.captureTimeUtc !== "string" ||
    typeof cycle.sourceAcceptedAtUtc !== "string"
  ) return false;
  const captureAt = Date.parse(identity.captureTimeUtc);
  const acceptedAt = Date.parse(cycle.sourceAcceptedAtUtc);
  return Number.isFinite(captureAt) && captureAt <= acceptedAt &&
    acceptedAt <= now.getTime();
}

export function validateRetirementSuccessor(
  inventory: BackupPairInventory,
  cycle: BackupRetirement["acceptedCycle"],
  policy: BackupPolicy,
  now: Date,
): void {
  const predecessor = policy.acceptedPair;
  const retiringIds = [
    predecessor.bootId,
    predecessor.rootId,
    predecessor.volumeGroupBackupId,
  ];
  try {
    if (!hasAcceptedBackupCapture(cycle, policy.volumeGroupId, now)) {
      throw new Error("Saved capture acceptance is unproved");
    }
    const saved = cycle.captureIdentity;
    const successorIds = [
      saved.bootBackupId,
      saved.rootBackupId,
      saved.volumeGroupBackupId,
    ];
    if (
      !SUFFIX_PATTERN.test(cycle.suffix) ||
      cycle.suffix === predecessor.suffix ||
      successorIds.some((id) => retiringIds.includes(id))
    ) throw new Error("Replacement does not identify a separate backup pair");
    const current = captureIdentityFromSnapshot(
      policy,
      inventory,
      saved.volumeGroupBackupId,
      cycle.suffix,
    );
    if (
      current.bootBackupId !== saved.bootBackupId ||
      current.rootBackupId !== saved.rootBackupId ||
      Date.parse(current.captureTimeUtc) !== Date.parse(saved.captureTimeUtc)
    ) throw new Error("Replacement differs from the saved accepted capture");
  } catch {
    throw new OnlineBackupBlockedError(
      "ORACLE_RETIREMENT_SUCCESSOR_UNPROVED",
      "retiring",
    );
  }
}

function replacement(journal: BackupJournal): BackupPair {
  if (!journal.bootId || !journal.rootId || !journal.volumeGroupBackupId) {
    throw new Error("Online replacement capture is incomplete");
  }
  if (
    journal.bootId === journal.previousPair.bootId ||
    journal.rootId === journal.previousPair.rootId ||
    journal.bootId === journal.rootId
  ) throw new Error("Replacement pair reuses a retained backup ID");
  return {
    suffix: journal.suffix,
    bootId: journal.bootId,
    rootId: journal.rootId,
    volumeGroupBackupId: journal.volumeGroupBackupId,
  };
}

const CURRENT_SOURCE_SERVICE_KEYS = BACKUP_SOURCE_SERVICES.map(
  ({ scope, unit }) => `${scope}:${unit}`,
);

function continuity(value: SourceContinuityEvidence, historical = false): void {
  if (
    !/^[a-f0-9-]{36}$/.test(value.bootId) || !value.serviceInvocations ||
    typeof value.serviceInvocations !== "object" ||
    Array.isArray(value.serviceInvocations)
  ) throw new Error("Source continuity observation is incomplete");
  const expected = historical &&
      Object.hasOwn(value.serviceInvocations, RETIRED_BACKUP_SOURCE_SERVICE_KEY)
    ? [...CURRENT_SOURCE_SERVICE_KEYS, RETIRED_BACKUP_SOURCE_SERVICE_KEY]
    : CURRENT_SOURCE_SERVICE_KEYS;
  if (
    Object.keys(value.serviceInvocations).length !== expected.length ||
    expected.some((key) =>
      !Object.hasOwn(value.serviceInvocations, key) ||
      typeof value.serviceInvocations[key] !== "string" ||
      !/^[a-f0-9]{32}$/.test(value.serviceInvocations[key])
    )
  ) {
    throw new Error("Source service invocation is malformed");
  }
  parseUtc(value.observedAtUtc, "Source continuity observation time");
}

function sameContinuity(
  before: SourceContinuityEvidence,
  after: SourceContinuityEvidence,
): boolean {
  if (before.bootId !== after.bootId) return false;
  const a = before.serviceInvocations;
  const b = after.serviceInvocations;
  return CURRENT_SOURCE_SERVICE_KEYS.every((key) => a[key] === b[key]);
}

function sourceProof(
  current: BackupSnapshot,
  policy: BackupPolicy,
  retiring = false,
): void {
  if (
    !equalBackupSource(current.source, policy.source) ||
    !current.sourceAttachmentsProved ||
    !current.writersAbsent ||
    !current.sourceVolumeGroupProved ||
    !current.groupAccountingProved ||
    !current.freeEligibilityProved
  ) throw new Error("Source, group, eligibility or writer preflight failed");
  if (!retiring) {
    validateBackupPairForPolicy(
      current,
      policy.acceptedPair,
      policy.source,
      policy,
    );
  }
}

function ceiling(policy: BackupPolicy, snapshot: BackupSnapshot): number {
  if (
    !Number.isInteger(snapshot.freeBackupLimit) ||
    snapshot.freeBackupLimit < 2 ||
    snapshot.freeBackupLimit > 5
  ) throw new Error("Current free backup allowance is not proved");
  return Math.min(snapshot.freeBackupLimit, policy.allowFifthSlot ? 5 : 4);
}

function backupCount(count: number): number {
  if (!Number.isSafeInteger(count) || count < 0) {
    throw new Error("Current backup count is not proved");
  }
  return count;
}

function candidateGroupIds(
  snapshot: BackupSnapshot,
  suffix: string,
): JsonRecord[] {
  const expected = `arch-online-golden-${suffix}`;
  return (snapshot.volumeGroupBackups ?? []).filter((item) =>
    item["display-name"] === expected
  );
}

/** Reconcile a group create intent. Empty or incomplete inventory never
 * authorizes another provider create: callers must diagnose the ambiguous
 * result and resume only after the exact ID is known. */
export function reconcileBackupGroupCreation(
  policy: BackupPolicy,
  journal: BackupJournal,
  snapshot: BackupSnapshot,
): string | undefined {
  const id = journal.volumeGroupBackupId;
  const intent = journal.volumeGroupBackupIntent === true;
  const candidates = candidateGroupIds(snapshot, journal.suffix);
  if (candidates.length > 1) {
    throw new Error("Duplicate group backup names require reconciliation");
  }
  if (id) {
    const exact = (snapshot.volumeGroupBackups ?? []).filter((item) =>
      item.id === id
    );
    if (exact.length !== 1) {
      throw new Error("Ambiguous group backup creation; do not retry creation");
    }
    return id;
  }
  if (intent) {
    if (candidates.length !== 1) {
      throw new Error("Ambiguous group backup creation; do not retry creation");
    }
    return stringField(candidates[0], "id");
  }
  if (candidates.length === 1) return stringField(candidates[0], "id");
  // Prove the selected group binding before permitting the first create.
  if (!snapshot.sourceVolumeGroupProved || !policy.volumeGroupId) {
    throw new Error("Source volume group is not proved");
  }
  return undefined;
}

const RESUMABLE_PHASES: readonly ResumableBackupPhase[] = [
  "planned",
  "backing-up",
  "pair-available",
  "source-accepted",
  "retiring",
];

function isResumablePhase(value: unknown): value is ResumableBackupPhase {
  return typeof value === "string" &&
    (RESUMABLE_PHASES as readonly string[]).includes(value);
}

function isoAt(milliseconds: number): string {
  return new Date(milliseconds).toISOString();
}

function retryMetadata(
  value: OnlineBackupRetry,
  nowMs?: number,
): { firstFailureMs: number; nextAttemptMs: number; deadlineMs: number } {
  if (
    (value.disposition !== "retryable" && value.disposition !== "blocked") ||
    !isResumablePhase(value.resumePhase) ||
    !Number.isInteger(value.attempts) ||
    value.attempts < (value.disposition === "retryable" ? 1 : 0) ||
    value.attempts > ONLINE_RETRY_POLICY.maximumAttempts
  ) {
    throw new OnlineBackupBlockedError(
      "Online backup retry metadata is invalid",
    );
  }
  const firstFailureMs = parseUtc(
    value.firstFailureAtUtc,
    "Online backup first failure time",
  );
  const nextAttemptMs = parseUtc(
    value.nextAttemptAtUtc,
    "Online backup next attempt time",
  );
  const deadlineMs = parseUtc(
    value.deadlineAtUtc,
    "Online backup retry deadline",
  );
  if (deadlineMs < firstFailureMs || nextAttemptMs < firstFailureMs) {
    throw new OnlineBackupBlockedError("Online backup retry times are invalid");
  }
  if (nowMs !== undefined && firstFailureMs > nowMs) {
    throw new OnlineBackupBlockedError(
      "Online backup retry begins in the future",
    );
  }
  return { firstFailureMs, nextAttemptMs, deadlineMs };
}

function retryForFailure(
  previous: OnlineBackupRetry | undefined,
  nowMs: number,
  resumePhase: ResumableBackupPhase,
  disposition: OnlineBackupRetry["disposition"],
): OnlineBackupRetry {
  const nowUtc = isoAt(nowMs);
  const previousMetadata = previous && retryMetadata(previous);
  if (disposition === "blocked") {
    return {
      disposition,
      resumePhase,
      attempts: Math.max(1, previous?.attempts ?? 0),
      firstFailureAtUtc: previous?.firstFailureAtUtc ?? nowUtc,
      nextAttemptAtUtc: nowUtc,
      deadlineAtUtc: previous?.deadlineAtUtc ??
        isoAt(nowMs + ONLINE_RETRY_POLICY.burstDeadlineMs),
    };
  }

  const coolingDown = previousMetadata !== undefined &&
    previousMetadata.nextAttemptMs <= nowMs &&
    // A scheduled retry beyond the burst deadline records a cooldown.
    // Crossing that deadline during this attempt does not finish a cooldown.
    previousMetadata.nextAttemptMs >= previousMetadata.deadlineMs;
  const firstFailureMs = coolingDown
    ? nowMs
    : previousMetadata?.firstFailureMs ?? nowMs;
  const attempts = coolingDown ? 1 : Math.min(
    (previous?.attempts ?? 0) + 1,
    ONLINE_RETRY_POLICY.maximumAttempts,
  );
  const deadlineMs = firstFailureMs + ONLINE_RETRY_POLICY.burstDeadlineMs;
  const delayMs = Math.min(
    ONLINE_RETRY_POLICY.initialDelayMs * 2 ** (attempts - 1),
    ONLINE_RETRY_POLICY.maximumDelayMs,
  );
  const exhausted = attempts >= ONLINE_RETRY_POLICY.maximumAttempts ||
    nowMs >= deadlineMs || nowMs + delayMs >= deadlineMs;
  return {
    disposition,
    resumePhase,
    attempts,
    firstFailureAtUtc: isoAt(firstFailureMs),
    nextAttemptAtUtc: isoAt(
      nowMs + (exhausted ? ONLINE_RETRY_POLICY.cooldownMs : delayMs),
    ),
    deadlineAtUtc: isoAt(deadlineMs),
  };
}

function failureText(error: unknown): string {
  const text = error instanceof Error ? error.message : String(error);
  return text.length > 512 ? `${text.slice(0, 509)}...` : text;
}

function prepareResume(
  journal: BackupJournal,
  nowMs: number,
): { resumePhase: ResumableBackupPhase; previousRetry?: OnlineBackupRetry } {
  if (journal.phase !== "failed") {
    if (!isResumablePhase(journal.phase)) {
      throw new OnlineBackupBlockedError(
        "Online backup phase cannot be resumed",
      );
    }
    const history = journal.retryHistory;
    if (history) {
      if (history.disposition !== "retryable") {
        throw new OnlineBackupBlockedError(
          "Online backup retry history is invalid",
        );
      }
      retryMetadata(history, nowMs);
    }
    return {
      resumePhase: journal.phase,
      previousRetry: history ? structuredClone(history) : undefined,
    };
  }
  const retry = journal.retry;
  if (!retry) {
    throw new OnlineBackupBlockedError(
      "Failed online cycle has no resume metadata; operator reconciliation is required",
    );
  }
  const metadata = retryMetadata(retry, nowMs);
  if (retry.disposition !== "retryable") {
    throw new OnlineBackupBlockedError(
      "Failed online cycle is blocked; operator reconciliation is required",
      retry.resumePhase,
    );
  }
  if (metadata.nextAttemptMs > nowMs) {
    throw new RetryNotDueError(retry.nextAttemptAtUtc);
  }
  const previousRetry = structuredClone(retry);
  journal.phase = retry.resumePhase;
  journal.retry = undefined;
  journal.failure = undefined;
  return { resumePhase: journal.phase, previousRetry };
}

export async function runBackupCycle(
  policy: BackupPolicy,
  journal: BackupJournal,
  ops: BackupOperations,
  control: BackupRunControl = {},
): Promise<void> {
  validateStandingApproval(policy, ops.now());
  if (journal.mode !== "online") {
    throw new Error("Legacy outage journal cannot run on the online path");
  }
  if (
    ![
      "planned",
      "backing-up",
      "pair-available",
      "source-accepted",
      "retiring",
      "complete",
      "failed",
    ].includes(journal.phase)
  ) throw new Error("Backup journal has an unknown online phase");
  if (
    !equalBackupSource(journal.source, policy.source) ||
    !equalBackupPair(journal.previousPair, policy.acceptedPair) ||
    !SUFFIX_PATTERN.test(journal.suffix) ||
    journal.suffix === journal.previousPair.suffix
  ) throw new Error("Backup journal belongs to another source or rotation");
  const proveRetrySourceIdle = async (phase: ResumableBackupPhase) => {
    if (journal.requiresSourceIdleProof === undefined) return;
    if (
      journal.requiresSourceIdleProof !== true || !control.proveRetrySourceIdle
    ) {
      throw new OnlineBackupBlockedError(
        "Required Oracle retry source custody proof is unavailable",
        phase,
      );
    }
    try {
      await control.proveRetrySourceIdle({
        initializeMissingLock: hasNoBackupCaptureEffects(journal),
      });
    } catch {
      throw new OnlineBackupRetryableError(
        "Backblaze source custody is unproved before Oracle retry",
        phase,
        "external-read",
      );
    }
  };
  let failureResumePhase: ResumableBackupPhase | undefined;
  const save = async (phase: BackupPhase = journal.phase) => {
    journal.phase = phase;
    if (phase === "failed" || phase === "complete") {
      journal.retryHistory = undefined;
    }
    if (isResumablePhase(phase)) failureResumePhase = phase;
    journal.updatedAtUtc = ops.now().toISOString();
    await ops.save(structuredClone(journal));
  };
  const snapshot = async (retiring = false) => {
    const current = await ops.snapshot();
    sourceProof(current, policy, retiring);
    return current;
  };
  // A failed read-only recheck must not rewrite an accepted cycle.
  if (journal.phase === "complete") {
    const current = await snapshot(true);
    validateBackupPairForPolicy(
      current,
      replacement(journal),
      policy.source,
      policy,
    );
    return;
  }

  const prepared = prepareResume(journal, ops.now().getTime());
  const retryBeforeAttempt = prepared.previousRetry;
  const resumePhase = prepared.resumePhase;
  failureResumePhase = resumePhase;

  try {
    if (retryBeforeAttempt) {
      const startedAtUtc = ops.now().toISOString();
      journal.attemptStartedAtUtc = startedAtUtc;
      journal.retryHistory = structuredClone(retryBeforeAttempt);
      if (journal.reopenedAttempt) {
        journal.reopenedAttempt.startedAtUtc = startedAtUtc;
      }
      await save();
    }
    if (journal.phase === "planned") {
      const current = await snapshot();
      if (current.instanceState !== "RUNNING") {
        throw new Error("Source must remain RUNNING for an online capture");
      }
      // A group creates exactly two member backup objects. Group-wrapper
      // accounting is separately proved by the primary before live approval.
      if (
        backupCount(current.allBackupCount) + 2 > ceiling(policy, current)
      ) {
        throw new Error(
          "Two free backup slots are unavailable at initial creation check",
        );
      }
      if (candidateGroupIds(current, journal.suffix).length === 0) {
        await proveRetrySourceIdle("planned");
      }
      await save("backing-up");
    }

    if (journal.phase === "backing-up") {
      const current = await snapshot();
      if (current.instanceState !== "RUNNING") {
        throw new Error("Source must remain RUNNING for an online capture");
      }
      let groupBackupId = reconcileBackupGroupCreation(
        policy,
        journal,
        current,
      );
      if (
        journal.requiresSourceIdleProof === true && groupBackupId &&
        journal.volumeGroupBackupIntent !== true && !journal.volumeGroupBackupId
      ) {
        throw new OnlineBackupBlockedError(
          "Unbound OCI group present before Oracle retry create",
          "backing-up",
        );
      }
      if (!groupBackupId) {
        if (!hasNoBackupCaptureEffects(journal)) {
          throw new OnlineBackupBlockedError(
            "Backup journal has unresolved capture effects",
            "backing-up",
          );
        }
        const limit = ceiling(policy, current);
        if (backupCount(current.allBackupCount) + 2 > limit) {
          throw new Error("Backup allowance changed before group creation");
        }
        if (resumePhase === "backing-up") {
          await proveRetrySourceIdle("backing-up");
        }
        if (
          (journal.scheduledClaim || journal.reopenedAttempt) &&
          !control.beforeCapture
        ) {
          throw new OnlineBackupBlockedError(
            "Scheduled capture authorization is unavailable",
            "backing-up",
          );
        }
        // The last OCI inventory must follow the slow source observations.
        await proveRetrySourceIdle("backing-up");
        const before = await ops.observeSource();
        continuity(before);
        const authorize = async (inventory: BackupPreCaptureInventory) => {
          if (backupCount(inventory.totals.backups) + 2 > limit) {
            throw new OnlineBackupBlockedError(
              "Backup allowance changed before group creation",
              "backing-up",
            );
          }
          try {
            validateBackupPairForPolicy(
              inventory,
              policy.acceptedPair,
              policy.source,
              policy,
            );
          } catch {
            throw new OnlineBackupBlockedError(
              "OCI_PRECAPTURE_PAIR_UNPROVED",
              "backing-up",
            );
          }
          const checkDeadline = await control.beforeCapture?.(
            journal,
            inventory,
          );
          checkDeadline?.();
        };
        groupBackupId = await ops.createBackupGroup(
          journal.suffix,
          async (inventory) => {
            await authorize(inventory);
            // The final reads and authorization precede the durable intent.
            // A lost CREATE response keeps it for exact reconciliation.
            journal.sourceContinuityBeforeCapture = structuredClone(before);
            journal.volumeGroupBackupIntent = true;
            await save();
            return {
              authorize,
              withdrawUnsent: () => {
                journal.volumeGroupBackupIntent = false;
              },
            };
          },
        );
        if (!validId(groupBackupId)) {
          throw new Error("OCI returned no group backup ID");
        }
        journal.volumeGroupBackupId = groupBackupId;
        await save();
      } else if (journal.volumeGroupBackupId !== groupBackupId) {
        journal.volumeGroupBackupIntent = true;
        journal.volumeGroupBackupId = groupBackupId;
        await save();
      }
      const before = journal.sourceContinuityBeforeCapture;
      if (!before) throw new Error("Pre-capture source continuity is absent");
      continuity(before, true);
      await ops.waitBackupGroup(groupBackupId);
      const available = await snapshot();
      const identity = captureIdentityFromSnapshot(
        policy,
        available,
        groupBackupId,
        journal.suffix,
      );
      const after = await ops.observeSource();
      continuity(after);
      if (!sameContinuity(before, after)) {
        throw new Error(
          "Source boot or service invocation changed during capture",
        );
      }
      journal.volumeGroupBackupId = groupBackupId;
      journal.captureIdentity = identity;
      journal.bootId = identity.bootBackupId;
      journal.rootId = identity.rootBackupId;
      journal.sourceContinuityAfterCapture = structuredClone(after);
      await save("pair-available");
    }

    if (journal.phase === "pair-available") {
      const pair = replacement(journal);
      const current = await snapshot();
      validateBackupPairForPolicy(current, pair, policy.source, policy);
      const after = journal.sourceContinuityAfterCapture;
      if (after) {
        continuity(after, true);
        const now = await ops.observeSource();
        continuity(now);
        if (!sameContinuity(after, now)) {
          throw new Error(
            "Source boot or service invocation changed after capture",
          );
        }
      }
      await ops.acceptSource();
      if (after) {
        const accepted = await ops.observeSource();
        continuity(accepted);
        if (!sameContinuity(after, accepted)) {
          throw new Error(
            "Source boot or service invocation changed during acceptance",
          );
        }
      }
      journal.sourceAcceptedAtUtc = ops.now().toISOString();
      await save("source-accepted");
    }

    if (journal.phase === "source-accepted") {
      if (policy.retainPreviousPair) {
        await save("complete");
        return;
      }
      await save("retiring");
    }

    if (journal.phase === "retiring") {
      if (policy.retainPreviousPair) {
        throw new OnlineBackupBlockedError(
          "ORACLE_RETIREMENT_APPROVAL_UNPROVED",
          "retiring",
        );
      }
      const current = await snapshot(true);
      const acceptedCycle = structuredClone(journal);
      validateRetirementSuccessor(current, acceptedCycle, policy, ops.now());
      if (current.instanceState !== "RUNNING") {
        throw new Error("Source is not running during retention");
      }
      const retirement: BackupRetirement = {
        acceptedCycle,
        authorize: control.authorizeRetirement,
      };
      if (journal.previousPair.volumeGroupBackupId) {
        await ops.deleteBackupGroup(journal.previousPair.volumeGroupBackupId, {
          bootId: journal.previousPair.bootId,
          rootId: journal.previousPair.rootId,
        }, retirement);
      } else {
        for (const kind of ["boot", "root"] as const) {
          const beforeDelete = await snapshot(true);
          validateRetirementSuccessor(
            beforeDelete,
            acceptedCycle,
            policy,
            ops.now(),
          );
          await ops.deleteBackup(
            kind,
            kind === "boot"
              ? journal.previousPair.bootId
              : journal.previousPair.rootId,
            retirement,
          );
        }
      }
      const remaining = await snapshot(true);
      validateRetirementSuccessor(remaining, acceptedCycle, policy, ops.now());
      for (
        const id of [journal.previousPair.bootId, journal.previousPair.rootId]
      ) {
        if (memberFor(remaining, id)) {
          throw new Error("Previous backup member remains after retention");
        }
      }
      if (
        journal.previousPair.volumeGroupBackupId &&
        (remaining.volumeGroupBackups ?? []).some((item) =>
          item.id === journal.previousPair.volumeGroupBackupId
        )
      ) throw new Error("Previous group backup remains after retention");
      await save("complete");
    }
  } catch (error) {
    const attemptedPhase = failureResumePhase ?? resumePhase;
    const serviceRetry = error instanceof SourceServiceContinuityError &&
      (attemptedPhase === "planned" || attemptedPhase === "backing-up") &&
      hasNoBackupCaptureEffects(journal);
    if (serviceRetry) journal.requiresSourceIdleProof = true;
    const retryable = (error instanceof OnlineBackupRetryableError &&
      (error.resumePhase === undefined ||
        error.resumePhase === attemptedPhase)) || serviceRetry;
    journal.failure = failureText(error);
    journal.retry = retryForFailure(
      retryBeforeAttempt,
      ops.now().getTime(),
      attemptedPhase,
      retryable ? "retryable" : "blocked",
    );
    try {
      await save("failed");
    } catch (writeError) {
      throw new AggregateError(
        [error, writeError],
        "Online backup failed and its journal could not be persisted",
      );
    }
    // There is intentionally no source-recovery call here. The online path
    // never stops the source, so an online failure leaves it running.
    throw error;
  }
}
