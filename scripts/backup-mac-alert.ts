import { withBackupLock } from "./backup-lock.ts";
import { readPrivateJson, writePrivateJson } from "./oci.ts";
import {
  B2_CATALOG_DAMAGED_ALERT,
  B2_RETENTION_ORPHAN_ALERT,
  retentionAlertSummary,
  validateRetentionSummary,
} from "./backup-v2-retention-report.ts";
import type { BackupV2RetentionSummary } from "./backup-v2-retention.ts";
import {
  backblazeReportExplanation,
  type BackblazeReportReason,
  backblazeReportReason,
  type BackblazeRetryReport,
  backblazeRetryReport,
  backupReportErrorReason,
  backupReportInvocationId,
  backupReportProvenance,
  knownBackupReportReason,
  oracleFailureReportReason,
  type OracleRetryAlertBinding,
  ScheduledOracleRetryError,
  type ScheduledReportProducer,
} from "./backup-v2-report-reasons.ts";
import {
  backupV2ByteSize,
  type BackupV2FreeSpaceFailure,
  backupV2FreeSpaceFailure,
} from "./backup-v2-capacity.ts";
import { CYCLE_SUFFIX } from "./scheduled-claim-custody.ts";

export const DEFAULT_ALERT_DESTINATION = "https://ntfy.pavlovcik.com/alerts";
export const ALERT_REMINDER_MS = 6 * 60 * 60_000;
export const ALERT_RETRY_MS = 15 * 60_000;
const ALERT_DELIVERY_TIMEOUT_MS = 10_000;
const MAX_DELIVERIES_PER_RUN = 4;
const MAX_DAMAGED_GENERATIONS_PER_ALERT = 16;
const MAX_RECEIPT_BYTES = 8192;
const CLAIM_CUSTODY_OVERDUE = "SCHEDULED_CLAIM_CUSTODY_OVERDUE";

const streams = [
  "oracle-scheduled",
  "backblaze-scheduled",
  "oracle-watchdog",
  "backblaze-watchdog",
  "backblaze-retention",
  "backblaze-catalog-verification",
  "backblaze-catalog-integrity",
] as const;

const reasons = [
  "ACCEPTANCE_WINDOW_EXPIRED",
  "BACKUP_FAILED",
  "BACKUP_OVERDUE",
  "BACKUP_BLOCKED_RECONCILIATION",
  "BACKUP_RETRY_BLOCKED",
  "BACKUP_RETRY_COOLDOWN",
  "BACKUP_RETRY_DUE",
  "BACKUP_RETRY_METADATA_INVALID",
  "BACKUP_RETRY_WAITING",
  "BACKUP_STALLED",
  "B2_BACKUP_FAILED",
  "B2_BACKUP_GATE_HELD",
  "B2_BACKUP_SOURCE_FREE_SPACE",
  "B2_BACKUP_GATE_UNKNOWN",
  "B2_BACKUP_MISSING",
  "B2_BACKUP_STALE",
  "B2_CANCELLATION_BLOCKED",
  "B2_PERIOD_MISSED",
  "B2_PROGRESS_BEHIND_SCHEDULE",
  "B2_PROGRESS_FAILED",
  "B2_PROGRESS_STALLED",
  "B2_RETENTION_BLOCKED",
  "B2_RETENTION_LAUNCH_FAILED",
  "B2_RETENTION_PLAN_STALLED",
  "B2_RETENTION_REPORT_AVAILABLE",
  "B2_RETENTION_SOURCE_FREE_SPACE",
  B2_RETENTION_ORPHAN_ALERT,
  B2_CATALOG_DAMAGED_ALERT,
  "B2_WATCHDOG_CHECK_FAILED",
  "SCHEDULE_CLAIM_RECONCILIATION_REQUIRED",
  "SCHEDULED_CLAIM_OWNER_LIVE",
  "SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE",
  "SCHEDULED_CLAIM_CUSTODY_OVERDUE",
  "SCHEDULED_WINDOW_MISSED",
  "SCHEDULED_BACKUP_FAILED",
  "SCHEDULE_NOT_CONFIGURED",
  "WATCHDOG_CHECK_FAILED",
] as const;

type AlertStream = typeof streams[number];
type AlertReason = typeof reasons[number];
export type BackupAlertOutcome = AlertReason | "HEALTHY" | "DEFERRED";

interface RetentionAlertEvidence {
  transactionId: string;
  summary: BackupV2RetentionSummary;
  damagedTotal?: number;
}

export interface BackupAlertObservation {
  stream: AlertStream;
  outcome: BackupAlertOutcome;
  retention?: RetentionAlertEvidence;
  reportReason?: BackblazeReportReason;
  freeSpace?: BackupV2FreeSpaceFailure;
  oracleRetry?: OracleRetryAlertBinding;
  captureRetry?: BackblazeRetryReport;
  outstandingDamage?: { captureIds: string[]; total: number };
  invocationId?: string;
  stopPost?: true;
}

interface AlertRecord {
  id: string;
  status: string;
  healthy: boolean;
  observedAtUtc: string;
  attempts: number;
  stream?: AlertStream;
  lastAttemptAtUtc?: string;
  deliveredAtUtc?: string;
  retention?: RetentionAlertEvidence;
  reportReason?: BackblazeReportReason;
  freeSpace?: BackupV2FreeSpaceFailure;
  oracleRetry?: OracleRetryAlertBinding;
  captureRetry?: BackblazeRetryReport;
  outstandingDamage?: BackupAlertObservation["outstandingDamage"];
  invocationId?: string;
}

interface AlertLedger {
  records: AlertRecord[];
}

export interface BackupAlertDelivery {
  notificationConfigured: boolean;
  notificationSent: boolean;
  pendingAlerts: number;
  notificationError?: "NTFY_DESTINATION_INVALID" | "NTFY_DELIVERY_FAILED";
}

type AlertNotifier = (
  observations: readonly BackupAlertObservation[],
) => Promise<BackupAlertDelivery>;

interface ScheduledAlertContext {
  invocationId?: string;
  write?: typeof writePrivateJson;
}

export function backupAlertReason(
  status: unknown,
  fallback: AlertReason,
): AlertReason {
  const code = typeof status === "string" ? status.split(":", 1)[0] : undefined;
  return reasons.find((reason) => reason === code) ?? fallback;
}

export function backblazeScheduledOutcome(
  report: Parameters<typeof backupRetentionAlert>[0] & {
    reportWriteError?: unknown;
    captureRetry?: unknown;
  },
): BackupAlertOutcome {
  if (report.reportWriteError) return "B2_BACKUP_FAILED";
  const reportStatus = typeof report.status === "string" ? report.status : "";
  const [status] = reportStatus.split(":", 1);
  if (status === B2_CATALOG_DAMAGED_ALERT) return "B2_BACKUP_FAILED";
  if (report.retention && backupRetentionAlert(report)) {
    return report.healthy === true ? "HEALTHY" : "DEFERRED";
  }
  if (report.healthy === true) return "HEALTHY";
  if (report.reason === "B2_BACKUP_SOURCE_FREE_SPACE") {
    return "B2_BACKUP_SOURCE_FREE_SPACE";
  }
  if (
    [
      "B2_BACKUP_IDLE",
      "REQUESTED",
      "WORKER_SETTLED",
      "VERIFY_REQUESTED",
      "VERIFY_SETTLED",
    ].includes(status)
  ) return "DEFERRED";
  if (status === "CANCELLATION_BLOCKED") return "B2_CANCELLATION_BLOCKED";
  if (status.startsWith("B2_RETENTION_")) return "B2_RETENTION_BLOCKED";
  if (status === "B2_SKIPPED") {
    return backupAlertReason(
      reportStatus.slice("B2_SKIPPED:".length),
      "B2_BACKUP_FAILED",
    );
  }
  return backupAlertReason(status, "B2_BACKUP_FAILED");
}

export function backupRetentionAlert(
  report: {
    status?: unknown;
    retentionStatus?: unknown;
    retentionTransactionId?: unknown;
    retention?: unknown;
    healthy?: unknown;
    reason?: unknown;
    freeSpace?: unknown;
  },
  stream: "backblaze-retention" | "backblaze-catalog-verification" =
    "backblaze-retention",
): BackupAlertObservation | undefined {
  const status = report.retentionStatus ?? report.status;
  const txn = report.retentionTransactionId;
  const failed = typeof status === "string" &&
    status.startsWith("B2_RETENTION_") &&
    report.healthy === false &&
    report.reason !== "B2_RETENTION_RECONCILIATION_PENDING";
  const reportReason = failed
    ? backblazeReportReason(
      report.reason,
      "B2_RETENTION_STATUS_UNPROVED",
    )
    : undefined;
  const freeSpace = failed
    ? backupV2FreeSpaceFailure(report.freeSpace)
    : undefined;
  const failureOutcome = reportReason === "B2_RETENTION_SOURCE_FREE_SPACE" ||
      reportReason === "B2_RETENTION_PLAN_STALLED" ||
      reportReason === "B2_RETENTION_LAUNCH_FAILED"
    ? reportReason
    : "B2_RETENTION_BLOCKED";
  if (
    typeof txn !== "string" ||
    !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(txn) ||
    typeof status !== "string" ||
    ![
      "B2_RETENTION_EXECUTE_COMPLETE",
      "B2_RETENTION_EXECUTE_PARTIAL",
      "B2_RETENTION_PLAN_ONLY",
      "B2_RETENTION_PLAN_BLOCKED",
      "B2_RETENTION_CATALOG_VERIFIED",
      B2_RETENTION_ORPHAN_ALERT,
      B2_CATALOG_DAMAGED_ALERT,
    ].includes(status)
  ) {
    return failed
      ? {
        stream,
        outcome: failureOutcome,
        reportReason,
        ...(freeSpace ? { freeSpace } : {}),
      }
      : undefined;
  }
  let summary: BackupV2RetentionSummary;
  try {
    summary = validateRetentionSummary(report.retention);
  } catch {
    return {
      stream,
      outcome: failed ? failureOutcome : "B2_RETENTION_BLOCKED",
      reportReason: reportReason ?? "B2_REPORT_INVALID",
      ...(freeSpace ? { freeSpace } : {}),
    };
  }
  return {
    stream,
    outcome: failed
      ? failureOutcome
      : summary.damagedCaptureIds.length
      ? B2_CATALOG_DAMAGED_ALERT
      : status === B2_RETENTION_ORPHAN_ALERT
      ? B2_RETENTION_ORPHAN_ALERT
      : summary.blockReason || status.endsWith("_PARTIAL")
      ? "B2_RETENTION_BLOCKED"
      : "B2_RETENTION_REPORT_AVAILABLE",
    retention: { transactionId: txn, summary },
    ...(reportReason ? { reportReason } : {}),
    ...(freeSpace ? { freeSpace } : {}),
  };
}

export function outstandingBackblazeDamageAlert(
  captureIds: readonly string[],
): BackupAlertObservation | undefined {
  const ids = captureIds.filter((id) =>
    /^generation-[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(id)
  ).sort();
  if (!ids.length) return undefined;
  return {
    stream: "backblaze-catalog-integrity",
    outcome: B2_CATALOG_DAMAGED_ALERT,
    reportReason: "DAMAGED_ACCEPTED_GENERATION",
    outstandingDamage: {
      captureIds: ids.slice(0, MAX_DAMAGED_GENERATIONS_PER_ALERT),
      total: ids.length,
    },
  };
}

function isAlertStream(value: unknown): value is AlertStream {
  return streams.some((stream) => stream === value);
}

function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

export function backupAlertDestination(value?: unknown): URL {
  if (value === undefined) return new URL(DEFAULT_ALERT_DESTINATION);
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Backup notification destination format is invalid");
  }
  const { destination, approvedAtUtc } = value as {
    destination?: unknown;
    approvedAtUtc?: unknown;
  };
  if (destination === "nv@m1.local" && isTimestamp(approvedAtUtc)) {
    return new URL(DEFAULT_ALERT_DESTINATION);
  }
  if (typeof destination !== "string") {
    throw new Error("Backup notification destination is missing");
  }
  const endpoint = new URL(destination);
  if (
    endpoint.protocol !== "https:" || endpoint.username || endpoint.password ||
    endpoint.search || endpoint.hash ||
    !/^\/[A-Za-z0-9_-]{1,64}$/.test(endpoint.pathname)
  ) throw new Error("Backup notifications require an HTTPS ntfy topic URL");
  return endpoint;
}

async function readLedger(path: string): Promise<AlertLedger> {
  let ledger: AlertLedger;
  try {
    ledger = await readPrivateJson(path);
  } catch (error) {
    if (!(error instanceof Deno.errors.NotFound)) throw error;
    return { records: [] };
  }
  if (
    !Array.isArray(ledger?.records) ||
    !ledger.records.every((record) =>
      record && typeof record.id === "string" &&
      typeof record.status === "string" &&
      typeof record.healthy === "boolean" &&
      isTimestamp(record.observedAtUtc) &&
      Number.isSafeInteger(record.attempts) && record.attempts >= 0 &&
      (record.stream === undefined || isAlertStream(record.stream)) &&
      (record.deliveredAtUtc === undefined ||
        isTimestamp(record.deliveredAtUtc)) &&
      (record.lastAttemptAtUtc === undefined ||
        isTimestamp(record.lastAttemptAtUtc))
    )
  ) throw new Error("Backup alert ledger is invalid");
  return ledger;
}

function retryBinding(value?: OracleRetryAlertBinding) {
  return value && typeof value.suffix === "string" &&
      CYCLE_SUFFIX.test(value.suffix) && isTimestamp(value.updatedAtUtc)
    ? { suffix: value.suffix, updatedAtUtc: value.updatedAtUtc }
    : undefined;
}

function sameRetry(a: OracleRetryAlertBinding, b?: OracleRetryAlertBinding) {
  return b !== undefined && a.suffix === b.suffix &&
    a.updatedAtUtc === b.updatedAtUtc;
}

/** Observe the scheduler's exact dynamic blocker only while the journal still
 * carries that attempt. A watcher's own evidence remains the fallback. */
export async function latestScheduledOracleRetryReason(
  binding: OracleRetryAlertBinding,
  now: Date,
  path = ".private/backup-alerts.json",
): Promise<BackblazeReportReason | undefined> {
  if (!retryBinding(binding)) return undefined;
  try {
    const { records } = await readLedger(path);
    const record = records.findLast((item) =>
      item.stream === "oracle-scheduled"
    );
    const observed = Date.parse(record?.observedAtUtc ?? "");
    if (
      record?.healthy === false && sameRetry(binding, record.oracleRetry) &&
      observed >= Date.parse(binding.updatedAtUtc) && observed <= now.getTime()
    ) return knownBackupReportReason(record.reportReason);
  } catch { /* A missing or unreadable ledger never supplies a diagnosis. */ }
  return undefined;
}

async function readDestination(path: string): Promise<URL> {
  let value: unknown;
  try {
    value = await readPrivateJson(path);
  } catch (error) {
    if (!(error instanceof Deno.errors.NotFound)) throw error;
  }
  return backupAlertDestination(value);
}

function updateLedger(
  ledger: AlertLedger,
  observations: readonly BackupAlertObservation[],
  now: Date,
): boolean {
  let updated = false;
  for (
    const {
      stream,
      outcome,
      retention,
      reportReason,
      freeSpace,
      oracleRetry,
      captureRetry,
      outstandingDamage,
      invocationId: rawInvocationId,
      stopPost,
    } of observations
  ) {
    if (outcome === "DEFERRED") continue;
    if (
      retention &&
      (stream === "backblaze-retention" ||
        stream === "backblaze-catalog-verification")
    ) {
      const proposed = retention;
      const summary = validateRetentionSummary(proposed.summary),
        damagedTotal = summary.damagedCaptureIds.length;
      for (
        let offset = 0;
        offset < Math.max(damagedTotal, 1);
        offset += MAX_DAMAGED_GENERATIONS_PER_ALERT
      ) {
        const batch = {
          ...summary,
          damagedCaptureIds: summary.damagedCaptureIds.slice(
            offset,
            offset + MAX_DAMAGED_GENERATIONS_PER_ALERT,
          ),
        };
        const previous = ledger.records.findLast((record) =>
          record.stream === stream &&
          record.retention?.transactionId === proposed.transactionId &&
          record.status === outcome &&
          JSON.stringify(record.retention.summary) === JSON.stringify(batch)
        );
        const reminderDue = (outcome === B2_RETENTION_ORPHAN_ALERT ||
          outcome === B2_CATALOG_DAMAGED_ALERT ||
          outcome === "B2_RETENTION_BLOCKED") &&
          previous?.deliveredAtUtc !== undefined &&
          now.getTime() - Date.parse(previous.deliveredAtUtc) >=
            ALERT_REMINDER_MS;
        if (previous && !reminderDue) continue;
        ledger.records.push({
          id: crypto.randomUUID(),
          stream,
          status: outcome,
          healthy: outcome === "B2_RETENTION_REPORT_AVAILABLE",
          observedAtUtc: now.toISOString(),
          attempts: 0,
          retention: {
            transactionId: proposed.transactionId,
            summary: batch,
            damagedTotal,
          },
          ...(reportReason ? { reportReason } : {}),
          ...(freeSpace ? { freeSpace } : {}),
        });
        updated = true;
      }
      continue;
    }
    const previous = ledger.records.findLast((record) =>
      record.stream === stream
    );
    const healthy = outcome === "HEALTHY";
    const invocationId =
      stream === "oracle-scheduled" || stream === "backblaze-scheduled"
        ? backupReportInvocationId(rawInvocationId)
        : undefined;
    // The main entry point already reported this exact failed invocation.
    // Let delivery retry any pending record without recording another failure.
    if (
      stopPost && invocationId && previous?.healthy === false &&
      previous.invocationId === invocationId
    ) continue;
    const binding = stream === "oracle-scheduled"
      ? retryBinding(oracleRetry)
      : undefined;
    const retry = stream === "backblaze-scheduled" && !healthy
      ? backblazeRetryReport(captureRetry)
      : undefined;
    const diagnostic = knownBackupReportReason(reportReason);
    const status = healthy
      ? "BACKUP_RECOVERED"
      : !stopPost && previous?.status === CLAIM_CUSTODY_OVERDUE
      ? CLAIM_CUSTODY_OVERDUE
      : outcome;
    const escalation = status === CLAIM_CUSTODY_OVERDUE &&
      previous?.status !== CLAIM_CUSTODY_OVERDUE;
    const due = !healthy && previous?.deliveredAtUtc !== undefined &&
      now.getTime() - Date.parse(previous.deliveredAtUtc) >= ALERT_REMINDER_MS;
    const transition = previous
      ? previous.healthy !== healthy ||
        (diagnostic !== undefined || stopPost) &&
          diagnostic !== previous.reportReason ||
        stopPost && status !== previous.status ||
        retry !== undefined &&
          JSON.stringify(retry) !== JSON.stringify(previous.captureRetry) ||
        freeSpace !== undefined &&
          JSON.stringify(freeSpace) !== JSON.stringify(previous.freeSpace) ||
        outstandingDamage !== undefined &&
          JSON.stringify(outstandingDamage) !==
            JSON.stringify(previous.outstandingDamage)
      : !healthy;
    if (!transition && !escalation && !due) continue;
    ledger.records.push({
      id: crypto.randomUUID(),
      stream,
      status,
      healthy,
      observedAtUtc: now.toISOString(),
      attempts: 0,
      ...(diagnostic ? { reportReason: diagnostic } : {}),
      ...(freeSpace ? { freeSpace } : {}),
      ...(binding ? { oracleRetry: binding } : {}),
      ...(retry ? { captureRetry: retry } : {}),
      ...(outstandingDamage ? { outstandingDamage } : {}),
      ...(invocationId ? { invocationId } : {}),
    });
    updated = true;
  }
  return updated;
}

async function publishAlert(
  destination: URL,
  record: AlertRecord,
  request: typeof fetch,
): Promise<boolean> {
  const service = record.stream ?? "backup-watchdog";
  const reason = record.healthy && !record.retention
    ? "BACKUP_RECOVERED"
    : backupAlertReason(record.status, "WATCHDOG_CHECK_FAILED");
  const timestamp = new Date(record.observedAtUtc).toISOString();
  const summary = record.retention
    ? validateRetentionSummary(record.retention.summary)
    : undefined;
  const priorDamage = record.outstandingDamage;
  const damage = Array.isArray(priorDamage?.captureIds)
    ? outstandingBackblazeDamageAlert(priorDamage.captureIds)?.outstandingDamage
    : undefined;
  const damaged = summary?.damagedCaptureIds ?? damage?.captureIds ?? [];
  const total = record.retention?.damagedTotal ?? priorDamage?.total;
  const reportReason = knownBackupReportReason(record.reportReason);
  const retry = backblazeRetryReport(record.captureRetry);
  const freeSpace = backupV2FreeSpaceFailure(record.freeSpace);
  const message = [
    `${service} ${reason} ${timestamp}`,
    ...(reportReason
      ? [
        `${reportReason} ${backblazeReportExplanation(reportReason).message}`,
      ]
      : []),
    ...(retry
      ? [
        `Weekly capture attempt ${retry.attempts} (${retry.periodKey}). Earliest retry ${retry.nextAttemptAtUtc}.`,
      ]
      : []),
    ...(freeSpace
      ? [
        `VPS free space ${
          backupV2ByteSize(freeSpace.availableBytes)
        } (${freeSpace.availableBytes} bytes); required ${
          backupV2ByteSize(freeSpace.requiredBytes)
        } (${freeSpace.requiredBytes} bytes).`,
      ]
      : []),
    ...(summary ? [retentionAlertSummary(summary)] : []),
    ...(damaged.length
      ? [
        `Damaged accepted generations (${
          Number.isSafeInteger(total) ? total : damaged.length
        }) include ${damaged.join(", ")}`,
      ]
      : []),
  ].join("\n");
  const response = await request(destination, {
    method: "POST",
    redirect: "error",
    signal: AbortSignal.timeout(ALERT_DELIVERY_TIMEOUT_MS),
    headers: {
      Title: "VPS backups",
      "Content-Type": "text/plain",
      ...(damaged.length ? { Priority: "5" } : {}),
    },
    body: message,
  });
  const reader = response.body?.getReader();
  if (!reader) return false;
  try {
    if (!response.ok) return false;
    const decoder = new TextDecoder();
    let size = 0, receipt = "";
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > MAX_RECEIPT_BYTES) return false;
      receipt += decoder.decode(value, { stream: true });
    }
    const value = JSON.parse(receipt + decoder.decode());
    return value?.event === "message" &&
      value.topic === destination.pathname.slice(1) &&
      typeof value.id === "string" && value.id.length > 0 &&
      value.message === message;
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

/** Preserve alerts before reading delivery configuration or contacting ntfy.
 * All existing scheduled invocations can retry undelivered records. */
export async function notifyBackupAlerts(
  observations: readonly BackupAlertObservation[],
  { now = new Date(), request = fetch, stateDirectory = ".private" }: {
    now?: Date;
    request?: typeof fetch;
    stateDirectory?: string;
  } = {},
): Promise<BackupAlertDelivery> {
  const ledgerPath = `${stateDirectory}/backup-alerts.json`;
  const lockPath = `${stateDirectory}/backup-alerts.lock`;
  const configPath = `${stateDirectory}/backup-notification.json`;
  return await withBackupLock(lockPath, async () => {
    const ledger = await readLedger(ledgerPath);
    if (updateLedger(ledger, observations, now)) {
      await writePrivateJson(ledgerPath, ledger);
    }
    const pending = ledger.records.filter((record) => !record.deliveredAtUtc);
    let destination: URL;
    try {
      destination = await readDestination(configPath);
    } catch {
      return {
        notificationConfigured: false,
        notificationSent: false,
        pendingAlerts: pending.length,
        notificationError: "NTFY_DESTINATION_INVALID",
      };
    }
    const result: BackupAlertDelivery = {
      notificationConfigured: true,
      notificationSent: false,
      pendingAlerts: pending.length,
    };
    const blockedStreams = new Set<AlertStream | undefined>();
    let attempts = 0;
    for (const record of pending) {
      if (attempts >= MAX_DELIVERIES_PER_RUN) break;
      if (blockedStreams.has(record.stream)) continue;
      const elapsed = record.lastAttemptAtUtc === undefined
        ? Infinity
        : now.getTime() - Date.parse(record.lastAttemptAtUtc);
      if (elapsed >= 0 && elapsed < ALERT_RETRY_MS) {
        blockedStreams.add(record.stream);
        continue;
      }
      attempts++;
      record.attempts++;
      record.lastAttemptAtUtc = now.toISOString();
      await writePrivateJson(ledgerPath, ledger);
      const delivered = await publishAlert(destination, record, request).catch(
        () => false,
      );
      if (!delivered) {
        result.notificationError = "NTFY_DELIVERY_FAILED";
        blockedStreams.add(record.stream);
        continue;
      }
      record.deliveredAtUtc = now.toISOString();
      await writePrivateJson(ledgerPath, ledger);
      result.notificationSent = true;
      result.pendingAlerts--;
    }
    return result;
  });
}

async function reportScheduledObservation(
  observation: BackupAlertObservation,
  notify: AlertNotifier,
  log: (message: string) => void,
  extra?: BackupAlertObservation,
): Promise<void> {
  try {
    const delivery = await notify(extra ? [observation, extra] : [observation]);
    if (delivery.notificationError) log(delivery.notificationError);
  } catch {
    log("BACKUP_ALERT_RECORD_FAILED");
  }
}

function scheduledDiagnosticPath(stream: ScheduledReportProducer): string {
  return `.private/reports/${stream}-diagnostic.json`;
}

async function saveScheduledDiagnostic(
  observation: BackupAlertObservation & { stream: ScheduledReportProducer },
  write = writePrivateJson,
): Promise<void> {
  const {
    stream,
    outcome,
    reportReason,
    freeSpace,
    oracleRetry,
    captureRetry,
  } = observation;
  if (
    !observation.invocationId ||
    (stream === "oracle-scheduled" &&
      (outcome === "HEALTHY" || outcome === "DEFERRED"))
  ) return;
  await write(scheduledDiagnosticPath(stream), {
    ...backupReportProvenance(stream, observation.invocationId),
    status: outcome,
    healthy: outcome === "HEALTHY",
    reason: knownBackupReportReason(reportReason),
    freeSpace: backupV2FreeSpaceFailure(freeSpace),
    oracleRetry: retryBinding(oracleRetry),
    captureRetry: backblazeRetryReport(captureRetry),
  });
}

/** The scheduled producer records this before publishing shared health. */
export function saveBackblazeScheduledDiagnostic(
  report: Parameters<typeof backblazeScheduledOutcome>[0],
  invocation: unknown,
  write: typeof writePrivateJson,
): Promise<void> {
  const outcome = backblazeScheduledOutcome(report);
  return saveScheduledDiagnostic({
    stream: "backblaze-scheduled",
    invocationId: backupReportInvocationId(invocation),
    outcome,
    reportReason: outcome === "HEALTHY" || outcome === "DEFERRED"
      ? undefined
      : knownBackupReportReason(report.reason),
    freeSpace: backupV2FreeSpaceFailure(report.freeSpace),
    captureRetry: backblazeRetryReport(report.captureRetry),
  }, write);
}

/** Report each scheduled entry point outcome after releasing its controller
 * lock. Preserve the controller's exception even if alerting also fails. */
export async function runWithBackupAlert<T>(
  stream: ScheduledReportProducer,
  operation: () => Promise<T>,
  classify: (result: T) => BackupAlertOutcome,
  notify: AlertNotifier = notifyBackupAlerts,
  log: (message: string) => void = console.error,
  extra?: (result: T) => BackupAlertObservation | undefined,
  resultReason?: (result: T) => unknown,
  { invocationId: suppliedInvocationId, write }: ScheduledAlertContext = {},
): Promise<T> {
  const invocationId = backupReportInvocationId(suppliedInvocationId);
  const report = async (
    outcome: BackupAlertOutcome,
    reportReason?: BackblazeReportReason,
    oracleRetry?: OracleRetryAlertBinding,
    extra?: BackupAlertObservation,
    captureRetry?: BackblazeRetryReport,
    freeSpace?: BackupV2FreeSpaceFailure,
  ) => {
    const observation = {
      stream,
      outcome,
      reportReason,
      freeSpace,
      oracleRetry,
      captureRetry,
      invocationId,
    };
    await saveScheduledDiagnostic(observation, write).catch(() =>
      log("BACKUP_ALERT_DIAGNOSTIC_WRITE_FAILED")
    );
    await reportScheduledObservation(observation, notify, log, extra);
  };
  let result: T, outcome: BackupAlertOutcome;
  try {
    result = await operation();
    outcome = classify(result);
  } catch (error) {
    const status = error instanceof Error ? error.message : undefined;
    await report(
      backupAlertReason(status, "SCHEDULED_BACKUP_FAILED"),
      backupReportErrorReason(error) ??
        (stream === "oracle-scheduled"
          ? oracleFailureReportReason(status)
          : undefined),
      error instanceof ScheduledOracleRetryError ? error.binding : undefined,
    );
    throw error;
  }
  await report(
    outcome,
    outcome === "HEALTHY" || outcome === "DEFERRED"
      ? undefined
      : knownBackupReportReason(resultReason?.(result)),
    undefined,
    extra?.(result),
    stream === "backblaze-scheduled" && result && typeof result === "object" &&
      "captureRetry" in result
      ? backblazeRetryReport(result.captureRetry)
      : undefined,
    result && typeof result === "object" && "freeSpace" in result
      ? backupV2FreeSpaceFailure(result.freeSpace)
      : undefined,
  );
  return result;
}

/** ExecStopPost may run after a launcher failure before the entry point can
 * notify. Reuse durable diagnostic evidence without replaying its raw text. */
export async function scheduledStopPostObservation(
  stream: ScheduledReportProducer,
  invocation: unknown,
  read = readPrivateJson,
): Promise<BackupAlertObservation> {
  const invocationId = backupReportInvocationId(invocation);
  const diagnostic = scheduledDiagnosticPath(stream);
  const paths = stream === "backblaze-scheduled"
    ? [diagnostic, ".private/reports/backblaze-file-backup.json"]
    : [diagnostic];
  if (invocationId) {
    for (const path of paths) {
      const report = await read<
        Parameters<typeof backblazeScheduledOutcome>[0] & {
          producer?: unknown;
          invocationId?: unknown;
          oracleRetry?: OracleRetryAlertBinding;
        }
      >(path).catch(() => undefined);
      if (
        report?.producer !== stream || report.invocationId !== invocationId
      ) continue;
      if (
        path === diagnostic &&
        (report.status === "HEALTHY" || report.status === "DEFERRED")
      ) break;
      if (report.healthy !== false) continue;
      const outcome = path === diagnostic
        ? backupAlertReason(
          report.status,
          stream === "backblaze-scheduled"
            ? "B2_BACKUP_FAILED"
            : "SCHEDULED_BACKUP_FAILED",
        )
        : backblazeScheduledOutcome(report);
      if (outcome === "HEALTHY" || outcome === "DEFERRED") continue;
      return {
        stream,
        invocationId,
        outcome,
        reportReason: knownBackupReportReason(report.reason),
        freeSpace: backupV2FreeSpaceFailure(report.freeSpace),
        oracleRetry: stream === "oracle-scheduled"
          ? retryBinding(report.oracleRetry)
          : undefined,
        captureRetry: stream === "backblaze-scheduled"
          ? backblazeRetryReport(report.captureRetry)
          : undefined,
        stopPost: true,
      };
    }
  }
  return {
    stream,
    invocationId,
    outcome: "SCHEDULED_BACKUP_FAILED",
    stopPost: true,
  };
}

if (import.meta.main) {
  const [stream, invocationId] = Deno.args;
  if (
    Deno.args.length > 2 ||
    (stream !== "oracle-scheduled" && stream !== "backblaze-scheduled")
  ) {
    throw new Error("Scheduled backup alert stream is invalid");
  }
  await reportScheduledObservation(
    await scheduledStopPostObservation(stream, invocationId),
    notifyBackupAlerts,
    console.error,
  );
}
