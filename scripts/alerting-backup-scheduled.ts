/** Pi systemd entry point. Alerting stays outside the immutable B2 closure. */
import {
  backupAlertReason,
  notifyBackupAlerts,
  runWithBackupAlert,
} from "./backup-mac-alert.ts";
import {
  backupReportErrorReason,
  oracleFailureReportReason,
} from "./backup-v2-report-reasons.ts";
import { runScheduledBackup } from "./backup-scheduled.ts";
import { redactOcid } from "./oci.ts";

export async function runAlertingScheduledBackup(
  run = runScheduledBackup,
  notify = notifyBackupAlerts,
  invocationId?: string,
): ReturnType<typeof runScheduledBackup> {
  return await runWithBackupAlert(
    "oracle-scheduled",
    run,
    (outcome) => outcome,
    notify,
    undefined,
    undefined,
    undefined,
    { invocationId },
  );
}

if (import.meta.main) {
  try {
    await runAlertingScheduledBackup(undefined, undefined, Deno.args[0]);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const reason = backupReportErrorReason(error) ??
      oracleFailureReportReason(message);
    if (reason) {
      console.error(
        backupAlertReason(message, "SCHEDULED_BACKUP_FAILED"),
        reason,
      );
    } else console.error(redactOcid(message));
    Deno.exitCode = 1;
  }
}
