/** Pi systemd entry point. Alerting does not belong to the VPS release closure. */
import {
  type BackblazeRunReport,
  runBackblazePiController,
} from "./backblaze-file-backup.ts";
import {
  backblazeScheduledOutcome,
  backupRetentionAlert,
  notifyBackupAlerts,
  runWithBackupAlert,
  saveBackblazeScheduledDiagnostic,
} from "./backup-mac-alert.ts";
import {
  backblazeReportExplanation,
  reasonForBackblazeError,
} from "./backup-v2-report-reasons.ts";

export { backblazeScheduledOutcome };

export async function runScheduledBackblaze(
  run?: () => Promise<BackblazeRunReport>,
  notify = notifyBackupAlerts,
  invocationId?: string,
): Promise<BackblazeRunReport> {
  return await runWithBackupAlert(
    "backblaze-scheduled",
    run ??
      (() =>
        runBackblazePiController(
          "scheduled",
          undefined,
          undefined,
          invocationId,
          (report, write) =>
            saveBackblazeScheduledDiagnostic(report, invocationId, write),
        )),
    backblazeScheduledOutcome,
    notify,
    console.error,
    (report) => {
      const retention = report.maintenance?.retention;
      const catalog = report.maintenance?.catalog;
      return (retention ? backupRetentionAlert(retention) : undefined) ??
        (catalog
          ? backupRetentionAlert(catalog, "backblaze-catalog-verification")
          : undefined);
    },
    (report) => report.reason,
    { invocationId },
  );
}

if (import.meta.main) {
  try {
    const report = await runScheduledBackblaze(
      undefined,
      undefined,
      Deno.args[0],
    );
    console.log(JSON.stringify(report));
    const outcome = backblazeScheduledOutcome(report);
    if (outcome !== "HEALTHY" && outcome !== "DEFERRED") Deno.exitCode = 1;
  } catch (error) {
    console.log(JSON.stringify({
      status: "B2_BACKUP_FAILED",
      healthy: false,
      observedAtUtc: new Date().toISOString(),
      ...backblazeReportExplanation(
        reasonForBackblazeError(error, "B2_BACKUP_STEP_FAILED"),
      ),
    }));
    Deno.exitCode = 1;
  }
}
