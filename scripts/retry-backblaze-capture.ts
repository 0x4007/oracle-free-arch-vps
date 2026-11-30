import { admitBackupV2CutoverRetry } from "./backup-v2-controller.ts";
import { reasonForBackblazeError } from "./backup-v2-report-reasons.ts";

if (import.meta.main) {
  try {
    const [
      jobId,
      gateId,
      requestSha256,
      kind,
      sourceRevision,
      invocationId,
      periodKey,
      replacementRevision,
    ] = Deno.args;
    if (Deno.args.length !== 8 || (kind !== "worker" && kind !== "verify")) {
      throw new Error(
        "Expected exact failure binding, period and replacement revision",
      );
    }
    console.log(JSON.stringify(
      await admitBackupV2CutoverRetry({
        failure: {
          jobId,
          gateId,
          requestSha256,
          kind,
          sourceRevision,
          invocationId,
        },
        periodKey,
        replacementRevision,
      }),
    ));
  } catch (error) {
    console.error(
      "B2_CUTOVER_RETRY_REFUSED",
      reasonForBackblazeError(error, "B2_BACKUP_ADMISSION_BLOCKED"),
    );
    Deno.exitCode = 1;
  }
}
