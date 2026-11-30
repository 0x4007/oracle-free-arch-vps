import {
  type BackupV2FailureRecoveryBinding,
  recoverBackupV2Failure,
} from "../../scripts/backup-v2-controller.ts";

const [mode, jobId, gateId, requestSha256, kind, sourceRevision, invocationId] =
  Deno.args;
try {
  if (
    Deno.args.length !== 7 || (mode !== "check" && mode !== "settle") ||
    (kind !== "worker" && kind !== "verify")
  ) throw new Error("Expected exact terminal failure binding");
  const binding: BackupV2FailureRecoveryBinding = {
    jobId,
    gateId,
    requestSha256,
    kind,
    sourceRevision,
    invocationId,
  };
  console.log(await recoverBackupV2Failure(binding, mode === "settle"));
} catch {
  console.error("B2_EXACT_FAILURE_RECOVERY_REFUSED");
  Deno.exitCode = 1;
}
