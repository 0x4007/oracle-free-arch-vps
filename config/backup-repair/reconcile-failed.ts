import {
  type BackupV2FailureRecoveryBinding,
  recoverBackupV2Failure,
  recoverBackupV2PrunePlan,
} from "../../scripts/backup-v2-controller.ts";

const [
  mode,
  jobId,
  gateId,
  requestSha256,
  kind,
  sourceRevision,
  invocationId,
  transactionId,
] = Deno.args;
try {
  if (mode !== "check" && mode !== "settle") {
    throw new Error("Expected exact terminal failure binding");
  }
  if (kind === "prune" && Deno.args.length === 8) {
    console.log(
      await recoverBackupV2PrunePlan({
        jobId,
        gateId,
        requestSha256,
        sourceRevision,
        invocationId,
        transactionId,
      }, mode === "settle"),
    );
  } else {
    if (Deno.args.length !== 7 || (kind !== "worker" && kind !== "verify")) {
      throw new Error("Expected exact terminal failure binding");
    }
    const binding: BackupV2FailureRecoveryBinding = {
      jobId,
      gateId,
      requestSha256,
      kind,
      sourceRevision,
      invocationId,
    };
    console.log(await recoverBackupV2Failure(binding, mode === "settle"));
  }
} catch {
  console.error(
    kind === "prune"
      ? "B2_EXACT_PRUNE_RECOVERY_REFUSED"
      : "B2_EXACT_FAILURE_RECOVERY_REFUSED",
  );
  Deno.exitCode = 1;
}
