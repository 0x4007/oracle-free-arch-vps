import {
  type BackupV2FailureRecoveryBinding,
  recoverBackupV2Failure,
  recoverBackupV2PrunePlan,
  recoverBackupV2PruneStart,
} from "../../scripts/backup-v2-controller.ts";

export async function runReconcileFailed(
  args: string[],
  recoverPruneStart: typeof recoverBackupV2PruneStart =
    recoverBackupV2PruneStart,
): Promise<string> {
  const [
    mode,
    jobId,
    gateId,
    requestSha256,
    kind,
    sourceRevision,
    invocationId,
    transactionId,
  ] = args;
  if (mode !== "check" && mode !== "settle") {
    throw new Error("Expected exact terminal failure binding");
  }
  if (kind === "prune-start" && args.length === 7) {
    return await recoverPruneStart({
      jobId,
      gateId,
      requestSha256,
      sourceRevision,
      transactionId: args[6]!,
    }, mode === "settle");
  }
  if (kind === "prune" && args.length === 8) {
    return await recoverBackupV2PrunePlan({
      jobId,
      gateId,
      requestSha256,
      sourceRevision,
      invocationId,
      transactionId,
    }, mode === "settle");
  }
  if (args.length !== 7 || (kind !== "worker" && kind !== "verify")) {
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
  return await recoverBackupV2Failure(binding, mode === "settle");
}

if (import.meta.main) {
  const kind = Deno.args[4];
  try {
    console.log(await runReconcileFailed(Deno.args));
  } catch {
    console.error(
      kind === "prune"
        ? "B2_EXACT_PRUNE_RECOVERY_REFUSED"
        : kind === "prune-start"
        ? "B2_EXACT_PRUNE_START_RECOVERY_REFUSED"
        : "B2_EXACT_FAILURE_RECOVERY_REFUSED",
    );
    Deno.exitCode = 1;
  }
}
