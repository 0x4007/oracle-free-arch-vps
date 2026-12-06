/** Read-only proof for a source prune unit that failed during START before
 * the Pi could bind the gate. The source writes its own ACTIVE gate and the
 * exact invocation directory; this module proves those bytes against the
 * manager's failed invocation without accepting a replacement unit. */
import { createHash } from "node:crypto";
import { BACKUP_V2_LIMITS } from "./backup-v2-profile.ts";
import {
  type BackupV2Gate,
  validateBackupV2Gate,
} from "./backup-v2-runtime-contract.ts";
import { GATE_BACKUP_CGROUP_ROOT } from "./backblaze-controller-contract.ts";

const BACKUP_BASE = "/var/tmp/arch-vps-file-backup";
const STATUS_FILE = "status.json";
const GATE_FILE = "gate.json";
const FAILURE_FILE = "failure.json";
const RESULT_FILE = "result.json";
const NATIVE_FILE = "native-custody.ndjson";
const failureResults = ["timeout", "exit-code", "signal", "oom-kill"] as const;
type FailureResult = typeof failureResults[number];

export interface BackupV2FailedPruneStartProof {
  gate: BackupV2Gate;
  invocationId: string;
  unitResult: FailureResult;
  failure: unknown;
  gateSha256: string;
  failureSha256: string;
}

function invalid(): never {
  throw new Error("Backup v2 failed prune start is unproved");
}
function hash(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}
async function command(
  file: string,
  args: string[],
  maximum = 64 * 1024,
): Promise<string> {
  const result = await new Deno.Command(file, {
    args,
    clearEnv: true,
    env: { PATH: "/usr/bin:/bin" },
    stdout: "piped",
    stderr: "piped",
  }).output();
  const out = new TextDecoder("utf-8", { fatal: true }).decode(result.stdout),
    err = new TextDecoder("utf-8", { fatal: true }).decode(result.stderr);
  if (
    !result.success || err !== "" ||
    new TextEncoder().encode(out).length > maximum
  ) invalid();
  return out;
}
function properties(text: string): Map<string, string> {
  const found = new Map<string, string>();
  for (const line of text.split("\n")) {
    if (!line) continue;
    const at = line.indexOf("=");
    if (at <= 0) invalid();
    const key = line.slice(0, at), value = line.slice(at + 1);
    if (found.has(key)) invalid();
    found.set(key, value);
  }
  return found;
}
function required(props: Map<string, string>, key: string): string {
  const value = props.get(key);
  if (value === undefined) invalid();
  return value;
}
function ownedDirectory(info: Deno.FileInfo): void {
  if (
    !info.isDirectory || info.isSymlink || info.uid !== 0 ||
    info.mode === null || (info.mode & 0o777) !== 0o700
  ) invalid();
}
function ownedFile(info: Deno.FileInfo, maximum: number): void {
  if (
    !info.isFile || info.isSymlink || info.uid !== 0 || info.nlink !== 1 ||
    info.mode === null || (info.mode & 0o777) !== 0o600 ||
    !Number.isSafeInteger(info.size) || info.size < 1 ||
    info.size > maximum
  ) invalid();
}
async function stableRead(
  path: string,
  maximum: number,
): Promise<Uint8Array> {
  const before = await Deno.lstat(path);
  ownedFile(before, maximum);
  const bytes = await Deno.readFile(path);
  const after = await Deno.lstat(path);
  if (
    bytes.length !== before.size || before.dev !== after.dev ||
    before.ino !== after.ino || before.size !== after.size ||
    before.mode !== after.mode || before.uid !== after.uid ||
    before.nlink !== after.nlink
  ) invalid();
  return bytes;
}
async function missing(path: string): Promise<void> {
  try {
    await Deno.lstat(path);
  } catch (error) {
    if (error instanceof Deno.errors.NotFound) return;
    throw error;
  }
  invalid();
}

export async function readBackupV2FailedPruneStart(
  gateInput: BackupV2Gate,
): Promise<BackupV2FailedPruneStartProof> {
  const gate = validateBackupV2Gate(gateInput);
  if (
    gate.kind !== "prune" || gate.state !== "PENDING" ||
    gate.custody !== null
  ) invalid();
  const boot = (await command("/usr/bin/cat", [
    "--",
    "/proc/sys/kernel/random/boot_id",
  ])).trim();
  if (boot !== gate.sourceBootId) invalid();
  const props = properties(
    await command("/usr/bin/systemctl", [
      "show",
      gate.unitName,
      "--no-pager",
      "--property=Id,LoadState,ActiveState,SubState,Result,InvocationID,MainPID,ControlPID,ControlGroup,Job,TasksCurrent,RemainAfterExit",
    ]),
  );
  if (
    required(props, "Id") !== gate.unitName ||
    required(props, "LoadState") !== "loaded" ||
    required(props, "ActiveState") !== "failed" ||
    required(props, "SubState") !== "failed" ||
    required(props, "MainPID") !== "0" ||
    required(props, "ControlPID") !== "0" ||
    required(props, "ControlGroup") !== "" ||
    required(props, "Job") !== ""
  ) invalid();
  const result = required(props, "Result");
  if (!failureResults.includes(result as FailureResult)) invalid();
  const invocationId = required(props, "InvocationID");
  if (!/^[a-f0-9]{32}$/.test(invocationId)) invalid();
  const tasks = required(props, "TasksCurrent");
  if (tasks !== "[not set]" && tasks !== "0") invalid();
  const jobs = await command("/usr/bin/systemctl", [
    "list-jobs",
    "--no-legend",
    "--plain",
    "--no-pager",
  ]);
  if (jobs.includes(gate.unitName)) invalid();
  const capture = gate.envelope.request.captureId;
  if (!/^generation-[a-f0-9-]{36}$/.test(capture)) invalid();
  const directory =
    `${BACKUP_BASE}/${capture}/v2-${gate.gateId}/${invocationId}`;
  for (
    const path of [
      BACKUP_BASE,
      `${BACKUP_BASE}/${capture}`,
      `${BACKUP_BASE}/${capture}/v2-${gate.gateId}`,
      directory,
    ]
  ) {
    ownedDirectory(await Deno.lstat(path));
    if (await Deno.realPath(path) !== path) invalid();
  }
  await missing(`${directory}/${RESULT_FILE}`);
  const gateBytes = await stableRead(
    `${directory}/${GATE_FILE}`,
    BACKUP_V2_LIMITS.controlResponseBytes,
  );
  const statusBytes = await stableRead(
    `${directory}/${STATUS_FILE}`,
    BACKUP_V2_LIMITS.controlResponseBytes,
  );
  const failureBytes = await stableRead(
    `${directory}/${FAILURE_FILE}`,
    BACKUP_V2_LIMITS.controlResponseBytes,
  );
  await stableRead(
    `${directory}/${NATIVE_FILE}`,
    BACKUP_V2_LIMITS.journalBytes,
  );
  let sourceGate: BackupV2Gate;
  try {
    sourceGate = validateBackupV2Gate(
      JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(gateBytes)),
    );
  } catch {
    return invalid();
  }
  if (
    sourceGate.gateId !== gate.gateId || sourceGate.kind !== "prune" ||
    sourceGate.state !== "ACTIVE" || sourceGate.custody === null ||
    sourceGate.sourceBootId !== gate.sourceBootId ||
    sourceGate.custody.unitName !== gate.unitName ||
    sourceGate.custody.invocationId !== invocationId ||
    sourceGate.custody.cgroup !==
      `${GATE_BACKUP_CGROUP_ROOT}/${gate.unitName}` ||
    JSON.stringify(sourceGate.envelope) !== JSON.stringify(gate.envelope) ||
    sourceGate.createdAtUtc !== gate.createdAtUtc
  ) invalid();
  // Status is read here only to reject an inconsistent artifact set before the
  // Pi performs its own full kernel observation. The Pi validates it again.
  let status: unknown;
  try {
    status = JSON.parse(
      new TextDecoder("utf-8", { fatal: true }).decode(statusBytes),
    );
  } catch {
    return invalid();
  }
  const statusRecord = status as Record<string, unknown>;
  if (
    !statusRecord || Array.isArray(statusRecord) ||
    statusRecord.finishedAtUtc !== null || statusRecord.resultSha256 !== null
  ) invalid();
  let failure: unknown;
  try {
    failure = JSON.parse(
      new TextDecoder("utf-8", { fatal: true }).decode(failureBytes),
    );
  } catch {
    return invalid();
  }
  return {
    gate: sourceGate,
    invocationId,
    unitResult: result as FailureResult,
    failure,
    gateSha256: hash(gateBytes),
    failureSha256: hash(failureBytes),
  };
}
/** Bounded read of one exact bound invocation's failure.json. Used only to
 * classify an already-observed source failure; absence is not a failure. */
export async function readBackupV2WorkerFailure(
  gateInput: BackupV2Gate,
): Promise<unknown | null> {
  const gate = validateBackupV2Gate(gateInput);
  if (gate.state !== "ACTIVE" || !gate.custody) invalid();
  const capture = gate.envelope.request.captureId;
  if (!/^generation-[a-f0-9-]{36}$/.test(capture)) invalid();
  const directory =
    `${BACKUP_BASE}/${capture}/v2-${gate.gateId}/${gate.custody.invocationId}`;
  for (
    const path of [
      BACKUP_BASE,
      `${BACKUP_BASE}/${capture}`,
      `${BACKUP_BASE}/${capture}/v2-${gate.gateId}`,
      directory,
    ]
  ) {
    ownedDirectory(await Deno.lstat(path));
    if (await Deno.realPath(path) !== path) invalid();
  }
  try {
    const bytes = await stableRead(
      `${directory}/${FAILURE_FILE}`,
      BACKUP_V2_LIMITS.controlResponseBytes,
    );
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch (error) {
    if (error instanceof Deno.errors.NotFound) return null;
    throw error;
  }
}
/** Prove that the exact launch left no manager entry and no source artifact
 * directory. The caller still proves source idle before abandoning the gate. */
export async function proveBackupV2PruneNeverStarted(
  gateInput: BackupV2Gate,
): Promise<void> {
  const gate = validateBackupV2Gate(gateInput);
  if (
    gate.kind !== "prune" || gate.state !== "PENDING" ||
    gate.custody !== null
  ) invalid();
  const boot = (await command("/usr/bin/cat", [
    "--",
    "/proc/sys/kernel/random/boot_id",
  ])).trim();
  if (boot !== gate.sourceBootId) invalid();
  const props = properties(
    await command("/usr/bin/systemctl", [
      "show",
      gate.unitName,
      "--no-pager",
      "--property=LoadState,ActiveState,SubState,MainPID,ControlPID,ControlGroup,InvocationID,Job",
    ]),
  );
  if (
    required(props, "LoadState") !== "not-found" ||
    required(props, "MainPID") !== "0" ||
    required(props, "ControlPID") !== "0" ||
    required(props, "ControlGroup") !== "" ||
    required(props, "InvocationID") !== "" ||
    required(props, "Job") !== ""
  ) invalid();
  const jobs = await command("/usr/bin/systemctl", [
    "list-jobs",
    "--no-legend",
    "--plain",
    "--no-pager",
  ]);
  if (jobs.includes(gate.unitName)) invalid();
  const capture = gate.envelope.request.captureId;
  if (!/^generation-[a-f0-9-]{36}$/.test(capture)) invalid();
  try {
    await Deno.lstat(`${BACKUP_BASE}/${capture}/v2-${gate.gateId}`);
  } catch (error) {
    if (error instanceof Deno.errors.NotFound) return;
    throw error;
  }
  invalid();
}
