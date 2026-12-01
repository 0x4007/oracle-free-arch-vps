/** Kernel metadata crosses bounded native commands, never Deno proc/sys IO.
 * An empty cgroup cannot prove that unrecorded escaped children are absent. */
import type { BackupV2ControllerObservation } from "./backup-v2-controller.ts";
import {
  type BackupV2Gate,
  validateBackupV2Gate,
} from "./backup-v2-runtime-contract.ts";
import type { BackupV2SupervisorIdentity } from "./backup-v2-supervisor.ts";
import { GATE_BACKUP_CGROUP_ROOT } from "./backblaze-controller-contract.ts";
import { backupV2ChildEnvironment } from "./backup-v2-supervisor.ts";
import { shellQuote } from "./backup-guest.ts";
import {
  BACKUP_V2_NATIVE_CUSTODY_FILE,
  type BackupV2NativeCustody,
  parseBackupV2NativeCustody,
  validateBackupV2NativeCustodyRecord,
} from "./backup-v2-native-custody.ts";
import { BACKUP_V2_LIMITS } from "./backup-v2-profile.ts";

const ROOT = "/sys/fs/cgroup";
const GROUP = ROOT + GATE_BACKUP_CGROUP_ROOT;
const UUID = "[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}";
const UNIT = new RegExp(
  `^arch-vps-b2-v2-(worker|verify|prune)-(${UUID})-(${UUID})\\.service$`,
);
const MAX_BYTES = 2 * 1024 * 1024;
const JOURNAL_PATH = new RegExp(
  `^/var/tmp/arch-vps-file-backup/generation-${UUID}/v2-${UUID}/[a-f0-9]{32}/${
    BACKUP_V2_NATIVE_CUSTODY_FILE.replaceAll(".", "\\.")
  }$`,
);
export interface BackupV2KernelObservation
  extends Omit<BackupV2ControllerObservation, "status" | "resultBytes"> {
  nativeCustodySha256: string | null;
  managerNamespaceReferences: number | null;
}
export interface BackupV2KernelRetainedTerminalProof {
  gate: BackupV2Gate;
  observation: BackupV2KernelObservation;
  resultSha256: string | null;
  exactStop: {
    unitName: string;
    invocationId: string;
    sourceBootId: string;
    completed: true;
  };
}
export interface BackupV2KernelObservationOptions {
  expectedCustodySha256?: string;
  retainedTerminalProof?: BackupV2KernelRetainedTerminalProof;
  cancellationStopProof?: BackupV2KernelCancellationStopProof;
}
export interface BackupV2KernelCancellationStopProof {
  /** Process settlement only. Cloud intents and missing exit outcomes remain
   * unchanged and must be reconciled independently before any acceptance. */
  gate: BackupV2Gate;
  observation: Pick<
    BackupV2KernelObservation,
    "sourceBootId" | "unit" | "identity" | "tree"
  >;
  exactStop: BackupV2KernelRetainedTerminalProof["exactStop"] & { code: 0 };
}
function outputLimit(command: string, args: string[]): number {
  return command === "/usr/bin/cat" && JOURNAL_PATH.test(args.at(-1) ?? "")
    ? BACKUP_V2_LIMITS.journalBytes
    : MAX_BYTES;
}
const MAX_PIDS = 4096, MAX_FDS = 4096, MAX_GROUPS = 128;
const COUNTERS = new Set([
  "cgroup.procs",
  "cgroup.events",
  "cpu.stat",
  "cpu.max",
  "cpu.weight",
  "memory.current",
  "memory.high",
  "memory.max",
  "memory.swap.max",
  "memory.events",
  "io.stat",
  "io.max",
  "io.pressure",
  "pids.current",
  "pids.max",
]);
export interface BackupV2KernelCommandResult {
  code: number;
  stdout: string;
  stderr: string;
  observerPid?: number;
}
export type BackupV2KernelCommand = (
  command: string,
  args: string[],
) => Promise<BackupV2KernelCommandResult>;
export class BackupV2KernelEvidenceError extends Error {
  constructor(
    readonly kind:
      | "ABSENT"
      | "UNREADABLE"
      | "BOUNDED"
      | "MALFORMED"
      | "CUSTODY",
    readonly silent = false,
    readonly fault?: typeof observationFaults[number],
  ) {
    super(`Backup kernel evidence ${kind.toLowerCase()}`);
  }
}
const observationChecks = [
  "BOOT_ID",
  "UNIT_SHOW",
  "PROC_STAT",
  "PROC_CGROUP",
  "CGROUP_DIRECTORIES",
  "CGROUP_PROCS",
  "CGROUP_EVENTS",
  "DELETED_FD_LIST",
  "DELETED_FD_STAT",
  "DELETED_FD_TARGET",
  "PROC_LIST",
  "PROC_FD_LIST",
  "MOUNT_NAMESPACE",
  "MOUNT_NAMESPACE_FD",
] as const;
const observationFaults = [
  "NO_SUCH_FILE",
  "NO_SUCH_PROCESS",
  "ACCESS_DENIED",
  "COMMAND_FAILED",
  "INVALID_OUTPUT",
  "IDENTITY_CHANGED",
  "BUDGET_EXHAUSTED",
] as const;
type KernelCheck = typeof observationChecks[number];
export interface BackupV2KernelObservationFailure {
  check: KernelCheck;
  fault: typeof observationFaults[number];
  pid?: number;
  fd?: number;
}
const observationFault = new WeakMap<
  object,
  BackupV2KernelObservationFailure
>();
export function validateBackupV2KernelObservationFailure(
  value: unknown,
): BackupV2KernelObservationFailure | undefined {
  if (!value || typeof value !== "object") return;
  const v = value as BackupV2KernelObservationFailure;
  const validId = (id: number, minimum: number) =>
    Number.isInteger(id) && id >= minimum && id <= 2147483647;
  if (
    !observationChecks.includes(v.check) ||
    !observationFaults.includes(v.fault) ||
    v.pid !== undefined && !validId(v.pid, 1) ||
    v.fd !== undefined && (v.pid === undefined || !validId(v.fd, 0))
  ) return;
  return {
    check: v.check,
    fault: v.fault,
    ...(v.pid === undefined ? {} : { pid: v.pid }),
    ...(v.fd === undefined ? {} : { fd: v.fd }),
  };
}
export function backupV2KernelObservationFailure(
  error: unknown,
): BackupV2KernelObservationFailure | undefined {
  return error && typeof error === "object"
    ? validateBackupV2KernelObservationFailure(observationFault.get(error))
    : undefined;
}
async function atKernelCheck<T>(
  check: KernelCheck,
  work: () => T | Promise<T>,
  pid?: number,
  fd?: number,
): Promise<T> {
  try {
    return await work();
  } catch (failure) {
    const error = failure instanceof BackupV2KernelEvidenceError
      ? failure
      : failure instanceof TypeError
      ? new BackupV2KernelEvidenceError("MALFORMED")
      : failure instanceof Deno.errors.PermissionDenied ||
          failure instanceof Deno.errors.NotCapable
      ? new BackupV2KernelEvidenceError("UNREADABLE", false, "ACCESS_DENIED")
      : new BackupV2KernelEvidenceError("UNREADABLE");
    if (!observationFault.has(error)) {
      observationFault.set(error, {
        check,
        pid,
        fd,
        fault: error.fault ?? {
          ABSENT: "NO_SUCH_FILE",
          UNREADABLE: "COMMAND_FAILED",
          MALFORMED: "INVALID_OUTPUT",
          CUSTODY: "IDENTITY_CHANGED",
          BOUNDED: "BUDGET_EXHAUSTED",
        }[error.kind] as BackupV2KernelObservationFailure["fault"],
      });
    }
    throw error;
  }
}
const kernelHelpers = [
  "UNIT_SHOW",
  "PROC_STAT",
  "PROC_CGROUP",
  "UNKNOWN",
] as const;
const leasePhases = ["BEFORE_WRITE", "BEFORE_COMMIT", "UNKNOWN"] as const;
const kernelBounds = [
  "DEADLINE",
  "STDOUT_LIMIT",
  "STDERR_LIMIT",
  "CONCURRENCY",
  "UNSETTLED",
] as const;
export interface BackupV2KernelDiagnostic {
  helper: typeof kernelHelpers[number];
  leasePhase: typeof leasePhases[number];
  bound: typeof kernelBounds[number];
  elapsedMs: number;
  stdoutBytes: number;
  stderrBytes: number;
  commandsInFlight: number;
  childSettled: boolean;
  readersSettled: boolean;
}
const kernelFaults = new WeakMap<object, {
  detail: BackupV2KernelDiagnostic;
  settlement: Promise<boolean>;
}>();
export function backupV2KernelDiagnostic(
  error: unknown,
): BackupV2KernelDiagnostic | undefined {
  if (!error || typeof error !== "object") return;
  const detail = kernelFaults.get(error)?.detail;
  return detail ? validateBackupV2KernelDiagnostic(detail) : undefined;
}
export function validateBackupV2KernelDiagnostic(
  value: unknown,
): BackupV2KernelDiagnostic | undefined {
  if (!value || typeof value !== "object") return;
  const v = value as BackupV2KernelDiagnostic;
  if (
    !kernelHelpers.includes(v.helper) || !leasePhases.includes(v.leasePhase) ||
    !kernelBounds.includes(v.bound) || !Number.isFinite(v.elapsedMs) ||
    v.elapsedMs < 0 || v.elapsedMs > 86_400_000 ||
    ![v.stdoutBytes, v.stderrBytes, v.commandsInFlight].every((n) =>
      Number.isSafeInteger(n) && n >= 0 && n <= Number.MAX_SAFE_INTEGER
    ) ||
    typeof v.childSettled !== "boolean" || typeof v.readersSettled !== "boolean"
  ) return;
  return {
    helper: v.helper,
    leasePhase: v.leasePhase,
    bound: v.bound,
    elapsedMs: v.elapsedMs,
    stdoutBytes: v.stdoutBytes,
    stderrBytes: v.stderrBytes,
    commandsInFlight: v.commandsInFlight,
    childSettled: v.childSettled,
    readersSettled: v.readersSettled,
  };
}
export function tagBackupV2KernelFailure(
  error: unknown,
  helper: BackupV2KernelDiagnostic["helper"],
  leasePhase: BackupV2KernelDiagnostic["leasePhase"],
): void {
  if (!kernelHelpers.includes(helper) || !leasePhases.includes(leasePhase)) {
    return;
  }
  if (!error || typeof error !== "object") return;
  const fault = kernelFaults.get(error);
  if (fault) Object.assign(fault.detail, { helper, leasePhase });
}
export function backupV2KernelSettlement(
  error: unknown,
): Promise<boolean> | null {
  return error && typeof error === "object"
    ? kernelFaults.get(error)?.settlement ?? null
    : null;
}
function fail(kind: BackupV2KernelEvidenceError["kind"]): never {
  throw new BackupV2KernelEvidenceError(kind);
}
function absent(error: unknown): boolean {
  return error instanceof BackupV2KernelEvidenceError &&
    error.kind === "ABSENT";
}
export interface BackupV2KernelBackend {
  spawn(
    command: string,
    args: string[],
  ): {
    pid: number;
    stdout: ReadableStream<Uint8Array>;
    stderr: ReadableStream<Uint8Array>;
    status: Promise<Deno.CommandStatus>;
  };
  now(): number;
  setTimer(
    callback: () => void,
    milliseconds: number,
  ): ReturnType<typeof setTimeout>;
  clearTimer(timer: ReturnType<typeof setTimeout>): void;
}
/** Never signals a process. On a deadline/output failure close only our pipe
 * readers and retain unknown evidence until the owned command has settled.
 * The enclosing managed unit remains responsible for tree cancellation. */
export function createBackupV2KernelCommand(
  overrides: Partial<BackupV2KernelBackend> = {},
): BackupV2KernelCommand {
  const backend: BackupV2KernelBackend = {
    spawn: (command, args) =>
      new Deno.Command(command, {
        args,
        clearEnv: true,
        env: backupV2ChildEnvironment({
          PATH: "/usr/bin:/bin",
          LC_ALL: "C",
          LANG: "C",
        }),
        stdin: "null",
        stdout: "piped",
        stderr: "piped",
      }).spawn(),
    now: () => performance.now(),
    setTimer: setTimeout,
    clearTimer: clearTimeout,
    ...overrides,
  };
  let commandsInFlight = 0, unsettledFailure = false;
  return async (
    command,
    args,
  ) => {
    const began = backend.now();
    const detail: BackupV2KernelDiagnostic = {
      helper: "UNKNOWN",
      leasePhase: "UNKNOWN",
      bound: "DEADLINE",
      elapsedMs: 0,
      stdoutBytes: 0,
      stderrBytes: 0,
      commandsInFlight,
      childSettled: false,
      readersSettled: false,
    };
    let settlement: Promise<boolean> = Promise.resolve(false);
    const faults: BackupV2KernelDiagnostic[] = [];
    const boundedError = (bound: BackupV2KernelDiagnostic["bound"]) => {
      const error = new BackupV2KernelEvidenceError("BOUNDED");
      const snapshot = {
        ...detail,
        bound,
        elapsedMs: backend.now() - began,
        commandsInFlight,
      };
      faults.push(snapshot);
      kernelFaults.set(error, { detail: snapshot, settlement });
      return error;
    };
    if (unsettledFailure) throw boundedError("UNSETTLED");
    if (commandsInFlight >= 16) throw boundedError("CONCURRENCY");
    const child = backend.spawn(command, args);
    commandsInFlight++;
    const output = child.stdout.getReader(), errors = child.stderr.getReader();
    const collect = async (
      reader: ReadableStreamDefaultReader<Uint8Array>,
      maximum: number,
      stream: "stdoutBytes" | "stderrBytes",
    ) => {
      const chunks: Uint8Array[] = [];
      let total = 0;
      while (true) {
        const item = await reader.read();
        if (item.done) break;
        total += item.value.length;
        detail[stream] = total;
        if (total > maximum) {
          throw boundedError(
            stream === "stdoutBytes" ? "STDOUT_LIMIT" : "STDERR_LIMIT",
          );
        }
        chunks.push(item.value);
      }
      const bytes = new Uint8Array(total);
      let at = 0;
      for (const item of chunks) {
        bytes.set(item, at);
        at += item.length;
      }
      // Linux permits arbitrary bytes in process comm names and FD targets.
      // Their numeric stat fields and fixed ASCII workspace prefix remain
      // parseable, independently of the name bytes.
      const opaqueName = stream === "stdoutBytes" && (
        command === "/usr/bin/cat" &&
          /^\/proc\/[0-9]+\/stat$/.test(args.at(-1) ?? "") ||
        command === "/usr/bin/readlink" && args[0] === "-z"
      );
      return new TextDecoder("utf-8", { fatal: !opaqueName }).decode(bytes);
    };
    const terminal = child.status.then((status) => {
      detail.childSettled = true;
      for (const fault of faults) fault.childSettled = true;
      return status;
    }).finally(() => {
      commandsInFlight--;
      if (commandsInFlight === 0) unsettledFailure = false;
    });
    const operation = Promise.all([
      collect(output, outputLimit(command, args), "stdoutBytes"),
      collect(errors, 8192, "stderrBytes"),
      terminal,
    ]);
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const [stdout, stderr, status] = await Promise.race([
        operation,
        new Promise<never>((_, reject) => {
          timer = backend.setTimer(
            () => reject(boundedError("DEADLINE")),
            2000,
          );
        }),
      ]);
      return { code: status.code, stdout, stderr, observerPid: child.pid };
    } catch (error) {
      unsettledFailure = commandsInFlight > 0;
      const readers = Promise.allSettled([output.cancel(), errors.cancel()]);
      settlement = Promise.all([
        readers,
        terminal,
        operation.then(() => true, () => false),
      ]).then(([closed, status, complete]) => {
        detail.readersSettled = closed.every((value) =>
          value.status === "fulfilled"
        );
        for (const fault of faults) {
          fault.childSettled = detail.childSettled;
          fault.readersSettled = detail.readersSettled;
        }
        return complete && detail.readersSettled && status.success &&
          faults.every((fault) => fault.bound === "DEADLINE") &&
          detail.stdoutBytes <= outputLimit(command, args) &&
          detail.stderrBytes <= 8192;
      }).catch(() => false);
      const fault = error && typeof error === "object"
        ? kernelFaults.get(error)
        : null;
      if (fault) fault.settlement = settlement;
      throw error;
    } finally {
      if (timer !== undefined) backend.clearTimer(timer);
    }
  };
}
export const realBackupV2KernelCommand = createBackupV2KernelCommand();
function bounded(
  run: BackupV2KernelCommand,
  duration = 4000,
  calls = 256,
  maximum = 8 * MAX_BYTES,
  now = () => performance.now(),
): BackupV2KernelCommand & { check(): void } {
  const start = now();
  let count = 0, total = 0, latest = start;
  const check = () => {
    const observed = now();
    if (
      !Number.isFinite(start) || !Number.isFinite(observed) ||
      observed < latest ||
      count > calls || total > maximum || observed - start > duration
    ) {
      fail("BOUNDED");
    }
    latest = observed;
  };
  const execute: BackupV2KernelCommand = async (command, args) => {
    count++;
    check();
    const result = await run(command, args);
    if (
      new TextEncoder().encode(result.stdout).length >
        outputLimit(command, args) ||
      new TextEncoder().encode(result.stderr).length > 8192
    ) fail("BOUNDED");
    total += new TextEncoder().encode(result.stdout).length +
      new TextEncoder().encode(result.stderr).length;
    check();
    return result;
  };
  return Object.assign(execute, { check });
}
function result(
  value: BackupV2KernelCommandResult,
  maximum = MAX_BYTES,
): string {
  if (value.code !== 0 || value.stderr !== "") {
    const errors = value.stderr.trimEnd().split("\n");
    if (
      value.code !== 0 &&
      errors.every((line) =>
        /(?:No such file or directory|No such process)$/.test(line)
      )
    ) {
      throw new BackupV2KernelEvidenceError(
        "ABSENT",
        false,
        errors.some((line) => line.endsWith("No such process"))
          ? "NO_SUCH_PROCESS"
          : "NO_SUCH_FILE",
      );
    }
    throw new BackupV2KernelEvidenceError(
      "UNREADABLE",
      value.stderr === "",
      errors.some((line) =>
          /(?:Permission denied|Operation not permitted)$/.test(line)
        )
        ? "ACCESS_DENIED"
        : "COMMAND_FAILED",
    );
  }
  if (new TextEncoder().encode(value.stdout).length > maximum) {
    fail("BOUNDED");
  }
  return value.stdout;
}
function pid(value: string | number): number {
  if (!/^[1-9][0-9]{0,9}$/.test(String(value)) || Number(value) > 2147483647) {
    fail("MALFORMED");
  }
  return Number(value);
}
function group(path: string): string {
  if (!path.startsWith(GATE_BACKUP_CGROUP_ROOT + "/") || path.length > 2048) {
    fail("CUSTODY");
  }
  const parts = path.slice(GATE_BACKUP_CGROUP_ROOT.length + 1).split("/");
  if (
    !UNIT.test(parts[0]) || parts.length > 33 ||
    parts.some((part) =>
      !/^[A-Za-z0-9_.:@-]{1,247}$/.test(part) || part === "." || part === ".."
    )
  ) fail("CUSTODY");
  return path;
}
function kernelPath(path: string): void {
  if (path === "/proc/sys/kernel/random/boot_id") return;
  const process = path.match(/^\/proc\/([1-9][0-9]{0,9})\/(stat|cgroup)$/);
  if (process) {
    pid(process[1]);
    return;
  }
  const slash = path.lastIndexOf("/"),
    directory = path.slice(0, slash),
    counter = path.slice(slash + 1);
  if (!COUNTERS.has(counter)) fail("CUSTODY");
  if ([ROOT, ROOT + "/weekly.slice", GROUP].includes(directory)) return;
  if (!directory.startsWith(ROOT)) fail("CUSTODY");
  group(directory.slice(ROOT.length));
}
export async function readBackupV2KernelText(
  path: string,
  run: BackupV2KernelCommand = realBackupV2KernelCommand,
): Promise<string> {
  kernelPath(path);
  const process = /^\/proc\/([0-9]+)\/(stat|cgroup)$/.exec(path);
  const read = async () =>
    result(await bounded(run)("/usr/bin/cat", ["--", path]));
  if (process) {
    return await atKernelCheck(
      process[2] === "stat" ? "PROC_STAT" : "PROC_CGROUP",
      read,
      Number(process[1]),
    );
  }
  return path === "/proc/sys/kernel/random/boot_id"
    ? await atKernelCheck("BOOT_ID", read)
    : await read();
}
export function parseBackupV2ProcessStat(
  text: string,
  expectedPid: number,
): {
  start: string;
  parent: number;
  state: string;
  noNamespaceExpected: boolean;
} {
  const close = text.lastIndexOf(") ");
  if (!text.endsWith("\n") || close < 0 || !/^[1-9][0-9]* \(/.test(text)) {
    fail("MALFORMED");
  }
  if (!text.startsWith(`${expectedPid} (`)) fail("CUSTODY");
  const values = text.slice(close + 2, -1).split(" ");
  if (
    values.length < 20 || !/^[A-Za-z]$/.test(values[0]) ||
    values.slice(1).some((value) => !/^-?[0-9]+$/.test(value)) ||
    !/^(?:0|[1-9][0-9]{0,19})$/.test(values[19]) ||
    !/^[0-9]+$/.test(values[1]) || !/^[0-9]+$/.test(values[6])
  ) fail("MALFORMED");
  // A kernel thread has no userspace namespace. An exiting thread can drop
  // its namespace link before /proc/stat reports a zombie.
  const flags = BigInt(values[6]), state = values[0];
  const noNamespaceExpected = (flags & (0x00200000n | 0x00000004n)) !== 0n ||
    /^[ZX]$/.test(state);
  return {
    start: values[19],
    parent: Number(values[1]),
    state,
    noNamespaceExpected,
  };
}
async function processStat(current: number, run: BackupV2KernelCommand) {
  return await atKernelCheck("PROC_STAT", async () =>
    parseBackupV2ProcessStat(
      result(await run("/usr/bin/cat", ["--", `/proc/${current}/stat`])),
      current,
    ), current);
}
export function readBackupV2ProcessStat(
  current: number,
  command: BackupV2KernelCommand = realBackupV2KernelCommand,
) {
  const run = bounded(command);
  return reobserveKernelRead(() => processStat(pid(current), run));
}
async function processGroup(current: number, run: BackupV2KernelCommand) {
  return await atKernelCheck("PROC_CGROUP", async () => {
    const text = result(
      await run("/usr/bin/cat", ["--", `/proc/${current}/cgroup`]),
    );
    const match = /^0::(\/[^\r\n\0]*)\n$/.exec(text);
    if (!match) fail("MALFORMED");
    return match[1];
  }, current);
}
export function readBackupV2ProcessCgroup(
  current: number,
  command: BackupV2KernelCommand = realBackupV2KernelCommand,
): Promise<string> {
  const run = bounded(command);
  return reobserveKernelRead(() => processGroup(pid(current), run));
}
function inGroup(member: string, expected: string): boolean {
  return member === expected || member.startsWith(expected + "/");
}
function lines(text: string): string[] {
  return text.trim() === "" ? [] : text.trim().split("\n");
}
async function pids(
  cgroup: string,
  run: BackupV2KernelCommand,
): Promise<number[]> {
  group(cgroup);
  const root = ROOT + cgroup;
  const dirs = await atKernelCheck("CGROUP_DIRECTORIES", async () => {
    const entries = result(
      await run("/usr/bin/find", [
        root,
        "-maxdepth",
        "32",
        "-type",
        "d",
        "-printf",
        "%P\\0",
      ]),
    ).split("\0");
    if (entries.pop() !== "" || entries[0] !== "") fail("MALFORMED");
    if (entries.length > MAX_GROUPS) fail("BOUNDED");
    return entries;
  });
  const found = new Set<number>();
  for (const directory of dirs) {
    if (directory && directory.split("/").length >= 32) fail("BOUNDED");
    const path = directory ? group(cgroup + "/" + directory) : cgroup;
    await atKernelCheck("CGROUP_PROCS", async () => {
      const response = await run("/usr/bin/cat", [
        "--",
        ROOT + path + "/cgroup.procs",
      ]);
      const text = result(response);
      if (text !== "" && !/^(?:[1-9][0-9]{0,9}\n)+$/.test(text)) {
        fail("MALFORMED");
      }
      for (const value of lines(text)) {
        const current = pid(value);
        if (current !== response.observerPid) found.add(current);
        if (found.size > MAX_PIDS) fail("BOUNDED");
      }
    });
  }
  return [...found].sort((a, b) => a - b);
}
function stats(
  text: string,
): { key: string; blocks: number; links: number; regular: boolean }[] {
  const records = text.split("\0");
  if (records.pop() !== "") fail("MALFORMED");
  return records.map((line) => {
    const [device, inode, blocks, links, type, ...extra] = line.split(":");
    if (
      extra.length ||
      ![device, inode, blocks, links].every((value) =>
        /^[0-9]{1,20}$/.test(value)
      )
    ) fail("MALFORMED");
    const allocated = Number(BigInt(blocks) * 512n), count = Number(links);
    if (!Number.isSafeInteger(allocated) || !Number.isSafeInteger(count)) {
      fail("BOUNDED");
    }
    return {
      key: `${device}:${inode}`,
      blocks: allocated,
      links: count,
      regular: type === "regular file" || type === "regular empty file",
    };
  });
}
/** File contents are never read. stat -L observes only blocks/inodes and
 * readlink emits NUL-separated FD targets, preserving arbitrary filenames. */
export interface BackupV2KernelRetryClock {
  now(): number;
  sleep(ms: number): Promise<void>;
}
const retryClock: BackupV2KernelRetryClock = {
  now: () => performance.now(),
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
};
export async function backupV2DeletedHandleBytes(
  directory: string,
  cgroup: string,
  command: BackupV2KernelCommand = realBackupV2KernelCommand,
  clock: BackupV2KernelRetryClock = retryClock,
  expectedMain?: Pick<BackupV2SupervisorIdentity, "mainPid" | "mainStartTicks">,
): Promise<
  { workspaceHeldDeletedBytes: number; sourceHeldDeletedBytes: number }
> {
  const pattern = new RegExp(
    `^/var/tmp/arch-vps-file-backup/generation-(${UUID})/v2-(${UUID})/[a-f0-9]{32}$`,
  );
  const workspace = pattern.exec(directory);
  if (!workspace) fail("CUSTODY");
  group(cgroup);
  const owner = UNIT.exec(
    cgroup.slice(GATE_BACKUP_CGROUP_ROOT.length + 1).split("/")[0],
  );
  if (!owner || workspace[1] !== owner[2] || workspace[2] !== owner[3]) {
    fail("CUSTODY");
  }
  // Child exit and our bounded metadata readers can change a live census.
  // Start over with fresh facts, sharing one original time/call/byte budget;
  // exhausted or unreadable observations never become an accounting zero.
  const run = bounded(command, 4000, 256, 8 * MAX_BYTES, () => clock.now());
  const delays = [25, 50, 100, 200, 400, 500, 500];
  const reobserved = new Set<string>();
  for (let attempt = 0;; attempt++) {
    let changed = false, start: string | undefined;
    const checkIdentity = (
      current: number,
      actual: string,
      expected: string,
    ) => {
      if (actual === expected) return;
      changed = current !== expectedMain?.mainPid;
      fail("CUSTODY");
    };
    try {
      const processes = await pids(cgroup, run);
      if (expectedMain && !processes.includes(expectedMain.mainPid)) {
        await atKernelCheck(
          "CGROUP_PROCS",
          () => fail("CUSTODY"),
          expectedMain.mainPid,
        );
      }
      const vanished = new Map<number, unknown>();
      const departed = async (current: number, error: unknown) => {
        if (
          !expectedMain || current === expectedMain.mainPid || !absent(error)
        ) return null;
        const detail = backupV2KernelObservationFailure(error);
        if (detail?.pid !== current) return null;
        if (detail.check === "PROC_STAT") return error;
        // A closed FD alone does not prove the process has exited.
        try {
          await processStat(current, run);
          return null;
        } catch (fresh) {
          if (!absent(fresh)) throw fresh;
          return fresh;
        }
      };
      const readProcess = async (current: number) => {
        start = undefined;
        const before = await processStat(current, run);
        start = before.start;
        if (current === expectedMain?.mainPid) {
          await atKernelCheck(
            "PROC_STAT",
            () =>
              checkIdentity(current, before.start, expectedMain.mainStartTicks),
            current,
          );
        }
        const checkMember = () =>
          atKernelCheck("PROC_CGROUP", async () => {
            const member = await processGroup(current, run);
            if (
              current === expectedMain?.mainPid
                ? member === cgroup
                : inGroup(member, cgroup)
            ) return;
            const after = await processStat(current, run);
            checkIdentity(current, after.start, before.start);
            // The PID may still be present until reaped. Its membership no
            // longer proves an escape after it has closed its descriptors.
            changed = current !== expectedMain?.mainPid &&
              /^[ZX]$/.test(after.state);
            fail("CUSTODY");
          }, current);
        const checkProcess = async () => {
          await checkMember();
          await atKernelCheck(
            "PROC_STAT",
            async () =>
              checkIdentity(
                current,
                (await processStat(current, run)).start,
                before.start,
              ),
            current,
          );
        };
        await checkMember();
        // Observer-created pipes can close before the next metadata read.
        // Only unlinked regular files can contribute retained disk blocks.
        const descriptors = await atKernelCheck("DELETED_FD_LIST", async () => {
          const entries = result(
            await run("/usr/bin/find", [
              "-L",
              `/proc/${current}/fd`,
              "-mindepth",
              "1",
              "-maxdepth",
              "1",
              "-type",
              "f",
              "-links",
              "0",
              "-printf",
              "%f\\0",
            ]),
          ).split("\0");
          if (
            entries.pop() !== "" ||
            entries.some((fd) => !/^[0-9]{1,10}$/.test(fd))
          ) {
            fail("MALFORMED");
          }
          if (entries.length > MAX_FDS) fail("BOUNDED");
          return entries;
        }, current);
        const files: { key: string; bytes: number; workspace: boolean }[] = [];
        if (descriptors.length === 0) {
          await checkProcess();
          return { start: before.start, files };
        }
        const paths = descriptors.map((fd) => `/proc/${current}/fd/${fd}`);
        const statArgs = ["-L", "--printf=%d:%i:%b:%h:%F\\0", "--", ...paths];
        const fd = descriptors.length === 1
          ? Number(descriptors[0])
          : undefined;
        const readStats = () =>
          atKernelCheck(
            "DELETED_FD_STAT",
            async () => {
              const values = stats(
                result(await run("/usr/bin/stat", statArgs)),
              );
              if (values.length !== descriptors.length) fail("MALFORMED");
              return values;
            },
            current,
            fd,
          );
        const first = await readStats();
        // GNU readlink is otherwise silent when an FD closes in a live PID.
        // Verbose ENOENT reaches the existing bounded whole-census retry.
        const targets = await atKernelCheck(
          "DELETED_FD_TARGET",
          async () => {
            const values = result(
              await run("/usr/bin/readlink", ["-z", "-v", "--", ...paths]),
            ).split("\0");
            if (
              values.pop() !== "" || values.length !== descriptors.length
            ) fail("MALFORMED");
            return values;
          },
          current,
          fd,
        );
        const after = await readStats();
        await checkProcess();
        for (let index = 0; index < first.length; index++) {
          const info = after[index];
          if (
            first[index].key !== info.key || !first[index].regular ||
            !info.regular || first[index].links !== 0 || info.links !== 0
          ) {
            changed = true;
            await atKernelCheck(
              "DELETED_FD_STAT",
              () => fail("CUSTODY"),
              current,
              Number(descriptors[index]),
            );
          }
          // A shrinking sample means the first count may already have been
          // freed from the filesystem before statfs reads available space.
          // Restart the census instead of carrying that stale allocation.
          if (info.blocks < first[index].blocks) {
            changed = true;
            await atKernelCheck(
              "DELETED_FD_STAT",
              () => fail("CUSTODY"),
              current,
              Number(descriptors[index]),
            );
          }
          files.push({
            key: info.key,
            bytes: Math.max(info.blocks, first[index].blocks),
            workspace: targets[index].startsWith(directory + "/"),
          });
        }
        return { start: before.start, files };
      };
      const samples = new Map<
        number,
        Awaited<ReturnType<typeof readProcess>>
      >();
      for (const current of processes) {
        try {
          samples.set(current, await readProcess(current));
        } catch (error) {
          const exit = await departed(current, error);
          if (!exit) throw error;
          vanished.set(current, exit);
        }
      }
      const after = await pids(cgroup, run);
      const remaining = new Set(after);
      // A listing can race with independent short-lived observers. Retain
      // complete samples for surviving members and reconcile exact absences
      // against the second listing. A live new member requires a fresh scan.
      let recheckSurvivors = false;
      for (const [current, sample] of samples) {
        if (remaining.has(current)) continue;
        if (current === expectedMain?.mainPid) {
          await atKernelCheck("CGROUP_PROCS", () => fail("CUSTODY"), current);
        }
        if (expectedMain) {
          start = sample.start;
          try {
            const live = await processStat(current, run);
            if (
              live.start === sample.start &&
              !inGroup(await processGroup(current, run), cgroup)
            ) {
              await atKernelCheck(
                "PROC_CGROUP",
                () => fail("CUSTODY"),
                current,
              );
            }
          } catch (error) {
            if (!await departed(current, error)) throw error;
            recheckSurvivors ||= sample.files.length > 0;
            samples.delete(current);
            continue;
          }
        }
        changed = true;
        await atKernelCheck("CGROUP_PROCS", () => fail("CUSTODY"), current);
      }
      if (recheckSurvivors) {
        // A departing holder can expose the only observation of a shared
        // unlinked inode that an earlier survivor scan predates. Recheck the
        // surviving holders before using any of their earlier samples.
        for (const [current, sample] of samples) {
          if (!remaining.has(current)) continue;
          start = sample.start;
          try {
            const fresh = await readProcess(current);
            if (fresh.start !== sample.start) {
              changed = true;
              await atKernelCheck(
                "PROC_STAT",
                () => fail("CUSTODY"),
                current,
              );
            }
            samples.set(current, fresh);
          } catch (error) {
            if (!await departed(current, error)) throw error;
            if (sample.files.length) {
              changed = true;
              await atKernelCheck(
                "CGROUP_PROCS",
                () => fail("CUSTODY"),
                current,
              );
            }
            samples.delete(current);
          }
        }
      }
      for (const current of after) {
        if (vanished.has(current)) throw vanished.get(current);
        if (samples.has(current)) continue;
        if (expectedMain) {
          start = undefined;
          try {
            await processStat(current, run);
          } catch (error) {
            if (await departed(current, error)) continue;
            throw error;
          }
        }
        changed = true;
        await atKernelCheck("CGROUP_PROCS", () => fail("CUSTODY"), current);
      }
      const held = new Map<string, { bytes: number; workspace: boolean }>();
      for (const { files } of samples.values()) {
        for (const { key, bytes, workspace } of files) {
          const prior = held.get(key);
          held.set(key, {
            bytes: Math.max(bytes, prior?.bytes ?? 0),
            workspace: workspace || prior?.workspace === true,
          });
        }
      }
      let workspaceHeldDeletedBytes = 0, sourceHeldDeletedBytes = 0;
      for (const value of held.values()) {
        if (value.workspace) workspaceHeldDeletedBytes += value.bytes;
        else sourceHeldDeletedBytes += value.bytes;
      }
      if (
        ![workspaceHeldDeletedBytes, sourceHeldDeletedBytes].every(
          Number.isSafeInteger,
        )
      ) fail("BOUNDED");
      return { workspaceHeldDeletedBytes, sourceHeldDeletedBytes };
    } catch (error) {
      if (attempt >= delays.length) throw error;
      if (!changed && !absent(error)) {
        if (
          !(error instanceof BackupV2KernelEvidenceError) ||
          !["UNREADABLE", "MALFORMED"].includes(error.kind)
        ) throw error;
        const detail = backupV2KernelObservationFailure(error);
        if (!detail) throw error;
        // Recheck this PID instance, not the rest of the host. A full new
        // census is required after exit/reuse. Otherwise allow one reread
        // of this checkpoint and fail closed if it stays unreadable.
        let fresh: Awaited<ReturnType<typeof processStat>> | undefined;
        if (detail.pid !== undefined && detail.check !== "PROC_STAT") {
          try {
            fresh = await processStat(detail.pid, run);
          } catch (failure) {
            if (absent(failure)) changed = true;
            else if (
              !(failure instanceof BackupV2KernelEvidenceError) ||
              !["UNREADABLE", "MALFORMED"].includes(failure.kind)
            ) throw failure;
          }
          if (fresh && start && fresh.start !== start) {
            if (detail.pid === expectedMain?.mainPid) {
              await atKernelCheck(
                "PROC_STAT",
                () => fail("CUSTODY"),
                detail.pid,
              );
            }
            changed = true;
          }
        }
        if (!changed) {
          const checkpoint = `${detail.check}:${detail.pid ?? 0}:${
            start ?? fresh?.start ?? ""
          }`;
          if (reobserved.has(checkpoint)) throw error;
          reobserved.add(checkpoint);
        }
      }
      run.check();
      await clock.sleep(delays[attempt]);
      run.check();
    }
  }
}
function properties(text: string): Record<string, string> {
  return Object.fromEntries(
    lines(text).map((line) => {
      const index = line.indexOf("=");
      if (index < 1) fail("MALFORMED");
      return [line.slice(0, index), line.slice(index + 1)];
    }),
  );
}
async function lockFree(
  gate: BackupV2Gate,
  run: BackupV2KernelCommand,
): Promise<boolean | null> {
  try {
    const args = ["--printf=%d:%i:%u:%a:%h:%F", "--", gate.sourceLockPath];
    const before = result(await run("/usr/bin/stat", args));
    if (!/^[0-9]+:[0-9]+:0:600:1:regular (?:empty )?file$/.test(before)) {
      return null;
    }
    const value = await run("/bin/sh", [
      "-c",
      `exec 3<${shellQuote(gate.sourceLockPath)}\n/usr/bin/flock -n 3`,
    ]);
    if (before !== result(await run("/usr/bin/stat", args))) return null;
    return value.code === 0 ? true : value.code === 1 ? false : null;
  } catch {
    return null;
  }
}
const digest = async (text: string) =>
  Array.from(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)),
    ),
    (b) => b.toString(16).padStart(2, "0"),
  ).join("");
async function privateArtifact(
  path: string,
  run: BackupV2KernelCommand,
  maximum: number,
  contents = false,
): Promise<{ sha256: string; text: string }> {
  const parent = path.slice(0, path.lastIndexOf("/"));
  if (
    result(await run("/usr/bin/readlink", ["-e", "--", parent])).trim() !==
      parent ||
    result(await run("/usr/bin/stat", ["--printf=%u:%a:%F", "--", parent])) !==
      "0:700:directory"
  ) fail("CUSTODY");
  const args = ["--printf=%d:%i:%u:%a:%h:%s:%F", "--", path];
  const before = result(await run("/usr/bin/stat", args)),
    fields = before.split(":");
  if (
    fields.length !== 7 || fields[2] !== "0" || fields[3] !== "600" ||
    fields[4] !== "1" || !/^[0-9]+$/.test(fields[5]) || Number(fields[5]) < 1 ||
    Number(fields[5]) > maximum || fields[6] !== "regular file"
  ) fail("CUSTODY");
  const text = contents
    ? result(await run("/usr/bin/cat", ["--", path]), maximum)
    : "";
  const hash = result(await run("/usr/bin/sha256sum", ["--", path]));
  if (
    !/^[a-f0-9]{64} {2}/.test(hash) || hash.slice(66).trim() !== path ||
    before !== result(await run("/usr/bin/stat", args))
  ) fail("CUSTODY");
  const sha256 = hash.slice(0, 64);
  if (
    contents &&
    (new TextEncoder().encode(text).length !== Number(fields[5]) ||
      await digest(text) !== sha256)
  ) fail("CUSTODY");
  return { sha256, text };
}
function sameIdentity(
  a: BackupV2SupervisorIdentity,
  b: BackupV2SupervisorIdentity,
): boolean {
  return ([
    "unitName",
    "invocationId",
    "mainPid",
    "mainStartTicks",
    "cgroup",
  ] as const).every((key) => a[key] === b[key]);
}
function retained(
  gate: BackupV2Gate,
  options: BackupV2KernelObservationOptions,
): BackupV2KernelRetainedTerminalProof | null {
  const proof = options.retainedTerminalProof;
  if (!proof || !gate.custody) return null;
  validateBackupV2NativeCustodyRecord({
    type: "BOUND",
    schemaVersion: 1,
    gate: proof.gate,
  }, gate);
  const before = proof.observation, tree = before.tree, stop = proof.exactStop;
  if (
    before.sourceBootId !== gate.sourceBootId ||
    !["EXITED", "FAILED"].includes(before.unit) || !before.identity ||
    !sameIdentity(before.identity, gate.custody) || !tree ||
    !sameIdentity(tree.identity, gate.custody) || tree.mainPid !== 0 ||
    tree.controlPid !== 0 || tree.descendants !== 0 ||
    tree.cgroupPopulated !== false || tree.escapedProcesses !== 0 ||
    tree.openPipelineHandles !== 0 || tree.pendingOperations !== 0 ||
    tree.sourceLockFree !== true ||
    !Number.isSafeInteger(tree.namespaceReferences) ||
    tree.namespaceReferences! < 0 ||
    before.managerNamespaceReferences !== tree.namespaceReferences ||
    !/^[a-f0-9]{64}$/.test(before.nativeCustodySha256 ?? "") ||
    options.expectedCustodySha256 !== undefined &&
      options.expectedCustodySha256 !== before.nativeCustodySha256 ||
    proof.resultSha256 !== null && !/^[a-f0-9]{64}$/.test(proof.resultSha256) ||
    before.unit === "EXITED" && proof.resultSha256 === null ||
    stop.completed !== true || stop.unitName !== gate.unitName ||
    stop.invocationId !== gate.custody.invocationId ||
    stop.sourceBootId !== gate.sourceBootId
  ) fail("CUSTODY");
  return proof;
}
function numbers(text: string, descriptors = false): number[] {
  const values = text.split("\0");
  if (values.pop() !== "") fail("MALFORMED");
  if (values.length > MAX_PIDS) fail("BOUNDED");
  return [
    ...new Set(
      values.map((value) => descriptors && value === "0" ? 0 : pid(value)),
    ),
  ];
}
function cancellation(
  gate: BackupV2Gate,
  options: BackupV2KernelObservationOptions,
): BackupV2KernelCancellationStopProof | null {
  const proof = options.cancellationStopProof;
  if (!proof) return null;
  if (options.retainedTerminalProof || !gate.custody) fail("CUSTODY");
  validateBackupV2NativeCustodyRecord({
    type: "BOUND",
    schemaVersion: 1,
    gate: proof.gate,
  }, gate);
  const before = proof.observation, tree = before.tree, stop = proof.exactStop;
  if (
    before.sourceBootId !== gate.sourceBootId ||
    !["RUNNING", "STARTING", "EXITED", "FAILED"].includes(before.unit) ||
    !before.identity || !sameIdentity(before.identity, gate.custody) || !tree ||
    !sameIdentity(tree.identity, gate.custody) ||
    ![0, gate.custody.mainPid].includes(tree.mainPid) ||
    ["RUNNING", "STARTING"].includes(before.unit) &&
      tree.mainPid !== gate.custody.mainPid ||
    stop.completed !== true || stop.code !== 0 ||
    stop.unitName !== gate.unitName ||
    stop.invocationId !== gate.custody.invocationId ||
    stop.sourceBootId !== gate.sourceBootId
  ) fail("CUSTODY");
  return proof;
}
async function namespaceId(
  path: string,
  run: BackupV2KernelCommand,
): Promise<string> {
  const [, , current, kind, descriptor] = path.split("/");
  return await atKernelCheck(
    kind === "fd" ? "MOUNT_NAMESPACE_FD" : "MOUNT_NAMESPACE",
    async () => {
      const value = result(
        await run("/usr/bin/stat", ["-L", "--printf=%d:%i", "--", path]),
      );
      if (!/^[0-9]{1,20}:[1-9][0-9]{0,19}$/.test(value)) fail("MALFORMED");
      return value;
    },
    Number(current),
    kind === "fd" ? Number(descriptor) : undefined,
  );
}
function retryableRead(error: unknown): boolean {
  return error instanceof BackupV2KernelEvidenceError &&
    ["ABSENT", "UNREADABLE", "MALFORMED"].includes(error.kind);
}
async function reobserveKernelRead<T>(read: () => Promise<T>): Promise<T> {
  try {
    return await read();
  } catch (error) {
    if (!retryableRead(error)) throw error;
    return await read();
  }
}
/** Values from different process instances may never be combined. An empty
 * result means the original PID instance was absent or has been replaced.
 * Registration pins the first observed start time so a replacement PID cannot
 * be returned as the child that was spawned. */
async function processSnapshot<T>(
  current: number,
  run: BackupV2KernelCommand,
  collect: (before: Awaited<ReturnType<typeof processStat>>) => Promise<T>,
  expectedStart?: string,
  pinStart = false,
): Promise<{ start: string; value: T } | null> {
  let pinnedStart = expectedStart;
  for (let attempt = 0;; attempt++) {
    let before: Awaited<ReturnType<typeof processStat>> | undefined;
    try {
      before = await processStat(current, run);
      pinnedStart ??= pinStart ? before.start : undefined;
      if (pinnedStart && before.start !== pinnedStart) return null;
      const value = await collect(before);
      const after = await processStat(current, run);
      if (after.start === before.start) return { start: before.start, value };
      if (pinnedStart) return null;
      if (attempt >= 1) fail("CUSTODY");
    } catch (error) {
      if (!retryableRead(error)) throw error;
      if (!before && absent(error)) return null;
      if (before) {
        try {
          const after = await processStat(current, run);
          if (pinnedStart && after.start !== pinnedStart) return null;
        } catch (failure) {
          if (absent(failure)) return null;
          if (!retryableRead(failure)) throw failure;
        }
      }
      if (attempt >= 1) throw error;
    }
  }
}
export async function readBackupV2ProcessIdentity(
  current: number,
  command: BackupV2KernelCommand = realBackupV2KernelCommand,
): Promise<{ startTicks: string; cgroup: string }> {
  pid(current);
  const run = bounded(command);
  return await atKernelCheck("PROC_STAT", async () => {
    const observed = await processSnapshot(
      current,
      run,
      () => processGroup(current, run),
      undefined,
      true,
    );
    if (!observed) fail("ABSENT");
    return { startTicks: observed.start, cgroup: observed.value };
  }, current);
}
export async function readBackupV2MountNamespace(
  current: number,
  command: BackupV2KernelCommand = realBackupV2KernelCommand,
): Promise<{ device: string; inode: string }> {
  pid(current);
  const run = bounded(command);
  const value = await reobserveKernelRead(() =>
    namespaceId(`/proc/${current}/ns/mnt`, run)
  );
  const [device, inode] = value.split(":");
  return { device, inode };
}
async function namespaceCensus(
  privateIds: Set<string>,
  allPids: number[],
  run: BackupV2KernelCommand,
): Promise<{ references: number; manager: number }> {
  const descriptors = async (current: number) =>
    await atKernelCheck("PROC_FD_LIST", async () => {
      const fds = numbers(
        result(
          await run("/usr/bin/find", [
            `/proc/${current}/fd`,
            "-mindepth",
            "1",
            "-maxdepth",
            "1",
            "-type",
            "l",
            "-lname",
            "mnt:[[]*[]]",
            "-printf",
            "%f\\0",
          ]),
        ),
        true,
      );
      if (fds.length > MAX_FDS) fail("BOUNDED");
      return fds;
    }, current);
  let references = 0, manager = 0;
  for (const current of allPids) {
    const sample = await processSnapshot(current, run, async (before) => {
      let linked = false, unresolved: unknown;
      try {
        linked = privateIds.has(
          await namespaceId(`/proc/${current}/ns/mnt`, run),
        );
      } catch (error) {
        if (!absent(error)) throw error;
        if (!before.noNamespaceExpected || current === 1) unresolved = error;
      }
      let handles = 0;
      for (const fd of await descriptors(current)) {
        // Preserve visibility into the remaining descriptors before deciding
        // whether this process's view needs to be sampled again.
        try {
          if (
            privateIds.has(await namespaceId(`/proc/${current}/fd/${fd}`, run))
          ) {
            handles++;
          }
        } catch (error) {
          if (!absent(error)) throw error;
          unresolved ??= error;
        }
      }
      if (unresolved) throw unresolved;
      return { linked, handles };
    });
    if (!sample && current === 1) fail("CUSTODY");
    if (sample) {
      const { linked, handles } = sample.value;
      references += Number(linked) + handles;
      if (current === 1) manager += handles;
    }
  }
  return { references, manager };
}
interface CustodyFacts {
  hash: string | null;
  escaped: number | null;
  namespaces: number | null;
  manager: number | null;
  handles: number | null;
  pending: number | null;
  mainGone: boolean;
}
async function custodyFacts(
  gate: BackupV2Gate,
  identity: BackupV2SupervisorIdentity,
  descendants: number | null,
  command: BackupV2KernelCommand,
  options: BackupV2KernelObservationOptions,
  proof: BackupV2KernelRetainedTerminalProof | null,
  cancelled = false,
): Promise<CustodyFacts> {
  const facts: CustodyFacts = {
    hash: null,
    escaped: null,
    namespaces: null,
    manager: null,
    handles: null,
    pending: null,
    mainGone: false,
  };
  if (!gate.custody || !sameIdentity(gate.custody, identity)) return facts;
  try {
    const directory = (await import("./backup-v2-worker.ts"))
        .backupV2GateDirectory(gate),
      path = `${directory}/${BACKUP_V2_NATIVE_CUSTODY_FILE}`;
    const artifact = await privateArtifact(
        path,
        command,
        BACKUP_V2_LIMITS.journalBytes,
        true,
      ),
      expected = options.expectedCustodySha256 ??
        proof?.observation.nativeCustodySha256;
    if (
      expected !== undefined &&
      (!/^[a-f0-9]{64}$/.test(expected ?? "") || expected !== artifact.sha256)
    ) fail("CUSTODY");
    const journal: BackupV2NativeCustody = parseBackupV2NativeCustody(
      new TextEncoder().encode(artifact.text),
      gate,
    );
    facts.hash = artifact.sha256;
    if (
      proof?.resultSha256 !== null && proof?.resultSha256 !== undefined &&
      (await privateArtifact(`${directory}/result.json`, command, MAX_BYTES))
          .sha256 !== proof.resultSha256
    ) fail("CUSTODY");
    const allPids = await reobserveKernelRead(() =>
        atKernelCheck("PROC_LIST", async () => {
          const enumerated = await command("/usr/bin/find", [
            "/proc",
            "-ignore_readdir_race",
            "-mindepth",
            "1",
            "-maxdepth",
            "1",
            "-type",
            "d",
            "-regex",
            "/proc/[1-9][0-9]*",
            "-printf",
            "%f\\0",
          ]);
          const found = numbers(result(enumerated)).filter((current) =>
            current !== enumerated.observerPid
          );
          if (!found.includes(1)) fail("MALFORMED");
          return found;
        })
      ),
      present = new Set(allPids);
    const known = [{
      identity: { pid: identity.mainPid, startTicks: identity.mainStartTicks },
      exit: null,
    }, ...journal.children];
    const live = new Map<number, string>();
    let escaped = 0, handles = 0, complete = true;
    for (let at = 0; at < known.length; at++) {
      const entry = known[at],
        current = entry.identity.pid,
        sample = present.has(current) || cancelled
          ? await processSnapshot(current, command, async () => {
            const member = await processGroup(current, command);
            const fds = await atKernelCheck("PROC_FD_LIST", async () =>
              numbers(
                result(
                  await command("/usr/bin/find", [
                    `/proc/${current}/fd`,
                    "-mindepth",
                    "1",
                    "-maxdepth",
                    "1",
                    "-type",
                    "l",
                    "(",
                    "-lname",
                    "pipe:[[]*[]]",
                    "-o",
                    "-lname",
                    "socket:[[]*[]]",
                    "-o",
                    "-lname",
                    `${directory}/*`,
                    ")",
                    "-printf",
                    "%f\\0",
                  ]),
                ),
                true,
              ), current);
            return { member, fds };
          }, entry.identity.startTicks)
          : null;
      if (at === 0) facts.mainGone = sample === null;
      if (!sample) {
        if (at !== 0 && !entry.exit && !cancelled) complete = false;
        continue;
      }
      if (entry.exit) complete = false;
      live.set(current, sample.start);
      if (!inGroup(sample.value.member, identity.cgroup)) escaped++;
      handles += sample.value.fds.length;
    }
    let groupMembers: number[] = [];
    try {
      groupMembers = await reobserveKernelRead(() =>
        pids(identity.cgroup, command)
      );
    } catch (error) {
      if (!(absent(error) && descendants === 0)) throw error;
    }
    if (groupMembers.some((current) => !live.has(current))) complete = false;
    if (
      !complete || !journal.mounts.some((mount) => mount.scope === "UNIT") ||
      journal.unresolvedNamespaceLeaders.length
    ) return facts;
    facts.escaped = escaped;
    facts.handles = handles;
    if (
      facts.mainGone && live.size === 0 && descendants === 0 &&
      (cancelled || journal.children.every((child) => child.exit !== null))
    ) facts.pending = 0;
    const host = await namespaceId("/proc/1/ns/mnt", command);
    if (
      journal.mounts.some((mount) =>
        `${mount.hostDevice}:${mount.hostInode}` !== host
      )
    ) return facts;
    const privateIds = new Set(
      journal.mounts.filter((mount) =>
        `${mount.device}:${mount.inode}` !== host
      ).map((mount) => `${mount.device}:${mount.inode}`),
    );
    for (const mount of journal.mounts) {
      if (
        live.get(mount.leader.pid) === mount.leader.startTicks &&
        (await processSnapshot(
            mount.leader.pid,
            command,
            () => namespaceId(`/proc/${mount.leader.pid}/ns/mnt`, command),
            mount.leader.startTicks,
          ))?.value !== `${mount.device}:${mount.inode}`
      ) return { ...facts, namespaces: null, manager: null };
    }
    if (privateIds.size === 0) {
      if (
        journal.noPrivateMountProved ||
        cancelled && facts.mainGone && live.size === 0 && descendants === 0 &&
          journal.children.every((child) =>
            child.exit !== null && child.identity.kind !== "unshare"
          ) && journal.mounts.length === 1 &&
          journal.mounts[0].scope === "UNIT"
      ) {
        facts.namespaces = 0;
        facts.manager = 0;
      }
    } else {
      const census = await namespaceCensus(privateIds, allPids, command);
      facts.namespaces = census.references;
      facts.manager = census.manager;
    }
    // Recheck the same root-owned bytes after the census; a live append can
    // never turn a partial snapshot into a complete terminal proof.
    if (
      (await privateArtifact(path, command, BACKUP_V2_LIMITS.journalBytes))
        .sha256 !== artifact.sha256
    ) fail("CUSTODY");
    return facts;
  } catch {
    return {
      ...facts,
      escaped: null,
      namespaces: null,
      manager: null,
      handles: null,
      pending: null,
    };
  }
}
/** Tree facts that need complete child/namespace custody stay null until the
 * producer publishes that exact gate-bound record. No host-wide argv scan. */
export async function observeBackupV2Kernel(
  gateInput: BackupV2Gate,
  command: BackupV2KernelCommand = realBackupV2KernelCommand,
  options: BackupV2KernelObservationOptions = {},
): Promise<BackupV2KernelObservation> {
  const gate = validateBackupV2Gate(gateInput),
    run = bounded(
      command,
      20_000,
      16_384,
      2 * BACKUP_V2_LIMITS.journalBytes + 8 * MAX_BYTES,
    ),
    proof = retained(gate, options),
    cancelled = cancellation(gate, options),
    stopped = proof !== null || cancelled !== null;
  const sourceBootId = await atKernelCheck("BOOT_ID", async () =>
    result(
      await run("/usr/bin/cat", ["--", "/proc/sys/kernel/random/boot_id"]),
    ).trim());
  if (!new RegExp(`^${UUID}$`).test(sourceBootId)) fail("MALFORMED");
  const manager = () =>
    atKernelCheck("UNIT_SHOW", async () => {
      const response = await run("/usr/bin/systemctl", [
        "show",
        gate.unitName,
        "--no-pager",
        "--property=LoadState,ActiveState,SubState,Result,MainPID,ControlPID,ControlGroup,InvocationID",
      ]);
      const props = properties(response.stdout);
      if (response.code === 0 || props.LoadState !== "not-found") {
        result(response);
      }
      return props;
    });
  let props = await manager();
  let main: Awaited<ReturnType<typeof processSnapshot<string>>> = null;
  if (sourceBootId === gate.sourceBootId && !stopped) {
    for (
      let attempt = 0;
      attempt < 2 && /^[1-9][0-9]*$/.test(props.MainPID);
      attempt++
    ) {
      const current = pid(props.MainPID);
      main = await processSnapshot(
        current,
        run,
        () => processGroup(current, run),
      );
      if (main) break;
      // A tracked unit may exit between manager and procfs reads. The same
      // observation can still use a fresh invocation-bound terminal state.
      props = await manager();
    }
  }
  const unit = props.LoadState === "not-found" ||
      stopped && props.LoadState === "loaded" &&
        props.MainPID === "0" && props.ControlPID === "0" &&
        (props.ActiveState === "inactive" && props.SubState === "dead" ||
          cancelled !== null && props.ActiveState === "failed" &&
            props.SubState === "failed" &&
            props.InvocationID === gate.custody?.invocationId)
    ? "ABSENT"
    : props.ActiveState === "failed"
    ? "FAILED"
    : props.ActiveState === "active" && props.SubState === "exited"
    ? "EXITED"
    : props.ActiveState === "active"
    ? "RUNNING"
    : "STARTING";
  const unknown = {
    sourceBootId,
    unit,
    identity: null,
    tree: null,
    nativeCustodySha256: null,
    managerNamespaceReferences: null,
  } as const;
  if (
    sourceBootId !== gate.sourceBootId || unit === "ABSENT" && !stopped ||
    stopped && props.InvocationID &&
      props.InvocationID !== gate.custody?.invocationId
  ) {
    return unknown;
  }
  if (!/^[0-9]+$/.test(props.MainPID) || !/^[0-9]+$/.test(props.ControlPID)) {
    fail("MALFORMED");
  }
  const mainPid = Number(props.MainPID),
    controlPid = Number(props.ControlPID),
    cgroup = `${GATE_BACKUP_CGROUP_ROOT}/${gate.unitName}`;
  let identity: BackupV2SupervisorIdentity | null = null;
  if (controlPid > 0) pid(controlPid);
  if (mainPid > 0) {
    pid(mainPid);
    if (!main) return unknown;
    if (main.value !== cgroup || props.ControlGroup !== cgroup) {
      fail("CUSTODY");
    }
    identity = {
      unitName: gate.unitName,
      invocationId: props.InvocationID,
      mainPid,
      mainStartTicks: main.start,
      cgroup,
    };
    validateBackupV2Gate({ ...gate, state: "ACTIVE", custody: identity });
  } else if (
    gate.custody && props.LoadState === "loaded" &&
    props.InvocationID === gate.custody.invocationId &&
    ["EXITED", "FAILED"].includes(unit)
  ) identity = gate.custody;
  else if (unit === "ABSENT" && stopped) identity = gate.custody;
  if (!identity) return unknown;
  let descendants: number | null = null, cgroupPopulated: boolean | null = null;
  try {
    descendants = (await reobserveKernelRead(() => pids(cgroup, run))).length;
    const events = await atKernelCheck("CGROUP_EVENTS", async () =>
      result(
        await run("/usr/bin/cat", ["--", ROOT + cgroup + "/cgroup.events"]),
      ));
    const values = [...events.matchAll(/^populated ([01])$/gm)];
    if (values.length === 1) cgroupPopulated = values[0][1] === "1";
    if (cgroupPopulated !== null && cgroupPopulated !== (descendants > 0)) {
      descendants = null;
    }
  } catch (error) {
    descendants = null;
    // Only exact retained successful terminal custody permits original group
    // absence to prove an empty tree; missing/unreadable alone stays unknown.
    if (
      absent(error) &&
      (unit === "EXITED" && props.Result === "success" &&
          props.InvocationID === identity.invocationId ||
        unit === "ABSENT" && stopped) &&
      mainPid === 0 &&
      controlPid === 0
    ) {
      try {
        result(
          await run("/usr/bin/stat", ["--printf=%F", "--", ROOT + cgroup]),
        );
      } catch (missing) {
        if (absent(missing)) {
          descendants = 0;
          cgroupPopulated = false;
        }
      }
    }
  }
  const facts = await custodyFacts(
    gate,
    identity,
    descendants,
    run,
    options,
    proof,
    cancelled !== null,
  );
  if (
    unit === "ABSENT" &&
    (!facts.mainGone || !facts.hash ||
      proof !== null && facts.hash !== proof.observation.nativeCustodySha256)
  ) return unknown;
  return {
    sourceBootId,
    unit,
    identity,
    nativeCustodySha256: facts.hash,
    managerNamespaceReferences: facts.manager,
    tree: {
      identity,
      observedMonotonicMs: performance.now(),
      mainPid,
      controlPid,
      cgroupPopulated,
      descendants,
      escapedProcesses: facts.escaped,
      namespaceReferences: facts.namespaces,
      openPipelineHandles: facts.handles,
      pendingOperations: facts.pending,
      sourceLockFree: await lockFree(gate, run),
    },
  };
}
