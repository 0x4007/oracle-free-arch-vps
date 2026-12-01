/** Real Pi bridge executable and bounded controller reconciliation. Bulk data
 * never enters this module; only the existing GPG-agent SSH protocol does. */
import type {
  PiDeps,
  RemoteRunner,
  TunnelChildFactory,
  TunnelSeam,
} from "./backblaze-file-backup.ts";
import type { BackupV2WorkerSettings } from "./backup-v2-worker.ts";
import type {
  BackupV2CancellationBlocked,
  BackupV2CancellationBlockedReason,
} from "./backup-v2-controller.ts";
import {
  type BackupV2Gate,
  type BackupV2Status,
  validateBackupV2Gate,
  validateBackupV2Status,
} from "./backup-v2-runtime-contract.ts";
import {
  type BackupV2BridgeBinding,
  BackupV2BridgeKeeper,
  type BackupV2BridgeStatus,
  backupV2BridgeUnitProperties,
} from "./backup-v2-bridge.ts";
import {
  backupV2ChildEnvironment,
  type BackupV2Notifier,
  type BackupV2SupervisorIdentity,
  encodeBackupV2Notification,
} from "./backup-v2-supervisor.ts";
import { shellQuote } from "./backup-guest.ts";
import { DEFAULT_GATE_PATH } from "./backblaze-controller-gate.ts";
import { createHash } from "node:crypto";
import {
  type BackupV2LeaseWindow,
  validateBackupV2LeaseWindow,
} from "./backup-v2-contract.ts";
import { BACKUP_V2_LIMITS } from "./backup-v2-profile.ts";

const MAX = 64 * 1024;
const LIBRARY = "/lib/aarch64-linux-gnu/libsystemd.so.0";
const encoder = new TextEncoder();
const environment = () => ({
  clearEnv: true as const,
  env: backupV2ChildEnvironment({
    PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    LC_ALL: "C",
    LANG: "C",
  }),
});
const bytes = (value: unknown) => encoder.encode(JSON.stringify(value) + "\n");

/** The first observation fixes each source episode's local expiry. Later
 * heartbeats, network delays or wall-clock corrections cannot extend it. */
export function createBackupV2BridgeWaitProjection() {
  const seen = new Map<
    string,
    { signature: string; startedAtMs: number; expiresAtMs: number }
  >();
  const hash = (value: unknown) =>
    createHash("sha256").update(JSON.stringify(value)).digest("hex");
  return (
    status: BackupV2Status,
    wallNow: Date,
    localNow: number,
  ): Pick<BackupV2LeaseWindow, "retryEpisode" | "transferEpisode"> => {
    const lease = validateBackupV2LeaseWindow(status.lease);
    const age = wallNow.getTime() - Date.parse(status.updatedAtUtc);
    if (
      !Number.isFinite(age) || age < -5000 || age > 90_000 ||
      !Number.isFinite(localNow) || localNow < 0
    ) fail();
    const project = (
      key: string,
      value: { startedAtMs: number; expiresAtMs: number },
    ) => {
      const signature = hash(value), id = hash(key), previous = seen.get(id);
      if (previous && previous.signature !== signature) fail();
      // Deduct status age and the permitted clock skew rather than crediting it.
      const elapsed = lease.observedMonotonicMs - value.startedAtMs +
        Math.max(0, age) + 5000;
      const remaining = value.expiresAtMs - lease.observedMonotonicMs -
        Math.max(0, age) - 5000;
      // Round inward: fractional clock subtraction must never widen a window.
      const expiresAtMs = Math.max(0, Math.floor(localNow + remaining));
      if (!previous && seen.size >= BACKUP_V2_LIMITS.physicalPuts * 3) fail();
      const result = previous
        ? {
          ...previous,
          expiresAtMs: Math.min(previous.expiresAtMs, expiresAtMs),
        }
        : {
          signature,
          startedAtMs: Math.max(0, Math.ceil(localNow - elapsed)),
          expiresAtMs,
        };
      result.startedAtMs = Math.min(result.startedAtMs, result.expiresAtMs);
      seen.set(id, result);
      return {
        startedAtMs: result.startedAtMs,
        expiresAtMs: result.expiresAtMs,
      };
    };
    return {
      retryEpisode: lease.retryEpisode
        ? project(`retry/${lease.retryEpisode.startedAtMs}`, lease.retryEpisode)
        : null,
      transferEpisode: lease.transferEpisode
        ? {
          ...lease.transferEpisode,
          ...project(
            `transfer/${lease.transferEpisode.operationId}`,
            lease.transferEpisode,
          ),
        }
        : null,
    };
  };
}
function fail(): never {
  throw new Error("Bridge runtime custody or transport is unproved");
}
function properties(text: string): Record<string, string> {
  return Object.fromEntries(
    text.trim().split("\n").filter(Boolean).map((line) => {
      const at = line.indexOf("=");
      if (at < 1) fail();
      return [line.slice(0, at), line.slice(at + 1)];
    }),
  );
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
function sameGate(a: BackupV2Gate, b: BackupV2Gate): boolean {
  return a.envelope.requestSha256 === b.envelope.requestSha256 &&
    a.gateId === b.gateId && a.sourceBootId === b.sourceBootId &&
    a.unitName === b.unitName && !!a.custody && !!b.custody &&
    sameIdentity(a.custody, b.custody);
}
async function hash(value: Uint8Array): Promise<string> {
  return Array.from(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", value as BufferSource),
    ),
    (b) => b.toString(16).padStart(2, "0"),
  ).join("");
}
function active(input: BackupV2Gate): BackupV2Gate {
  const gate = validateBackupV2Gate(input);
  if (gate.kind !== "verify" || !gate.custody) fail();
  return gate;
}
export function backupV2BridgeRuntimePaths(input: BackupV2Gate) {
  const gate = active(input),
    directory =
      `.private/file-backup/jobs/${gate.envelope.request.jobId}/bridge-${gate.gateId}`;
  return {
    directory,
    settings: `${directory}/settings.json`,
    entry: `${directory}/entry.ts`,
    status: `${directory}/status.json`,
    close: `${directory}/close.json`,
    settlementIntent: `${directory}/settlement-intent.json`,
    settled: `${directory}/settled.json`,
    unitName: `arch-vps-b2-bridge-${
      gate.envelope.request.jobId.slice(4)
    }-${gate.gateId}.service`,
  };
}
export interface BackupV2BridgeRuntimeInput {
  schemaVersion: 1;
  format: "backup-v2-bridge-runtime";
  gate: BackupV2Gate;
  binding: BackupV2BridgeBinding;
  sourceDirectory: string;
  defaultSocketIdentity: string;
}
interface SavedStatus {
  schemaVersion: 1;
  inputSha256: string;
  keeperBootId: string;
  updatedAtUtc: string;
  bridge: BackupV2BridgeStatus;
}
interface Unit {
  props: Record<string, string>;
  boot: string;
  identity: BackupV2SupervisorIdentity | null;
  empty: boolean;
}
type Pi = Pick<PiDeps, "private" | "remote" | "now">;
const defaultRunner: RemoteRunner = async (...args) =>
  (await import("./backblaze-file-backup.ts")).realRemoteRunner(...args);
async function checked(
  run: RemoteRunner,
  command: string,
  args: string[],
  input?: Uint8Array,
): Promise<string> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const result = await Promise.race([
      run(command, args, input),
      new Promise<never>((_, reject) => {
        timer = setTimeout(
          () => reject(new Error("Bridge control deadline")),
          65_000,
        );
      }),
    ]);
    if (
      result.code !== 0 || encoder.encode(result.stdout).length > MAX ||
      encoder.encode(result.stderr).length > MAX
    ) fail();
    return result.stdout;
  } finally {
    clearTimeout(timer);
  }
}
/** Explicit user-manager address; the approved runner strips inherited env. */
export async function backupV2BridgeUserRunner(
  run: RemoteRunner,
): Promise<RemoteRunner> {
  const uid = (await checked(run, "/usr/bin/id", ["-u"])).trim();
  if (!/^[1-9][0-9]{0,9}$/.test(uid)) fail();
  return (_command, args, input) =>
    run("/usr/bin/env", [
      `XDG_RUNTIME_DIR=/run/user/${uid}`,
      `DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/${uid}/bus`,
      _command,
      ...args,
    ], input);
}
async function localUnit(
  run: RemoteRunner,
  name: string,
  expected?: BackupV2SupervisorIdentity,
  inspectProcess = true,
): Promise<Unit> {
  if (!/^arch-vps-b2-bridge-[a-f0-9-]+\.service$/.test(name)) fail();
  const props = properties(
    await checked(run, "/usr/bin/systemctl", [
      "--user",
      "show",
      name,
      "--property=LoadState",
      "--property=ActiveState",
      "--property=SubState",
      "--property=Result",
      "--property=MainPID",
      "--property=ControlPID",
      "--property=InvocationID",
      "--property=ControlGroup",
    ]),
  );
  const boot =
    (await checked(run, "/usr/bin/cat", ["/proc/sys/kernel/random/boot_id"]))
      .trim();
  if (!/^[a-f0-9-]{36}$/.test(boot)) fail();
  const pid = Number(props.MainPID);
  let identity: BackupV2SupervisorIdentity | null = null;
  if (inspectProcess && pid > 0) {
    if (
      !Number.isSafeInteger(pid) ||
      !/^[a-f0-9]{32}$/.test(props.InvocationID) ||
      !props.ControlGroup?.startsWith("/user.slice/") ||
      !props.ControlGroup.endsWith(`/${name}`)
    ) fail();
    const process = await checked(run, "/usr/bin/cat", [`/proc/${pid}/stat`]);
    if (
      (await checked(run, "/usr/bin/cat", [`/proc/${pid}/cgroup`])).trim() !==
        `0::${props.ControlGroup}`
    ) fail();
    identity = {
      unitName: name,
      invocationId: props.InvocationID,
      mainPid: pid,
      mainStartTicks:
        process.slice(process.lastIndexOf(")") + 2).trim().split(/\s+/)[19],
      cgroup: props.ControlGroup,
    };
  }
  const cgroup = expected?.cgroup ?? identity?.cgroup;
  let empty = false;
  if (cgroup) {
    if (
      !cgroup.startsWith("/user.slice/") || !cgroup.endsWith(`/${name}`) ||
      /[\0\r\n]|\/\.\.?\//.test(cgroup)
    ) fail();
    const path = `/sys/fs/cgroup${cgroup}`;
    const output = await checked(run, "/bin/sh", [
      "-c",
      `if test -d ${shellQuote(path)}; then cat ${
        shellQuote(path + "/cgroup.events")
      } || { test ! -d ${
        shellQuote(path)
      } && printf 'ABSENT\\n'; }; else printf 'ABSENT\\n'; fi`,
    ]);
    empty = output.trim() === "ABSENT" || /^populated 0$/m.test(output);
  }
  return { props, boot, identity, empty };
}
export function backupV2BridgeSourceProgram(
  input: BackupV2BridgeRuntimeInput,
): string {
  const gate = active(input.gate),
    id = gate.custody!,
    directory = input.sourceDirectory;
  if (
    !directory.startsWith("/var/tmp/arch-vps-file-backup/") ||
    directory.includes("..") || /[\r\n\0]/.test(directory)
  ) fail();
  // Take a second exact sample if the PID or cgroup disappears during the
  // first one. A read failure alone must never represent terminal custody.
  const program = [
    "set -eu",
    "export LC_ALL=C",
    `test "$(cat /proc/sys/kernel/random/boot_id)" = ${
      shellQuote(gate.sourceBootId)
    }`,
    `pid=${id.mainPid}`,
    `ticks=${shellQuote(id.mainStartTicks)}`,
    `member=${shellQuote(id.cgroup)}`,
    `invocation=${shellQuote(id.invocationId)}`,
    'cgroup="/sys/fs/cgroup$member"',
    "has_line() { [[ $'\\n'$1$'\\n' == *$'\\n'\"$2\"$'\\n'* ]]; }",
    "read_manager() {",
    `  props=$(systemctl show ${
      shellQuote(gate.unitName)
    } --all --no-pager --property=LoadState --property=ActiveState --property=SubState --property=Result --property=MainPID --property=ControlPID --property=InvocationID --property=ControlGroup) || return 1`,
    '  has_line "$props" LoadState=loaded && has_line "$props" "InvocationID=$invocation" || return 1',
    "  terminal=false",
    '  if has_line "$props" MainPID=0; then',
    '    has_line "$props" ControlPID=0 || return 1',
    '    { has_line "$props" SubState=exited || has_line "$props" SubState=failed; } || return 1',
    '    { has_line "$props" "ControlGroup=$member" || has_line "$props" ControlGroup=; } || return 1',
    "    terminal=true",
    "  else",
    '    has_line "$props" "MainPID=$pid" && has_line "$props" "ControlGroup=$member" || return 1',
    "  fi",
    "}",
    "start_ticks() {",
    "  local text=$1",
    "  local -a fields",
    '  [[ $text == "$pid ("*") "* ]] || return 75',
    '  read -r -a fields <<< "${text##*) }"',
    "  [[ ${fields[19]:-} =~ ^[1-9][0-9]{0,19}$ ]] || return 75",
    '  printf "%s" "${fields[19]}"',
    "}",
    "read_process() {",
    "  local first last membership start",
    `  first=$(cat -- /proc/${id.mainPid}/stat 2>/dev/null) || return 75`,
    '  start=$(start_ticks "$first") || return 75',
    '  [[ $start == "$ticks" ]] || return 1',
    `  membership=$(cat -- /proc/${id.mainPid}/cgroup 2>/dev/null) || return 75`,
    '  [[ $membership == "0::$member" ]] || return 1',
    `  last=$(cat -- /proc/${id.mainPid}/stat 2>/dev/null) || return 75`,
    '  start=$(start_ticks "$last") || return 75',
    '  [[ $start == "$ticks" ]] || return 1',
    '  process=$(printf \'%s\\n%s\' "$first" "$membership")',
    "}",
    "observed=false",
    "for attempt in 1 2; do",
    "  if [[ $attempt == 2 ]]; then sleep 0.025; fi",
    "  read_manager",
    "  process=",
    "  if [[ $terminal == false ]]; then",
    "    if read_process; then :; else",
    "      [[ $? == 75 ]] || exit 1",
    "      continue",
    "    fi",
    "  fi",
    "  if [[ -d $cgroup ]]; then",
    '    events=$(cat -- "$cgroup/cgroup.events" 2>/dev/null) || continue',
    "    if [[ $terminal == true ]]; then",
    '      has_line "$events" "populated 0" || continue',
    "    else",
    '      has_line "$events" "populated 1" || continue',
    "    fi",
    "  elif [[ $terminal == true && ! -L $cgroup ]]; then",
    '    missing=$(stat -- "$cgroup" 2>&1) && continue',
    '    [[ $missing == *": No such file or directory" ]] || exit 1',
    "    events=ABSENT",
    "  else",
    "    continue",
    "  fi",
    "  observed=true",
    "  break",
    "done",
    "[[ $observed == true ]]",
    'printf "%s\\n" __PROPS__ "$props" __PROCESS__',
    'if [[ -n $process ]]; then printf "%s\\n" "$process"; fi',
    'printf "%s\\n" __CGROUP__ "$events"',
    "printf '__STATUS__\\n'",
    `d=${shellQuote(directory)}`,
    'test "$(realpath "$d")" = "$d"',
    'test ! -L "$d" && test -d "$d"',
    'test "$(stat -c %u:%a "$d")" = 0:700',
    's="$d/status.json"',
    'test ! -L "$s" && test -f "$s"',
    'test "$(stat -c %u:%a:%h "$s")" = 0:600:1',
    'test "$(stat -c %s "$s")" -le 65536',
    'cat "$s"',
    "printf '__RESULT__\\n'",
    'r="$d/result.json"',
    'if test -f "$r" && test ! -L "$r"; then test "$(stat -c %u:%a:%h "$r")" = 0:600:1; test "$(stat -c %s "$r")" -le 65536; sha256sum "$r" | cut -d\' \' -f1; else printf "MISSING\\n"; fi',
    "printf '__SOCKETS__\\n'",
    `if test -S ${
      shellQuote(input.binding.remoteSocket)
    }; then printf 'CUSTOM_PRESENT\\n'; else printf 'CUSTOM_ABSENT\\n'; fi`,
    `if test -e ${
      shellQuote(input.binding.defaultSocket)
    }; then stat -c '%d:%i:%u:%a:%F' ${
      shellQuote(input.binding.defaultSocket)
    }; else printf 'ABSENT\\n'; fi`,
  ].join("\n");
  return `exec /usr/bin/timeout --kill-after=1s 19s /bin/bash -s <<< ${
    shellQuote(program)
  }`;
}
export function decodeBackupV2BridgeSource(
  text: string,
  input: BackupV2BridgeRuntimeInput,
  now: Date,
): {
  status: BackupV2Status;
  terminal: boolean;
  terminalStatusPending: boolean;
  cancelled: boolean;
  socketPresent: boolean;
  defaultIdentity: string;
} {
  const parts = text.split(
    /__(?:PROPS|PROCESS|CGROUP|STATUS|RESULT|SOCKETS)__\n/,
  );
  if (parts.length !== 7 || parts[0] !== "") fail();
  const gate = active(input.gate),
    id = gate.custody!,
    props = properties(parts[1]);
  if (props.LoadState !== "loaded" || props.InvocationID !== id.invocationId) {
    fail();
  }
  const status = validateBackupV2Status(JSON.parse(parts[4].trim()), gate);
  const empty = parts[3].trim() === "ABSENT" || /^populated 0$/m.test(parts[3]);
  const settled = ["exited", "failed"].includes(props.SubState) &&
    props.MainPID === "0" && props.ControlPID === "0" && empty;
  const age = now.getTime() - Date.parse(status.updatedAtUtc);
  if (!Number.isFinite(age) || age < -5000 || !settled && age > 90_000) fail();
  const terminal = settled;
  if (settled) {
    if (
      status.phase === "ACCEPTED" &&
      (props.Result !== "success" || parts[5].trim() !== status.resultSha256)
    ) fail();
  } else {
    const process = parts[2].trim().split("\n");
    if (
      Number(props.MainPID) !== id.mainPid ||
      props.ControlGroup !== id.cgroup || process.length !== 2 ||
      !process[0].startsWith(`${id.mainPid} (`) ||
      process[0].slice(process[0].lastIndexOf(")") + 2).trim().split(
          /\s+/,
        )[19] !== id.mainStartTicks ||
      process[1] !== `0::${id.cgroup}`
    ) fail();
  }
  const sockets = parts[6].trim().split("\n");
  if (
    sockets.length !== 2 ||
    !["CUSTOM_PRESENT", "CUSTOM_ABSENT"].includes(sockets[0])
  ) fail();
  return {
    status,
    terminal,
    terminalStatusPending: settled && props.Result === "success" &&
      ["PREFLIGHT", "VERIFYING"].includes(status.phase) &&
      age <= TERMINAL_SETTLEMENT_MS,
    cancelled: status.phase === "FAILED" ||
      status.phase === "CANCELLATION_BLOCKED" ||
      settled && status.phase !== "ACCEPTED",
    socketPresent: sockets[0] === "CUSTOM_PRESENT",
    defaultIdentity: sockets[1],
  };
}
function verifyInput(value: unknown): BackupV2BridgeRuntimeInput {
  if (!value || typeof value !== "object") fail();
  const input = value as BackupV2BridgeRuntimeInput,
    gate = active(input.gate),
    id = gate.custody!;
  if (
    input.schemaVersion !== 1 || input.format !== "backup-v2-bridge-runtime" ||
    input.binding.jobId !== gate.envelope.request.jobId ||
    input.binding.captureId !== gate.envelope.request.captureId ||
    input.binding.requestSha256 !== gate.envelope.requestSha256 ||
    input.binding.gateId !== gate.gateId ||
    input.binding.source.sourceBootId !== gate.sourceBootId ||
    !sameIdentity(input.binding.source, id) ||
    typeof input.defaultSocketIdentity !== "string" ||
    input.defaultSocketIdentity.length > 256
  ) fail();
  return input;
}
function statusBinding(
  input: BackupV2BridgeRuntimeInput,
  value: SavedStatus,
): void {
  verifyInput({ ...input, binding: value.bridge.binding });
  if (
    value.schemaVersion !== 1 ||
    value.bridge.binding.publicHome !== input.binding.publicHome ||
    value.bridge.binding.remoteSocket !== input.binding.remoteSocket ||
    value.bridge.binding.defaultSocket !== input.binding.defaultSocket ||
    value.bridge.keeper.unitName !==
      backupV2BridgeRuntimePaths(input.gate).unitName ||
    !/^[a-f0-9]{32}$/.test(value.bridge.keeper.invocationId) ||
    !Number.isSafeInteger(value.bridge.keeper.mainPid) ||
    value.bridge.keeper.mainPid <= 0 ||
    !/^[1-9][0-9]{0,19}$/.test(value.bridge.keeper.mainStartTicks) ||
    !Number.isSafeInteger(value.bridge.pendingOperations) ||
    value.bridge.pendingOperations < 0
  ) fail();
}

// SO_PEERCRED can identify the process that listened before the agent forked.
// The kernel attaches the actual greeting sender's credentials via SO_PASSCRED.
const agentSocketPeerProgram = String.raw`
import os, socket, stat, struct, sys, time

path, pid = sys.argv[1:]
uid = os.getuid()
credentials = struct.Struct("=iII")
expected = (int(pid), uid)

def socket_identity():
    info = os.lstat(path)
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid:
        sys.exit(1)
    return (info.st_dev, info.st_ino)

if not os.path.isabs(path) or os.path.realpath(path) != path:
    sys.exit(1)
before = socket_identity()
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
    deadline = time.monotonic() + 2
    client.settimeout(2)
    client.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    client.connect(path)
    greeting = b""
    while b"\n" not in greeting and len(greeting) < 1024:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            sys.exit(1)
        client.settimeout(remaining)
        chunk, messages, flags, _ = client.recvmsg(
            1024 - len(greeting), socket.CMSG_SPACE(credentials.size))
        if not chunk or flags & socket.MSG_CTRUNC or len(messages) != 1:
            sys.exit(1)
        level, kind, value = messages[0]
        if (level, kind) != (socket.SOL_SOCKET, socket.SCM_CREDENTIALS) or (
            credentials.unpack(value)[:2] != expected
        ):
            sys.exit(1)
        greeting += chunk
line, newline, _ = greeting.partition(b"\n")
if not newline or not (line == b"OK" or line.startswith(b"OK ")):
    sys.exit(1)
if socket_identity() != before:
    sys.exit(1)
`;

/** A terminal keeper can leave its key agent in the cgroup. Prove the socket's
 * sender alongside the exact argv and process identity, even when exe is hidden. */
function terminalBridgeCgroupProgram(
  keeper: BackupV2SupervisorIdentity,
  keyring: string,
): string {
  return [
    `group=${shellQuote(keeper.cgroup)}`,
    `keyring=${shellQuote(keyring)}`,
    'root="/sys/fs/cgroup$group"',
    'if test -d "$root"; then',
    '  test "$(awk \'$1 == "nr_descendants" { print $2 }\' "$root/cgroup.stat")" = 0',
    '  pid=$(cat "$root/cgroup.procs")',
    '  if test -n "$pid"; then',
    '    case "$pid" in *[!0-9]*) exit 1;; esac',
    '    test "$pid" -gt 1',
    '    test "$(cat "/proc/$pid/cgroup")" = "0::$group"',
    '    start=$(awk \'{ sub(/^.*\\) /,""); print $20 }\' "/proc/$pid/stat")',
    '    case "$start" in ""|0|*[!0-9]*) exit 1;; esac',
    "    match_agent() {",
    '      printf "%s\\000" "$1" --homedir "$keyring" --use-standard-socket --daemon | cmp -s - "/proc/$pid/cmdline"',
    "    }",
    "    match_agent /usr/bin/gpg-agent || match_agent gpg-agent",
    '    socket=$(/usr/bin/timeout 5 /usr/bin/gpgconf --homedir "$keyring" --list-dirs agent-socket)',
    `    /usr/bin/python3 -IS -c ${
      shellQuote(agentSocketPeerProgram)
    } "$socket" "$pid"`,
    '    test "$(cat "/proc/$pid/cgroup")" = "0::$group"',
    '    test "$(awk \'{ sub(/^.*\\) /,""); print $20 }\' "/proc/$pid/stat")" = "$start"',
    '    test "$(cat "$root/cgroup.procs")" = "$pid"',
    '    test "$(awk \'$1 == "nr_descendants" { print $2 }\' "$root/cgroup.stat")" = 0',
    '    printf "%s:%s\\n" "$pid" "$start"',
    "  else",
    '    test "$(awk \'$1 == "populated" { print $2 }\' "$root/cgroup.events")" = 0',
    "  fi",
    "fi",
  ].join("\n");
}

const TERMINAL_SETTLEMENT_MS = 90_000;

function terminalBridgeStatus(status: SavedStatus): boolean {
  return status.bridge.state === "CLOSED" &&
    status.bridge.reason === "TERMINAL" &&
    status.bridge.pendingOperations === 0;
}

function keeperFailureReason(
  status: SavedStatus,
): BackupV2CancellationBlockedReason | null {
  switch (status.bridge.reason) {
    case "CANCELLED":
    case "LEASE_EXPIRED":
    case "IDENTITY_CHANGED":
    case "PROGRESS_REGRESSED":
    case "PROGRESS_WRONG_PHASE":
    case "TUNNEL_LOST":
    case "OVERLAPPING_OPERATION":
    case "OBSERVATION_OR_NOTIFICATION_UNPROVED":
      return `BRIDGE_KEEPER_${status.bridge.reason}`;
    default:
      return null;
  }
}

function sameKeeperInvocation(unit: Unit, status: SavedStatus): boolean {
  return unit.boot === status.keeperBootId &&
    unit.props.LoadState === "loaded" &&
    unit.props.InvocationID === status.bridge.keeper.invocationId &&
    (!unit.props.ControlGroup ||
      unit.props.ControlGroup === status.bridge.keeper.cgroup) &&
    ["0", String(status.bridge.keeper.mainPid)].includes(unit.props.MainPID) &&
    /^[0-9]+$/.test(unit.props.ControlPID);
}

function stoppedKeeper(unit: Unit, status: SavedStatus): boolean {
  return unit.boot === status.keeperBootId && unit.empty &&
    unit.props.MainPID === "0" && unit.props.ControlPID === "0" &&
    unit.props.ActiveState === "inactive" && unit.props.SubState === "dead" &&
    (unit.props.LoadState === "not-found" && !unit.props.InvocationID &&
        !unit.props.ControlGroup || sameKeeperInvocation(unit, status));
}
async function immutable(
  io: PiDeps["private"],
  path: string,
  content: Uint8Array,
): Promise<void> {
  const prior = await io.readBytes(path, MAX);
  if (prior) { if (await hash(prior) !== await hash(content)) fail(); }
  else await io.writeBytes(path, content);
}
export function backupV2BridgeEntrypoint(base: string, path: string): string {
  const root = new URL(base);
  if (
    root.protocol !== "file:" || !root.pathname.endsWith("/scripts/") ||
    !path.startsWith(".private/file-backup/jobs/") || path.includes("..")
  ) fail();
  return [
    `import {runBackupV2BridgeRuntime} from ${
      JSON.stringify(new URL("backup-v2-bridge-runtime.ts", root).href)
    };`,
    `import {realPrivateSeam,realRemoteSeam,realRemoteRunner,realTunnelSeam,PI_KEYRING_PATH} from ${
      JSON.stringify(new URL("backblaze-file-backup.ts", root).href)
    };`,
    `import {backupV2GateDirectory} from ${
      JSON.stringify(new URL("backup-v2-worker.ts", root).href)
    };`,
    `try { await runBackupV2BridgeRuntime(${
      JSON.stringify(path)
    },{private:realPrivateSeam(),remote:realRemoteSeam(realRemoteRunner),gateDirectory:backupV2GateDirectory,tunnel:(factory)=>realTunnelSeam(realRemoteRunner,PI_KEYRING_PATH,factory)}); } catch { Deno.exitCode=1; }`,
    "",
  ].join("\n");
}
export function backupV2BridgeRuntimeCommand(
  input: BackupV2BridgeRuntimeInput,
  cwd: string,
): string[] {
  const paths = backupV2BridgeRuntimePaths(input.gate);
  if (cwd !== "/home/pi/ops/weekly-backup-controller") fail();
  return [
    "/usr/bin/systemd-run",
    "--user",
    `--unit=${paths.unitName}`,
    ...Object.entries({
      ...backupV2BridgeUnitProperties(300_000),
      MemorySwapMax: "0",
      WorkingDirectory: cwd,
      UMask: "0077",
      Environment: `DENO_DIR=${cwd}/${paths.directory}/cache`,
      StandardOutput: "null",
      StandardError: "null",
    }).map(([key, value]) => `--property=${key}=${value}`),
    "/usr/local/bin/deno",
    "run",
    // The Pi has 464 MiB usable RAM. Collect transient polling allocations
    // before the default 256 MiB old-space heap pressures the whole host.
    "--v8-flags=--max-old-space-size=128,--expose-gc",
    "--no-config",
    "--no-lock",
    "--cached-only",
    "--allow-read=.,.private",
    "--allow-write=.private",
    "--allow-run=ssh,gpgconf,/usr/bin/cat,/usr/bin/id,/bin/sh,/usr/bin/env,/usr/bin/systemctl",
    "--allow-env=NOTIFY_SOCKET,INVOCATION_ID",
    `--allow-ffi=${LIBRARY}`,
    paths.entry,
  ];
}

/** Native user manager adapter. Dynamic legacy imports occur only when an
 * already initialized controller invokes a method, avoiding evaluation cycles. */
export function realBackupV2BridgeRuntime(
  deps: Pi,
  runner: RemoteRunner = defaultRunner,
) {
  const source = async (input: BackupV2BridgeRuntimeInput) => {
    const result = await deps.remote.root(backupV2BridgeSourceProgram(input));
    if (result.code !== 0 || encoder.encode(result.stdout).length > MAX) fail();
    return decodeBackupV2BridgeSource(result.stdout, input, deps.now());
  };
  const context = async () => ({
    legacy: await import("./backblaze-file-backup.ts"),
    worker: await import("./backup-v2-worker.ts"),
    run: await backupV2BridgeUserRunner(runner),
  });
  async function saved(
    gate: BackupV2Gate,
  ): Promise<BackupV2BridgeRuntimeInput | undefined> {
    const value = await deps.private.read<unknown>(
      backupV2BridgeRuntimePaths(gate).settings,
    );
    if (value === undefined) return undefined;
    const input = verifyInput(value);
    if (!sameGate(input.gate, gate)) fail();
    return input;
  }
  return {
    async ensure(
      settings: BackupV2WorkerSettings,
      gateInput: BackupV2Gate,
    ): Promise<"READY" | "PENDING" | BackupV2CancellationBlocked> {
      let reason: BackupV2CancellationBlockedReason =
        "BRIDGE_SETTINGS_UNPROVED";
      try {
        const gate = active(gateInput),
          paths = backupV2BridgeRuntimePaths(gate),
          ctx = await context();
        if (gate.state !== "ACTIVE") fail();
        ctx.worker.validateBackupV2WorkerSettings(settings);
        if (
          settings.envelope.requestSha256 !== gate.envelope.requestSha256 ||
          settings.verifierGate.gateId !== gate.gateId
        ) fail();
        let input = await saved(gate);
        if (
          input &&
          input.sourceDirectory !== ctx.worker.backupV2GateDirectory(gate)
        ) {
          fail();
        }
        if (!input) {
          reason = "BRIDGE_MANAGER_UNPROVED";
          const unit = await localUnit(ctx.run, paths.unitName);
          if (unit.props.LoadState !== "not-found") fail();
          reason = "BRIDGE_SOCKET_UNPROVED";
          const publicHome =
              `${ctx.legacy.PUBLIC_HOME_BASE}/${gate.envelope.request.captureId}`,
            sockets = await deps.remote.resolveAgentSocket(publicHome);
          input = {
            schemaVersion: 1,
            format: "backup-v2-bridge-runtime",
            gate,
            binding: {
              jobId: gate.envelope.request.jobId,
              captureId: gate.envelope.request.captureId,
              requestSha256: gate.envelope.requestSha256,
              gateId: gate.gateId,
              source: { ...gate.custody!, sourceBootId: gate.sourceBootId },
              publicHome,
              remoteSocket: sockets.socket,
              defaultSocket: sockets.defaultSocket,
            },
            sourceDirectory: ctx.worker.backupV2GateDirectory(gate),
            defaultSocketIdentity: "",
          };
          reason = "BRIDGE_SOURCE_UNPROVED";
          const initial = await source(input);
          if (initial.terminal || initial.cancelled || initial.socketPresent) {
            fail();
          }
          input.defaultSocketIdentity = initial.defaultIdentity;
          reason = "BRIDGE_SETTINGS_UNPROVED";
          await immutable(deps.private, paths.settings, bytes(input));
          const base =
            `file://${ctx.legacy.PI_CONTROLLER_CWD}/.private/file-backup/runtime/releases/${gate.envelope.request.sourceRevision}/scripts/`;
          await immutable(
            deps.private,
            paths.entry,
            encoder.encode(backupV2BridgeEntrypoint(base, paths.settings)),
          );
          reason = "BRIDGE_MANAGER_UNPROVED";
          await checked(
            ctx.run,
            "/usr/local/bin/safepi",
            backupV2BridgeRuntimeCommand(input, ctx.legacy.PI_CONTROLLER_CWD),
          );
        }
        reason = "BRIDGE_STATUS_UNPROVED";
        const status = await deps.private.read<SavedStatus>(paths.status);
        if (!status) {
          if ((await localUnit(ctx.run, paths.unitName)).identity) {
            return "PENDING";
          }
          fail();
        }
        reason = "BRIDGE_BINDING_MISMATCH";
        statusBinding(input, status);
        if (status.inputSha256 !== await hash(bytes(input))) fail();
        reason = "BRIDGE_SOURCE_UNPROVED";
        let current = await source(input);
        let unit: Unit;
        reason = "BRIDGE_MANAGER_UNPROVED";
        try {
          unit = await localUnit(
            ctx.run,
            paths.unitName,
            undefined,
            !current.terminal,
          );
        } catch (error) {
          // The keeper can exit between the manager and /proc reads. A fresh,
          // exact source terminal observation needs manager custody only.
          if (current.terminal) throw error;
          reason = "BRIDGE_SOURCE_UNPROVED";
          current = await source(input);
          if (!current.terminal) throw error;
          reason = "BRIDGE_MANAGER_UNPROVED";
          unit = await localUnit(ctx.run, paths.unitName, undefined, false);
        }
        reason = "BRIDGE_SOCKET_UNPROVED";
        if (current.defaultIdentity !== input.defaultSocketIdentity) fail();
        reason = "BRIDGE_BINDING_MISMATCH";
        if (!sameKeeperInvocation(unit, status)) fail();
        reason = keeperFailureReason(status) ?? "BRIDGE_READINESS_UNPROVED";
        const age = deps.now().getTime() - Date.parse(status.updatedAtUtc);
        // The controller's earlier snapshot said the verifier still needed the
        // tunnel. Its next reconciliation must collect the terminal source
        // proof and close the bridge. The keeper PID may disappear at any time.
        if (
          (current.terminal && !current.cancelled ||
            current.terminalStatusPending) &&
          (terminalBridgeStatus(status) && !current.socketPresent ||
            status.bridge.state === "ACTIVE" &&
              Number.isFinite(age) && age >= -5000 &&
              age <= TERMINAL_SETTLEMENT_MS)
        ) return "PENDING";
        if (
          !unit.identity ||
          !sameIdentity(status.bridge.keeper, unit.identity) ||
          status.bridge.state !== "ACTIVE" || !Number.isFinite(age) ||
          age < -5000 || age > 90_000 || current.terminal ||
          current.cancelled || !current.socketPresent
        ) fail();
        return "READY";
      } catch {
        return { state: "CANCELLATION_BLOCKED", reason };
      }
    },
    async close(
      gateInput: BackupV2Gate,
      mode: "terminal" | "cancel" = "terminal",
    ): Promise<"CLOSED" | "PENDING" | BackupV2CancellationBlocked> {
      let reason: BackupV2CancellationBlockedReason =
        "BRIDGE_SETTINGS_UNPROVED";
      try {
        const gate = active(gateInput),
          paths = backupV2BridgeRuntimePaths(gate),
          input = await saved(gate),
          ctx = await context();
        // Settings are persisted before the entry point is written and the
        // keeper is launched. A verifier failing in preflight may never have
        // had a bridge to close; an interrupted setup can therefore leave
        // only settings.json behind. Prove the pre-launch state from the
        // absent entry point, status, receipt, manager and custom socket, not
        // from settings being absent too.
        const prelaunch = mode === "cancel" &&
          !await deps.private.read<SavedStatus>(paths.status) &&
          !await deps.private.read(paths.close) &&
          !await deps.private.read(paths.settlementIntent) &&
          !await deps.private.read(paths.settled) &&
          !await deps.private.readBytes(paths.entry, MAX);
        if (prelaunch) {
          if (
            input &&
            input.sourceDirectory !== ctx.worker.backupV2GateDirectory(gate)
          ) fail();
          reason = "BRIDGE_MANAGER_UNPROVED";
          const unit = await localUnit(ctx.run, paths.unitName);
          if (
            unit.props.LoadState !== "not-found" || unit.props.InvocationID ||
            unit.props.MainPID !== "0" || unit.props.ControlPID !== "0"
          ) fail();
          reason = "BRIDGE_SOCKET_UNPROVED";
          const home = ctx.legacy.PUBLIC_HOME_BASE + "/" +
            gate.envelope.request.captureId;
          const absent = await deps.remote.root([
            "set -eu",
            'test "$(cat /proc/sys/kernel/random/boot_id)" = ' +
            shellQuote(gate.sourceBootId),
            "home=" + shellQuote(home),
            'socket=$(sudo -n -u codex gpgconf --homedir "$home" --list-dirs agent-socket)',
            "default=$(sudo -n -u codex gpgconf --list-dirs agent-socket)",
            'case "$socket" in /*) ;; *) exit 1 ;; esac',
            'test -n "$default" && test "$socket" != "$default"',
            'test ! -e "$socket" && test ! -L "$socket"',
            "echo B2_UNUSED_BRIDGE",
          ].join("\n"));
          if (
            absent.code !== 0 || absent.stdout.trim() !== "B2_UNUSED_BRIDGE"
          ) {
            fail();
          }
          return "CLOSED";
        }
        if (
          !input ||
          input.sourceDirectory !== ctx.worker.backupV2GateDirectory(gate)
        ) fail();
        reason = "BRIDGE_STATUS_UNPROVED";
        const status = await deps.private.read<SavedStatus>(paths.status);
        if (!status || status.inputSha256 !== await hash(bytes(input))) fail();
        reason = "BRIDGE_BINDING_MISMATCH";
        statusBinding(input, status);
        const settlement = {
          identity: status.bridge.keeper,
          boot: status.keeperBootId,
          inputSha256: status.inputSha256,
        };
        const intent = {
          ...settlement,
          statusSha256: await hash(bytes(status)),
        };
        const prior = await deps.private.read<typeof settlement>(paths.settled),
          priorIntent = await deps.private.read<typeof intent>(
            paths.settlementIntent,
          );
        const sameSettlement = (value: typeof settlement) =>
          value.boot === settlement.boot &&
          value.inputSha256 === settlement.inputSha256 &&
          sameIdentity(value.identity, settlement.identity);
        if (
          prior && !sameSettlement(prior) ||
          priorIntent && (!sameSettlement(priorIntent) ||
              priorIntent.statusSha256 !== intent.statusSha256)
        ) fail();
        reason = "BRIDGE_MANAGER_UNPROVED";
        const readKeeper = () =>
          localUnit(ctx.run, paths.unitName, status.bridge.keeper, false);
        const unit = await readKeeper();
        const stopped = stoppedKeeper(unit, status);
        if (
          prior && stopped &&
          status.bridge.state === "CLOSED" &&
          status.bridge.pendingOperations === 0 &&
          (mode === "cancel" || terminalBridgeStatus(status))
        ) {
          return "CLOSED";
        }
        reason = "BRIDGE_BINDING_MISMATCH";
        if (!sameKeeperInvocation(unit, status) && !(priorIntent && stopped)) {
          fail();
        }
        reason = "BRIDGE_SOURCE_UNPROVED";
        const remote = await source(input);
        reason = "BRIDGE_SOCKET_UNPROVED";
        if (remote.defaultIdentity !== input.defaultSocketIdentity) fail();
        reason = keeperFailureReason(status) ??
          "BRIDGE_TERMINAL_CLOSE_UNPROVED";
        const terminal = remote.terminal && !remote.cancelled;
        if (mode === "terminal") {
          if (!terminal) {
            if (remote.terminalStatusPending) return "PENDING";
            fail();
          }
          const age = deps.now().getTime() -
            Date.parse(remote.status.finishedAtUtc!);
          const waiting = Number.isFinite(age) && age >= -5000 &&
            age <= TERMINAL_SETTLEMENT_MS;
          if (!terminalBridgeStatus(status)) {
            if (waiting && status.bridge.state === "ACTIVE") return "PENDING";
            fail();
          }
          if (
            !stopped &&
            (unit.props.MainPID !== "0" || unit.props.ControlPID !== "0")
          ) {
            if (waiting) return "PENDING";
            fail();
          }
          if (
            !stopped && (unit.props.ActiveState !== "active" ||
              unit.props.SubState !== "exited" ||
              unit.props.Result !== "success")
          ) fail();
        }
        if (status.bridge.state !== "CLOSED") {
          if (terminal) fail();
          reason = "BRIDGE_CANCELLATION_CLOSE_PENDING";
          await immutable(
            deps.private,
            paths.close,
            bytes({
              gateId: gate.gateId,
              requestSha256: gate.envelope.requestSha256,
              custody: gate.custody,
            }),
          );
          const keeperReason = keeperFailureReason(status);
          return keeperReason
            ? { state: "CANCELLATION_BLOCKED", reason: keeperReason }
            : "PENDING";
        }
        if (priorIntent && stopped) {
          reason = "BRIDGE_SOCKET_UNPROVED";
          if (
            remote.socketPresent || !remote.terminal ||
            status.bridge.pendingOperations !== 0
          ) fail();
          reason = "BRIDGE_EXACT_STOP_UNPROVED";
          await deps.private.write(paths.settled, settlement);
          return "CLOSED";
        }
        reason = "BRIDGE_TERMINAL_PROCESSES_UNPROVED";
        // A failed keeper that recorded CLOSED proved its SSH children,
        // stdin handles and custom socket were gone before exiting. Tunnel
        // loss and lease expiry take the same exact stop/reset path as an
        // explicit cancellation; every other close condition stays fenced.
        const failedKeeperClosure = mode === "cancel" &&
          (status.bridge.reason === "CANCELLED" ||
            status.bridge.reason === "TUNNEL_LOST" ||
            status.bridge.reason === "LEASE_EXPIRED") &&
          unit.props.ActiveState === "failed" &&
          unit.props.SubState === "failed";
        if (
          unit.props.MainPID !== "0" || unit.props.ControlPID !== "0" ||
          !(unit.props.ActiveState === "active" &&
              unit.props.SubState === "exited" ||
            failedKeeperClosure && unit.empty) ||
          status.bridge.pendingOperations !== 0
        ) fail();
        reason = "BRIDGE_SOCKET_UNPROVED";
        if (
          !remote.terminal || remote.socketPresent
        ) fail();
        const cgroupProof = terminalBridgeCgroupProgram(
          status.bridge.keeper,
          `${ctx.legacy.PI_CONTROLLER_CWD}/${ctx.legacy.PI_KEYRING_PATH}`,
        );
        reason = "BRIDGE_TERMINAL_PROCESSES_UNPROVED";
        const provedAgent =
          (await checked(ctx.run, "/bin/sh", ["-c", `set -eu\n${cgroupProof}`]))
            .trim();
        if (
          provedAgent &&
          (failedKeeperClosure ||
            !/^[1-9][0-9]*:[1-9][0-9]*$/.test(provedAgent))
        ) fail();
        reason = "BRIDGE_EXACT_STOP_UNPROVED";
        if (!priorIntent) {
          await deps.private.write(paths.settlementIntent, intent);
        }
        const unitArg = shellQuote(paths.unitName);
        const exactAction = async (
          action: "stop" | "reset-failed",
          current: Unit,
          expectedAgent: string,
        ) => {
          const result = await checked(ctx.run, "/bin/sh", [
            "-c",
            [
              "set -eu",
              `test "$(cat /proc/sys/kernel/random/boot_id)" = ${
                shellQuote(current.boot)
              }`,
              `if ! agent=$(/bin/sh -c ${
                shellQuote(`set -eu\n${cgroupProof}`)
              }) ||`,
              `   { test -n "$agent" && test "$agent" != ${
                shellQuote(expectedAgent)
              }; }; then`,
              "  printf '%s\\n' BRIDGE_TERMINAL_PROCESSES_UNPROVED",
              "  exit 0",
              "fi",
              `props=$(systemctl --user show ${unitArg} --property=LoadState,ActiveState,SubState,Result,MainPID,ControlPID,KillMode,InvocationID,ControlGroup)`,
              ...[
                "LoadState=loaded",
                `ActiveState=${current.props.ActiveState}`,
                `SubState=${current.props.SubState}`,
                `Result=${current.props.Result}`,
                "MainPID=0",
                "ControlPID=0",
                "KillMode=control-group",
                `InvocationID=${status.bridge.keeper.invocationId}`,
              ].map((property) =>
                `printf '%s\\n' "$props" | grep -Fxq ${shellQuote(property)}`
              ),
              `printf '%s\\n' "$props" | grep -Fxq ${
                shellQuote(`ControlGroup=${status.bridge.keeper.cgroup}`)
              } || { test -z "$agent" && printf '%s\\n' "$props" | grep -Fxq ControlGroup=; } || exit 1`,
              `systemctl --user ${action} ${unitArg}`,
            ].join("\n"),
          ]);
          if (result.trim() === "BRIDGE_TERMINAL_PROCESSES_UNPROVED") {
            reason = "BRIDGE_TERMINAL_PROCESSES_UNPROVED";
            fail();
          }
        };
        await exactAction("stop", unit, provedAgent);
        let settledUnit = await readKeeper();
        // The manager can retain a failed transient unit after a clean stop.
        if (
          failedKeeperClosure && settledUnit.props.ActiveState === "failed" &&
          settledUnit.props.SubState === "failed"
        ) {
          if (
            !sameKeeperInvocation(settledUnit, status) || !settledUnit.empty ||
            settledUnit.props.MainPID !== "0" ||
            settledUnit.props.ControlPID !== "0" ||
            settledUnit.props.Result !== unit.props.Result
          ) fail();
          await exactAction("reset-failed", settledUnit, "");
          settledUnit = await readKeeper();
        }
        if (!stoppedKeeper(settledUnit, status)) fail();
        await deps.private.write(paths.settled, settlement);
        return "CLOSED";
      } catch {
        return { state: "CANCELLATION_BLOCKED", reason };
      }
    },
  };
}

async function strictRead(path: string): Promise<Uint8Array> {
  const info = await Deno.lstat(path),
    parent = await Deno.lstat(path.slice(0, path.lastIndexOf("/")));
  if (
    !info.isFile || info.isSymlink || info.nlink !== 1 ||
    info.uid !== parent.uid || info.mode === null ||
    (info.mode & 0o777) !== 0o600 || info.size > MAX || parent.isSymlink ||
    !parent.isDirectory || parent.mode === null ||
    (parent.mode & 0o777) !== 0o700
  ) fail();
  const data = await Deno.readFile(path), after = await Deno.lstat(path);
  if (
    data.length !== info.size || after.dev !== info.dev ||
    after.ino !== info.ino || after.size !== info.size
  ) fail();
  return data;
}
function notifier(): BackupV2Notifier {
  if (!Deno.env.get("NOTIFY_SOCKET")) fail();
  const library = Deno.dlopen(LIBRARY, {
    sd_notify: { parameters: ["i32", "buffer"], result: "i32" },
  });
  const send = (message: Parameters<typeof encodeBackupV2Notification>[0]) => {
    if (
      library.symbols.sd_notify(0, encodeBackupV2Notification(message)) <= 0
    ) fail();
  };
  return {
    ready: () => send({ kind: "ready" }),
    extend: (usec) => send({ kind: "extend", usec }),
    stopping: () => send({ kind: "stopping" }),
    close: () => library.close(),
  };
}
export interface BackupV2BridgeRunnerDependencies {
  private: PiDeps["private"];
  remote: PiDeps["remote"];
  gateDirectory(gate: BackupV2Gate): string;
  tunnel(factory: TunnelChildFactory): TunnelSeam;
}
/** The generated executable calls this function directly; no interface-only
 * fallback. Own SSH stdin and its actual child statuses until proved closed. */
export async function runBackupV2BridgeRuntime(
  path: string,
  deps: BackupV2BridgeRunnerDependencies,
): Promise<void> {
  const collectGarbage = (globalThis as unknown as { gc?: () => void }).gc;
  if (typeof collectGarbage !== "function") fail();
  const inputBytes = await strictRead(path),
    input = verifyInput(JSON.parse(new TextDecoder().decode(inputBytes))),
    paths = backupV2BridgeRuntimePaths(input.gate);
  if (
    path !== paths.settings ||
    deps.gateDirectory(input.gate) !== input.sourceDirectory ||
    Deno.cwd() !== "/home/pi/ops/weekly-backup-controller"
  ) fail();
  const run = await backupV2BridgeUserRunner(defaultRunner),
    initial = await localUnit(run, paths.unitName),
    keeper = initial.identity;
  if (
    !keeper || keeper.mainPid !== Deno.pid ||
    keeper.invocationId !== Deno.env.get("INVOCATION_ID")
  ) fail();
  const children: { pid: number; exited: boolean }[] = [];
  const tunnel = deps.tunnel((args) => {
    const child = new Deno.Command("ssh", {
      ...environment(),
      args,
      stdin: "piped",
      stdout: "piped",
      stderr: "piped",
    }).spawn();
    const record = { pid: child.pid, exited: false };
    children.push(record);
    const status = child.status.then((value) => {
      record.exited = true;
      return value;
    });
    return {
      stdin: child.stdin,
      stdout: child.stdout,
      stderr: child.stderr,
      status,
    };
  });
  const source = async () => {
    const result = await deps.remote.root(backupV2BridgeSourceProgram(input));
    if (result.code !== 0 || encoder.encode(result.stdout).length > MAX) fail();
    return decodeBackupV2BridgeSource(result.stdout, input, new Date());
  };
  const observeKeeper = async () => {
    const current = await localUnit(run, paths.unitName);
    if (
      current.boot !== initial.boot || !current.identity ||
      !sameIdentity(keeper, current.identity)
    ) fail();
    return current.identity;
  };
  const projectWait = createBackupV2BridgeWaitProjection();
  const bridge = new BackupV2BridgeKeeper(keeper, input.binding, {
    notificationGraceMs: 60_000,
    progressGraceMs: 120_000,
    retryGraceMs: 6 * 3_600_000,
    operationTimeoutMs: 45_000,
    maximumObservationAgeMs: 5000,
  }, {
    now: () => performance.now(),
    notifier: notifier(),
    tunnel,
    observe: async () => {
      const identity = await observeKeeper(),
        gate = validateBackupV2Gate(
          JSON.parse(
            new TextDecoder().decode(await strictRead(DEFAULT_GATE_PATH)),
          ),
        );
      if (!sameGate(input.gate, gate)) fail();
      const remote = await source();
      if (remote.defaultIdentity !== input.defaultSocketIdentity) fail();
      let cancelled = gate.state !== "ACTIVE" ||
        remote.cancelled && !remote.terminalStatusPending;
      try {
        const request = JSON.parse(
          new TextDecoder().decode(await strictRead(paths.close)),
        );
        if (
          request.gateId !== gate.gateId ||
          request.requestSha256 !== gate.envelope.requestSha256 ||
          !sameIdentity(request.custody, gate.custody!)
        ) fail();
        cancelled = true;
      } catch (error) {
        if (!(error instanceof Deno.errors.NotFound)) throw error;
      }
      const { observedMonotonicMs: _remoteClock, ...progress } =
        remote.status.progress;
      // Final output can precede MainPID exit. Await exact settlement without
      // inventing useful work or renewing from the final status heartbeat.
      if (!remote.terminal && progress.phase === "ACCEPTED") {
        progress.phase = "VERIFYING";
      }
      return {
        keeper: identity,
        binding: input.binding,
        observedMonotonicMs: performance.now(),
        gate: remote.terminal && !cancelled && !remote.terminalStatusPending
          ? "TERMINAL"
          : cancelled
          ? "CANCELLED"
          : "OWNED",
        progress,
        sourceWait: projectWait(remote.status, new Date(), performance.now()),
      };
    },
    observeClosure: async () => {
      const identity = await observeKeeper(),
        remote = await source(),
        alive = children.filter((child) => !child.exited).length;
      return {
        keeper: identity,
        binding: input.binding,
        observedMonotonicMs: performance.now(),
        sshProcesses: alive,
        openStdinHandles: alive,
        remoteSocketPresent: remote.socketPresent,
        defaultSocketUnchanged:
          remote.defaultIdentity === input.defaultSocketIdentity,
      };
    },
  });
  const save = (status: BackupV2BridgeStatus) =>
    deps.private.write(paths.status, {
      schemaVersion: 1,
      inputSha256: hashValue,
      keeperBootId: initial.boot,
      updatedAtUtc: new Date().toISOString(),
      bridge: status,
    });
  const hashValue = await hash(inputBytes);
  let status = await bridge.start();
  await save(status);
  let polls = 0;
  while (status.state === "ACTIVE") {
    await new Promise((resolve) => setTimeout(resolve, 1000));
    status = await bridge.poll();
    await save(status);
    // Deno 2.6 subprocess native allocations outgrow its small JS heap before
    // automatic major collection runs. Release completed polling resources.
    if (++polls % 4 === 0) collectGarbage();
  }
  if (status.state === "CANCELLATION_BLOCKED") {
    // Keep MainPID present: a clean exit would disable RuntimeMaxSec while an
    // unproved child survives. The finite manager lease kills the owned tree.
    await new Promise((resolve) => setTimeout(resolve, 120_000));
    fail();
  }
  if (status.state !== "CLOSED" || status.reason !== "TERMINAL") fail();
}
