import { withBackupLock } from "./backup-lock.ts";
import {
  assertOracleMutationAllowed,
  readGate,
} from "./backblaze-controller-gate.ts";
import type { ControllerState, RemoteSeam } from "./backblaze-file-backup.ts";
import type { BackupV2ControllerState } from "./backup-v2-controller.ts";
import { backupControllerEvidence } from "./backup-controller-evidence.ts";
import {
  backupGuestControl,
  type GuestJournal,
  type GuestPolicy,
} from "./backup-guest.ts";
import {
  type BackupInventoryConfig,
  backupSnapshot,
  readBackupInventory,
} from "./oci-backup-inventory.ts";
import { ociBackupOperations } from "./oci-backup-operations.ts";
import { readPrivateJson, writePrivateJson } from "./oci.ts";
import { validateBackupPair } from "./oci-restore.ts";
import { currentClaimOwner } from "./scheduled-claim-custody.ts";
import type { ScheduledCaptureClaim } from "./backup-scheduled.ts";
import {
  type BackupJournal,
  type BackupPolicy,
  type BackupRunControl,
  equalBackupSource,
  equalStandingBackupApproval,
  newBackupJournal,
  OnlineBackupBlockedError,
  runBackupCycle,
  validateStandingApproval,
} from "./weekly-backup.ts";

export interface RuntimeConfig extends BackupInventoryConfig {
  action: "preflight" | "cycle";
  policy: BackupPolicy;
  guest: GuestPolicy;
}
export interface RuntimeState {
  policy: BackupPolicy;
  cycle: BackupJournal;
  guest?: GuestJournal;
  lastSuccessfulCaptureAtUtc?: string;
}
const CONFIG = ".private/backup-controller.json";
const STATE = ".private/backup-runtime.json";

async function readOptional<T>(
  path: string,
  read = readPrivateJson,
): Promise<T | undefined> {
  try {
    return await read<T>(path);
  } catch (error) {
    if (error instanceof Deno.errors.NotFound) return undefined;
    throw error;
  }
}

/** One persistent transaction contains the online phase and capture identity.
 * The run lock covers config/state reads, all mutations, and final acceptance.
 * This entry point never installs a timer or provisions a restore clone.
 */
export interface BackupRuntimeOptions {
  /** The scheduler rechecks due work while a B2 job owns the gate. Any
   * present gate, including the newer backup-v2 schema, is a clean skip. */
  skipWhenOracleMutationBlocked?: boolean;
}

/** Presence is enough to block mutation. The legacy parser above intentionally
 * accepts only the legacy gate schema; the scheduler must not interpret a
 * newer gate format as permission to mutate. */
export async function backupGatePresent(
  path = ".private/backup-controller-gate.json",
): Promise<boolean> {
  try {
    await Deno.lstat(path);
    return true;
  } catch (error) {
    if (error instanceof Deno.errors.NotFound) return false;
    throw error;
  }
}

export interface BackupRuntimeControl extends BackupRunControl {
  scheduledClaim?: ScheduledCaptureClaim;
  /** The preparation phase only reads remote state and writes local journals. */
  afterPreparationFailure?: () => Promise<void>;
}

export function assertCurrentBackupRetryLimits(
  current: BackupPolicy,
  saved: BackupPolicy,
): void {
  if (
    typeof current.retainPreviousPair !== "boolean" ||
    typeof current.allowFifthSlot !== "boolean" ||
    current.retainPreviousPair !== saved.retainPreviousPair ||
    current.allowFifthSlot !== saved.allowFifthSlot
  ) throw new Error("Current backup limits differ from the retry policy");
}

function validateRuntimeApproval(config: RuntimeConfig, now: Date): void {
  validateStandingApproval(config.policy, now);
  if (!equalBackupSource(config.source, config.policy.source)) {
    throw new Error("Runtime OCI source differs from standing approval");
  }
  if (config.volumeGroupId !== config.policy.volumeGroupId) {
    throw new Error("Runtime OCI group differs from standing approval");
  }
}

async function assertCurrentBackupMutationAuthority(
  read: typeof readPrivateJson,
  now: () => Date,
  original: RuntimeConfig,
  pending: BackupPolicy,
): Promise<void> {
  let latest;
  try {
    latest = await read<RuntimeConfig>(CONFIG);
    validateRuntimeApproval(latest, now());
    if (
      !equalBackupSource(latest.source, pending.source) ||
      latest.volumeGroupId !== pending.volumeGroupId ||
      !equalStandingBackupApproval(
        latest.policy.standingApproval,
        pending.standingApproval,
      ) ||
      latest.tenancyId !== original.tenancyId ||
      latest.ociCliPath !== original.ociCliPath ||
      latest.ociProfile !== original.ociProfile ||
      latest.groupAccountingProved !== original.groupAccountingProved
    ) throw new Error("OCI mutation binding changed");
  } catch (error) {
    throw new Error("Current OCI approval differs from the pending capture", {
      cause: error,
    });
  }
  if (latest.action !== "cycle") {
    throw new Error("The controller is no longer in cycle mode");
  }
  assertCurrentBackupRetryLimits(latest.policy, pending);
}

export async function proveBackupRetrySourceIdle(
  {
    initializeMissingLock = false,
    historicalCheckpointRoot,
  }: {
    initializeMissingLock?: boolean;
    historicalCheckpointRoot?: string;
  } = {},
  deps: {
    read: typeof readPrivateJson;
    readGate: typeof readGate;
    remote?: Pick<RemoteSeam, "root">;
  } = { read: readPrivateJson, readGate },
): Promise<void> {
  const source = await import("./backblaze-file-backup.ts");
  if (initializeMissingLock) {
    assertOracleMutationAllowed(await deps.readGate());
  }
  const v2 = await import("./backup-v2-controller.ts");
  const privateIO = {
    read: <T>(path: string) => readOptional<T>(path, deps.read),
  };
  let state: BackupV2ControllerState | undefined;
  let mayInitialize = initializeMissingLock;
  try {
    const saved = await privateIO.read<
      ControllerState | BackupV2ControllerState
    >(
      source.CONTROLLER_STATE_PATH,
    );
    if (saved !== undefined) state = v2.normalizeBackupV2ControllerState(saved);
  } catch {
    // An unreadable record cannot authorize a replacement or a loaded unit.
    mayInitialize = false;
  }
  await source.proveBackblazeSourceIdle(
    deps.remote ?? source.realRemoteSeam(source.realRemoteRunner),
    await v2.backupV2SourceIdleOptions(state, privateIO, {
      initializeMissingLock: mayInitialize,
      ...(historicalCheckpointRoot === undefined
        ? {}
        : { historicalCheckpointRoot }),
    }),
  );
}

export async function settleBackupPreparation<T>(
  prepare: () => Promise<T>,
  onFailure: (() => Promise<void>) | undefined,
): Promise<T> {
  try {
    return await prepare();
  } catch (error) {
    try {
      await onFailure?.();
    } catch {
      console.error(
        "Scheduled claim preparation failure could not be recorded",
      );
    }
    throw error;
  }
}

const runtimeDependencies = {
  lock: withBackupLock,
  gatePresent: backupGatePresent,
  readGate,
  read: readPrivateJson,
  write: writePrivateJson,
  now: () => new Date(),
  owner: currentClaimOwner,
  guest: backupGuestControl,
  operations: ociBackupOperations,
  proveRetrySourceIdle: proveBackupRetrySourceIdle,
};

export async function main(
  beforeCycle?: (
    state: RuntimeState | undefined,
    config: RuntimeConfig,
  ) => Promise<BackupRuntimeControl | void>,
  options: BackupRuntimeOptions = {},
  overrides: Partial<typeof runtimeDependencies> = {},
): Promise<void> {
  const deps = { ...runtimeDependencies, ...overrides };
  await deps.lock(".private/backup-controller.lock", async () => {
    // Immediately inside the shared lock, before any config/state read,
    // callback, evidence, guest or OCI path: a Backblaze gate blocks all
    // Oracle mutation. Absence alone
    // permits; malformed gate state fails closed.
    if (
      options.skipWhenOracleMutationBlocked === true &&
      await deps.gatePresent()
    ) {
      console.log(
        "Backup gate present; scheduled Oracle mutation will retry later",
      );
      return;
    }
    const gate = await deps.readGate();
    assertOracleMutationAllowed(gate);
    const config = await deps.read<RuntimeConfig>(CONFIG);
    if (!["preflight", "cycle"].includes(config.action)) {
      throw new Error("Runtime action must be preflight or cycle");
    }
    validateRuntimeApproval(config, deps.now());
    let state = await readOptional<RuntimeState>(STATE, deps.read);
    if (
      state && (
        !equalBackupSource(state.policy.source, config.policy.source) ||
        !equalStandingBackupApproval(
          state.policy.standingApproval,
          config.policy.standingApproval,
        )
      )
    ) {
      throw new Error(
        "Runtime state belongs to another source or standing approval",
      );
    }
    const evidence = backupControllerEvidence(config);
    const guest = deps.guest(config.guest);
    let control: BackupRuntimeControl | void = undefined;
    if (beforeCycle) {
      if (config.action !== "cycle") {
        throw new Error("Scheduled execution requires cycle mode");
      }
      control = await beforeCycle(state, config);
    } else if (config.action === "cycle") {
      const { prepareDirectScheduledBackup } = await import(
        "./backup-scheduled.ts"
      );
      control = await prepareDirectScheduledBackup(state, config, deps);
    }
    if (config.action === "preflight") {
      await evidence.assertNoOtherController();
      const proof = await evidence.verify();
      const inventory = await readBackupInventory(config);
      const snapshot = backupSnapshot(inventory, {
        accountAndLimitsProved: proof.accountAndLimitsProved &&
          proof.objectStorageComplete && proof.objectStorageWithinLimit,
        backupLimit: proof.backupLimit,
        writersAbsent: true,
      });
      if (
        !snapshot.sourceAttachmentsProved || !snapshot.freeEligibilityProved
      ) throw new Error("Read-only source or eligibility preflight failed");
      // No restoration can occur in read-only mode, even if an interrupted
      // transaction has guest stop intents. Legacy repair needs separate authority.
      if (state?.guest && !state.guest.restored) {
        throw new Error("Interrupted guest transaction requires recovery");
      }
      await guest.acceptSource();
      await guest.observeSource();
      const report = {
        status: "PREFLIGHT_PASSED",
        observedAtUtc: deps.now().toISOString(),
        totals: inventory.totals,
        proof,
        twoBackupSlotsApproved: inventory.totals.backups + 2 <=
          Math.min(proof.backupLimit, config.policy.allowFifthSlot ? 5 : 4),
        mutationPerformed: false,
      };
      await deps.write(".private/reports/backup-preflight.json", report);
      console.log(JSON.stringify(report));
      return;
    }
    let reportedPhase: string | undefined;
    const operations = () =>
      deps.operations(
        config,
        state!.policy,
        guest,
        evidence,
        async (cycle) => {
          state!.cycle = cycle;
          await deps.write(STATE, state);
          if (cycle.phase !== reportedPhase) {
            reportedPhase = cycle.phase;
            console.error(JSON.stringify({
              phase: cycle.phase,
              updatedAtUtc: cycle.updatedAtUtc,
            }));
          }
        },
      );
    const startJournal = (policy: BackupPolicy): BackupJournal => ({
      ...newBackupJournal(policy, deps.now()),
      scheduledClaim: control?.scheduledClaim ?? null,
    });
    state = await settleBackupPreparation(async () => {
      if (state && state.cycle.mode !== "online") {
        if (
          state.cycle.phase !== "complete" || state.guest?.restored !== true ||
          state.cycle.recoveryStatus === "needed" ||
          state.cycle.recoveryStatus === "failed" ||
          !state.cycle.bootId || !state.cycle.rootId
        ) {
          throw new Error(
            "Legacy outage journal must be reconciled before online cutover",
          );
        }
        await evidence.assertNoOtherController();
        const inventory = await readBackupInventory(config);
        const boot = inventory.bootBackups.find((item) =>
          item.id === state!.cycle.bootId
        );
        const root = inventory.rootBackups.find((item) =>
          item.id === state!.cycle.rootId
        );
        if (
          !boot || !root ||
          inventory.instance["lifecycle-state"] !== "RUNNING" ||
          !inventory.sourceAttachmentsProved
        ) {
          throw new Error(
            "Legacy accepted pair or running source is not proved",
          );
        }
        validateBackupPair(
          boot,
          root,
          state.cycle.suffix,
          config.source.bootVolumeId,
          config.source.rootVolumeId,
          config.source.compartmentId,
        );
        await guest.acceptSource();
        await guest.observeSource();
        const archivePath =
          `.private/cycles/${state.cycle.suffix}.before-online.json`;
        try {
          const prior = await deps.read(archivePath);
          if (JSON.stringify(prior) !== JSON.stringify(state)) {
            throw new Error(
              "Legacy archive already exists with different evidence",
            );
          }
        } catch (error) {
          if (!(error instanceof Deno.errors.NotFound)) throw error;
          await deps.write(archivePath, state);
        }
        const policy: BackupPolicy = {
          ...config.policy,
          acceptedPair: {
            suffix: state.cycle.suffix,
            bootId: state.cycle.bootId,
            rootId: state.cycle.rootId,
          },
        };
        state = { policy, cycle: startJournal(policy) };
        await deps.write(STATE, state);
      }
      if (!state) {
        state = {
          policy: structuredClone(config.policy),
          cycle: startJournal(config.policy),
        };
        await deps.write(STATE, state);
      }
      if (state.cycle.phase === "complete") {
        await runBackupCycle(state.policy, state.cycle, operations());
        if (state.policy.retainPreviousPair) {
          throw new Error(
            "First restore drill and retained-pair reconciliation are required before another cycle",
          );
        }
        await deps.write(
          `.private/cycles/${state.cycle.suffix}.json`,
          state,
        );
        const policy: BackupPolicy = {
          ...state.policy,
          acceptedPair: {
            suffix: state.cycle.suffix,
            bootId: state.cycle.bootId!,
            rootId: state.cycle.rootId!,
            volumeGroupBackupId: state.cycle.captureIdentity
              ?.volumeGroupBackupId,
          },
          retainPreviousPair: config.policy.retainPreviousPair,
          allowFifthSlot: config.policy.allowFifthSlot,
          volumeGroupId: config.policy.volumeGroupId,
        };
        state = {
          policy,
          cycle: startJournal(policy),
          lastSuccessfulCaptureAtUtc:
            state.cycle.captureIdentity?.captureTimeUtc ??
              state.lastSuccessfulCaptureAtUtc,
        };
        await deps.write(STATE, state);
      }
      if (state.cycle.requiresSourceIdleProof || state.cycle.reopenedAttempt) {
        assertCurrentBackupRetryLimits(config.policy, state.policy);
      }
      if (
        state.cycle.scheduledClaim === undefined ||
        (state.cycle.scheduledClaim === null && control?.scheduledClaim)
      ) {
        state.cycle.scheduledClaim = control?.scheduledClaim ?? null;
        await deps.write(STATE, state);
      }
      return state;
    }, control?.afterPreparationFailure);
    const cycle = state.cycle;
    const policy = state.policy;
    const assertMutationAuthority = () =>
      assertCurrentBackupMutationAuthority(
        deps.read,
        deps.now,
        config,
        policy,
      );
    try {
      await runBackupCycle(policy, cycle, operations(), {
        ...control,
        beforeCapture: async (journal, inventory) => {
          const checkDeadline = await control?.beforeCapture?.(
            journal,
            inventory,
          );
          await assertMutationAuthority();
          return checkDeadline;
        },
        authorizeRetirement: async () => {
          try {
            await assertMutationAuthority();
          } catch {
            throw new OnlineBackupBlockedError(
              "ORACLE_RETIREMENT_APPROVAL_UNPROVED",
              "retiring",
            );
          }
        },
        proveRetrySourceIdle: (options) =>
          deps.proveRetrySourceIdle(options, deps),
      });
    } finally {
      // The engine also mutates the in-memory object before calling save.
      // Preserve its final recovery result in the same authoritative record.
      state.cycle = cycle;
      if (cycle.phase === "complete") {
        state.lastSuccessfulCaptureAtUtc = cycle.captureIdentity
          ?.captureTimeUtc;
      }
      await deps.write(STATE, state);
      // Finalize the scheduler claim while this same controller lock still
      // protects the authoritative journal. A later trigger cannot race it.
      await control?.afterCycle?.(cycle);
    }
    console.log(
      JSON.stringify({
        status: "BACKUP_CYCLE_ACCEPTED",
        suffix: cycle.suffix,
        previousPairRetained: state.policy.retainPreviousPair,
        sourceAcceptedAtUtc: cycle.sourceAcceptedAtUtc,
      }),
    );
  });
}
