import {
  ALERT_REMINDER_MS,
  ALERT_RETRY_MS,
  backblazeScheduledOutcome,
  backupAlertDestination,
  type BackupAlertObservation,
  backupRetentionAlert,
  DEFAULT_ALERT_DESTINATION,
  latestScheduledOracleRetryReason,
  notifyBackupAlerts,
  runWithBackupAlert,
  saveBackblazeScheduledDiagnostic,
  scheduledStopPostObservation,
} from "../scripts/backup-mac-alert.ts";
import { runAlertingScheduledBackup } from "../scripts/alerting-backup-scheduled.ts";
import {
  oracleFailureReportReason,
  ScheduledOracleRetryError,
} from "../scripts/backup-v2-report-reasons.ts";
import { watchdogAlertOutcome } from "../scripts/backup-watchdog.ts";
import { readPrivateJson, writePrivateJson } from "../scripts/oci.ts";
import { runScheduledBackblaze } from "../scripts/scheduled-backblaze-file-backup.ts";
import {
  canUseBackupTestFixtures,
  withBackupTestFixture,
} from "./backup-test-fixtures.ts";

import {
  B2_CATALOG_DAMAGED_ALERT,
  B2_RETENTION_CATEGORIES,
} from "../scripts/backup-v2-retention-report.ts";
import type { BackupV2RetentionSummary } from "../scripts/backup-v2-retention.ts";

function assert(value: unknown, message = "Assertion failed"): asserts value {
  if (!value) throw new Error(message);
}

const started = Date.parse("2026-11-17T20:51:03Z");
const at = (offset = 0) => new Date(started + offset);
const oracleFailure = {
  stream: "oracle-scheduled",
  outcome: "SCHEDULED_BACKUP_FAILED",
} as const;
const b2Failure = {
  stream: "backblaze-scheduled",
  outcome: "SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE",
} as const;
const oldInvocation = "a".repeat(32);
const currentInvocation = "b".repeat(32);
const b2ReportPath = ".private/reports/backblaze-file-backup.json";

function reportReader(reports: Record<string, unknown>) {
  return <T>(path: string): Promise<T> => Promise.resolve(reports[path] as T);
}

function receipt(input: string | URL | Request, init?: RequestInit) {
  const url = new URL(String(input));
  assert(init?.method === "POST" && init.redirect === "error" && init.signal);
  assert(url.protocol === "https:");
  return Response.json({
    id: "received-fixture",
    event: "message",
    topic: url.pathname.slice(1),
    message: init.body,
  });
}

async function withLedgerFixture(
  work: (
    notify: typeof notifyBackupAlerts,
    ledgerPath: string,
    configPath: string,
  ) => Promise<void>,
) {
  await withBackupTestFixture("alert-ledger", (stateDirectory) =>
    work(
      (observations, options) =>
        notifyBackupAlerts(observations, { ...options, stateDirectory }),
      `${stateDirectory}/backup-alerts.json`,
      `${stateDirectory}/backup-notification.json`,
    ));
}

Deno.test("backup notifications migrate the old Mac approval and accept an HTTPS topic override", () => {
  assert(backupAlertDestination().href === DEFAULT_ALERT_DESTINATION);
  assert(
    backupAlertDestination({
      destination: "nv@m1.local",
      approvedAtUtc: at().toISOString(),
    }).href === DEFAULT_ALERT_DESTINATION,
  );
  assert(
    backupAlertDestination({ destination: "https://ntfy.example/ops" }).href ===
      "https://ntfy.example/ops",
  );
  for (
    const destination of [
      "nv@m1.local",
      "http://ntfy.example/ops",
      "https://example:password@ntfy.example/ops",
      "https://ntfy.example/ops?anything=yes",
      "https://ntfy.example/ops#otherwise",
      "https://ntfy.example/ops/topic",
      "https://ntfy.example/",
    ]
  ) {
    let failed = false;
    try {
      backupAlertDestination({ destination });
    } catch {
      failed = true;
    }
    assert(failed);
  }
});

Deno.test({
  name: "free-space refusals name the measured VPS free and required bytes",
  ignore: !canUseBackupTestFixtures,
  fn: () =>
    withLedgerFixture(async (notify) => {
      const transactionId = "61d5c174-45ff-4d7d-baec-57d06da81e89";
      const categories = Object.fromEntries(
        B2_RETENTION_CATEGORIES.map((name) => [
          name,
          { objects: 0, bytes: 0, plannedObjects: 0, plannedBytes: 0 },
        ]),
      ) as BackupV2RetentionSummary["categories"];
      const summary: BackupV2RetentionSummary = {
        keptGenerations: 2,
        bucketBytes: 100,
        categories,
        blockReason: null,
        damagedCaptureIds: [],
        deletedObjects: 0,
        deletedBytes: 0,
        reconciledAbsentObjects: 0,
        reconciledAbsentBytes: 0,
      };
      const observation = backupRetentionAlert({
        status: "B2_RETENTION_PLAN_BLOCKED",
        healthy: false,
        reason: "B2_RETENTION_SOURCE_FREE_SPACE",
        retentionTransactionId: transactionId,
        retention: summary,
        freeSpace: {
          observedAtUtc: at().toISOString(),
          availableBytes: 0,
          allocatedWorkspaceBytes: 10526720,
          requiredBytes: 1331650560,
        },
      });
      assert(observation?.outcome === "B2_RETENTION_SOURCE_FREE_SPACE");
      let message = "";
      const request: typeof fetch = (input, init) => {
        message = String(init?.body);
        return Promise.resolve(receipt(input, init));
      };
      await notify([observation!], { now: at(), request });
      assert(
        message.includes(
          "VPS free space 0 bytes (0 bytes); required 1.24 GiB (1331650560 bytes).",
        ),
      );
      assert(
        backblazeScheduledOutcome({
          status: "FAILED",
          healthy: false,
          reason: "B2_BACKUP_SOURCE_FREE_SPACE",
        }) === "B2_BACKUP_SOURCE_FREE_SPACE",
      );
    }),
});

Deno.test({
  name:
    "a failed PLAN without a result summary preserves its reason and free-space bytes",
  ignore: !canUseBackupTestFixtures,
  fn: () =>
    withLedgerFixture(async (notify) => {
      const observation = backupRetentionAlert({
        status: "B2_RETENTION_PLAN_BLOCKED",
        healthy: false,
        reason: "B2_RETENTION_SOURCE_FREE_SPACE",
        retentionTransactionId: "61d5c174-45ff-4d7d-baec-57d06da81e89",
        freeSpace: {
          observedAtUtc: at().toISOString(),
          availableBytes: 0,
          allocatedWorkspaceBytes: 10526720,
          requiredBytes: 1331650560,
        },
      });
      assert(observation?.outcome === "B2_RETENTION_SOURCE_FREE_SPACE");
      assert(observation.freeSpace?.requiredBytes === 1331650560);
      const messages: string[] = [];
      const request: typeof fetch = (input, init) => {
        messages.push(String(init?.body));
        return Promise.resolve(receipt(input, init));
      };
      await notify([observation!], { now: at(), request });
      assert(messages.length === 1);
      assert(messages[0].includes("B2_RETENTION_SOURCE_FREE_SPACE"));
      assert(
        messages[0].includes(
          "VPS free space 0 bytes (0 bytes); required 1.24 GiB (1331650560 bytes).",
        ),
      );
    }),
});

Deno.test({
  name:
    "first refusal, reminders and recovery are independent for every alert stream",
  ignore: !canUseBackupTestFixtures,
  fn: () =>
    withLedgerFixture(async (notify) => {
      const messages: string[] = [];
      const request: typeof fetch = (input, init) => {
        messages.push(String(init?.body));
        return Promise.resolve(receipt(input, init));
      };
      const first = await notify([oracleFailure, b2Failure], {
        now: at(),
        request,
      });
      assert(first.notificationSent && first.pendingAlerts === 0);
      assert(messages.splice(0).length === 2);
      await notify(
        [
          b2Failure,
          { ...oracleFailure, outcome: "BACKUP_RETRY_BLOCKED" },
        ],
        { now: at(ALERT_REMINDER_MS - 1), request },
      );
      assert(messages.splice(0).length === 0);
      await notify([
        oracleFailure,
        { ...b2Failure, outcome: "DEFERRED" },
        { stream: "oracle-watchdog", outcome: "SCHEDULED_WINDOW_MISSED" },
      ], { now: at(ALERT_REMINDER_MS), request });
      const reminders = messages.splice(0);
      assert(reminders.length === 2);
      assert(
        reminders[0].startsWith("oracle-scheduled SCHEDULED_BACKUP_FAILED"),
      );
      assert(
        reminders[1].startsWith("oracle-watchdog SCHEDULED_WINDOW_MISSED"),
      );
      await notify([
        { ...oracleFailure, outcome: "HEALTHY" },
        b2Failure,
      ], {
        now: at(ALERT_REMINDER_MS + ALERT_RETRY_MS),
        request,
      });
      const recovery = messages.splice(0);
      assert(recovery.length === 2);
      assert(recovery[0].startsWith("oracle-scheduled BACKUP_RECOVERED"));
      assert(recovery[1].startsWith("backblaze-scheduled SCHEDULED_CLAIM"));
      await notify([oracleFailure], {
        now: at(ALERT_REMINDER_MS + 2 * ALERT_RETRY_MS),
        request,
      });
      assert(Number(messages.length) === 1);
      assert(
        messages[0].startsWith("oracle-scheduled SCHEDULED_BACKUP_FAILED"),
      );
    }),
});

Deno.test({
  name:
    "legacy alerts and new refusals stay pending until ntfy confirms delivery",
  ignore: !canUseBackupTestFixtures,
  fn: () =>
    withLedgerFixture(async (notify, ledgerPath, configPath) => {
      await writePrivateJson(ledgerPath, {
        records: [{
          id: "legacy-row",
          healthy: false,
          status: "B2:job-redact-this;ORACLE:retained-source-reference",
          observedAtUtc: at(-1000).toISOString(),
          attempts: 1,
        }],
      });
      await writePrivateJson(configPath, {
        destination: "nv@m1.local",
        approvedAtUtc: at(-1000).toISOString(),
      });
      const messages: string[] = [];
      const request: typeof fetch = (input, init) => {
        messages.push(String(init?.body));
        assert(String(input) === DEFAULT_ALERT_DESTINATION);
        return Promise.resolve(new Response("unavailable", { status: 503 }));
      };
      const failed = await notify([], { now: at(), request });
      assert(failed.notificationError === "NTFY_DELIVERY_FAILED");
      assert(failed.pendingAlerts === 1 && messages.length === 1);
      assert(!messages[0].includes("redact-this"));
      messages.splice(0);
      const first = await notify([oracleFailure], {
        now: at(1),
        request: (input, init) => {
          messages.push(String(init?.body));
          return Promise.resolve(receipt(input, init));
        },
      });
      assert(first.notificationSent && first.pendingAlerts === 1);
      assert(Number(messages.length) === 1);
      assert(
        messages[0].startsWith("oracle-scheduled SCHEDULED_BACKUP_FAILED"),
      );
      messages.splice(0);

      const malformed = await notify([], {
        now: at(ALERT_RETRY_MS),
        request: () => Promise.resolve(Response.json({ event: "message" })),
      });
      assert(malformed.notificationError === "NTFY_DELIVERY_FAILED");
      assert(malformed.pendingAlerts === 1);

      await writePrivateJson(configPath, {
        destination: "http://ntfy.example/ops",
      });
      const invalid = await notify([], {
        now: at(2 * ALERT_RETRY_MS),
        request,
      });
      assert(invalid.notificationError === "NTFY_DESTINATION_INVALID");
      assert(!invalid.notificationConfigured && invalid.pendingAlerts === 1);

      await writePrivateJson(configPath, {
        destination: "https://ntfy.example/ops",
      });
      const recovered = await notify([], {
        now: at(2 * ALERT_RETRY_MS),
        request: (input, init) => {
          assert(String(input) === "https://ntfy.example/ops");
          messages.push(String(init?.body));
          return Promise.resolve(receipt(input, init));
        },
      });
      assert(recovered.notificationSent && recovered.pendingAlerts === 0);
      assert(
        messages.splice(0).every((message) => !message.includes("redact")),
      );
      const ledger = await readPrivateJson<{
        records: Record<string, unknown>[];
      }>(ledgerPath);
      assert(ledger.records.length === 2);
      assert(ledger.records.every((record) => !!record.deliveredAtUtc));
      assert(ledger.records[0].attempts === 4);
    }),
});

Deno.test({
  name:
    "overdue claim escalation is immediate and remains deduplicated across fallback failures",
  ignore: !canUseBackupTestFixtures,
  fn: () =>
    withLedgerFixture(async (notify) => {
      const messages: string[] = [];
      const request: typeof fetch = (input, init) => {
        messages.push(String(init?.body));
        return Promise.resolve(receipt(input, init));
      };
      const overdue = {
        ...b2Failure,
        outcome: "SCHEDULED_CLAIM_CUSTODY_OVERDUE",
      } as const;
      await notify([b2Failure], { now: at(), request });
      await notify([overdue], { now: at(1), request });
      assert(messages.length === 2);
      assert(messages[1].includes("SCHEDULED_CLAIM_CUSTODY_OVERDUE"));
      await notify([overdue], { now: at(2), request });
      assert(messages.splice(0).length === 2);
      await notify(
        [{ ...b2Failure, outcome: "SCHEDULED_BACKUP_FAILED" }],
        { now: at(1 + ALERT_REMINDER_MS), request },
      );
      assert(Number(messages.length) === 1);
      assert(messages[0].includes("SCHEDULED_CLAIM_CUSTODY_OVERDUE"));
      await notify([overdue], {
        now: at(2 + ALERT_REMINDER_MS),
        request,
      });
      assert(Number(messages.length) === 1);
    }),
});

Deno.test("scheduled entry points alert on thrown refusal and returned blocked reports", async () => {
  const observations: BackupAlertObservation[] = [];
  const notify = (events: readonly BackupAlertObservation[]) => {
    observations.push(...events);
    return Promise.resolve({
      notificationConfigured: true,
      notificationSent: true,
      pendingAlerts: 0,
    });
  };
  const earlyFailure = new Error("fixture information must stay private");
  let failure: unknown;
  try {
    await runAlertingScheduledBackup(
      () => Promise.reject(earlyFailure),
      notify,
    );
  } catch (error) {
    failure = error;
  }
  assert(failure === earlyFailure);
  assert(observations[0].stream === "oracle-scheduled");
  assert(observations[0].outcome === "SCHEDULED_BACKUP_FAILED");
  await runAlertingScheduledBackup(() => Promise.resolve("DEFERRED"), notify);
  assert(observations[1].outcome === "DEFERRED");
  const blocked = {
    healthy: false,
    status: "B2_SKIPPED:SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE",
    observedAtUtc: at().toISOString(),
  };
  assert(
    await runScheduledBackblaze(() => Promise.resolve(blocked), notify) ===
      blocked,
  );
  assert(observations[2].stream === "backblaze-scheduled");
  assert(observations[2].outcome === "SCHEDULED_CLAIM_CUSTODY_UNDECIDABLE");

  for (
    const [status, healthy, expected] of [
      ["WORKER", true, "HEALTHY"],
      ["COMPLETE", true, "HEALTHY"],
      ["VERIFY_REQUESTED", false, "DEFERRED"],
      ["CANCELLATION_BLOCKED", false, "B2_CANCELLATION_BLOCKED"],
      ["B2_RETENTION_EXECUTE_PARTIAL", false, "B2_RETENTION_BLOCKED"],
    ] as const
  ) {
    await runScheduledBackblaze(
      () => Promise.resolve({ ...blocked, status, healthy }),
      notify,
    );
    assert(observations.at(-1)?.outcome === expected);
  }

  await runScheduledBackblaze(
    () =>
      Promise.resolve({
        status: "B2_BACKUP_CURRENT:job-fixture",
        healthy: true,
        observedAtUtc: at().toISOString(),
        maintenance: {
          retention: {
            status: "B2_RETENTION_PLAN_BLOCKED",
            healthy: false,
            observedAtUtc: at().toISOString(),
            reason: "SOURCE_STATUS_CANCELLATION_BLOCKED",
            retentionTransactionId: "61d5c174-45ff-4d7d-baec-57d06da81e89",
          },
        },
      }),
    notify,
  );
  assert(observations.at(-2)?.stream === "backblaze-scheduled");
  assert(observations.at(-2)?.outcome === "HEALTHY");
  assert(observations.at(-1)?.stream === "backblaze-retention");
  assert(observations.at(-1)?.outcome === "B2_RETENTION_BLOCKED");
  assert(
    observations.at(-1)?.reportReason === "SOURCE_STATUS_CANCELLATION_BLOCKED",
  );
});

Deno.test("watchdog distinguishes normal progress from current acceptance", () => {
  for (
    const [status, healthy, expected] of [
      ["ACCEPTED_BACKUP_CURRENT", true, "HEALTHY"],
      ["BACKUP_IN_PROGRESS", true, "DEFERRED"],
      ["B2_BACKUP_ACTIVE:job-fixture", true, "DEFERRED"],
      ["B2_BACKUP_PENDING:job-fixture", false, "DEFERRED"],
      ["B2_BACKUP_CURRENT:job-fixture", true, "HEALTHY"],
      ["SCHEDULED_WINDOW_MISSED", false, "SCHEDULED_WINDOW_MISSED"],
      ["B2_PROGRESS_STALLED:job-fixture", false, "B2_PROGRESS_STALLED"],
    ] as const
  ) {
    assert(
      watchdogAlertOutcome({ status, healthy }, "WATCHDOG_CHECK_FAILED") ===
        expected,
    );
  }
});

Deno.test("saved final Oracle retry checks are classified by exact code", () => {
  const check = "OCI_PRECAPTURE_MEMBER_UNPROVED";
  assert(oracleFailureReportReason(check) === "ORACLE_RETRY_MEMBER_UNPROVED");
  assert(
    oracleFailureReportReason(
      "Current backup limits differ from the retry policy",
    ) ===
      "ORACLE_RETRY_POLICY_BINDING_UNPROVED",
  );
  assert(oracleFailureReportReason(check + ": private text") === undefined);
});

Deno.test("an originating Oracle capacity refusal publishes only its fixed reason", async () => {
  for (
    const failure of [
      "Two free backup slots are unavailable at initial creation check",
      "Backup allowance changed before group creation",
      "Two free backup slots are unavailable at final creation check",
    ]
  ) {
    const error = new Error(failure);
    const observations: BackupAlertObservation[] = [];
    await runAlertingScheduledBackup(
      () => Promise.reject(error),
      (events) => {
        observations.push(...events);
        return Promise.resolve({
          notificationConfigured: true,
          notificationSent: true,
          pendingAlerts: 0,
        });
      },
    ).then(() => assert(false), (caught) => assert(caught === error));
    assert(observations[0].outcome === "SCHEDULED_BACKUP_FAILED");
    assert(observations[0].reportReason === "ORACLE_BACKUP_SLOTS_UNAVAILABLE");
    assert(!JSON.stringify(observations).includes(failure));
    assert(oracleFailureReportReason(failure + " private data") === undefined);
  }
});

Deno.test("stop-post attributes a same-invocation deferred B2 report to the launcher", async () => {
  const report = {
    producer: "backblaze-scheduled",
    invocationId: currentInvocation,
    status: "REQUESTED:job-fixture",
    healthy: false,
    reason: "B2_BACKUP_PENDING",
    observedAtUtc: at().toISOString(),
  } as const;
  const observations: BackupAlertObservation[] = [];
  await runScheduledBackblaze(
    () => Promise.resolve(report),
    (events) => {
      observations.push(...events);
      return Promise.resolve({
        notificationConfigured: true,
        notificationSent: true,
        pendingAlerts: 0,
      });
    },
  );
  assert(observations[0].outcome === "DEFERRED");
  const stopPost = await scheduledStopPostObservation(
    "backblaze-scheduled",
    currentInvocation,
    reportReader({ [b2ReportPath]: report }),
  );
  assert(stopPost.outcome === "SCHEDULED_BACKUP_FAILED");
  assert(stopPost.reportReason === undefined);
  const failed = await scheduledStopPostObservation(
    "backblaze-scheduled",
    currentInvocation,
    reportReader({
      [b2ReportPath]: {
        ...report,
        status: "CANCELLATION_BLOCKED:job-fixture",
        reason: "SOURCE_INVOCATION_UNPROVED",
      },
    }),
  );
  assert(failed.outcome === "B2_CANCELLATION_BLOCKED");
  assert(failed.reportReason === "SOURCE_INVOCATION_UNPROVED");
});

Deno.test("a healthy or deferred scheduled diagnostic supersedes an older failure from the same invocation", async () => {
  const failure = {
    producer: "backblaze-scheduled",
    invocationId: currentInvocation,
    status: "B2_BACKUP_FAILED",
    healthy: false,
    reason: "B2_CREDENTIAL_SETTINGS_INVALID",
  };
  const reports: Record<string, unknown> = { [b2ReportPath]: failure };
  const write = (path: string, value: unknown) => {
    reports[path] = value;
    return Promise.resolve();
  };
  for (
    const latest of [
      { status: "REQUESTED", healthy: false, reason: "B2_BACKUP_PENDING" },
      { status: "B2_BACKUP_CURRENT", healthy: true },
    ]
  ) {
    await saveBackblazeScheduledDiagnostic(failure, currentInvocation, write);
    await saveBackblazeScheduledDiagnostic(latest, currentInvocation, write);
    const observed = await scheduledStopPostObservation(
      "backblaze-scheduled",
      currentInvocation,
      reportReader(reports),
    );
    assert(observed.outcome === "SCHEDULED_BACKUP_FAILED");
    assert(observed.reportReason === undefined);
  }
});

Deno.test("an alert recording failure leaves the original backup failure intact", async () => {
  const original = new Error("original");
  const logged: string[] = [];
  let caught: unknown;
  try {
    await runWithBackupAlert(
      "oracle-scheduled",
      () => Promise.reject(original),
      () => "HEALTHY",
      () =>
        Promise.reject(new Error("transport error may contain private data")),
      (message) => logged.push(message),
    );
  } catch (error) {
    caught = error;
  }
  assert(caught === original);
  assert(logged.length === 1 && logged[0] === "BACKUP_ALERT_RECORD_FAILED");
});

Deno.test({
  name:
    "stop-post uses a fresh B2 report even when the previous invocation alerted",
  ignore: !canUseBackupTestFixtures,
  fn: () =>
    withLedgerFixture(async (notify) => {
      const messages: string[] = [];
      const request: typeof fetch = (input, init) => {
        messages.push(String(init?.body));
        return Promise.resolve(receipt(input, init));
      };
      await notify([{
        ...b2Failure,
        invocationId: oldInvocation,
        reportReason: "B2_BACKUP_ORACLE_CYCLE_INCOMPLETE",
      }], { now: at(), request });
      const report = {
        producer: "backblaze-scheduled",
        invocationId: currentInvocation,
        status: "B2_BACKUP_FAILED",
        healthy: false,
        reason: "B2_CREDENTIAL_SETTINGS_INVALID",
        message: "never include this in ntfy",
      };
      const read = reportReader({ [b2ReportPath]: report });
      const stopPost = await scheduledStopPostObservation(
        "backblaze-scheduled",
        currentInvocation,
        read,
      );
      await notify([stopPost], { now: at(1000), request });
      await notify([stopPost], { now: at(2000), request });
      assert(messages.length === 2);
      assert(messages[0].includes("B2_BACKUP_ORACLE_CYCLE_INCOMPLETE"));
      assert(messages[1].includes("B2_CREDENTIAL_SETTINGS_INVALID"));
      assert(!messages[1].includes("B2_BACKUP_ORACLE_CYCLE_INCOMPLETE"));
      assert(!messages[1].includes(currentInvocation));
      assert(messages.every((message) => !message.includes("never include")));
      report.reason = "never include this in ntfy";
      const unknown = await scheduledStopPostObservation(
        "backblaze-scheduled",
        currentInvocation,
        read,
      );
      assert(unknown.reportReason === undefined);
    }),
});

Deno.test({
  name: "an early launcher failure never inherits an older or watchdog reason",
  ignore: !canUseBackupTestFixtures,
  fn: () =>
    withLedgerFixture(async (notify) => {
      const messages: string[] = [];
      const request: typeof fetch = (input, init) => {
        messages.push(String(init?.body));
        return Promise.resolve(receipt(input, init));
      };
      await notify([{
        stream: "backblaze-scheduled",
        outcome: "SCHEDULED_CLAIM_CUSTODY_OVERDUE",
        invocationId: oldInvocation,
        reportReason: "B2_BACKUP_ORACLE_CYCLE_INCOMPLETE",
      }], { now: at(), request });
      const report = {
        producer: "backblaze-scheduled",
        invocationId: oldInvocation,
        status: "B2_BACKUP_FAILED",
        healthy: false,
        reason: "B2_CREDENTIAL_SETTINGS_INVALID",
      };
      for (
        const [invocation, value] of [
          [currentInvocation, report],
          [currentInvocation, {
            ...report,
            producer: "backblaze-watchdog",
            invocationId: currentInvocation,
          }],
          [currentInvocation, { ...report, producer: undefined }],
          [undefined, { ...report, invocationId: undefined }],
        ] as const
      ) {
        const stopPost = await scheduledStopPostObservation(
          "backblaze-scheduled",
          invocation,
          reportReader({ [b2ReportPath]: value }),
        );
        assert(stopPost.outcome === "SCHEDULED_BACKUP_FAILED");
        assert(stopPost.reportReason === undefined);
        await notify([stopPost], { now: at(1000), request });
      }
      assert(messages.length === 2);
      assert(
        messages[1].startsWith("backblaze-scheduled SCHEDULED_BACKUP_FAILED"),
      );
      assert(!messages[1].includes("ORACLE_CYCLE_INCOMPLETE"));
      assert(!messages[1].includes("B2_CREDENTIAL_SETTINGS_INVALID"));
      const oracle = await scheduledStopPostObservation(
        "oracle-scheduled",
        currentInvocation,
        reportReader({
          ".private/backup-runtime.json": {
            cycle: {
              phase: "failed",
              retry: { disposition: "blocked" },
              failure:
                "Source service is not active with a bound invocation: user:codex-remote-daemon.service",
            },
          },
        }),
      );
      assert(oracle.outcome === "SCHEDULED_BACKUP_FAILED");
      assert(oracle.reportReason === undefined);
    }),
});

Deno.test({
  name:
    "scheduler and watchdog retain exact, distinct retry reasons without duplicate stop-post alerts",
  ignore: !canUseBackupTestFixtures,
  fn: () =>
    withLedgerFixture(async (notify, ledgerPath) => {
      const binding = {
        suffix: "20261117T205100Z",
        updatedAtUtc: at(-1000).toISOString(),
      };
      const messages: string[] = [];
      const request: typeof fetch = (input, init) => {
        messages.push(String(init?.body));
        return Promise.resolve(receipt(input, init));
      };
      for (
        const [reason, detail] of [
          ["SCHEDULED_CLAIM_OWNER_LIVE", "still has a live owner"],
          ["ORACLE_RETRY_GROUP_PRESENT", "exact capture name"],
          ["ORACLE_RETRY_B2_SOURCE_UNPROVED", "Backblaze source lock"],
        ] as const
      ) {
        const error = new ScheduledOracleRetryError(reason, binding);
        const invocationId = crypto.randomUUID().replaceAll("-", "");
        const diagnostics: Record<string, unknown> = {};
        try {
          await runWithBackupAlert(
            "oracle-scheduled",
            () => Promise.reject(error),
            () => "HEALTHY",
            async (observations) => {
              const beforeNotify = await scheduledStopPostObservation(
                "oracle-scheduled",
                invocationId,
                reportReader(diagnostics),
              );
              assert(beforeNotify.reportReason === reason);
              return await notify(observations, { now: at(), request });
            },
            undefined,
            undefined,
            undefined,
            {
              invocationId,
              write: (path, value) => {
                diagnostics[path] = value;
                return Promise.resolve();
              },
            },
          );
        } catch (caught) {
          assert(caught === error);
        }
        const posted = messages.length;
        assert(messages.at(-1)?.includes(detail));
        assert(messages.at(-1)?.includes(reason));
        assert(!messages.at(-1)?.includes(binding.suffix));
        const stopPost = await scheduledStopPostObservation(
          "oracle-scheduled",
          invocationId,
          reportReader({}),
        );
        assert(stopPost.reportReason === undefined);
        await notify([stopPost], { now: at(100), request });
        assert(messages.length === posted);
        assert(
          await latestScheduledOracleRetryReason(
            binding,
            at(100),
            ledgerPath,
          ) ===
            reason,
        );
      }
      assert(messages.length === 3);
      assert(
        await latestScheduledOracleRetryReason(
          {
            ...binding,
            suffix: "20261124T205100Z",
          },
          at(100),
          ledgerPath,
        ) === undefined,
      );
    }),
});

Deno.test({
  name:
    "damage alerts name the verified generation at urgent priority and deduplicate by transaction",
  ignore: !canUseBackupTestFixtures,
  async fn() {
    await withLedgerFixture(async (notify) => {
      const generation = "generation-61d5c174-45ff-4d7d-baec-57d06da81e89";
      const damaged = [
        generation,
        ...Array.from(
          { length: 17 },
          (_, index) =>
            `generation-00000000-0000-4000-8000-${
              String(index).padStart(12, "0")
            }`,
        ),
      ];
      const categories = Object.fromEntries(
        B2_RETENTION_CATEGORIES.map((
          name,
        ) => [name, {
          objects: 1,
          bytes: 10,
          plannedObjects: 0,
          plannedBytes: 0,
        }]),
      ) as BackupV2RetentionSummary["categories"];
      const report = backupRetentionAlert({
        status: B2_CATALOG_DAMAGED_ALERT,
        retentionTransactionId: "61d5c174-45ff-4d7d-baec-57d06da81e89",
        retention: {
          keptGenerations: 1,
          damagedCaptureIds: damaged,
          bucketBytes: 100,
          categories,
          blockReason: "DAMAGED_ACCEPTED_GENERATION",
          deletedObjects: 0,
          deletedBytes: 0,
          reconciledAbsentObjects: 0,
          reconciledAbsentBytes: 0,
        },
      });
      assert(report);
      const messages: string[] = [];
      const request: typeof fetch = (input, init) => {
        assert(new Headers(init?.headers).get("Priority") === "5");
        const body = String(init?.body);
        messages.push(body);
        assert(body.includes("Kept 1 generations"));
        return Promise.resolve(receipt(input, init));
      };
      await notify([report], { now: at(), request });
      await notify([report], { now: at(1000), request });
      assert(messages.length === 2);
      assert(
        damaged.every((id) =>
          messages.filter((message) => message.includes(id)).length === 1
        ),
      );
    });
  },
});

Deno.test({
  name:
    "a delivered retention alert publishes one recovery report and no stale reminder",
  ignore: !canUseBackupTestFixtures,
  fn: () =>
    withLedgerFixture(async (notify, ledgerPath) => {
      const transactionId = "61d5c174-45ff-4d7d-baec-57d06da81e89";
      const categories = Object.fromEntries(
        B2_RETENTION_CATEGORIES.map((name) => [
          name,
          { objects: 0, bytes: 0, plannedObjects: 0, plannedBytes: 0 },
        ]),
      ) as BackupV2RetentionSummary["categories"];
      const summary: BackupV2RetentionSummary = {
        keptGenerations: 2,
        bucketBytes: 100,
        categories,
        blockReason: null,
        damagedCaptureIds: [],
        deletedObjects: 0,
        deletedBytes: 0,
        reconciledAbsentObjects: 0,
        reconciledAbsentBytes: 0,
      };
      const blocked = backupRetentionAlert({
        status: "B2_RETENTION_EXECUTE_PARTIAL",
        healthy: false,
        retentionTransactionId: transactionId,
        retention: summary,
      });
      const available = backupRetentionAlert({
        status: "B2_RETENTION_EXECUTE_COMPLETE",
        healthy: true,
        retentionTransactionId: transactionId,
        retention: summary,
      });
      assert(blocked?.outcome === "B2_RETENTION_BLOCKED");
      assert(available?.outcome === "B2_RETENTION_REPORT_AVAILABLE");
      const messages: string[] = [];
      const request: typeof fetch = (input, init) => {
        messages.push(String(init?.body));
        return Promise.resolve(receipt(input, init));
      };
      await notify([blocked], { now: at(), request });
      await notify([available], { now: at(1000), request });
      assert(messages.length === 2);
      await notify([available], {
        now: at(1000 + ALERT_REMINDER_MS),
        request,
      });
      assert(messages.length === 2);
      assert(
        messages[1].startsWith(
          "backblaze-retention B2_RETENTION_REPORT_AVAILABLE",
        ),
      );
      const ledger = await readPrivateJson<{
        records: { deliveredAtUtc?: string }[];
      }>(ledgerPath);
      assert(ledger.records.every((record) => !!record.deliveredAtUtc));
    }),
});
