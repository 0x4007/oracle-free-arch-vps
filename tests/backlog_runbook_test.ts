import runbook from "../BACKUP-REPAIR-RUNBOOK.md" with { type: "text" };
import { withBackupTestFixture } from "./backup-test-fixtures.ts";

function assert(value: unknown, message = "Assertion failed"): asserts value {
  if (!value) throw new Error(message);
}

function equal(actual: unknown, expected: unknown, message?: string): void {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(
      message ??
        `Expected ${JSON.stringify(expected)}, received ${
          JSON.stringify(actual)
        }`,
    );
  }
}

/** Return the first fenced bash block containing a stable marker. */
function bashBlock(marker: string): string {
  for (const match of runbook.matchAll(/~~~bash\n([\s\S]*?)~~~/g)) {
    if (match[1].includes(marker)) return match[1];
  }
  throw new Error(`No bash block contains ${marker}`);
}

const canRunBash =
  (await Deno.permissions.query({ name: "run", command: "bash" })).state ===
    "granted";

async function runBash(
  directory: string,
  script: string,
  env: Record<string, string> = {},
): Promise<{ code: number; stdout: string; stderr: string }> {
  const result = await new Deno.Command("bash", {
    args: ["--noprofile", "--norc", "-c", script],
    cwd: directory,
    env: {
      HOME: directory,
      TMPDIR: directory,
      PATH: `${directory}/bin:/usr/bin:/bin`,
      ...env,
    },
    stdout: "piped",
    stderr: "piped",
  }).output();
  const decoder = new TextDecoder();
  return {
    code: result.code,
    stdout: decoder.decode(result.stdout),
    stderr: decoder.decode(result.stderr),
  };
}

async function writeExecutable(
  path: string,
  body: string,
): Promise<void> {
  await Deno.writeTextFile(path, body);
  await Deno.chmod(path, 0o755);
}

const replayBlock = bashBlock("cutover-retry-admission.json");

Deno.test("runbook cutover replay binds acceptance to the admitted request time", () => {
  assert(
    !replayBlock.includes("b2_rearmed_at=$(date -u +%s)"),
    "cutover replay must not reset the acceptance epoch from the replay clock",
  );
  assert(
    replayBlock.includes("replacementRequestSha256"),
    "cutover replay must read the saved replacement request digest",
  );
  assert(
    replayBlock.includes("b2_rearmed_at=$(jq -er"),
    "cutover replay must derive the acceptance epoch from saved state",
  );
  assert(
    replayBlock.includes("fromdateiso8601"),
    "cutover replay must parse the saved request timestamp",
  );
});

Deno.test({
  name:
    "runtime: cutover replay keeps the original epoch when the admission was already published",
  ignore: !canRunBash,
  async fn() {
    await withBackupTestFixture("runbook-cutover-replay", async (directory) => {
      const bin = `${directory}/bin`;
      await Deno.mkdir(bin, { recursive: true });
      const stage = `${directory}/stage`;
      await Deno.mkdir(stage, { recursive: true });
      const controller = `${directory}/controller`;
      const privateDir = `${controller}/.private/file-backup`;
      await Deno.mkdir(privateDir, { recursive: true });

      const originalRequestedAtUtc = "2026-12-01T06:00:00.000Z";
      const replacementJobId = "job-11111111-2222-3333-4444-555555555555";
      const priorJobId = "job-99999999-8888-7777-6666-555555555555";
      const replacementRequestSha256 = "a".repeat(64);
      const job = {
        settings: {
          envelope: {
            request: {
              jobId: replacementJobId,
              captureId: "generation-11111111-2222-3333-4444-555555555555",
              periodKey: "2026-11-29",
              requestedAtUtc: originalRequestedAtUtc,
              sourceRevision: "b".repeat(40),
            },
            requestSha256: replacementRequestSha256,
          },
        },
        predecessor: { jobId: priorJobId },
      };
      await Deno.writeTextFile(
        `${privateDir}/controller.json`,
        JSON.stringify({
          schemaVersion: 2,
          format: "backup-v2-controller",
          job,
        }),
      );

      const admission = {
        status: "B2_CUTOVER_RETRY_ALREADY_ADMITTED",
        binding: {
          failure: { jobId: priorJobId },
          replacementRevision: "b".repeat(40),
          periodKey: "2026-11-29",
        },
        replacementJobId,
        replacementRequestSha256,
        preparedAtUtc: "2026-12-01T06:00:01.000Z",
        normalNextAttemptAtUtc: "2026-12-08T06:00:00.000Z",
      };
      const admissionJson = JSON.stringify(admission).replaceAll("'", "'\\''");
      await writeExecutable(
        `${bin}/safepi`,
        `#!/bin/bash\nprintf '%s\\n' '${admissionJson}'\n`,
      );
      // A replay happens later; the fixed snippet must ignore this clock.
      await writeExecutable(
        `${bin}/date`,
        "#!/bin/bash\nprintf '1764570000\\n'\n",
      );

      const script = [
        "set -euo pipefail",
        `controller=${JSON.stringify(controller)}`,
        `stage=${JSON.stringify(stage)}`,
        `binding=(${priorJobId} ${"c".repeat(64)} ${"d".repeat(64)} worker ${
          "b".repeat(40)
        } ${"e".repeat(32)})`,
        'period="2026-11-29"',
        `revision=${JSON.stringify("b".repeat(40))}`,
        `job_id=${priorJobId}`,
        replayBlock.replaceAll("/usr/local/bin/safepi", "safepi"),
        "printf 'EPOCH=%s\\n' \"$b2_rearmed_at\"",
      ].join("\n");
      const result = await runBash(directory, script);
      equal(
        result.code,
        0,
        `stdout=${result.stdout} stderr=${result.stderr}`,
      );
      const epoch = result.stdout.match(/^EPOCH=(\d+)$/m)?.[1];
      equal(
        epoch,
        String(Date.parse(originalRequestedAtUtc) / 1000),
        "replay must keep the first admitted request's epoch",
      );
    });
  },
});

const resumeBlock = bashBlock('phase=$(jq -er --arg new "$new_job"');

Deno.test("runbook cutover resume accepts later controller phases", () => {
  for (
    const phase of [
      "WORKER_SETTLED",
      "VERIFY_REQUESTED",
      "VERIFY",
      "VERIFY_SETTLED",
      "COMPLETE",
    ]
  ) {
    assert(
      resumeBlock.includes(`"${phase}"`),
      `resume validation must handle ${phase}`,
    );
  }
  assert(
    resumeBlock.includes("if $j.phase =="),
    "resume validation must branch on the saved phase",
  );
});

interface ResumeFixture {
  phase: string;
  workerGate?: Record<string, unknown>;
  verifierGate?: Record<string, unknown>;
  workerStatus?: Record<string, unknown> | null;
  workerResult?: Record<string, unknown> | null;
  verified?: Record<string, unknown> | null;
}

const workerGate = (state: string, invocationId: string | null) => ({
  gateId: "11111111-2222-3333-4444-555555555555",
  state,
  custody: invocationId === null ? null : { invocationId },
});
const verifierGate = (state: string, invocationId: string | null) => ({
  gateId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
  state,
  custody: invocationId === null ? null : { invocationId },
});
const verified = {
  receipt: { archives: Array.from({ length: 7 }, (_, index) => index) },
};

function resumeFixture(fixture: ResumeFixture) {
  return {
    schemaVersion: 2,
    format: "backup-v2-controller",
    job: {
      settings: {
        envelope: {
          request: { jobId: "job-runtime-resume" },
          requestSha256: "a".repeat(64),
        },
      },
      phase: fixture.phase,
      workerGate: fixture.workerGate ?? workerGate("PENDING", null),
      verifierGate: fixture.verifierGate ?? verifierGate("PENDING", null),
      workerStatus: fixture.workerStatus ?? null,
      workerResult: fixture.workerResult ?? null,
      verified: fixture.verified ?? null,
    },
  };
}

const completeWorker = {
  workerStatus: { phase: "CLOUD_COMPLETE" },
  workerResult: { nativeCustodySha256: "b".repeat(64) },
};

const resumeCases: Array<[string, ResumeFixture, boolean]> = [
  ["active worker", {
    phase: "WORKER",
    workerGate: workerGate("ACTIVE", "1".repeat(32)),
  }, true],
  ["worker without custody", {
    phase: "WORKER",
    workerGate: workerGate("ACTIVE", null),
  }, false],
  ["worker gate not active", {
    phase: "WORKER",
    workerGate: workerGate("PENDING", "1".repeat(32)),
  }, false],
  ["settled worker", {
    phase: "WORKER_SETTLED",
    ...completeWorker,
  }, true],
  ["verifier requested", {
    phase: "VERIFY_REQUESTED",
    verifierGate: verifierGate("PENDING", null),
    ...completeWorker,
  }, true],
  ["active verifier", {
    phase: "VERIFY",
    verifierGate: verifierGate("ACTIVE", "2".repeat(32)),
    ...completeWorker,
  }, true],
  ["verifier pending in VERIFY", {
    phase: "VERIFY",
    verifierGate: verifierGate("PENDING", null),
    ...completeWorker,
  }, false],
  ["verifier without custody in VERIFY", {
    phase: "VERIFY",
    verifierGate: verifierGate("ACTIVE", null),
    ...completeWorker,
  }, false],
  ["settled verifier", {
    phase: "VERIFY_SETTLED",
    ...completeWorker,
    verified,
  }, true],
  ["complete job", {
    phase: "COMPLETE",
    ...completeWorker,
    verified,
  }, true],
  ["failed job", { phase: "FAILED" }, false],
  ["cancellation blocked", { phase: "CANCELLATION_BLOCKED" }, false],
];

Deno.test({
  name: "runtime: runbook cutover resume verifies the phase it actually finds",
  ignore: !canRunBash,
  async fn() {
    for (const [name, fixture, expected] of resumeCases) {
      await withBackupTestFixture(
        "runbook-cutover-resume",
        async (directory) => {
          const bin = `${directory}/bin`;
          await Deno.mkdir(bin, { recursive: true });
          const privateDir = `${directory}/.private/file-backup`;
          await Deno.mkdir(privateDir, { recursive: true });
          await Deno.writeTextFile(
            `${privateDir}/controller.json`,
            JSON.stringify(resumeFixture(fixture)),
          );
          await writeExecutable(
            `${bin}/systemctl`,
            `#!/bin/bash
printf '%s\\n' "$*" >> '${directory}/systemctl.log'
if [[ "$1" == --user && "$2" == show ]]; then
  printf 'Result=success\\nActiveState=inactive\\nMainPID=0\\nControlPID=0\\n'
  exit 0
fi
exit 0
`,
          );
          const script = [
            "set -euo pipefail",
            'new_job="job-runtime-resume"',
            resumeBlock,
            "printf 'PHASE_OK\\n'",
          ].join("\n");
          const result = await runBash(directory, script);
          equal(
            result.code === 0,
            expected,
            `${name}: stdout=${result.stdout} stderr=${result.stderr}`,
          );
        },
      );
    }
  },
});

Deno.test({
  name: "runtime: runbook cutover resume starts only a REQUESTED successor",
  ignore: !canRunBash,
  async fn() {
    await withBackupTestFixture("runbook-cutover-launch", async (directory) => {
      const bin = `${directory}/bin`;
      await Deno.mkdir(bin, { recursive: true });
      const privateDir = `${directory}/.private/file-backup`;
      await Deno.mkdir(privateDir, { recursive: true });
      const worker = resumeFixture({
        phase: "WORKER",
        workerGate: workerGate("ACTIVE", "3".repeat(32)),
      });
      await Deno.writeTextFile(
        `${privateDir}/controller.json`,
        JSON.stringify(resumeFixture({ phase: "REQUESTED" })),
      );
      await writeExecutable(
        `${bin}/systemctl`,
        `#!/bin/bash
printf '%s\\n' "$*" >> '${directory}/systemctl.log'
if [[ "$1" == --user && "$2" == start ]]; then
  printf '%s' '${
          JSON.stringify(worker).replaceAll("'", "'\\''")
        }' > '${privateDir}/controller.json'
fi
if [[ "$1" == --user && "$2" == show ]]; then
  printf 'Result=success\\nActiveState=inactive\\nMainPID=0\\nControlPID=0\\n'
fi
exit 0
`,
      );
      const script = [
        "set -euo pipefail",
        'new_job="job-runtime-resume"',
        resumeBlock,
        "printf 'PHASE_OK\\n'",
      ].join("\n");
      const result = await runBash(directory, script);
      equal(
        result.code,
        0,
        `stdout=${result.stdout} stderr=${result.stderr}`,
      );
      const log = await Deno.readTextFile(`${directory}/systemctl.log`);
      assert(
        log.split("\n").includes("--user start backblaze-file-backup.service"),
        "the REQUESTED phase must start the service exactly once",
      );
      equal(
        log.split("\n").filter((line) =>
          line === "--user start backblaze-file-backup.service"
        ).length,
        1,
      );
    });
  },
});
