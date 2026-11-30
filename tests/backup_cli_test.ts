import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { withBackupTestFixture } from "./backup-test-fixtures.ts";
import type { RuntimeConfig, RuntimeState } from "../scripts/backup-runtime.ts";
import { newBackupJournal } from "../scripts/weekly-backup.ts";

Deno.test("direct backup CLI reaches the original scheduled claim check", async () => {
  await withBackupTestFixture("backup-cli", async (directory) => {
    const source = {
      instanceId: "fixture-instance",
      bootVolumeId: "fixture-boot",
      rootVolumeId: "fixture-root",
      compartmentId: "fixture-tenancy",
      region: "fixture-home",
    };
    const volumeGroupId = "fixture-group";
    const config: RuntimeConfig = {
      action: "cycle",
      source,
      volumeGroupId,
      tenancyId: source.compartmentId,
      ociCliPath: "fixture-oci",
      ociProfile: "fixture",
      policy: {
        source,
        volumeGroupId,
        standingApproval: {
          source,
          approvedAtUtc: "2026-09-05T01:51:00Z",
          exactOperation: "weekly paired backup rotation",
        },
        acceptedPair: {
          suffix: "20261122T050000Z",
          bootId: "previous-boot",
          rootId: "previous-root",
        },
        retainPreviousPair: false,
        allowFifthSlot: false,
      },
      guest: {
        host: "codex@vps.pavlovcik.com",
        rootUuid: "11111111-1111-1111-1111-111111111111",
        stagingUuid: "22222222-2222-2222-2222-222222222222",
      },
    };
    const state: RuntimeState = {
      policy: config.policy,
      cycle: {
        ...newBackupJournal(config.policy, new Date("2026-11-29T05:11:49Z")),
        requiresSourceIdleProof: true,
      },
    };
    const privateDir = directory + "/.private";
    await Deno.mkdir(privateDir, { mode: 0o700 });
    const journalPath = privateDir + "/backup-runtime.json";
    const journal = JSON.stringify(state);
    await Deno.writeTextFile(journalPath, journal, { mode: 0o600 });
    await Deno.writeTextFile(
      privateDir + "/backup-controller.json",
      JSON.stringify(config),
      { mode: 0o600 },
    );
    const entry = fileURLToPath(
      new URL("../scripts/backup-runtime.ts", import.meta.url),
    );
    const result = await new Deno.Command(Deno.execPath(), {
      cwd: directory,
      clearEnv: true,
      env: {
        DENO_DIR: resolve(
          Deno.env.get("DENO_DIR") || directory + "/deno-cache",
        ),
        TMPDIR: resolve(Deno.env.get("TMPDIR") || directory),
        NO_COLOR: "1",
      },
      args: [
        "run",
        "--no-config",
        "--cached-only",
        "--no-prompt",
        "--allow-read=.private",
        "--allow-write=.private",
        entry,
      ],
      stdout: "piped",
      stderr: "piped",
      signal: AbortSignal.timeout(10_000),
    }).output();
    const stderr = new TextDecoder().decode(result.stderr).trim();
    if (
      result.code !== 1 || result.stdout.length !== 0 ||
      stderr !== "Original scheduled capture claim is unproved"
    ) {
      throw new Error(
        `Unexpected direct CLI result (${result.code}): ${stderr}`,
      );
    }
    if (await Deno.readTextFile(journalPath) !== journal) {
      throw new Error("Refused invocation changed the saved runtime journal");
    }
  });
});

Deno.test("cutover retry and staged preflight CLIs report bounded refusals", async () => {
  await withBackupTestFixture("cutover-retry-cli", async (directory) => {
    const privateDir = directory + "/.private";
    await Deno.mkdir(privateDir, { mode: 0o700 });
    await Deno.writeTextFile(privateDir + "/backup-controller.lock", "", {
      mode: 0o600,
    });
    const run = (module: string, args: string[]) =>
      new Deno.Command(Deno.execPath(), {
        cwd: directory,
        clearEnv: true,
        env: {
          DENO_DIR: resolve(
            Deno.env.get("DENO_DIR") || directory + "/deno-cache",
          ),
          TMPDIR: resolve(Deno.env.get("TMPDIR") || directory),
          NO_COLOR: "1",
        },
        args: [
          "run",
          "--no-config",
          "--no-lock",
          "--cached-only",
          "--no-code-cache",
          "--no-prompt",
          "--allow-read=.,.private",
          "--allow-write=.private",
          "--allow-sys=uid",
          fileURLToPath(new URL(module, import.meta.url)),
          ...args,
        ],
        stdout: "piped",
        stderr: "piped",
        signal: AbortSignal.timeout(10_000),
      }).output();
    const result = await run("../scripts/retry-backblaze-capture.ts", [
      "job-3d359976-1d47-45ed-9c18-305658fb070c",
      "fee3be15-9a41-4646-ab37-97998a661f47",
      "a".repeat(64),
      "worker",
      "b".repeat(40),
      "9297972e1a964643a18f7861785b920a",
      "2026-11-29",
      "c".repeat(40),
    ]);
    const stderr = new TextDecoder().decode(result.stderr).trim();
    if (
      result.code !== 1 || result.stdout.length !== 0 ||
      stderr !== "B2_CUTOVER_RETRY_REFUSED B2_BACKUP_ADMISSION_BLOCKED"
    ) {
      throw new Error(
        `Unexpected cutover retry CLI result (${result.code}): ${stderr}`,
      );
    }
    const preflight = await run(
      "../config/backup-repair/preflight-guest.ts",
      [],
    );
    const preflightError = new TextDecoder().decode(preflight.stderr).trim();
    if (
      preflight.code !== 1 || preflight.stdout.length !== 0 ||
      preflightError !==
        "SOURCE_PREFLIGHT_REFUSED" +
          "\nSOURCE_PREFLIGHT_CHECK_FAILED SOURCE_IDLE"
    ) {
      throw new Error(
        `Unexpected staged preflight result (${preflight.code}): ${preflightError}`,
      );
    }
    const files = [];
    for await (const entry of Deno.readDir(privateDir)) files.push(entry.name);
    if (files.length !== 1 || files[0] !== "backup-controller.lock") {
      throw new Error("The refused cutover command wrote state");
    }
  });
});
