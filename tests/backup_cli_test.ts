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
