import { backupGuestControl } from "../../scripts/backup-guest.ts";
import type { RuntimeConfig } from "../../scripts/backup-runtime.ts";
import {
  proveBackblazeSourceIdle,
  realRemoteRunner,
  realRemoteSeam,
} from "../../scripts/backblaze-file-backup.ts";
import { readPrivateJson } from "../../scripts/oci.ts";

try {
  await proveBackblazeSourceIdle(realRemoteSeam(realRemoteRunner));
  const config = await readPrivateJson<RuntimeConfig>(
    ".private/backup-controller.json",
  );
  const guest = backupGuestControl(config.guest);
  await guest.observeSource();
  await guest.acceptSource();
  console.log("SOURCE_IDLE_AND_GUEST_ACCEPTED");
} catch {
  console.error("SOURCE_PREFLIGHT_REFUSED");
  Deno.exitCode = 1;
}
