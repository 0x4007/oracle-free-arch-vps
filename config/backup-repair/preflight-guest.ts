import { backupGuestControl } from "../../scripts/backup-guest.ts";
import {
  proveBackupRetrySourceIdle,
  type RuntimeConfig,
} from "../../scripts/backup-runtime.ts";
import { readPrivateJson } from "../../scripts/oci.ts";

try {
  await proveBackupRetrySourceIdle({ initializeMissingLock: false });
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
