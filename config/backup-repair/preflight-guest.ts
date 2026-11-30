import { backupGuestControl } from "../../scripts/backup-guest.ts";
import {
  proveBackupRetrySourceIdle,
  type RuntimeConfig,
} from "../../scripts/backup-runtime.ts";
import { readPrivateJson } from "../../scripts/oci.ts";

let check = "SOURCE_IDLE";
try {
  await proveBackupRetrySourceIdle({ initializeMissingLock: false });
  check = "PI_GUEST_CONFIGURATION";
  const config = await readPrivateJson<RuntimeConfig>(
    ".private/backup-controller.json",
  );
  const guest = backupGuestControl(config.guest);
  check = "GUEST_OBSERVATION";
  await guest.observeSource();
  check = "GUEST_ACCEPTANCE";
  await guest.acceptSource();
  console.log("SOURCE_IDLE_AND_GUEST_ACCEPTED");
} catch {
  console.error("SOURCE_PREFLIGHT_REFUSED");
  console.error("SOURCE_PREFLIGHT_CHECK_FAILED", check);
  Deno.exitCode = 1;
}
