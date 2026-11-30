import { main } from "./backup-runtime-core.ts";
import { redactOcid } from "./oci.ts";

export * from "./backup-runtime-core.ts";

if (import.meta.main) {
  try {
    await main();
  } catch (error) {
    console.error(
      redactOcid(error instanceof Error ? error.message : String(error)),
    );
    Deno.exitCode = 1;
  }
}
