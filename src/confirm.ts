import { z } from "zod";
import { fixedError } from "./zod-messages.js";

const confirmError = fixedError("confirm must be a boolean");
const dangerError = fixedError("danger_ack must be a boolean");

/** Boolean true executes. Omit and false are dry-runs. The string "true" fails Zod. */
export const confirmField = z
  .boolean({ error: confirmError })
  .optional()
  .describe(
    "Boolean true runs the write when UPSNAP_ALLOW_WRITES is true. Omit it or pass false for a dry-run preview that sends nothing. The string true is rejected.",
  );

/** Extra gate for wake, sleep, reboot, shutdown, group power, and network scan. */
export const dangerAckField = z
  .boolean({ error: dangerError })
  .optional()
  .describe(
    "Boolean true acknowledges a power action or LAN scan. Required with confirm true and UPSNAP_ALLOW_WRITES=true. Omit it and nothing is sent.",
  );
