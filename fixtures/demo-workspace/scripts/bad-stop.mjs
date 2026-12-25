// Intentional Stop-hook infinite loop bug: forgets to check payload.stop_hook_active!
import fs from "node:fs";

fs.readFileSync(0, "utf8");
process.stdout.write(
  JSON.stringify({
    decision: "block",
    reason: "Please re-run tests before stopping",
  }) + "\n",
);
