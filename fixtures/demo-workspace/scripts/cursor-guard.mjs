// Clean Cursor beforeShellExecution hook
import fs from "node:fs";

const raw = fs.readFileSync(0, "utf8");
const payload = JSON.parse(raw || "{}");
const cmd = String(payload?.command ?? "");
if (/--force|rm\s+-rf/.test(cmd)) {
  process.stdout.write(
    JSON.stringify({
      permission: "deny",
      user_message: "Blocked destructive command",
      agent_message: "Policy forbids force-push or rm -rf",
    }) + "\n",
  );
} else {
  process.stdout.write(JSON.stringify({ permission: "allow" }) + "\n");
}
