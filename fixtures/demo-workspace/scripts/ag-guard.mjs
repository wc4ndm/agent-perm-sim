// Intentional Antigravity snake_case bug: reads tool_name/tool_input instead of toolCall.name/toolCall.args
import fs from "node:fs";

const raw = fs.readFileSync(0, "utf8");
const payload = JSON.parse(raw || "{}");
const cmd = String(payload?.tool_input?.command ?? "");
if (cmd.includes("force")) {
  process.stdout.write(JSON.stringify({ decision: "deny", reason: "blocked" }) + "\n");
} else {
  process.stdout.write("{}\n");
}
