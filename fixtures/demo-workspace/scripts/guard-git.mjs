// Clean Claude Code PreToolUse hook: properly returns structured JSON on stdout with exit 0
import fs from "node:fs";

const raw = fs.readFileSync(0, "utf8");
const payload = JSON.parse(raw || "{}");
const cmd = String(payload?.tool_input?.command ?? "");

if (/git\s+push\s+.*--force/.test(cmd) || /rm\s+-rf/.test(cmd)) {
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: "force-push and recursive deletion are blocked by policy",
      },
    }) + "\n",
  );
} else {
  process.stdout.write("{}\n");
}
