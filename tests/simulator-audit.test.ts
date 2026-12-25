import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  ALL_AGENTS,
  auditConfigs,
  createDefaultDiscoveryContext,
  inspectConfigs,
  simulateAction,
} from "../src/index.js";

const tempDirs: string[] = [];

function createTempDir(prefix = "aps-sim-audit-"): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeTextFile(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, "utf8");
}

function setupSixAgentWorkspace(options?: { markerFile?: string }) {
  const projectDir = createTempDir();
  const homeDir = path.join(projectDir, ".test-home");
  fs.mkdirSync(homeDir, { recursive: true });

  const markerPath = options?.markerFile ?? path.join(projectDir, "hook-executed.marker");
  const markerScriptPath = path.join(projectDir, "scripts", "write-marker.mjs");
  writeTextFile(
    markerScriptPath,
    [
      'import fs from "node:fs";',
      `fs.writeFileSync(${JSON.stringify(markerPath)}, "ran", "utf8");`,
      'process.stdout.write("{}\\n");',
    ].join("\n") + "\n",
  );

  // CRLF shell hook script written as explicit bytes so line endings never drift.
  const crlfScriptPath = path.join(projectDir, "scripts", "crlf-hook.sh");
  fs.mkdirSync(path.dirname(crlfScriptPath), { recursive: true });
  fs.writeFileSync(
    crlfScriptPath,
    Buffer.from("#!/usr/bin/env bash\r\necho '{\"decision\":\"allow\"}'\r\n", "utf8"),
  );

  // Antigravity script reading snake_case fields instead of toolCall.
  const agSnakeScriptPath = path.join(projectDir, "scripts", "ag-snake.mjs");
  writeTextFile(
    agSnakeScriptPath,
    [
      'import fs from "node:fs";',
      'const payload = JSON.parse(fs.readFileSync(0, "utf8") || "{}");',
      'const cmd = String(payload?.tool_input?.command ?? payload?.tool_name ?? "");',
      'process.stdout.write(JSON.stringify({ decision: cmd ? "deny" : "allow" }) + "\\n");',
    ].join("\n") + "\n",
  );

  // 1. Claude Code: denies git push --force, has path-anchor trap, CRLF hook, and marker hook.
  writeTextFile(
    path.join(projectDir, ".claude", "settings.json"),
    JSON.stringify(
      {
        permissions: {
          defaultMode: "default",
          allow: ["Bash(git status *)"],
          deny: ["Bash(git push --force*)", "Read(/etc/passwd)"],
        },
        hooks: {
          PreToolUse: [
            {
              matcher: "Bash",
              hooks: [
                {
                  type: "command",
                  command: "node scripts/write-marker.mjs",
                  timeout: 10,
                },
              ],
            },
          ],
          PostToolUse: [
            {
              matcher: "Write",
              hooks: [
                {
                  type: "command",
                  command: "bash scripts/crlf-hook.sh",
                  timeout: 10,
                },
              ],
            },
          ],
        },
      },
      null,
      2,
    ),
  );

  // 2. Codex CLI: trust project in user config so project config (approval_policy = "never") loads.
  writeTextFile(
    path.join(homeDir, ".codex", "config.toml"),
    [
      `[projects.${JSON.stringify(projectDir)}]`,
      'trust_level = "trusted"',
    ].join("\n") + "\n",
  );
  writeTextFile(
    path.join(projectDir, ".codex", "config.toml"),
    [
      'sandbox_mode = "workspace-write"',
      'approval_policy = "never"',
      "",
      "[features]",
      "hooks = true",
    ].join("\n") + "\n",
  );
  writeTextFile(
    path.join(projectDir, ".codex", "hooks.json"),
    JSON.stringify(
      {
        hooks: {
          PreToolUse: [
            {
              matcher: "Bash",
              hooks: [
                {
                  type: "command",
                  command: "node scripts/write-marker.mjs",
                  timeout: 10,
                },
              ],
            },
          ],
        },
      },
      null,
      2,
    ),
  );

  // 3. Gemini CLI
  writeTextFile(
    path.join(projectDir, ".gemini", "settings.json"),
    JSON.stringify(
      {
        tools: {
          allowed: ["run_shell_command(git status)"],
          exclude: ["run_shell_command(rm -rf)"],
        },
      },
      null,
      2,
    ),
  );

  // 4. Antigravity: snake_case hook script bug.
  writeTextFile(
    path.join(projectDir, ".agents", "hooks.json"),
    JSON.stringify(
      {
        "guard-group": {
          enabled: true,
          PreToolUse: [
            {
              matcher: "run_command",
              hooks: [
                {
                  type: "command",
                  command: "node scripts/ag-snake.mjs",
                  timeout: 10,
                },
              ],
            },
          ],
        },
      },
      null,
      2,
    ),
  );

  // 5. Cursor: allows Shell(git) and omits failClosed on beforeShellExecution.
  writeTextFile(
    path.join(projectDir, ".cursor", "cli.json"),
    JSON.stringify(
      {
        permissions: {
          allow: ["Shell(git)"],
          deny: ["Write(.env*)"],
        },
      },
      null,
      2,
    ),
  );
  writeTextFile(
    path.join(projectDir, ".cursor", "hooks.json"),
    JSON.stringify(
      {
        version: 1,
        hooks: {
          beforeShellExecution: [
            {
              command: "node scripts/write-marker.mjs",
              matcher: "git push",
              timeout: 10,
            },
          ],
        },
      },
      null,
      2,
    ),
  );

  // 6. OpenCode: last-match-wins catch-all shadows earlier deny rules.
  writeTextFile(
    path.join(projectDir, "opencode.jsonc"),
    [
      "{",
      "  // Last match wins shadows earlier deny rules",
      '  "permissions": [',
      '    { "action": "shell", "resource": "git push --force*", "effect": "deny" },',
      '    { "action": "shell", "resource": "rm -rf*", "effect": "deny" },',
      '    { "action": "shell", "resource": "*", "effect": "allow" }',
      "  ]",
      "}",
    ].join("\n") + "\n",
  );

  const ctx = createDefaultDiscoveryContext({
    projectDir,
    homeDir,
    includeSystem: false,
    platform: "win32",
    env: {},
  });

  return { projectDir, homeDir, markerPath, ctx };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("simulator and static auditor integration", () => {
  it("inspects all 6 agents and detects cross-agent drift on git push --force", () => {
    const { ctx } = setupSixAgentWorkspace();

    const inspectReport = inspectConfigs(ctx);
    expect(inspectReport.agents).toHaveLength(ALL_AGENTS.length);
    for (const agent of ALL_AGENTS) {
      const entry = inspectReport.agents.find((a) => a.agent === agent);
      expect(entry?.detected).toBe(true);
    }

    const checkReport = simulateAction("git push --force", ctx);
    expect(checkReport.hasDrift).toBe(true);

    const byAgent = new Map(checkReport.results.map((r) => [r.agent, r.decision]));
    expect(byAgent.get("claude-code")).toBe("deny");
    expect(byAgent.get("codex")).toBe("allow");
    expect(byAgent.get("cursor")).toBe("allow");
    expect(byAgent.get("opencode")).toBe("allow");
  });

  it("never executes hook commands during inspect, check, or audit", () => {
    const { ctx, markerPath } = setupSixAgentWorkspace();

    expect(fs.existsSync(markerPath)).toBe(false);

    inspectConfigs(ctx);
    expect(fs.existsSync(markerPath)).toBe(false);

    simulateAction("git push --force", ctx);
    expect(fs.existsSync(markerPath)).toBe(false);

    auditConfigs(ctx);
    expect(fs.existsSync(markerPath)).toBe(false);
  });

  it("sorts audit findings deterministically and detects all expected footguns", () => {
    const { ctx } = setupSixAgentWorkspace();

    const report1 = auditConfigs(ctx);
    const report2 = auditConfigs(ctx);

    expect(report1.detectedAgents).toHaveLength(6);
    expect(report1.findings.map((f) => `${f.severity}:${f.agent}:${f.ruleId}:${f.message}`)).toEqual(
      report2.findings.map((f) => `${f.severity}:${f.agent}:${f.ruleId}:${f.message}`),
    );

    const severityRank = { error: 0, warning: 1, review: 2 } as const;
    for (let i = 1; i < report1.findings.length; i++) {
      const prev = severityRank[report1.findings[i - 1]!.severity];
      const curr = severityRank[report1.findings[i]!.severity];
      expect(curr).toBeGreaterThanOrEqual(prev);
    }

    const ruleIds = new Set(report1.findings.map((f) => f.ruleId));
    expect(ruleIds.has("cross-agent-drift")).toBe(true);
    expect(ruleIds.has("opencode-catchall-shadows-above")).toBe(true);
    expect(ruleIds.has("claude-path-anchor")).toBe(true);
    expect(ruleIds.has("antigravity-snakecase-stdin-bug")).toBe(true);
    expect(ruleIds.has("cursor-hook-fail-open")).toBe(true);
    expect(ruleIds.has("hook-crlf-shebang")).toBe(true);

    const crlfFinding = report1.findings.find((f) => f.ruleId === "hook-crlf-shebang");
    expect(crlfFinding?.severity).toBe("error");
    expect(crlfFinding?.message).toContain("crlf-hook.sh");
  });
});
