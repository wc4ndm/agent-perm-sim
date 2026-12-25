import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { createDefaultDiscoveryContext, testHooks } from "../src/index.js";

const tempDirs: string[] = [];

function createTempDir(prefix = "aps-hook-runner-"): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeTextFile(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, "utf8");
}

function makeCtx(projectDir: string) {
  const homeDir = path.join(projectDir, ".test-home");
  fs.mkdirSync(homeDir, { recursive: true });
  return createDefaultDiscoveryContext({
    projectDir,
    homeDir,
    includeSystem: false,
    platform: process.platform === "win32" || process.platform === "darwin" ? process.platform : "linux",
    env: { ...process.env },
  });
}

function nodeCommand(scriptPath: string): string {
  return `node "${scriptPath.replace(/\\/g, "/")}"`;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("hook-runner real child-process integration", () => {
  it("runs a clean Claude Code PreToolUse hook returning exit 0 deny JSON", async () => {
    const projectDir = createTempDir();
    const scriptPath = path.join(projectDir, "scripts", "deny.mjs");
    writeTextFile(
      scriptPath,
      [
        'import fs from "node:fs";',
        'fs.readFileSync(0, "utf8");',
        "process.stdout.write(",
        "  JSON.stringify({",
        "    hookSpecificOutput: {",
        '      hookEventName: "PreToolUse",',
        '      permissionDecision: "deny",',
        '      permissionDecisionReason: "blocked by policy",',
        "    },",
        '  }) + "\\n",',
        ");",
      ].join("\n") + "\n",
    );
    writeTextFile(
      path.join(projectDir, ".claude", "settings.json"),
      JSON.stringify({
        hooks: {
          PreToolUse: [
            {
              matcher: "Bash",
              hooks: [{ type: "command", command: nodeCommand(scriptPath), timeout: 5 }],
            },
          ],
        },
      }),
    );

    const report = await testHooks(makeCtx(projectDir), { agents: ["claude-code"] });
    expect(report.results).toHaveLength(1);
    const res = report.results[0]!;
    expect(res.executed).toBe(true);
    expect(res.exitCode).toBe(0);
    expect(res.effectiveBehavior).toBe("deny");
    expect(report.summary.errors).toBe(0);
    expect(res.issues.filter((i) => i.severity === "error")).toHaveLength(0);
  });

  it("detects a buggy Stop hook that ignores stop_hook_active", async () => {
    const projectDir = createTempDir();
    const scriptPath = path.join(projectDir, "scripts", "bad-stop.mjs");
    writeTextFile(
      scriptPath,
      [
        'import fs from "node:fs";',
        'fs.readFileSync(0, "utf8");',
        'process.stdout.write(JSON.stringify({ decision: "block", reason: "always block" }) + "\\n");',
      ].join("\n") + "\n",
    );
    writeTextFile(
      path.join(projectDir, ".claude", "settings.json"),
      JSON.stringify({
        hooks: {
          Stop: [
            {
              hooks: [{ type: "command", command: nodeCommand(scriptPath), timeout: 5 }],
            },
          ],
        },
      }),
    );

    const report = await testHooks(makeCtx(projectDir), { agents: ["claude-code"] });
    expect(report.results).toHaveLength(1);
    const res = report.results[0]!;
    expect(res.recursionProbe?.tested).toBe(true);
    expect(res.recursionProbe?.loopSafe).toBe(false);
    const loopIssue = res.issues.find((i) => i.code === "hook-infinite-stop-loop");
    expect(loopIssue?.severity).toBe("error");
  });

  it("marks a Stop hook as loop-safe when it respects stop_hook_active === true", async () => {
    const projectDir = createTempDir();
    const scriptPath = path.join(projectDir, "scripts", "good-stop.mjs");
    writeTextFile(
      scriptPath,
      [
        'import fs from "node:fs";',
        'const payload = JSON.parse(fs.readFileSync(0, "utf8") || "{}");',
        "if (payload.stop_hook_active === true) {",
        '  process.stdout.write("{}\\n");',
        "  process.exit(0);",
        "}",
        'process.stdout.write(JSON.stringify({ decision: "block", reason: "run checks once" }) + "\\n");',
      ].join("\n") + "\n",
    );
    writeTextFile(
      path.join(projectDir, ".claude", "settings.json"),
      JSON.stringify({
        hooks: {
          Stop: [
            {
              hooks: [{ type: "command", command: nodeCommand(scriptPath), timeout: 5 }],
            },
          ],
        },
      }),
    );

    const report = await testHooks(makeCtx(projectDir), { agents: ["claude-code"] });
    expect(report.results).toHaveLength(1);
    const res = report.results[0]!;
    expect(res.recursionProbe?.tested).toBe(true);
    expect(res.recursionProbe?.loopSafe).toBe(true);
    expect(res.issues.some((i) => i.code === "hook-infinite-stop-loop")).toBe(false);
    expect(report.summary.errors).toBe(0);
  });

  it("flags noisy stdout before JSON as hook-stdout-invalid-json error", async () => {
    const projectDir = createTempDir();
    const scriptPath = path.join(projectDir, "scripts", "noisy.mjs");
    writeTextFile(
      scriptPath,
      [
        'import fs from "node:fs";',
        'fs.readFileSync(0, "utf8");',
        'console.log("debug");',
        'process.stdout.write(JSON.stringify({ decision: "allow" }) + "\\n");',
      ].join("\n") + "\n",
    );
    writeTextFile(
      path.join(projectDir, ".claude", "settings.json"),
      JSON.stringify({
        hooks: {
          PreToolUse: [
            {
              matcher: "Bash",
              hooks: [{ type: "command", command: nodeCommand(scriptPath), timeout: 5 }],
            },
          ],
        },
      }),
    );

    const report = await testHooks(makeCtx(projectDir), { agents: ["claude-code"] });
    const res = report.results[0]!;
    const issue = res.issues.find((i) => i.code === "hook-stdout-invalid-json");
    expect(issue?.severity).toBe("error");
  });

  it("warns when a Claude hook exits 2 and also writes stdout JSON", async () => {
    const projectDir = createTempDir();
    const scriptPath = path.join(projectDir, "scripts", "exit2-json.mjs");
    writeTextFile(
      scriptPath,
      [
        'import fs from "node:fs";',
        'fs.readFileSync(0, "utf8");',
        'process.stdout.write(JSON.stringify({ decision: "deny", reason: "ignored" }) + "\\n");',
        "process.exit(2);",
      ].join("\n") + "\n",
    );
    writeTextFile(
      path.join(projectDir, ".claude", "settings.json"),
      JSON.stringify({
        hooks: {
          PreToolUse: [
            {
              matcher: "Bash",
              hooks: [{ type: "command", command: nodeCommand(scriptPath), timeout: 5 }],
            },
          ],
        },
      }),
    );

    const report = await testHooks(makeCtx(projectDir), { agents: ["claude-code"] });
    const res = report.results[0]!;
    expect(res.exitCode).toBe(2);
    const issue = res.issues.find((i) => i.code === "hook-exit2-stdout-ignored");
    expect(issue?.severity).toBe("warning");
  });

  it("marks exit 1 crash without failClosed as fail-open with warning", async () => {
    const projectDir = createTempDir();
    const scriptPath = path.join(projectDir, "scripts", "crash.mjs");
    writeTextFile(
      scriptPath,
      [
        'import fs from "node:fs";',
        'fs.readFileSync(0, "utf8");',
        'process.stderr.write("unexpected failure\\n");',
        "process.exit(1);",
      ].join("\n") + "\n",
    );
    writeTextFile(
      path.join(projectDir, ".cursor", "hooks.json"),
      JSON.stringify({
        version: 1,
        hooks: {
          beforeShellExecution: [
            {
              command: nodeCommand(scriptPath),
              matcher: "git",
              timeout: 5,
            },
          ],
        },
      }),
    );

    const report = await testHooks(makeCtx(projectDir), { agents: ["cursor"] });
    const res = report.results[0]!;
    expect(res.exitCode).toBe(1);
    expect(res.effectiveBehavior).toBe("fail-open");
    const issue = res.issues.find((i) => i.code === "hook-fail-open-nonzero");
    expect(issue?.severity).toBe("warning");
  });

  it("kills a hanging hook promptly on timeout and emits hook-timeout error", async () => {
    const projectDir = createTempDir();
    const scriptPath = path.join(projectDir, "scripts", "hang.mjs");
    writeTextFile(
      scriptPath,
      [
        'import fs from "node:fs";',
        'fs.readFileSync(0, "utf8");',
        "setTimeout(() => process.exit(0), 10000);",
      ].join("\n") + "\n",
    );
    writeTextFile(
      path.join(projectDir, ".claude", "settings.json"),
      JSON.stringify({
        hooks: {
          PreToolUse: [
            {
              matcher: "Bash",
              hooks: [{ type: "command", command: nodeCommand(scriptPath), timeout: 10 }],
            },
          ],
        },
      }),
    );

    const started = Date.now();
    const report = await testHooks(makeCtx(projectDir), {
      agents: ["claude-code"],
      timeoutMs: 300,
    });
    const elapsedMs = Date.now() - started;

    const res = report.results[0]!;
    expect(res.timedOut).toBe(true);
    expect(elapsedMs).toBeLessThan(2000);
    const issue = res.issues.find((i) => i.code === "hook-timeout");
    expect(issue?.severity).toBe("error");
  });

  it("sends camelCase toolCall.name and toolCall.args to Antigravity PreToolUse hooks", async () => {
    const projectDir = createTempDir();
    const scriptPath = path.join(projectDir, "scripts", "ag-echo.mjs");
    writeTextFile(
      scriptPath,
      [
        'import fs from "node:fs";',
        'const payload = JSON.parse(fs.readFileSync(0, "utf8") || "{}");',
        "process.stdout.write(",
        "  JSON.stringify({",
        '    decision: "allow",',
        "    hasSnakeCase: Object.hasOwn(payload, \"tool_name\") || Object.hasOwn(payload, \"tool_input\"),",
        "    toolCall: payload.toolCall,",
        "    hookEventName: payload.hookEventName,",
        '  }) + "\\n",',
        ");",
      ].join("\n") + "\n",
    );
    writeTextFile(
      path.join(projectDir, ".agents", "hooks.json"),
      JSON.stringify({
        "test-group": {
          enabled: true,
          PreToolUse: [
            {
              matcher: "run_command",
              hooks: [{ type: "command", command: "node scripts/ag-echo.mjs", timeout: 5 }],
            },
          ],
        },
      }),
    );

    const report = await testHooks(makeCtx(projectDir), {
      agents: ["antigravity"],
      dryPayloadAction: "git push --force",
    });

    expect(report.results).toHaveLength(1);
    const res = report.results[0]!;
    expect(res.executed).toBe(true);
    expect(res.exitCode).toBe(0);
    expect(report.summary.errors).toBe(0);

    const parsed = res.parsedJson as {
      decision: string;
      hasSnakeCase: boolean;
      hookEventName: string;
      toolCall?: { name?: string; args?: Record<string, unknown> };
    };
    expect(parsed.hasSnakeCase).toBe(false);
    expect(parsed.hookEventName).toBe("PreToolUse");
    expect(parsed.toolCall?.name).toBe("run_command");
    expect(parsed.toolCall?.args).toEqual({ CommandLine: "git push --force" });
  });
});
