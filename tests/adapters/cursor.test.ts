import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { cursorAdapter } from "../../src/adapters/cursor.js";
import type { CanonicalAction, DiscoveryContext } from "../../src/types.js";

function writeJson(filePath: string, data: unknown): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2), "utf8");
}

function writeText(filePath: string, text: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, text, "utf8");
}

describe("cursorAdapter", () => {
  let tmpRoot: string;
  let projectDir: string;
  let homeDir: string;
  let xdgDir: string;
  let ctx: DiscoveryContext;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "aps-cursor-"));
    projectDir = path.join(tmpRoot, "project");
    homeDir = path.join(tmpRoot, "home");
    xdgDir = path.join(tmpRoot, "xdg");
    fs.mkdirSync(projectDir, { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });
    fs.mkdirSync(xdgDir, { recursive: true });
    ctx = {
      projectDir,
      homeDir,
      platform: "linux",
      env: { XDG_CONFIG_HOME: xdgDir },
      includeSystem: false,
    };
  });

  afterEach(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it("reports undetected when no Cursor configs exist", () => {
    const cfg = cursorAdapter.load(ctx);
    expect(cfg.detected).toBe(false);
    expect(cfg.rules).toHaveLength(0);
    expect(cfg.hooks).toHaveLength(0);
  });

  it("merges MDM permissions, project cli.json, user cli-config.json, and XDG fallback with deny > allow", () => {
    writeJson(path.join(homeDir, ".cursor", "permissions.json"), {
      terminalAllowlist: ["git", "npm test"],
      mcpAllowlist: ["docs:*"],
    });

    writeJson(path.join(projectDir, ".cursor", "cli.json"), {
      permissions: {
        allow: ["Read(src/**)", "Write(src/**)", "WebFetch(example.com)", "Shell(rm -rf /tmp/ok)"],
        deny: ["Shell(rm)", "Read(**/.env)", "WebFetch(*.evil.example)", "Mcp(docs:delete)"],
      },
    });

    writeJson(path.join(homeDir, ".cursor", "cli-config.json"), {
      permissions: {
        allow: ["Write(docs/**)"],
      },
    });

    writeJson(path.join(xdgDir, "cursor", "cli-config.json"), {
      permissions: {
        allow: ["WebFetch(api.example.org)"],
      },
    });

    const cfg = cursorAdapter.load(ctx);
    expect(cfg.detected).toBe(true);

    const check = (action: CanonicalAction) => cursorAdapter.evaluate(cfg, action, ctx);

    // Shell commandBase matching
    expect(check({ kind: "shell", target: "git status", raw: "git status" }).decision).toBe("allow");
    expect(check({ kind: "shell", target: "git-lfs pull", raw: "git-lfs pull" }).decision).toBe("ask");
    expect(check({ kind: "shell", target: "npm test --run", raw: "npm test --run" }).decision).toBe("allow");
    expect(check({ kind: "shell", target: "rm -rf /tmp/ok", raw: "rm -rf /tmp/ok" }).decision).toBe("deny");

    // Read / Write path matching & default behavior
    expect(check({ kind: "read", target: "src/app.ts", raw: "src/app.ts" }).decision).toBe("allow");
    expect(check({ kind: "read", target: "src/.env", raw: "src/.env" }).decision).toBe("deny");
    expect(
      check({
        kind: "read",
        target: path.join(projectDir, "README.md"),
        raw: "README.md",
      }).decision,
    ).toBe("allow");
    expect(check({ kind: "read", target: "/etc/passwd", raw: "/etc/passwd" }).decision).toBe("ask");
    expect(check({ kind: "write", target: "docs/guide.md", raw: "docs/guide.md" }).decision).toBe("allow");
    expect(check({ kind: "write", target: "package.json", raw: "package.json" }).decision).toBe("ask");

    // WebFetch domain matching
    expect(
      check({
        kind: "webfetch",
        target: "https://example.com/docs",
        raw: "https://example.com/docs",
        domain: "example.com",
      }).decision,
    ).toBe("allow");
    expect(
      check({
        kind: "webfetch",
        target: "https://sub.evil.example/x",
        raw: "https://sub.evil.example/x",
        domain: "sub.evil.example",
      }).decision,
    ).toBe("deny");
    expect(
      check({
        kind: "webfetch",
        target: "https://api.example.org/v1",
        raw: "https://api.example.org/v1",
        domain: "api.example.org",
      }).decision,
    ).toBe("allow");

    // MCP matching
    expect(
      check({
        kind: "mcp",
        target: "docs:search",
        raw: "docs:search",
        mcpServer: "docs",
        mcpTool: "search",
      }).decision,
    ).toBe("allow");
    expect(
      check({
        kind: "mcp",
        target: "docs:delete",
        raw: "docs:delete",
        mcpServer: "docs",
        mcpTool: "delete",
      }).decision,
    ).toBe("deny");

    const shadowed = cfg.rules.find((r) => r.raw === "Shell(rm -rf /tmp/ok)");
    expect(shadowed?.shadowedBy?.raw).toBe("Shell(rm)");
  });

  it("parses hooks and matches permission hooks statically during evaluate", () => {
    const shellScript = path.join(projectDir, "scripts", "check-shell.sh");
    writeText(shellScript, "#!/bin/sh\nexit 0\n");

    writeJson(path.join(projectDir, ".cursor", "hooks.json"), {
      version: 1,
      hooks: {
        beforeShellExecution: [
          { command: "bash ./scripts/check-shell.sh", timeout: 10, failClosed: true },
        ],
        beforeReadFile: [
          { command: "echo check-read", matcher: ".*\\.env$" },
        ],
        beforeMCPExecution: [
          { command: "echo check-mcp", failClosed: false },
        ],
        afterFileEdit: [{ command: "echo formatted" }],
      },
    });

    const cfg = cursorAdapter.load(ctx);
    expect(cfg.hooks).toHaveLength(4);

    const shellEval = cursorAdapter.evaluate(
      cfg,
      { kind: "shell", target: "npm run build", raw: "npm run build" },
      ctx,
    );
    expect(shellEval.matchingHooks).toHaveLength(1);
    expect(shellEval.matchingHooks[0]?.hook.failClosed).toBe(true);
    expect(shellEval.matchingHooks[0]?.reason).toContain("fail-closed");

    const envReadEval = cursorAdapter.evaluate(
      cfg,
      { kind: "read", target: "app/.env", raw: "app/.env" },
      ctx,
    );
    expect(envReadEval.matchingHooks).toHaveLength(1);
    expect(envReadEval.matchingHooks[0]?.hook.failClosed).toBe(false);

    const mcpEval = cursorAdapter.evaluate(
      cfg,
      { kind: "mcp", target: "github:list", raw: "github:list", mcpServer: "github", mcpTool: "list" },
      ctx,
    );
    expect(mcpEval.matchingHooks).toHaveLength(1);
    expect(mcpEval.matchingHooks[0]?.reason).toContain("fail-open");

    const writeEval = cursorAdapter.evaluate(
      cfg,
      { kind: "write", target: "src/index.ts", raw: "src/index.ts" },
      ctx,
    );
    expect(writeEval.matchingHooks).toHaveLength(0);
  });

  it("audits fail-open hooks, stop loop risk, shadowed allow, unsupported ask, and missing scripts", () => {
    const riskyStop = path.join(projectDir, "scripts", "stop-risky.js");
    writeText(riskyStop, 'console.log(JSON.stringify({ followup_message: "keep going" }));\n');

    const safeStop = path.join(projectDir, "scripts", "stop-safe.js");
    writeText(
      safeStop,
      'if (input.loop_count < input.loop_limit) console.log(JSON.stringify({ followup_message: "ok" }));\n',
    );

    writeJson(path.join(projectDir, ".cursor", "cli.json"), {
      permissions: {
        allow: ["Shell(rm -rf /tmp)"],
        deny: ["Shell(rm)"],
        ask: ["Shell(git push)"],
      },
    });

    writeJson(path.join(projectDir, ".cursor", "hooks.json"), {
      version: 1,
      hooks: {
        beforeShellExecution: [
          { command: "node ./scripts/missing.js" },
        ],
        stop: [
          { command: "node ./scripts/stop-risky.js" },
          { command: "node ./scripts/stop-safe.js" },
        ],
      },
    });

    const cfg = cursorAdapter.load(ctx);
    const findings = cursorAdapter.audit(cfg, ctx);

    expect(findings.find((f) => f.ruleId === "cursor-hook-fail-open")?.severity).toBe("warning");
    expect(findings.find((f) => f.ruleId === "cursor-missing-hook-script")?.severity).toBe("error");
    expect(findings.find((f) => f.ruleId === "cursor-deny-shadowed-allow")?.severity).toBe("warning");
    expect(findings.find((f) => f.ruleId === "cursor-ask-unsupported-note")?.severity).toBe("review");

    const stopFindings = findings.filter((f) => f.ruleId === "cursor-stop-loop-risk");
    expect(stopFindings).toHaveLength(1);
    expect(stopFindings[0]?.evidence).toContain("stop-risky.js");
  });
});
