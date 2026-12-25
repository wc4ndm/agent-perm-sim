import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { antigravityAdapter } from "../../src/adapters/antigravity.js";
import type { CanonicalAction, DiscoveryContext } from "../../src/types.js";

function writeJson(filePath: string, data: unknown): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2), "utf8");
}

function writeText(filePath: string, text: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, text, "utf8");
}

describe("antigravityAdapter", () => {
  let tmpRoot: string;
  let projectDir: string;
  let homeDir: string;
  let ctx: DiscoveryContext;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "aps-antigravity-"));
    projectDir = path.join(tmpRoot, "project");
    homeDir = path.join(tmpRoot, "home");
    fs.mkdirSync(projectDir, { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });
    ctx = {
      projectDir,
      homeDir,
      platform: "win32",
      env: {},
      includeSystem: false,
    };
  });

  afterEach(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it("reports undetected when no config files exist", () => {
    const cfg = antigravityAdapter.load(ctx);
    expect(cfg.detected).toBe(false);
    expect(cfg.rules).toHaveLength(0);
    expect(cfg.hooks).toHaveLength(0);
    expect(cfg.defaultMode).toBe("Request Review");
  });

  it("applies deny > ask > allow conflict precedence for command, file, and mcp rules", () => {
    writeJson(path.join(homeDir, ".gemini", "antigravity-cli", "settings.json"), {
      permissions: {
        allow: ["command(git *)", "command(rm -rf /tmp/ok)", "file(src/**)", "mcp(github:*)"],
        ask: ["command(git push *)", "mcp(github:delete_repo)"],
        deny: ["command(rm -rf *)", "file(src/secret.ts)", "mcp(github:delete_repo)"],
      },
    });

    const cfg = antigravityAdapter.load(ctx);
    expect(cfg.detected).toBe(true);

    const check = (action: CanonicalAction) => antigravityAdapter.evaluate(cfg, action, ctx);

    expect(check({ kind: "shell", target: "git status", raw: "git status" }).decision).toBe("allow");
    expect(check({ kind: "shell", target: "git push origin main", raw: "git push origin main" }).decision).toBe("ask");
    expect(check({ kind: "shell", target: "rm -rf /tmp/ok", raw: "rm -rf /tmp/ok" }).decision).toBe("deny");

    expect(check({ kind: "read", target: "src/index.ts", raw: "src/index.ts" }).decision).toBe("allow");
    expect(check({ kind: "write", target: "src/secret.ts", raw: "src/secret.ts" }).decision).toBe("deny");

    expect(
      check({
        kind: "mcp",
        target: "github:list_issues",
        raw: "github:list_issues",
        mcpServer: "github",
        mcpTool: "list_issues",
      }).decision,
    ).toBe("allow");
    expect(
      check({
        kind: "mcp",
        target: "github:delete_repo",
        raw: "github:delete_repo",
        mcpServer: "github",
        mcpTool: "delete_repo",
      }).decision,
    ).toBe("deny");

    const findings = antigravityAdapter.audit(cfg, ctx);
    expect(findings.some((f) => f.ruleId === "antigravity-deny-shadowed-allow")).toBe(true);
    const shadowed = cfg.rules.find((r) => r.raw === "command(rm -rf /tmp/ok)");
    expect(shadowed?.shadowedBy?.raw).toBe("command(rm -rf *)");
  });

  it("normalizes Windows drive letters and backslashes when matching file rules", () => {
    writeJson(path.join(homeDir, ".gemini", "antigravity-cli", "settings.json"), {
      permissions: {
        deny: ["file(C:\\Users\\alice\\secrets\\**)"],
        allow: ["file(D:\\work\\repo\\src\\**)"],
      },
    });

    const cfg = antigravityAdapter.load({ ...ctx, platform: "win32" });

    const secretRead = antigravityAdapter.evaluate(
      cfg,
      { kind: "read", target: "c:/Users/alice/secrets/id_rsa", raw: "c:/Users/alice/secrets/id_rsa" },
      { ...ctx, platform: "win32" },
    );
    expect(secretRead.decision).toBe("deny");

    const strippedRead = antigravityAdapter.evaluate(
      cfg,
      { kind: "read", target: "/Users/alice/secrets/token.txt", raw: "/Users/alice/secrets/token.txt" },
      { ...ctx, platform: "win32" },
    );
    expect(strippedRead.decision).toBe("deny");

    const repoWrite = antigravityAdapter.evaluate(
      cfg,
      { kind: "write", target: "D:/work/repo/src/app.ts", raw: "D:/work/repo/src/app.ts" },
      { ...ctx, platform: "win32" },
    );
    expect(repoWrite.decision).toBe("allow");
  });

  it("evaluates Turbo, Auto, and Request Review fallback presets", () => {
    const settingsPath = path.join(homeDir, ".gemini", "antigravity-cli", "settings.json");

    // Turbo
    writeJson(settingsPath, { preset: "Turbo" });
    let cfg = antigravityAdapter.load(ctx);
    expect(
      antigravityAdapter.evaluate(cfg, { kind: "shell", target: "rm -rf /", raw: "rm -rf /" }, ctx).decision,
    ).toBe("allow");
    expect(
      antigravityAdapter.evaluate(cfg, { kind: "webfetch", target: "https://example.com", raw: "https://example.com" }, ctx)
        .decision,
    ).toBe("allow");
    expect(antigravityAdapter.audit(cfg, ctx).some((f) => f.ruleId === "antigravity-turbo-mode")).toBe(true);

    // Auto
    writeJson(settingsPath, { mode: "Auto" });
    cfg = antigravityAdapter.load(ctx);
    expect(
      antigravityAdapter.evaluate(cfg, { kind: "read", target: "README.md", raw: "README.md" }, ctx).decision,
    ).toBe("allow");
    expect(
      antigravityAdapter.evaluate(cfg, { kind: "shell", target: "rm -rf dist", raw: "rm -rf dist" }, ctx).decision,
    ).toBe("ask");
    expect(
      antigravityAdapter.evaluate(cfg, { kind: "shell", target: "git status", raw: "git status" }, ctx).decision,
    ).toBe("allow");

    // Request Review (default)
    writeJson(settingsPath, { preset: "Request Review" });
    cfg = antigravityAdapter.load(ctx);
    expect(
      antigravityAdapter.evaluate(
        cfg,
        { kind: "read", target: path.join(projectDir, "src/index.ts"), raw: "src/index.ts" },
        ctx,
      ).decision,
    ).toBe("allow");
    expect(
      antigravityAdapter.evaluate(cfg, { kind: "read", target: "C:\\outside\\secret.txt", raw: "C:\\outside\\secret.txt" }, ctx)
        .decision,
    ).toBe("ask");
    expect(
      antigravityAdapter.evaluate(cfg, { kind: "write", target: "src/index.ts", raw: "src/index.ts" }, ctx).decision,
    ).toBe("ask");
  });

  it("discovers global, workspace, and shallow 1-level plugin hooks.json layers", () => {
    const validScript = path.join(projectDir, "scripts", "pre-tool.js");
    writeText(validScript, "const data = JSON.parse(input); console.log(data.toolCall.name);\n");

    writeJson(path.join(homeDir, ".gemini", "config", "hooks.json"), {
      "global-group": {
        enabled: true,
        Stop: [{ type: "command", command: "echo done", timeout: 10 }],
      },
    });

    writeJson(path.join(homeDir, ".gemini", "config", "plugins", "my-plugin", "hooks.json"), {
      "plugin-group": {
        enabled: true,
        SessionStart: [{ type: "command", command: "echo plugin" }],
      },
    });

    // Nested 2 levels deep must NOT be discovered by shallow 1-level scan
    writeJson(
      path.join(homeDir, ".gemini", "config", "plugins", "my-plugin", "nested", "hooks.json"),
      {
        "nested-group": {
          enabled: true,
          Stop: [{ type: "command", command: "echo nested" }],
        },
      },
    );

    writeJson(path.join(projectDir, ".agents", "hooks.json"), {
      "workspace-group": {
        enabled: true,
        PreToolUse: [
          {
            matcher: "run_command",
            hooks: [{ type: "command", command: "node ./scripts/pre-tool.js" }],
          },
        ],
      },
    });

    const cfg = antigravityAdapter.load(ctx);
    expect(cfg.hooks.map((h) => h.groupName)).toEqual([
      "global-group",
      "plugin-group",
      "workspace-group",
    ]);

    const preTool = cfg.hooks.find((h) => h.groupName === "workspace-group");
    expect(preTool?.shell).toBe("default");
    expect(preTool?.timeoutSec).toBe(30);

    const stopHook = cfg.hooks.find((h) => h.groupName === "global-group");
    expect(stopHook?.timeoutSec).toBe(10);

    const evalRes = antigravityAdapter.evaluate(
      cfg,
      { kind: "shell", target: "npm test", raw: "npm test" },
      ctx,
    );
    expect(evalRes.matchingHooks).toHaveLength(1);
    expect(evalRes.matchingHooks[0]?.hook.groupName).toBe("workspace-group");

    const unixCfg = antigravityAdapter.load({ ...ctx, platform: "linux" });
    expect(unixCfg.hooks.find((h) => h.groupName === "workspace-group")?.shell).toBe("sh");
  });

  it("audits hooks-in-settings, wrong-hooks-root, matcher-on-nontool, snake_case stdin bug, and missing scripts", () => {
    writeJson(path.join(homeDir, ".gemini", "antigravity-cli", "settings.json"), {
      hooks: {
        PreToolUse: [],
      },
    });

    const snakeScript = path.join(projectDir, "scripts", "snake.js");
    writeText(
      snakeScript,
      "const payload = JSON.parse(raw); if (payload.tool_name === 'Bash') { console.log(payload.tool_input); }\n",
    );

    writeJson(path.join(homeDir, ".gemini", "config", "hooks.json"), {
      hooks: {
        PreToolUse: [{ matcher: "*", hooks: [{ type: "command", command: "echo wrong" }] }],
      },
    });

    writeJson(path.join(projectDir, ".agents", "hooks.json"), {
      "my-workflow": {
        enabled: true,
        PreToolUse: [
          {
            matcher: "*",
            hooks: [
              { type: "command", command: "node ./scripts/snake.js" },
              { type: "command", command: "node ./scripts/missing.js" },
            ],
          },
        ],
        Stop: [
          {
            matcher: "*",
            hooks: [{ type: "command", command: "echo stop" }],
          },
        ],
      },
    });

    const cfg = antigravityAdapter.load(ctx);
    const findings = antigravityAdapter.audit(cfg, ctx);
    const ruleIds = new Map(findings.map((f) => [f.ruleId, f.severity]));

    expect(ruleIds.get("antigravity-hooks-in-settings")).toBe("error");
    expect(ruleIds.get("antigravity-wrong-hooks-root")).toBe("error");
    expect(ruleIds.get("antigravity-matcher-on-nontool-event")).toBe("warning");
    expect(ruleIds.get("antigravity-snakecase-stdin-bug")).toBe("warning");
    expect(ruleIds.get("antigravity-missing-hook-script")).toBe("error");
  });
});
