import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { opencodeAdapter } from "../../src/adapters/opencode.js";
import type { CanonicalAction, DiscoveryContext } from "../../src/types.js";

function writeText(filePath: string, text: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, text, "utf8");
}

function writeJson(filePath: string, data: unknown): void {
  writeText(filePath, JSON.stringify(data, null, 2));
}

describe("opencodeAdapter", () => {
  let tmpRoot: string;
  let projectDir: string;
  let homeDir: string;
  let managedDir: string;
  let ctx: DiscoveryContext;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "aps-opencode-"));
    projectDir = path.join(tmpRoot, "project");
    homeDir = path.join(tmpRoot, "home");
    managedDir = path.join(tmpRoot, "system");
    fs.mkdirSync(projectDir, { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });
    fs.mkdirSync(managedDir, { recursive: true });
    ctx = {
      projectDir,
      homeDir,
      platform: "linux",
      env: {},
      includeSystem: true,
      systemRootDir: managedDir,
    };
  });

  afterEach(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it("reports undetected when no OpenCode config exists", () => {
    const cfg = opencodeAdapter.load(ctx);
    expect(cfg.detected).toBe(false);
    expect(cfg.rules).toHaveLength(0);
    const evalRes = opencodeAdapter.evaluate(
      cfg,
      { kind: "shell", target: "ls", raw: "ls" },
      ctx,
    );
    expect(evalRes.decision).toBe("ask");
  });

  it("parses JSONC comments and trailing commas with exact source lines and applies last-match-wins", () => {
    const configPath = path.join(projectDir, "opencode.jsonc");
    writeText(
      configPath,
      `{
  // OpenCode V2 config with comments and trailing commas
  "permissions": [
    { "action": "shell", "resource": "*", "effect": "ask", },
    { "action": "shell", "resource": "git status *", "effect": "allow", },
    { "action": "shell", "resource": "git status --porcelain", "effect": "deny", },
  ],
}`,
    );

    const cfg = opencodeAdapter.load(ctx);
    expect(cfg.detected).toBe(true);
    expect(cfg.rules).toHaveLength(3);
    expect(cfg.rules[0]?.span.line).toBe(4);
    expect(cfg.rules[1]?.span.line).toBe(5);
    expect(cfg.rules[2]?.span.line).toBe(6);

    const check = (action: CanonicalAction) => opencodeAdapter.evaluate(cfg, action, ctx);

    expect(check({ kind: "shell", target: "npm install", raw: "npm install" }).decision).toBe("ask");
    expect(check({ kind: "shell", target: "git status -s", raw: "git status -s" }).decision).toBe("allow");

    const overridden = check({
      kind: "shell",
      target: "git status --porcelain",
      raw: "git status --porcelain",
    });
    expect(overridden.decision).toBe("deny");
    expect(overridden.trace.filter((t) => t.won)).toHaveLength(1);
    expect(overridden.trace.find((t) => t.won)?.ruleRaw).toContain("--porcelain");
  });

  it("merges global -> OPENCODE_CONFIG -> project -> .opencode -> managed with policies ceiling override", () => {
    const envConfigPath = path.join(tmpRoot, "env-opencode.json");

    writeJson(path.join(homeDir, ".config", "opencode", "opencode.json"), {
      permission: {
        bash: {
          "*": "ask",
          "git *": "allow",
        },
        read: {
          "~/.ssh/*": "deny",
        },
      },
    });

    writeJson(envConfigPath, {
      permissions: [{ action: "shell", resource: "curl *", effect: "allow" }],
    });

    writeJson(path.join(projectDir, "opencode.json"), {
      permissions: [{ action: "edit", resource: "src/*.ts", effect: "allow" }],
    });

    writeJson(path.join(projectDir, ".opencode", "opencode.json"), {
      permissions: [
        { action: "shell", resource: "curl *", effect: "deny" },
        { action: "shell", resource: "rm -rf *", effect: "allow" },
      ],
    });

    writeJson(path.join(managedDir, "opencode", "opencode.json"), {
      policies: [{ action: "shell", resource: "rm -rf *", effect: "deny" }],
    });

    const localCtx: DiscoveryContext = {
      ...ctx,
      env: { OPENCODE_CONFIG: envConfigPath },
    };
    const cfg = opencodeAdapter.load(localCtx);

    const check = (action: CanonicalAction) => opencodeAdapter.evaluate(cfg, action, localCtx);

    // .opencode overrides OPENCODE_CONFIG (last-match-wins)
    expect(check({ kind: "shell", target: "curl https://x.io", raw: "curl https://x.io" }).decision).toBe("deny");

    // Global V1 bash rule still applies
    expect(check({ kind: "shell", target: "git status", raw: "git status" }).decision).toBe("allow");

    // Managed policies ceiling blocks even though .opencode allowed rm -rf *
    const blocked = check({ kind: "shell", target: "rm -rf /tmp/x", raw: "rm -rf /tmp/x" });
    expect(blocked.decision).toBe("deny");
    expect(blocked.reason).toContain("policy ceiling");

    // ~ expansion + cross-slash '*' matching on read/edit
    expect(
      check({ kind: "read", target: path.join(homeDir, ".ssh", "nested", "id_rsa"), raw: "~/.ssh/nested/id_rsa" })
        .decision,
    ).toBe("deny");
    expect(
      check({ kind: "write", target: "src/deep/nested/file.ts", raw: "src/deep/nested/file.ts" }).decision,
    ).toBe("allow");
  });

  it("audits catchall-shadows-above, v1-v2-mixed, star-crosses-slash, and broad-shell-allow", () => {
    writeJson(path.join(projectDir, "opencode.json"), {
      permission: {
        bash: {
          "rm -rf *": "deny",
          "git status *": "allow",
          "*": "allow",
        },
        read: {
          "src/*.ts": "allow",
        },
      },
      permissions: [{ action: "shell", resource: "npm *", effect: "ask" }],
    });

    const cfg = opencodeAdapter.load(ctx);
    const findings = opencodeAdapter.audit(cfg, ctx);

    const catchallFindings = findings.filter((f) => f.ruleId === "opencode-catchall-shadows-above");
    expect(catchallFindings.length).toBeGreaterThanOrEqual(2);
    expect(catchallFindings.some((f) => f.severity === "error")).toBe(true);
    expect(cfg.rules.find((r) => r.pattern === "rm -rf *")?.shadowedBy?.raw).toContain("*");

    expect(findings.find((f) => f.ruleId === "opencode-v1-v2-mixed")?.severity).toBe("warning");
    expect(findings.find((f) => f.ruleId === "opencode-star-crosses-slash")?.severity).toBe("review");
    expect(findings.find((f) => f.ruleId === "opencode-broad-shell-allow")?.severity).toBe("warning");
  });

  it("expands $HOME and matches case-insensitively on win32", () => {
    writeJson(path.join(projectDir, "opencode.json"), {
      permissions: [
        { action: "read", resource: "$HOME/.secrets/*", effect: "deny" },
        { action: "shell", resource: "GIT *", effect: "allow" },
      ],
    });

    const winCtx: DiscoveryContext = {
      ...ctx,
      platform: "win32",
    };
    const cfg = opencodeAdapter.load(winCtx);

    expect(
      opencodeAdapter.evaluate(
        cfg,
        { kind: "read", target: path.join(homeDir, ".secrets", "api.key"), raw: "$HOME/.secrets/api.key" },
        winCtx,
      ).decision,
    ).toBe("deny");

    expect(
      opencodeAdapter.evaluate(
        cfg,
        { kind: "shell", target: "git status", raw: "git status" },
        winCtx,
      ).decision,
    ).toBe("allow");
  });
});
