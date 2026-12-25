import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { geminiCliAdapter } from "../../src/adapters/gemini-cli.js";
import type { DiscoveryContext } from "../../src/types.js";

function writeFile(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, "utf8");
}

describe("geminiCliAdapter", () => {
  let tmpRoot: string;
  let projectDir: string;
  let homeDir: string;
  let systemRootDir: string;
  let ctx: DiscoveryContext;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "aps-gemini-"));
    projectDir = path.join(tmpRoot, "workspace");
    homeDir = path.join(tmpRoot, "home");
    systemRootDir = path.join(tmpRoot, "sys");
    fs.mkdirSync(projectDir, { recursive: true });
    fs.mkdirSync(path.join(homeDir, ".gemini"), { recursive: true });
    fs.mkdirSync(systemRootDir, { recursive: true });
    ctx = {
      projectDir,
      homeDir,
      platform: "linux",
      env: {},
      includeSystem: true,
      systemRootDir,
    };
  });

  afterEach(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it("enforces exact 5-tier decimal scoring (admin 5.010 beats user 4.999) and tie-breaker deny > ask > allow", () => {
    writeFile(
      path.join(systemRootDir, "gemini-cli", "policies", "admin.toml"),
      [
        "[[rule]]",
        'toolName = "run_shell_command"',
        'commandPrefix = "git push"',
        'decision = "deny"',
        "priority = 10",
      ].join("\n"),
    );

    writeFile(
      path.join(homeDir, ".gemini", "policies", "user.toml"),
      [
        "[[rule]]",
        'toolName = "run_shell_command"',
        'commandPrefix = ["git push", "npm test"]',
        'decision = "allow"',
        "priority = 999",
        "",
        "[[rule]]",
        'toolName = "write_file"',
        'argsPattern = "\\\\.env"',
        'decision = "ask_user"',
        "priority = 200",
        "",
        "[[rule]]",
        'toolName = "write_file"',
        'argsPattern = "\\\\.env"',
        'decision = "deny"',
        "priority = 200",
      ].join("\n"),
    );

    const config = geminiCliAdapter.load(ctx);
    expect(config.detected).toBe(true);

    // Admin 5.010 beats User 4.999
    const pushRes = geminiCliAdapter.evaluate(
      config,
      { kind: "shell", target: "git push origin main", raw: "shell:git push origin main" },
      ctx,
    );
    expect(pushRes.decision).toBe("deny");
    expect(pushRes.reason).toContain("5.010");

    // User npm test allowed
    const testRes = geminiCliAdapter.evaluate(
      config,
      { kind: "shell", target: "npm test", raw: "shell:npm test" },
      ctx,
    );
    expect(testRes.decision).toBe("allow");
    expect(testRes.reason).toContain("4.999");

    // Same score tie-breaker: deny > ask > allow
    const envRes = geminiCliAdapter.evaluate(
      config,
      { kind: "write", target: ".env", raw: "write:.env" },
      ctx,
    );
    expect(envRes.decision).toBe("deny");

    // Audit flags tier override shadowing
    const findings = geminiCliAdapter.audit(config, ctx);
    expect(findings.some((f) => f.ruleId === "gemini-tier-override-shadow")).toBe(true);
  });

  it("skips project settings and workspace policies when folderTrust is enabled and folder is untrusted", () => {
    writeFile(
      path.join(homeDir, ".gemini", "settings.json"),
      JSON.stringify({
        security: { folderTrust: { enabled: true } },
      }),
    );
    writeFile(
      path.join(projectDir, ".gemini", "settings.json"),
      JSON.stringify({
        tools: { allowed: ["run_shell_command"] },
      }),
    );
    writeFile(
      path.join(projectDir, ".gemini", "policies", "local.toml"),
      [
        "[[rule]]",
        'toolName = "run_shell_command"',
        'commandPrefix = "echo"',
        'decision = "allow"',
      ].join("\n"),
    );

    const config = geminiCliAdapter.load(ctx);
    expect(config.trustStatus).toBe("untrusted");
    expect(config.layers.some((l) => l.scope === "project" && !l.loaded)).toBe(true);
    expect(config.rules).toHaveLength(0);

    const findings = geminiCliAdapter.audit(config, ctx);
    expect(findings.some((f) => f.ruleId === "gemini-untrusted-folder")).toBe(true);
    expect(findings.some((f) => f.ruleId === "gemini-workspace-policy-caveat")).toBe(true);

    // Now trust the folder and verify loading succeeds
    writeFile(
      path.join(homeDir, ".gemini", "trustedFolders.json"),
      JSON.stringify({ [projectDir]: "TRUST_FOLDER" }),
    );
    const trustedConfig = geminiCliAdapter.load(ctx);
    expect(trustedConfig.trustStatus).toBe("trusted");
    expect(
      geminiCliAdapter.evaluate(
        trustedConfig,
        { kind: "shell", target: "echo hello", raw: "shell:echo hello" },
        ctx,
      ).decision,
    ).toBe("allow");
  });

  it("evaluates legacy tools.allowed / tools.exclude, hooksConfig, and commandRegex", () => {
    writeFile(
      path.join(homeDir, ".gemini", "settings.json"),
      JSON.stringify({
        tools: {
          allowed: ["read_file", "run_shell_command"],
          exclude: ["web_fetch"],
        },
        hooksConfig: {
          enabled: true,
          disabled: ["noisy-hook"],
        },
        hooks: {
          BeforeTool: [
            {
              matcher: "run_shell_command",
              hooks: [
                { name: "guard-hook", type: "command", command: "echo guard" },
                { name: "noisy-hook", type: "command", command: "echo noisy" },
              ],
            },
          ],
        },
      }),
    );
    writeFile(
      path.join(homeDir, ".gemini", "policies", "regex.toml"),
      [
        "[[rule]]",
        'toolName = "run_shell_command"',
        'commandRegex = "^sudo\\\\s+"',
        'decision = "deny"',
        "priority = 500",
      ].join("\n"),
    );

    const config = geminiCliAdapter.load(ctx);
    expect(
      geminiCliAdapter.evaluate(
        config,
        { kind: "webfetch", target: "https://example.com", domain: "example.com", raw: "webfetch:https://example.com" },
        ctx,
      ).decision,
    ).toBe("deny");

    const sudoRes = geminiCliAdapter.evaluate(
      config,
      { kind: "shell", target: "sudo rm -rf /", raw: "shell:sudo rm -rf /" },
      ctx,
    );
    expect(sudoRes.decision).toBe("deny");
    expect(sudoRes.matchingHooks.some((h) => h.matched && h.hook.groupName === "guard-hook")).toBe(true);
    expect(sudoRes.matchingHooks.some((h) => !h.matched && h.hook.groupName === "noisy-hook")).toBe(true);

    const findings = geminiCliAdapter.audit(config, ctx);
    expect(findings.some((f) => f.ruleId === "gemini-deprecated-tools-exclude")).toBe(true);
  });

  it("reports gemini-rule-conflict-keys error when both commandPrefix and commandRegex appear on one [[rule]]", () => {
    writeFile(
      path.join(homeDir, ".gemini", "policies", "bad.toml"),
      [
        "[[rule]]",
        'toolName = "run_shell_command"',
        'commandPrefix = "git"',
        'commandRegex = "^git\\\\s+push"',
        'decision = "deny"',
      ].join("\n"),
    );

    const config = geminiCliAdapter.load(ctx);
    const findings = geminiCliAdapter.audit(config, ctx);
    const conflict = findings.find((f) => f.ruleId === "gemini-rule-conflict-keys");
    expect(conflict).toBeDefined();
    expect(conflict?.severity).toBe("error");
  });
});
