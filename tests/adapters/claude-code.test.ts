import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { claudeCodeAdapter } from "../../src/adapters/claude-code.js";
import type { CanonicalAction, DiscoveryContext } from "../../src/types.js";

function writeFile(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, "utf8");
}

describe("claudeCodeAdapter", () => {
  let tmpRoot: string;
  let projectDir: string;
  let homeDir: string;
  let systemRootDir: string;
  let ctx: DiscoveryContext;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "aps-claude-"));
    projectDir = path.join(tmpRoot, "project");
    homeDir = path.join(tmpRoot, "home");
    systemRootDir = path.join(tmpRoot, "sys");
    fs.mkdirSync(projectDir, { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });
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

  it("loads all 5 layers with exact spans and enforces deny > ask > allow across layers", () => {
    const managedFile = path.join(systemRootDir, "claude-code", "managed-settings.json");
    const cliFile = path.join(tmpRoot, "cli-settings.json");
    const localFile = path.join(projectDir, ".claude", "settings.local.json");
    const projectFile = path.join(projectDir, ".claude", "settings.json");
    const userFile = path.join(homeDir, ".claude", "settings.json");

    writeFile(
      managedFile,
      JSON.stringify({ permissions: { deny: ["Bash(git push *)"] } }, null, 2),
    );
    writeFile(
      cliFile,
      JSON.stringify({ permissions: { ask: ["Bash(npm publish *)"] } }, null, 2),
    );
    writeFile(
      localFile,
      JSON.stringify({ permissions: { allow: ["Bash(git push --force)"] } }, null, 2),
    );
    writeFile(
      projectFile,
      JSON.stringify(
        { permissions: { allow: ["Bash(npm run *)", "Edit(./src/**)"], defaultMode: "default" } },
        null,
        2,
      ),
    );
    writeFile(
      userFile,
      JSON.stringify({ permissions: { allow: ["Read(./docs/**)"] } }, null, 2),
    );

    ctx.cliSettingsPath = cliFile;
    const config = claudeCodeAdapter.load(ctx);

    expect(config.detected).toBe(true);
    expect(config.layers.filter((l) => l.loaded)).toHaveLength(5);

    // Every rule must have exact 1-based span & snippet
    for (const r of config.rules) {
      expect(r.span.line).toBeGreaterThanOrEqual(1);
      expect(r.span.column).toBeGreaterThanOrEqual(1);
      expect(r.span.snippet).toBeTruthy();
    }

    // Managed deny beats project-local allow
    const pushAction: CanonicalAction = {
      kind: "shell",
      target: "git push --force",
      raw: "shell:git push --force",
    };
    const pushRes = claudeCodeAdapter.evaluate(config, pushAction, ctx);
    expect(pushRes.decision).toBe("deny");
    expect(pushRes.matchedRule?.scope).toBe("managed");
    expect(pushRes.trace.some((t) => t.won && t.ruleRaw === "Bash(git push *)")).toBe(true);

    // CLI ask
    const pubRes = claudeCodeAdapter.evaluate(
      config,
      { kind: "shell", target: "npm publish --dry-run", raw: "shell:npm publish --dry-run" },
      ctx,
    );
    expect(pubRes.decision).toBe("ask");
    expect(pubRes.matchedRule?.scope).toBe("cli");

    // Shadowed allow detected in audit
    const findings = claudeCodeAdapter.audit(config, ctx);
    expect(findings.some((f) => f.ruleId === "claude-deny-shadowed-allow")).toBe(true);
  });

  it("splits compound shell commands and takes strictest verdict", () => {
    writeFile(
      path.join(projectDir, ".claude", "settings.json"),
      JSON.stringify({
        permissions: {
          allow: ["Bash(npm run *)"],
          deny: ["Bash(rm -rf *)"],
        },
      }),
    );

    const config = claudeCodeAdapter.load(ctx);
    const res = claudeCodeAdapter.evaluate(
      config,
      { kind: "shell", target: "npm run build && rm -rf /tmp/out", raw: "shell:npm run build && rm -rf /tmp/out" },
      ctx,
    );

    expect(res.decision).toBe("deny");
    expect(res.subEvaluations).toHaveLength(2);
    expect(res.subEvaluations?.[0]?.decision).toBe("allow");
    expect(res.subEvaluations?.[1]?.decision).toBe("deny");
  });

  it("matches bare Bash, Write/Edit interchangeability, WebFetch domains, and MCP rules", () => {
    writeFile(
      path.join(projectDir, ".claude", "settings.json"),
      JSON.stringify({
        permissions: {
          allow: [
            "Bash",
            "Edit(./src/**)",
            "WebFetch(domain:*.example.com)",
            "mcp__github__*",
          ],
          deny: ["mcp__github__delete_repo"],
        },
      }),
    );

    const config = claudeCodeAdapter.load(ctx);

    expect(
      claudeCodeAdapter.evaluate(config, { kind: "shell", target: "ls -la", raw: "shell:ls -la" }, ctx).decision,
    ).toBe("allow");

    // Write action matches Edit(...) rule
    expect(
      claudeCodeAdapter.evaluate(
        config,
        { kind: "write", target: "src/index.ts", raw: "write:src/index.ts" },
        ctx,
      ).decision,
    ).toBe("allow");

    expect(
      claudeCodeAdapter.evaluate(
        config,
        {
          kind: "webfetch",
          target: "https://api.example.com/v1",
          domain: "api.example.com",
          raw: "webfetch:https://api.example.com/v1",
        },
        ctx,
      ).decision,
    ).toBe("allow");

    expect(
      claudeCodeAdapter.evaluate(
        config,
        { kind: "mcp", target: "github:list_issues", mcpServer: "github", mcpTool: "list_issues", raw: "mcp:github:list_issues" },
        ctx,
      ).decision,
    ).toBe("allow");

    expect(
      claudeCodeAdapter.evaluate(
        config,
        { kind: "mcp", target: "github:delete_repo", mcpServer: "github", mcpTool: "delete_repo", raw: "mcp:github:delete_repo" },
        ctx,
      ).decision,
    ).toBe("deny");
  });

  it("honors defaultMode fallbacks and read inside/outside project dir", () => {
    writeFile(
      path.join(projectDir, ".claude", "settings.json"),
      JSON.stringify({ permissions: { defaultMode: "acceptEdits" } }),
    );
    let config = claudeCodeAdapter.load(ctx);
    expect(
      claudeCodeAdapter.evaluate(config, { kind: "write", target: "src/a.ts", raw: "write:src/a.ts" }, ctx).decision,
    ).toBe("allow");
    expect(
      claudeCodeAdapter.evaluate(config, { kind: "read", target: "README.md", raw: "read:README.md" }, ctx).decision,
    ).toBe("allow");
    expect(
      claudeCodeAdapter.evaluate(config, { kind: "read", target: "/etc/passwd", raw: "read:/etc/passwd" }, ctx).decision,
    ).toBe("ask");

    writeFile(
      path.join(projectDir, ".claude", "settings.json"),
      JSON.stringify({ permissions: { defaultMode: "dontAsk" } }),
    );
    config = claudeCodeAdapter.load(ctx);
    expect(
      claudeCodeAdapter.evaluate(config, { kind: "shell", target: "echo hi", raw: "shell:echo hi" }, ctx).decision,
    ).toBe("deny");

    writeFile(
      path.join(projectDir, ".claude", "settings.json"),
      JSON.stringify({ permissions: { defaultMode: "bypassPermissions" } }),
    );
    config = claudeCodeAdapter.load(ctx);
    expect(
      claudeCodeAdapter.evaluate(config, { kind: "shell", target: "echo hi", raw: "shell:echo hi" }, ctx).decision,
    ).toBe("allow");
    const findings = claudeCodeAdapter.audit(config, ctx);
    expect(findings.some((f) => f.ruleId === "claude-bypass-mode")).toBe(true);
  });

  it("matches hooks statically and detects allowManagedHooksOnly shadowing", () => {
    const managedFile = path.join(systemRootDir, "claude-code", "managed-settings.json");
    writeFile(
      managedFile,
      JSON.stringify({
        allowManagedHooksOnly: true,
        hooks: {
          PreToolUse: [
            {
              matcher: "Bash",
              hooks: [{ type: "command", command: "echo managed", timeout: 10 }],
            },
          ],
        },
      }),
    );
    writeFile(
      path.join(projectDir, ".claude", "settings.json"),
      JSON.stringify({
        hooks: {
          PreToolUse: [
            {
              matcher: "Edit|Write",
              hooks: [{ type: "command", command: "echo project" }],
            },
          ],
        },
      }),
    );

    const config = claudeCodeAdapter.load(ctx);
    expect(config.hooks).toHaveLength(2);
    const bashRes = claudeCodeAdapter.evaluate(
      config,
      { kind: "shell", target: "ls", raw: "shell:ls" },
      ctx,
    );
    expect(bashRes.matchingHooks.some((m) => m.matched && m.hook.scope === "managed")).toBe(true);

    const writeRes = claudeCodeAdapter.evaluate(
      config,
      { kind: "write", target: "a.ts", raw: "write:a.ts" },
      ctx,
    );
    expect(writeRes.matchingHooks.some((m) => !m.matched && m.hook.scope === "project")).toBe(true);

    const findings = claudeCodeAdapter.audit(config, ctx);
    expect(findings.some((f) => f.ruleId === "claude-managed-hooks-only")).toBe(true);
  });

  it("reports path-anchor, wildcard, missing script, CRLF, stop-loop, and deprecated decision findings", () => {
    const crlfScript = path.join(projectDir, "scripts", "crlf-stop.sh");
    writeFile(crlfScript, "#!/usr/bin/env bash\r\necho '{\"decision\":\"block\"}'\r\n");

    const preScript = path.join(projectDir, "scripts", "pre.js");
    writeFile(preScript, 'console.log(JSON.stringify({ "decision": "deny" }));\n');

    writeFile(
      path.join(homeDir, ".claude", "settings.json"),
      JSON.stringify({
        permissions: {
          allow: ["Read(/secrets/**)"],
        },
      }),
    );

    writeFile(
      path.join(projectDir, ".claude", "settings.json"),
      JSON.stringify({
        permissions: {
          allow: [
            "Read(/etc/passwd)",
            "Read(//etc/hosts)",
            "Bash(npm run*)",
            "Bash(git * main)",
          ],
        },
        hooks: {
          Stop: [
            {
              hooks: [{ type: "command", command: "bash scripts/crlf-stop.sh" }],
            },
          ],
          PreToolUse: [
            {
              matcher: "Bash",
              hooks: [
                { type: "command", command: "node scripts/pre.js" },
                { type: "command", command: "bash scripts/does-not-exist.sh" },
              ],
            },
          ],
        },
      }),
    );

    const config = claudeCodeAdapter.load(ctx);
    const findings = claudeCodeAdapter.audit(config, ctx);
    const ids = findings.map((f) => f.ruleId);

    // Both user global single-slash and project /etc/passwd flagged, //etc/hosts NOT flagged
    const pathAnchorFindings = findings.filter((f) => f.ruleId === "claude-path-anchor");
    expect(pathAnchorFindings).toHaveLength(2);
    expect(ids).toContain("claude-bash-nospace-wildcard");
    expect(ids).toContain("claude-bash-mid-wildcard");
    expect(ids).toContain("claude-missing-hook-script");
    expect(ids).toContain("claude-windows-crlf-hook");
    expect(ids).toContain("claude-stop-loop-risk");
    expect(ids).toContain("claude-deprecated-hook-decision");
  });

  it("flags legacy Windows ProgramData managed-settings.json as silent-ignore", () => {
    const programData = path.join(tmpRoot, "ProgramData");
    const programFiles = path.join(tmpRoot, "ProgramFiles");
    const legacyFile = path.join(programData, "ClaudeCode", "managed-settings.json");
    writeFile(legacyFile, JSON.stringify({ permissions: { deny: ["Bash(rm *)"] } }));

    const winCtx: DiscoveryContext = {
      projectDir,
      homeDir,
      platform: "win32",
      env: { ProgramData: programData, ProgramFiles: programFiles },
      includeSystem: true,
    };

    const config = claudeCodeAdapter.load(winCtx);
    const findings = claudeCodeAdapter.audit(config, winCtx);
    expect(findings.some((f) => f.ruleId === "claude-legacy-windows-managed")).toBe(true);
    expect(config.layers.some((l) => l.path === legacyFile && !l.loaded)).toBe(true);
  });
});
