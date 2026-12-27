import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { codexAdapter } from "../../src/adapters/codex.js";
import type { DiscoveryContext } from "../../src/types.js";

function writeFile(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, "utf8");
}

describe("codexAdapter", () => {
  let tmpRoot: string;
  let projectDir: string;
  let homeDir: string;
  let codexHome: string;
  let systemRootDir: string;
  let ctx: DiscoveryContext;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "aps-codex-"));
    projectDir = path.join(tmpRoot, "repo");
    homeDir = path.join(tmpRoot, "home");
    codexHome = path.join(homeDir, ".codex");
    systemRootDir = path.join(tmpRoot, "sys");
    fs.mkdirSync(projectDir, { recursive: true });
    fs.mkdirSync(codexHome, { recursive: true });
    fs.mkdirSync(systemRootDir, { recursive: true });
    ctx = {
      projectDir,
      homeDir,
      platform: "linux",
      env: { CODEX_HOME: codexHome },
      includeSystem: true,
      systemRootDir,
    };
  });

  afterEach(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it("skips untrusted project config, rules, and hooks and emits codex-untrusted-project", () => {
    writeFile(path.join(codexHome, "config.toml"), 'sandbox_mode = "workspace-write"\n');
    writeFile(path.join(projectDir, ".codex", "config.toml"), 'sandbox_mode = "danger-full-access"\n');
    writeFile(
      path.join(projectDir, ".codex", "rules", "local.rules"),
      'prefix_rule(pattern=["git", "push"], decision="allow")\n',
    );
    writeFile(
      path.join(projectDir, ".codex", "hooks.json"),
      JSON.stringify({ hooks: { PreToolUse: [{ matcher: "Bash", hooks: [{ type: "command", command: "echo hi" }] }] } }),
    );

    const config = codexAdapter.load(ctx);
    expect(config.detected).toBe(true);
    expect(config.trustStatus).toBe("untrusted");
    expect(config.sandboxMode).toBe("workspace-write");
    expect(config.hooks).toHaveLength(0);
    expect(config.rules).toHaveLength(0);

    const findings = codexAdapter.audit(config, ctx);
    expect(findings.some((f) => f.ruleId === "codex-untrusted-project")).toBe(true);
  });

  it("loads trusted project config, profile, Starlark rules, and enforces requirements.toml ceiling", () => {
    const reqPath = path.join(systemRootDir, "codex", "requirements.toml");
    writeFile(
      reqPath,
      [
        'allowed_sandbox_modes = ["read-only", "workspace-write"]',
        'allowed_approval_policies = ["on-request"]',
        "[rules]",
        'forbidden = ["rm -rf"]',
        'prompt = ["git push"]',
      ].join("\n"),
    );

    writeFile(
      path.join(codexHome, "config.toml"),
      [
        'sandbox_mode = "workspace-write"',
        'approval_policy = "on-request"',
        `[projects."${projectDir.replace(/\\/g, "/")}"]`,
        'trust_level = "trusted"',
        "[features]",
        "hooks = true",
      ].join("\n"),
    );

    writeFile(
      path.join(codexHome, "rules", "base.rules"),
      [
        'prefix_rule(pattern=["npm", "test"], decision="allow", justification="safe tests")',
        'prefix_rule(pattern=["curl"], decision="forbidden", justification="no curl")',
      ].join("\n"),
    );

    writeFile(
      path.join(projectDir, ".codex", "config.toml"),
      'approval_policy = "never"\n',
    );

    const config = codexAdapter.load(ctx);
    expect(config.trustStatus).toBe("trusted");
    expect(config.approvalPolicy).toBe("never");

    // requirements.toml forbidden beats everything
    expect(
      codexAdapter.evaluate(config, { kind: "shell", target: "rm -rf /tmp/x", raw: "shell:rm -rf /tmp/x" }, ctx).decision,
    ).toBe("deny");

    // requirements.toml prompt
    expect(
      codexAdapter.evaluate(config, { kind: "shell", target: "git push origin main", raw: "shell:git push origin main" }, ctx).decision,
    ).toBe("ask");

    // Starlark allow and forbidden
    expect(
      codexAdapter.evaluate(config, { kind: "shell", target: "npm test -- --watch", raw: "shell:npm test -- --watch" }, ctx).decision,
    ).toBe("allow");
    expect(
      codexAdapter.evaluate(config, { kind: "shell", target: "curl https://evil.com", raw: "shell:curl https://evil.com" }, ctx).decision,
    ).toBe("deny");

    // Requirements violation reported in audit
    const findings = codexAdapter.audit(config, ctx);
    expect(findings.some((f) => f.ruleId === "codex-requirements-violation")).toBe(true);
  });

  it("matches Starlark union tokens positionally without flattening them", () => {
    writeFile(path.join(codexHome, "config.toml"), 'sandbox_mode = "read-only"\napproval_policy = "on-request"\n');
    const rulesPath = path.join(codexHome, "rules", "union.rules");
    writeFile(
      rulesPath,
      [
        "# alternatives occupy one argument position",
        'prefix_rule(pattern=["git", ["status", "diff"], ["--short", "--stat"]], decision="prompt")',
        'prefix_rule(pattern=["git", ["status", "diff"]], decision="allow")',
        'prefix_rule(pattern=["git", ["status", "diff"], "--name-only"], decision="forbidden")',
      ].join("\n"),
    );
    const config = codexAdapter.load(ctx);
    const evaluate = (target: string) =>
      codexAdapter.evaluate(config, { kind: "shell", target, raw: `shell:${target}` }, ctx);

    for (const verb of ["status", "diff"]) {
      for (const flag of ["--short", "--stat"]) {
        const result = evaluate(`git ${verb} ${flag} extra`);
        expect(result.decision).toBe("ask");
        expect(result.matchedRule?.span).toMatchObject({ file: rulesPath, line: 2, column: 1 });
        expect(result.matchedRule?.raw).toContain('["status","diff"]');
        expect(result.trace.some((entry) => entry.matched && entry.won)).toBe(true);
      }
      expect(evaluate(`git ${verb}`).decision).toBe("allow");
      expect(evaluate(`git ${verb} --name-only`).decision).toBe("deny");
    }

    expect(evaluate("git").matchedRule).toBeUndefined();
    expect(evaluate("git log --short").matchedRule).toBeUndefined();
    expect(evaluate("git --short status").matchedRule).toBeUndefined();
    // Two alternatives cannot be consumed as two positions in the longer rule.
    const twoAlternatives = evaluate("git status diff --short");
    expect(twoAlternatives.matchedRule?.span.line).toBe(3);
  });

  it("evaluates [permissions.<profile>] filesystem and network rules", () => {
    writeFile(
      path.join(codexHome, "config.toml"),
      [
        'default_permissions = "dev"',
        "[permissions.dev.filesystem]",
        '":workspace_roots" = "write"',
        '".env" = "deny"',
        '"/shared" = "read"',
        "[permissions.dev.network]",
        "enabled = true",
        'domains = { "api.example.com" = "allow", "evil.com" = "deny" }',
      ].join("\n"),
    );

    const config = codexAdapter.load(ctx);
    expect(
      codexAdapter.evaluate(config, { kind: "write", target: "src/app.ts", raw: "write:src/app.ts" }, ctx).decision,
    ).toBe("allow");
    expect(
      codexAdapter.evaluate(config, { kind: "read", target: ".env", raw: "read:.env" }, ctx).decision,
    ).toBe("deny");
    expect(
      codexAdapter.evaluate(config, { kind: "read", target: "/shared/data.json", raw: "read:/shared/data.json" }, ctx).decision,
    ).toBe("allow");
    expect(
      codexAdapter.evaluate(config, { kind: "write", target: "/shared/data.json", raw: "write:/shared/data.json" }, ctx).decision,
    ).toBe("deny");
    expect(
      codexAdapter.evaluate(
        config,
        { kind: "webfetch", target: "https://api.example.com/v1", domain: "api.example.com", raw: "webfetch:https://api.example.com/v1" },
        ctx,
      ).decision,
    ).toBe("allow");
    expect(
      codexAdapter.evaluate(
        config,
        { kind: "webfetch", target: "https://evil.com/x", domain: "evil.com", raw: "webfetch:https://evil.com/x" },
        ctx,
      ).decision,
    ).toBe("deny");
  });

  it("evaluates sandbox_mode read-only, workspace-write, and danger-full-access fallbacks", () => {
    writeFile(path.join(codexHome, "config.toml"), 'sandbox_mode = "read-only"\napproval_policy = "on-request"\n');
    let config = codexAdapter.load(ctx);
    expect(
      codexAdapter.evaluate(config, { kind: "write", target: "src/a.ts", raw: "write:src/a.ts" }, ctx).decision,
    ).toBe("deny");

    writeFile(path.join(codexHome, "config.toml"), 'sandbox_mode = "workspace-write"\napproval_policy = "on-request"\n');
    config = codexAdapter.load(ctx);
    expect(
      codexAdapter.evaluate(config, { kind: "write", target: "src/a.ts", raw: "write:src/a.ts" }, ctx).decision,
    ).toBe("allow");
    expect(
      codexAdapter.evaluate(config, { kind: "write", target: "/etc/hosts", raw: "write:/etc/hosts" }, ctx).decision,
    ).toBe("ask");

    writeFile(path.join(codexHome, "config.toml"), 'sandbox_mode = "danger-full-access"\napproval_policy = "never"\n');
    config = codexAdapter.load(ctx);
    expect(
      codexAdapter.evaluate(config, { kind: "write", target: "/etc/hosts", raw: "write:/etc/hosts" }, ctx).decision,
    ).toBe("allow");
  });

  it("reports retired untrusted, deprecated on-failure, codex_hooks, danger-full-access, Windows PS exit2, and stop-loop risks", () => {
    const stopScript = path.join(projectDir, "stop.ps1");
    writeFile(stopScript, 'Write-Output "blocking"\nexit 2\n');

    writeFile(
      path.join(codexHome, "config.toml"),
      [
        'approval_policy = "untrusted"',
        'sandbox_mode = "danger-full-access"',
        "[features]",
        "codex_hooks = true",
      ].join("\n"),
    );
    writeFile(
      path.join(codexHome, "hooks.json"),
      JSON.stringify({
        hooks: {
          Stop: [
            {
              hooks: [{ type: "command", shell: "powershell", command: `pwsh -File "${stopScript}"` }],
            },
          ],
        },
      }),
    );

    const winCtx: DiscoveryContext = { ...ctx, platform: "win32" };
    let config = codexAdapter.load(winCtx);
    let findings = codexAdapter.audit(config, winCtx);
    let ids = findings.map((f) => f.ruleId);

    expect(ids).toContain("codex-retired-untrusted-policy");
    expect(ids).toContain("codex-deprecated-hooks-flag");
    expect(ids).toContain("codex-danger-full-access");
    expect(ids).toContain("codex-windows-ps-exit2");
    expect(ids).toContain("codex-stop-loop-risk");

    writeFile(
      path.join(codexHome, "config.toml"),
      [
        'approval_policy = "on-failure"',
        'sandbox_mode = "workspace-write"',
      ].join("\n"),
    );
    config = codexAdapter.load(ctx);
    findings = codexAdapter.audit(config, ctx);
    ids = findings.map((f) => f.ruleId);
    expect(ids).toContain("codex-deprecated-on-failure");
  });
});
