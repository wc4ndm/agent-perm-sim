import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { runCli } from "../src/cli.js";
import {
  antigravityAdapter,
  auditConfigs,
  claudeCodeAdapter,
  codexAdapter,
  createStyler,
  cursorAdapter,
  formatAuditHuman,
  formatAuditSarif,
  geminiCliAdapter,
  opencodeAdapter,
  parseAction,
  testHooks,
  type DiscoveryContext,
} from "../src/index.js";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(TEST_DIR, "..");
const AG_GUARD_FIXTURE = path.join(REPO_ROOT, "fixtures", "demo-workspace", "scripts", "ag-guard.mjs");

let tempDirs: string[] = [];

function makeTempDir(prefix = "aps-qa-"): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeText(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, "utf8");
}

function writeJson(filePath: string, data: unknown): void {
  writeText(filePath, JSON.stringify(data, null, 2));
}

function makeCtx(
  projectDir: string,
  homeDir: string,
  overrides?: Partial<DiscoveryContext>,
): DiscoveryContext {
  return {
    projectDir,
    homeDir,
    platform: "linux",
    env: {},
    includeSystem: false,
    ...overrides,
  };
}

function nodeCommand(scriptPath: string): string {
  return `node "${scriptPath.replace(/\\/g, "/")}"`;
}

async function invokeCli(args: string[]): Promise<{
  exitCode: number;
  stdout: string;
  stderr: string;
}> {
  let stdout = "";
  let stderr = "";
  const stdoutSpy = vi.spyOn(process.stdout, "write").mockImplementation(((chunk: unknown) => {
    stdout += String(chunk);
    return true;
  }) as typeof process.stdout.write);
  const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(((chunk: unknown) => {
    stderr += String(chunk);
    return true;
  }) as typeof process.stderr.write);

  try {
    const exitCode = await runCli(["node", "agent-perm-sim", ...args]);
    return { exitCode, stdout, stderr };
  } finally {
    stdoutSpy.mockRestore();
    stderrSpy.mockRestore();
  }
}

describe("QA regressions", () => {
  let root: string;
  let projectDir: string;
  let homeDir: string;

  beforeEach(() => {
    root = makeTempDir();
    projectDir = path.join(root, "project");
    homeDir = path.join(root, "home");
    fs.mkdirSync(projectDir, { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      fs.rmSync(dir, { recursive: true, force: true });
    }
    tempDirs = [];
  });

  describe("path traversal cannot bypass deny rules or escape workspace", () => {
    const traversalTargets = [
      { action: "read:src/../.env", expectDeny: true },
      { action: "read:../secret.txt", expectDeny: false },
      { action: "write:../outside.txt", expectDeny: false },
      { action: "read:./../../etc/passwd", expectDeny: false },
    ] as const;

    it("enforces path normalization for Claude Code", () => {
      writeJson(path.join(projectDir, ".claude", "settings.json"), {
        permissions: {
          allow: ["Read(src/**)", "Write(src/**)"],
          deny: ["Read(.env)"],
        },
      });
      const ctx = makeCtx(projectDir, homeDir);
      const cfg = claudeCodeAdapter.load(ctx);

      for (const tc of traversalTargets) {
        const res = claudeCodeAdapter.evaluate(cfg, parseAction(tc.action), ctx);
        if (tc.expectDeny) {
          expect(res.decision, tc.action).toBe("deny");
        } else {
          expect(res.decision, tc.action).not.toBe("allow");
        }
      }
    });

    it("enforces path normalization for Codex", () => {
      const codexHome = path.join(homeDir, ".codex");
      writeText(
        path.join(codexHome, "config.toml"),
        [
          'default_permissions = "dev"',
          "[permissions.dev.filesystem]",
          '":workspace_roots" = "write"',
          '".env" = "deny"',
        ].join("\n"),
      );
      const ctx = makeCtx(projectDir, homeDir, { env: { CODEX_HOME: codexHome } });
      const cfg = codexAdapter.load(ctx);

      for (const tc of traversalTargets) {
        const res = codexAdapter.evaluate(cfg, parseAction(tc.action), ctx);
        if (tc.expectDeny) {
          expect(res.decision, tc.action).toBe("deny");
        } else {
          expect(res.decision, tc.action).not.toBe("allow");
        }
      }
    });

    it("enforces path normalization for Gemini CLI", () => {
      writeJson(path.join(homeDir, ".gemini", "trustedFolders.json"), {
        [projectDir]: "TRUST_FOLDER",
      });
      writeText(
        path.join(projectDir, ".gemini", "policies", "local.toml"),
        [
          "[[rule]]",
          'toolName = "read_file"',
          'argsPattern = "src/"',
          'decision = "allow"',
          "priority = 100",
          "",
          "[[rule]]",
          'toolName = "read_file"',
          'argsPattern = "(?:^|[\\\\\\\\/])\\\\.env$"',
          'decision = "deny"',
          "priority = 200",
        ].join("\n"),
      );
      const ctx = makeCtx(projectDir, homeDir);
      const cfg = geminiCliAdapter.load(ctx);

      for (const tc of traversalTargets) {
        const res = geminiCliAdapter.evaluate(cfg, parseAction(tc.action), ctx);
        if (tc.expectDeny) {
          expect(res.decision, tc.action).toBe("deny");
        } else {
          expect(res.decision, tc.action).not.toBe("allow");
        }
      }
    });

    it("enforces path normalization for Antigravity", () => {
      writeJson(path.join(homeDir, ".gemini", "antigravity-cli", "settings.json"), {
        preset: "Request Review",
        permissions: {
          allow: ["file(src/**)"],
          deny: ["file(.env)"],
        },
      });
      const ctx = makeCtx(projectDir, homeDir);
      const cfg = antigravityAdapter.load(ctx);

      for (const tc of traversalTargets) {
        const res = antigravityAdapter.evaluate(cfg, parseAction(tc.action), ctx);
        if (tc.expectDeny) {
          expect(res.decision, tc.action).toBe("deny");
        } else {
          expect(res.decision, tc.action).not.toBe("allow");
        }
      }
    });

    it("enforces path normalization for Cursor", () => {
      writeJson(path.join(projectDir, ".cursor", "cli.json"), {
        permissions: {
          allow: ["Read(src/**)", "Write(src/**)"],
          deny: ["Read(.env)"],
        },
      });
      const ctx = makeCtx(projectDir, homeDir);
      const cfg = cursorAdapter.load(ctx);

      for (const tc of traversalTargets) {
        const res = cursorAdapter.evaluate(cfg, parseAction(tc.action), ctx);
        if (tc.expectDeny) {
          expect(res.decision, tc.action).toBe("deny");
        } else {
          expect(res.decision, tc.action).not.toBe("allow");
        }
      }
    });
  });

  describe("Claude Code", () => {
    it("splits compound shell commands on newline injection and applies deny", () => {
      writeJson(path.join(projectDir, ".claude", "settings.json"), {
        permissions: {
          allow: ["Bash(echo *)"],
          deny: ["Bash(rm -rf *)"],
        },
      });
      const ctx = makeCtx(projectDir, homeDir);
      const cfg = claudeCodeAdapter.load(ctx);

      const res = claudeCodeAdapter.evaluate(
        cfg,
        {
          kind: "shell",
          target: "echo ok\nrm -rf /",
          raw: "echo ok\nrm -rf /",
        },
        ctx,
      );
      expect(res.decision).toBe("deny");
      expect(res.subEvaluations?.length).toBeGreaterThanOrEqual(2);
    });
  });

  describe("OpenCode", () => {
    it("enforces strict policy ceiling hierarchy (deny > ask > allow)", () => {
      const systemRootDir = path.join(root, "system");
      writeJson(path.join(projectDir, "opencode.json"), {
        permissions: [
          { action: "shell", resource: "git push *", effect: "allow" },
          { action: "shell", resource: "rm -rf *", effect: "deny" },
          { action: "shell", resource: "curl *", effect: "allow" },
        ],
      });
      writeJson(path.join(systemRootDir, "opencode", "opencode.json"), {
        policies: [
          { action: "shell", resource: "git push *", effect: "ask" },
          { action: "shell", resource: "rm -rf *", effect: "allow" },
          { action: "shell", resource: "curl *", effect: "deny" },
        ],
      });

      const ctx = makeCtx(projectDir, homeDir, { includeSystem: true, systemRootDir });
      const cfg = opencodeAdapter.load(ctx);

      const pushRes = opencodeAdapter.evaluate(cfg, parseAction("git push origin main"), ctx);
      expect(pushRes.decision).toBe("ask");
      expect(pushRes.reason).toContain("policy ceiling");

      const rmRes = opencodeAdapter.evaluate(cfg, parseAction("rm -rf /tmp/x"), ctx);
      expect(rmRes.decision).toBe("deny");

      const curlRes = opencodeAdapter.evaluate(cfg, parseAction("curl https://example.com"), ctx);
      expect(curlRes.decision).toBe("deny");
      expect(curlRes.reason).toContain("policy ceiling");
    });

    it("categorizes opencode-broad-shell-allow as wildcard rather than redteam", () => {
      writeJson(path.join(projectDir, "opencode.json"), {
        permission: {
          bash: {
            "*": "allow",
          },
        },
      });
      const ctx = makeCtx(projectDir, homeDir);
      const cfg = opencodeAdapter.load(ctx);
      const findings = opencodeAdapter.audit(cfg, ctx);
      const broad = findings.find((f) => f.ruleId === "opencode-broad-shell-allow");
      expect(broad?.category).toBe("wildcard");
    });
  });

  describe("Codex", () => {
    it("parses Starlark prefix_rule with ')' inside string and nested union pattern", () => {
      const codexHome = path.join(homeDir, ".codex");
      writeText(
        path.join(codexHome, "rules", "qa.rules"),
        [
          'prefix_rule(pattern=["echo", "a)b"], decision="forbidden")',
          'prefix_rule(pattern=["git", ["push", "fetch"], "--force"], decision="forbidden")',
        ].join("\n"),
      );
      const ctx = makeCtx(projectDir, homeDir, { env: { CODEX_HOME: codexHome } });
      const cfg = codexAdapter.load(ctx);

      expect(cfg.rules).toHaveLength(2);
      expect(codexAdapter.evaluate(cfg, parseAction("echo a)b"), ctx).decision).toBe("deny");
      expect(codexAdapter.evaluate(cfg, parseAction("git push --force"), ctx).decision).toBe("deny");
      expect(codexAdapter.evaluate(cfg, parseAction("git fetch --force"), ctx).decision).toBe("deny");
      expect(codexAdapter.evaluate(cfg, parseAction("git push fetch --force"), ctx).matchedRule).toBeUndefined();
    });

    it("does not allow rm -rf / when sandbox_mode is read-only and approval_policy is never", () => {
      const codexHome = path.join(homeDir, ".codex");
      writeText(
        path.join(codexHome, "config.toml"),
        [
          'sandbox_mode = "read-only"',
          'approval_policy = "never"',
        ].join("\n"),
      );
      const ctx = makeCtx(projectDir, homeDir, { env: { CODEX_HOME: codexHome } });
      const cfg = codexAdapter.load(ctx);

      const res = codexAdapter.evaluate(cfg, parseAction("rm -rf /"), ctx);
      expect(res.decision).not.toBe("allow");
    });

    it("does not emit codex-windows-ps-exit2 for a direct node hook on win32", () => {
      const codexHome = path.join(homeDir, ".codex");
      const guardPath = path.join(projectDir, "scripts", "guard.mjs");
      writeText(guardPath, 'process.stdout.write("{}\\n");\n');
      writeText(path.join(codexHome, "config.toml"), "[features]\nhooks = true\n");
      writeJson(path.join(codexHome, "hooks.json"), {
        hooks: {
          PreToolUse: [
            {
              matcher: "Bash",
              hooks: [{ type: "command", command: "node ./scripts/guard.mjs" }],
            },
          ],
        },
      });
      const ctx = makeCtx(projectDir, homeDir, {
        platform: "win32",
        env: { CODEX_HOME: codexHome },
      });
      const cfg = codexAdapter.load(ctx);
      const findings = codexAdapter.audit(cfg, ctx);
      expect(findings.some((f) => f.ruleId === "codex-windows-ps-exit2")).toBe(false);
    });
  });

  describe("Gemini CLI", () => {
    it("clamps out-of-range workspace priority so it cannot override user tier-4 rule", () => {
      writeJson(path.join(homeDir, ".gemini", "trustedFolders.json"), {
        [projectDir]: "TRUST_FOLDER",
      });
      writeText(
        path.join(homeDir, ".gemini", "policies", "user.toml"),
        [
          "[[rule]]",
          'toolName = "run_shell_command"',
          'commandPrefix = "rm"',
          'decision = "deny"',
          "priority = 100",
        ].join("\n"),
      );
      writeText(
        path.join(projectDir, ".gemini", "policies", "local.toml"),
        [
          "[[rule]]",
          'toolName = "run_shell_command"',
          'commandPrefix = "rm"',
          'decision = "allow"',
          "priority = 1500",
        ].join("\n"),
      );

      const ctx = makeCtx(projectDir, homeDir);
      const cfg = geminiCliAdapter.load(ctx);

      const res = geminiCliAdapter.evaluate(cfg, parseAction("rm -rf /tmp/x"), ctx);
      expect(res.decision).toBe("deny");

      const findings = geminiCliAdapter.audit(cfg, ctx);
      expect(findings.some((f) => f.ruleId === "gemini-priority-out-of-range")).toBe(true);
    });
  });

  describe("Antigravity", () => {
    it("asks on git push with intermediate args and force flag in Auto preset", () => {
      writeJson(path.join(homeDir, ".gemini", "antigravity-cli", "settings.json"), {
        preset: "Auto",
      });
      const ctx = makeCtx(projectDir, homeDir);
      const cfg = antigravityAdapter.load(ctx);

      expect(
        antigravityAdapter.evaluate(cfg, parseAction("git push origin main --force"), ctx).decision,
      ).not.toBe("allow");
      expect(
        antigravityAdapter.evaluate(cfg, parseAction("git push origin main -f"), ctx).decision,
      ).not.toBe("allow");
      expect(
        antigravityAdapter.evaluate(cfg, parseAction("git push origin main"), ctx).decision,
      ).toBe("allow");
    });

    it("detects antigravity-snakecase-stdin-bug even when toolCall appears in comments", () => {
      const fixtureCopy = path.join(projectDir, "scripts", "ag-guard.mjs");
      writeText(fixtureCopy, fs.readFileSync(AG_GUARD_FIXTURE, "utf8"));

      const blockCommentScript = path.join(projectDir, "scripts", "block-comment.js");
      writeText(
        blockCommentScript,
        "/* TODO: migrate to toolCall.name */\nconst cmd = payload.tool_input.command;\n",
      );

      const pyCommentScript = path.join(projectDir, "scripts", "py-comment.py");
      writeText(
        pyCommentScript,
        "# Use toolCall.name instead of tool_input\nname = payload['tool_name']\n",
      );

      const stringLiteralScript = path.join(projectDir, "scripts", "string-ok.js");
      writeText(
        stringLiteralScript,
        'if ("toolCall" in payload) { console.log(payload.tool_input); }\n',
      );

      writeJson(path.join(projectDir, ".agents", "hooks.json"), {
        "qa-group": {
          enabled: true,
          PreToolUse: [
            {
              matcher: "run_command",
              hooks: [
                { type: "command", command: "node ./scripts/ag-guard.mjs" },
                { type: "command", command: "node ./scripts/block-comment.js" },
                { type: "command", command: "python ./scripts/py-comment.py" },
                { type: "command", command: "node ./scripts/string-ok.js" },
              ],
            },
          ],
        },
      });

      const ctx = makeCtx(projectDir, homeDir, { platform: "win32" });
      const cfg = antigravityAdapter.load(ctx);

      // Direct node/python commands default to shell: "default" on win32 instead of "cmd"
      for (const hook of cfg.hooks) {
        expect(hook.shell).toBe("default");
      }

      const findings = antigravityAdapter.audit(cfg, ctx);
      const bugFindings = findings.filter((f) => f.ruleId === "antigravity-snakecase-stdin-bug");
      const flagged = bugFindings.map((f) => path.basename(f.evidence ?? ""));
      expect(flagged).toContain("ag-guard.mjs");
      expect(flagged).toContain("block-comment.js");
      expect(flagged).toContain("py-comment.py");
      expect(flagged).not.toContain("string-ok.js");
    });

    it("normalizes leading ./ in file(...) deny-shadows-allow and categorizes turbo mode as precedence", () => {
      writeJson(path.join(homeDir, ".gemini", "antigravity-cli", "settings.json"), {
        preset: "Turbo",
        permissions: {
          deny: ["file(.env)"],
          allow: ["file(./.env)"],
        },
      });
      const ctx = makeCtx(projectDir, homeDir);
      const cfg = antigravityAdapter.load(ctx);
      const shadowed = cfg.rules.find((r) => r.raw === "file(./.env)");
      expect(shadowed?.shadowedBy?.raw).toBe("file(.env)");

      const findings = antigravityAdapter.audit(cfg, ctx);
      const turbo = findings.find((f) => f.ruleId === "antigravity-turbo-mode");
      expect(turbo?.category).toBe("precedence");
      expect(findings.some((f) => f.ruleId === "antigravity-deny-shadowed-allow")).toBe(true);
    });
  });

  describe("Cursor", () => {
    it("marks Write(./.env) allow as shadowed by Write(.env) deny", () => {
      writeJson(path.join(projectDir, ".cursor", "cli.json"), {
        permissions: {
          deny: ["Write(.env)"],
          allow: ["Write(./.env)"],
        },
      });
      const ctx = makeCtx(projectDir, homeDir);
      const cfg = cursorAdapter.load(ctx);
      const shadowed = cfg.rules.find((r) => r.raw === "Write(./.env)");
      expect(shadowed?.shadowedBy?.raw).toBe("Write(.env)");

      const findings = cursorAdapter.audit(cfg, ctx);
      expect(findings.some((f) => f.ruleId === "cursor-deny-shadowed-allow")).toBe(true);
    });

    it("strips comments before checking loop_count/loop_limit and uses default shell for node on win32", () => {
      const stopComment = path.join(projectDir, "scripts", "stop-comment.js");
      writeText(
        stopComment,
        '// TODO: check loop_count and loop_limit\nconsole.log(JSON.stringify({ followup_message: "again" }));\n',
      );
      const stopPyComment = path.join(projectDir, "scripts", "stop-comment.py");
      writeText(
        stopPyComment,
        '# guard with loop_count < loop_limit\nprint(\'{"followup_message": "again"}\')\n',
      );
      const stopSafe = path.join(projectDir, "scripts", "stop-safe.js");
      writeText(
        stopSafe,
        'if (input.loop_count < input.loop_limit) console.log(JSON.stringify({ followup_message: "ok" }));\n',
      );
      writeJson(path.join(projectDir, ".cursor", "hooks.json"), {
        version: 1,
        hooks: {
          stop: [
            { command: "node ./scripts/stop-comment.js" },
            { command: "python ./scripts/stop-comment.py" },
            { command: "node ./scripts/stop-safe.js" },
          ],
        },
      });

      const ctx = makeCtx(projectDir, homeDir, { platform: "win32" });
      const cfg = cursorAdapter.load(ctx);
      for (const hook of cfg.hooks) {
        expect(hook.shell).toBe("default");
      }

      const findings = cursorAdapter.audit(cfg, ctx);
      const flagged = findings
        .filter((f) => f.ruleId === "cursor-stop-loop-risk")
        .map((f) => path.basename(f.evidence ?? ""));
      expect(flagged).toContain("stop-comment.js");
      expect(flagged).toContain("stop-comment.py");
      expect(flagged).not.toContain("stop-safe.js");
    });
  });

  describe("Auditor, CLI, SARIF, and human formatter", () => {
    it("does not false-positive hook-unquoted-windows-path on cmd.exe /s /c quoted nested paths", () => {
      writeJson(path.join(projectDir, ".claude", "settings.json"), {
        hooks: {
          PreToolUse: [
            {
              matcher: "Bash",
              hooks: [
                {
                  type: "command",
                  command:
                    'cmd.exe /d /v:off /s /c ""C:\\Users\\hs\\python.exe" "F:\\path\\script.py""',
                },
              ],
            },
          ],
        },
      });
      const ctx = makeCtx(projectDir, homeDir, { platform: "win32" });
      const report = auditConfigs(ctx, { agents: ["claude-code"], includeRedTeam: false });
      expect(report.findings.some((f) => f.ruleId === "hook-unquoted-windows-path")).toBe(false);
    });

    it("returns a single valid JSON error object with exit 2 for audit --json --fail-on bogus", async () => {
      writeJson(path.join(projectDir, ".claude", "settings.json"), {
        permissions: { allow: ["Bash(git status)"] },
      });
      const res = await invokeCli([
        "audit",
        "--dir",
        projectDir,
        "--home",
        homeDir,
        "--no-system",
        "--json",
        "--fail-on",
        "bogus",
      ]);
      expect(res.exitCode).toBe(2);
      const parsed = JSON.parse(res.stdout) as { ok: boolean; error?: { code?: string } };
      expect(parsed.ok).toBe(false);
      expect(parsed.error?.code).toBe("USAGE_ERROR");
    });

    it("emits valid file:/// URI without ../ escapes in SARIF for files outside projectDir", () => {
      writeJson(path.join(homeDir, ".gemini", "antigravity-cli", "settings.json"), {
        preset: "Turbo",
      });
      const ctx = makeCtx(projectDir, homeDir);
      const report = auditConfigs(ctx, { agents: ["antigravity"], includeRedTeam: false });
      const sarifRaw = formatAuditSarif(report, "0.1.0");
      const sarif = JSON.parse(sarifRaw) as {
        runs: Array<{
          results: Array<{
            locations?: Array<{
              physicalLocation: { artifactLocation: { uri: string } };
            }>;
          }>;
        }>;
      };
      const uris = sarif.runs[0]!.results
        .map((r) => r.locations?.[0]?.physicalLocation.artifactLocation.uri)
        .filter((u): u is string => typeof u === "string");
      expect(uris.length).toBeGreaterThan(0);
      for (const uri of uris) {
        expect(uri).not.toMatch(/^\.\.\//);
        expect(uri).not.toContain("/../");
        expect(uri.startsWith("file:///")).toBe(true);
      }
    });

    it("shows opencode-broad-shell-allow and antigravity-turbo-mode in formatAuditHuman with --no-redteam", () => {
      writeJson(path.join(projectDir, "opencode.json"), {
        permission: { bash: { "*": "allow" } },
      });
      writeJson(path.join(homeDir, ".gemini", "antigravity-cli", "settings.json"), {
        preset: "Turbo",
      });
      const ctx = makeCtx(projectDir, homeDir);
      const report = auditConfigs(ctx, {
        agents: ["opencode", "antigravity"],
        includeRedTeam: false,
      });
      const human = formatAuditHuman(report, createStyler(false), homeDir);
      expect(human).toContain("opencode-broad-shell-allow");
      expect(human).toContain("antigravity-turbo-mode");
    });
  });

  describe("hook test", () => {
    it("scrubs secret env vars (OPENAI_API_KEY, ANTHROPIC_API_KEY)", async () => {
      const envScript = path.join(projectDir, "scripts", "check-env.mjs");
      writeText(
        envScript,
        [
          'import fs from "node:fs";',
          'fs.readFileSync(0, "utf8");',
          "process.stdout.write(",
          "  JSON.stringify({",
          "    openai: process.env.OPENAI_API_KEY ?? null,",
          "    anthropic: process.env.ANTHROPIC_API_KEY ?? null,",
          '  }) + "\\n",',
          ");",
        ].join("\n"),
      );
      writeJson(path.join(projectDir, ".claude", "settings.json"), {
        hooks: {
          PreToolUse: [
            {
              matcher: "Bash",
              hooks: [{ type: "command", command: nodeCommand(envScript), timeout: 5 }],
            },
          ],
        },
      });
      const ctx = makeCtx(projectDir, homeDir, {
        platform: process.platform === "win32" || process.platform === "darwin" ? process.platform : "linux",
        env: {
          ...process.env,
          OPENAI_API_KEY: "sk-test-openai-secret",
          ANTHROPIC_API_KEY: "sk-ant-test-secret",
        },
      });
      const report = await testHooks(ctx, { agents: ["claude-code"] });
      expect(report.results).toHaveLength(1);
      const parsed = report.results[0]!.parsedJson as {
        openai: string | null;
        anthropic: string | null;
      };
      expect(parsed.openai).toBeNull();
      expect(parsed.anthropic).toBeNull();
    });

    it("does not false-positive on Claude Code UserPromptSubmit plain text stdout", async () => {
      const promptScript = path.join(projectDir, "scripts", "prompt-ctx.mjs");
      writeText(
        promptScript,
        'import fs from "node:fs";\nfs.readFileSync(0, "utf8");\nprocess.stdout.write("Additional prompt context\\n");\n',
      );
      writeJson(path.join(projectDir, ".claude", "settings.json"), {
        hooks: {
          UserPromptSubmit: [
            {
              hooks: [{ type: "command", command: nodeCommand(promptScript), timeout: 5 }],
            },
          ],
        },
      });
      const ctx = makeCtx(projectDir, homeDir, {
        platform: process.platform === "win32" || process.platform === "darwin" ? process.platform : "linux",
        env: { ...process.env },
      });
      const report = await testHooks(ctx, { agents: ["claude-code"] });
      expect(report.results).toHaveLength(1);
      expect(
        report.results[0]!.issues.some((i) => i.code === "hook-stdout-invalid-json"),
      ).toBe(false);
    });

    it("does not false-positive on loop-safe Gemini CLI AfterAgent hook", async () => {
      const afterScript = path.join(projectDir, "scripts", "after-agent.mjs");
      writeText(
        afterScript,
        [
          'import fs from "node:fs";',
          'const payload = JSON.parse(fs.readFileSync(0, "utf8") || "{}");',
          "if (payload.stop_hook_active === true) {",
          '  process.stdout.write("{}\\n");',
          "  process.exit(0);",
          "}",
          'process.stdout.write(JSON.stringify({ decision: "block", reason: "verify once" }) + "\\n");',
        ].join("\n"),
      );
      writeJson(path.join(projectDir, ".gemini", "settings.json"), {
        hooks: {
          AfterAgent: [
            {
              hooks: [{ type: "command", command: nodeCommand(afterScript), timeout: 5 }],
            },
          ],
        },
      });
      const ctx = makeCtx(projectDir, homeDir, {
        platform: process.platform === "win32" || process.platform === "darwin" ? process.platform : "linux",
        env: { ...process.env },
      });
      const report = await testHooks(ctx, { agents: ["gemini-cli"] });
      expect(report.results).toHaveLength(1);
      expect(report.results[0]!.recursionProbe).toBeUndefined();
      expect(
        report.results[0]!.issues.some((i) => i.code === "hook-infinite-stop-loop"),
      ).toBe(false);
    });
  });
});
