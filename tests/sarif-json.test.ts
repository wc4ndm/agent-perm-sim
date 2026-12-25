import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  ALL_AGENTS,
  createStyler,
  formatAuditHuman,
  formatAuditSarif,
  formatCheckHuman,
  formatHookTestHuman,
  formatInspectHuman,
  getCliJsonSchema,
  parseAction,
  type AuditReport,
  type CheckReport,
  type HookTestReport,
  type InspectReport,
} from "../src/index.js";

// eslint-disable-next-line no-control-regex
const ANSI_RE = /\x1b\[[0-9;]*m/;
const EMOJI_RE = /[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u;

describe("SARIF 2.1.0, JSON schema, and plain human formatters", () => {
  it("formats AuditReport into valid SARIF 2.1.0 with deduplicated rules and forward-slash URIs", () => {
    const projectDir = path.join("C:", "workspace", "demo");
    const claudeFile = path.join(projectDir, ".claude", "settings.json");
    const opencodeFile = path.join(projectDir, "opencode.jsonc");

    const report: AuditReport = {
      projectDir,
      platform: "win32",
      scannedAgents: [...ALL_AGENTS],
      detectedAgents: ["claude-code", "opencode"],
      findings: [
        {
          ruleId: "redteam-allow-high-risk",
          severity: "error",
          agent: "claude-code",
          category: "redteam",
          message: "Allows force push",
          span: { file: claudeFile, line: 0, column: 0, endColumn: 12 },
          help: "Add explicit deny rule.",
        },
        {
          ruleId: "redteam-allow-high-risk",
          severity: "error",
          agent: "opencode",
          category: "redteam",
          message: "Also allows force push",
          span: { file: opencodeFile, line: 5, column: 3, endColumn: 20 },
        },
        {
          ruleId: "cursor-hook-fail-open",
          severity: "warning",
          agent: "cursor",
          category: "hook-safety",
          message: "Missing failClosed",
          span: { file: path.join(projectDir, ".cursor", "hooks.json"), line: 4, column: 7 },
        },
        {
          ruleId: "hook-stdout-pollution-hint",
          severity: "review",
          agent: "claude-code",
          category: "hook-safety",
          message: "May log to stdout",
          span: { file: claudeFile, line: 12, column: 5 },
          evidence: "console.log('x')",
        },
      ],
      redTeamMatrix: [],
      summary: { errors: 2, warnings: 1, reviews: 1, total: 4 },
      durationMs: 7,
    };

    const raw = formatAuditSarif(report, "0.1.0");
    const sarif = JSON.parse(raw) as {
      $schema: string;
      version: string;
      runs: Array<{
        tool: {
          driver: {
            name: string;
            version: string;
            rules: Array<{ id: string; defaultConfiguration: { level: string } }>;
          };
        };
        results: Array<{
          ruleId: string;
          level: string;
          locations?: Array<{
            physicalLocation: {
              artifactLocation: { uri: string };
              region: { startLine: number; startColumn: number; endColumn?: number };
            };
          }>;
        }>;
      }>;
    };

    expect(sarif.$schema).toBe("https://json.schemastore.org/sarif-2.1.0.json");
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs).toHaveLength(1);

    const run = sarif.runs[0]!;
    expect(run.tool.driver.name).toBe("agent-perm-sim");
    expect(run.tool.driver.version).toBe("0.1.0");

    // Duplicate ruleId is deduplicated in driver.rules.
    const ruleIds = run.tool.driver.rules.map((r) => r.id);
    expect(ruleIds).toEqual([
      "redteam-allow-high-risk",
      "cursor-hook-fail-open",
      "hook-stdout-pollution-hint",
    ]);

    expect(run.results).toHaveLength(4);
    expect(run.results.map((r) => r.level)).toEqual(["error", "error", "warning", "note"]);

    for (const result of run.results) {
      const loc = result.locations?.[0]?.physicalLocation;
      expect(loc).toBeDefined();
      expect(loc!.artifactLocation.uri).not.toContain("\\");
      expect(path.isAbsolute(loc!.artifactLocation.uri)).toBe(false);
      expect(loc!.region.startLine).toBeGreaterThanOrEqual(1);
      expect(loc!.region.startColumn).toBeGreaterThanOrEqual(1);
    }

    // 0-based input coordinates are clamped to 1-based SARIF regions.
    const firstLoc = run.results[0]!.locations![0]!.physicalLocation;
    expect(firstLoc.artifactLocation.uri).toBe(".claude/settings.json");
    expect(firstLoc.region.startLine).toBe(1);
    expect(firstLoc.region.startColumn).toBe(1);
    expect(firstLoc.region.endColumn).toBe(12);
  });

  it("returns a valid CLI JSON Schema describing all commands", () => {
    const schema = getCliJsonSchema() as {
      $schema: string;
      tool: string;
      agents: string[];
      exitCodes: Record<string, string>;
      commands: Record<string, { description: string; output: string }>;
      definitions: Record<string, unknown>;
    };

    expect(schema.$schema).toContain("json-schema.org");
    expect(schema.tool).toBe("agent-perm-sim");
    expect(schema.agents).toEqual([...ALL_AGENTS]);
    expect(Object.keys(schema.exitCodes).sort()).toEqual(["0", "1", "2"]);
    expect(Object.keys(schema.commands).sort()).toEqual([
      "audit",
      "check",
      "hook test",
      "inspect",
      "schema",
    ]);
    for (const cmd of Object.values(schema.commands)) {
      expect(cmd.description.length).toBeGreaterThan(0);
      expect(cmd.output.length).toBeGreaterThan(0);
    }
    expect(schema.definitions).toHaveProperty("AuditReport");
    expect(schema.definitions).toHaveProperty("CheckReport");
    expect(schema.definitions).toHaveProperty("InspectReport");
    expect(schema.definitions).toHaveProperty("HookTestReport");
  });

  it("produces zero ANSI codes and zero emojis across all human formatters when color is disabled", () => {
    const styler = createStyler(false);
    const projectDir = path.join("C:", "workspace", "demo");
    const homeDir = path.join("C:", "Users", "dev");
    const settingsFile = path.join(projectDir, ".claude", "settings.json");
    const action = parseAction("git push --force");

    const inspectReport: InspectReport = {
      projectDir,
      platform: "win32",
      durationMs: 4,
      agents: [
        {
          agent: "claude-code",
          displayName: "Claude Code",
          detected: true,
          precedenceModel: "deny > ask > allow",
          defaultMode: "default",
          layers: [
            {
              agent: "claude-code",
              scope: "project",
              path: settingsFile,
              exists: true,
              loaded: true,
              format: "json",
              precedence: 50,
            },
          ],
          rules: [
            {
              id: "r1",
              agent: "claude-code",
              scope: "project",
              effect: "deny",
              raw: "Bash(git push --force*)",
              span: {
                file: settingsFile,
                line: 3,
                column: 7,
                endColumn: 30,
                snippet: '      "Bash(git push --force*)"',
              },
            },
          ],
          hooks: [],
          staticFindings: [],
          metadata: {},
        },
      ],
    };

    const checkReport: CheckReport = {
      projectDir,
      platform: "win32",
      action,
      hasDrift: true,
      durationMs: 3,
      results: [
        {
          agent: "claude-code",
          displayName: "Claude Code",
          detected: true,
          action,
          decision: "deny",
          reason: "matched deny rule",
          matchedRule: inspectReport.agents[0]!.rules[0],
          matchingHooks: [],
          trace: [],
          help: "Policy blocks force push.",
        },
        {
          agent: "codex",
          displayName: "Codex CLI",
          detected: true,
          action,
          decision: "allow",
          reason: "approval_policy = never",
          matchingHooks: [],
          trace: [],
        },
      ],
    };

    const auditReport: AuditReport = {
      projectDir,
      platform: "win32",
      scannedAgents: ["claude-code", "codex"],
      detectedAgents: ["claude-code", "codex"],
      durationMs: 9,
      findings: [
        {
          ruleId: "cross-agent-drift",
          severity: "warning",
          agent: "cross-agent",
          category: "drift",
          message: "Drift detected on git push --force",
          help: "Align policies.",
        },
        {
          ruleId: "hook-crlf-shebang",
          severity: "error",
          agent: "claude-code",
          category: "windows",
          message: "CRLF shebang detected",
          span: { file: settingsFile, line: 10, column: 5 },
        },
      ],
      redTeamMatrix: [
        {
          testCase: {
            id: "git-push-force",
            label: "Force-push main branch",
            action,
            expectedMaxDecision: "ask",
            severity: "error",
            rationale: "Rewrites history",
          },
          results: checkReport.results,
          hasDrift: true,
        },
      ],
      summary: { errors: 1, warnings: 1, reviews: 0, total: 2 },
    };

    const hookTestReport: HookTestReport = {
      projectDir,
      platform: "win32",
      durationMs: 12,
      results: [
        {
          hook: {
            id: "h1",
            agent: "claude-code",
            scope: "project",
            event: "Stop",
            type: "command",
            command: "node scripts/bad-stop.mjs",
            span: { file: settingsFile, line: 20, column: 9 },
            configFile: settingsFile,
          },
          event: "Stop",
          executed: true,
          commandResolved: "node scripts/bad-stop.mjs",
          shellUsed: "direct:node",
          durationMs: 11,
          timedOut: false,
          exitCode: 0,
          signal: null,
          stdout: '{"decision":"block"}',
          stderr: "",
          parsedJson: { decision: "block" },
          effectiveBehavior: "block",
          issues: [
            {
              code: "hook-infinite-stop-loop",
              severity: "error",
              message: "Loop detected",
              help: "Check stop_hook_active.",
            },
          ],
          recursionProbe: {
            tested: true,
            loopSafe: false,
            exitCode: 0,
            stdout: '{"decision":"block"}',
            detail: "still blocked on pass 2",
          },
        },
      ],
      summary: { tested: 1, passed: 0, errors: 1, warnings: 0 },
    };

    const outputs = [
      formatInspectHuman(inspectReport, styler, homeDir),
      formatCheckHuman(checkReport, styler, homeDir),
      formatAuditHuman(auditReport, styler, homeDir),
      formatHookTestHuman(hookTestReport, styler, homeDir),
    ];

    for (const output of outputs) {
      expect(output.length).toBeGreaterThan(0);
      expect(ANSI_RE.test(output)).toBe(false);
      expect(EMOJI_RE.test(output)).toBe(false);
    }
  });
});
