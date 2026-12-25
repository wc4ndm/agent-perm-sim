import { ALL_AGENTS } from "../types.js";

export function formatJson(payload: unknown, pretty = true): string {
  return JSON.stringify(payload, null, pretty ? 2 : undefined) + "\n";
}

export function getCliJsonSchema(): Record<string, unknown> {
  const decisionEnum = ["allow", "ask", "deny", "unknown"];
  const severityEnum = ["error", "warning", "review"];
  const actionKindEnum = ["shell", "read", "write", "webfetch", "mcp"];

  return {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    title: "agent-perm-sim CLI Output Schema",
    tool: "agent-perm-sim",
    agents: [...ALL_AGENTS],
    exitCodes: {
      "0": "Success / no blocking errors",
      "1": "Findings or errors detected (e.g. audit errors, hook test failures, or --fail-on threshold met)",
      "2": "Invalid CLI invocation or configuration read failure",
    },
    commands: {
      inspect: {
        description: "Static read-only inspection of discovered agent config layers, rules, and hooks.",
        output: "InspectReport",
      },
      check: {
        description: "Static read-only permission and hook simulation for a single canonical action.",
        output: "CheckReport",
      },
      audit: {
        description: "Static read-only hygiene, footgun, red-team, and cross-agent drift audit.",
        output: "AuditReport",
      },
      "hook test": {
        description: "Explicit dry-run execution harness for command hooks including Stop recursion probes.",
        output: "HookTestReport",
      },
      schema: {
        description: "Prints this machine-readable JSON schema for coding agent introspection.",
        output: "CliJsonSchema",
      },
    },
    definitions: {
      CanonicalAction: {
        type: "object",
        required: ["kind", "target", "raw"],
        properties: {
          kind: { type: "string", enum: actionKindEnum },
          target: { type: "string" },
          raw: { type: "string" },
          mcpServer: { type: "string" },
          mcpTool: { type: "string" },
          domain: { type: "string" },
        },
      },
      SourceSpan: {
        type: "object",
        required: ["file", "line", "column"],
        properties: {
          file: { type: "string" },
          line: { type: "integer", minimum: 1 },
          column: { type: "integer", minimum: 1 },
          endColumn: { type: "integer", minimum: 1 },
          snippet: { type: "string" },
        },
      },
      AuditFinding: {
        type: "object",
        required: ["ruleId", "severity", "agent", "message", "category"],
        properties: {
          ruleId: { type: "string" },
          severity: { type: "string", enum: severityEnum },
          agent: { type: "string", enum: [...ALL_AGENTS, "cross-agent"] },
          message: { type: "string" },
          span: { $ref: "#/definitions/SourceSpan" },
          help: { type: "string" },
          category: { type: "string" },
          evidence: { type: "string" },
        },
      },
      InspectReport: {
        type: "object",
        required: ["projectDir", "platform", "agents", "durationMs"],
        properties: {
          projectDir: { type: "string" },
          platform: { type: "string", enum: ["win32", "darwin", "linux"] },
          agents: { type: "array", items: { type: "object" } },
          durationMs: { type: "number" },
        },
      },
      CheckReport: {
        type: "object",
        required: ["projectDir", "platform", "action", "results", "hasDrift", "durationMs"],
        properties: {
          projectDir: { type: "string" },
          platform: { type: "string", enum: ["win32", "darwin", "linux"] },
          action: { $ref: "#/definitions/CanonicalAction" },
          results: {
            type: "array",
            items: {
              type: "object",
              required: ["agent", "detected", "decision", "reason"],
              properties: {
                agent: { type: "string", enum: [...ALL_AGENTS] },
                detected: { type: "boolean" },
                decision: { type: "string", enum: decisionEnum },
                reason: { type: "string" },
              },
            },
          },
          hasDrift: { type: "boolean" },
          durationMs: { type: "number" },
        },
      },
      AuditReport: {
        type: "object",
        required: [
          "projectDir",
          "platform",
          "scannedAgents",
          "detectedAgents",
          "findings",
          "redTeamMatrix",
          "summary",
          "durationMs",
        ],
        properties: {
          projectDir: { type: "string" },
          platform: { type: "string", enum: ["win32", "darwin", "linux"] },
          scannedAgents: { type: "array", items: { type: "string" } },
          detectedAgents: { type: "array", items: { type: "string" } },
          findings: { type: "array", items: { $ref: "#/definitions/AuditFinding" } },
          redTeamMatrix: { type: "array", items: { type: "object" } },
          summary: {
            type: "object",
            required: ["errors", "warnings", "reviews", "total"],
            properties: {
              errors: { type: "integer" },
              warnings: { type: "integer" },
              reviews: { type: "integer" },
              total: { type: "integer" },
            },
          },
          durationMs: { type: "number" },
        },
      },
      HookTestReport: {
        type: "object",
        required: ["projectDir", "platform", "results", "summary", "durationMs"],
        properties: {
          projectDir: { type: "string" },
          platform: { type: "string", enum: ["win32", "darwin", "linux"] },
          results: { type: "array", items: { type: "object" } },
          summary: {
            type: "object",
            required: ["tested", "passed", "errors", "warnings"],
            properties: {
              tested: { type: "integer" },
              passed: { type: "integer" },
              errors: { type: "integer" },
              warnings: { type: "integer" },
            },
          },
          durationMs: { type: "number" },
        },
      },
    },
  };
}
