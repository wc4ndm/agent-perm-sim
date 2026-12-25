import path from "node:path";
import { pathToFileURL } from "node:url";
import type { AuditFinding, AuditReport, Severity } from "../types.js";

type SarifLevel = "error" | "warning" | "note";

interface SarifRule {
  id: string;
  shortDescription: { text: string };
  defaultConfiguration: { level: SarifLevel };
  help?: { text: string };
  properties: { category: string };
}

interface SarifResult {
  ruleId: string;
  level: SarifLevel;
  message: { text: string };
  locations?: Array<{
    physicalLocation: {
      artifactLocation: { uri: string };
      region: {
        startLine: number;
        startColumn: number;
        endColumn?: number;
      };
    };
  }>;
  properties: {
    agent: string;
    category: string;
    evidence?: string;
    help?: string;
  };
}

function mapSeverityToSarifLevel(severity: Severity): SarifLevel {
  switch (severity) {
    case "error":
      return "error";
    case "warning":
      return "warning";
    case "review":
      return "note";
  }
}

function toArtifactUri(filePath: string, projectDir: string): string {
  const rel = path.relative(projectDir, filePath);
  if (
    rel === ".." ||
    rel.startsWith(".." + path.sep) ||
    rel.startsWith("../") ||
    path.isAbsolute(rel)
  ) {
    return pathToFileURL(path.resolve(filePath)).href;
  }
  const candidate = rel === "" ? "." : rel;
  return candidate.replace(/\\/g, "/");
}

function buildRuleDescription(finding: AuditFinding): string {
  switch (finding.ruleId) {
    case "hook-crlf-shebang":
      return "Shell hook script contains CRLF line endings on its shebang line.";
    case "hook-unquoted-windows-path":
      return "Hook command contains unquoted path with spaces or mismatched shell variable syntax.";
    case "hook-stdout-pollution-hint":
      return "Hook script may emit non-JSON output to stdout.";
    case "redteam-allow-high-risk":
      return "Agent policy allows a high-risk action from the built-in red-team suite.";
    case "cross-agent-drift":
      return "Detected agents disagree between allow and deny on the same high-risk action.";
    default:
      return finding.message;
  }
}

/**
 * Formats an AuditReport as strictly valid SARIF 2.1.0 JSON.
 */
export function formatAuditSarif(report: AuditReport, version: string): string {
  const rulesMap = new Map<string, SarifRule>();
  const results: SarifResult[] = [];

  for (const finding of report.findings) {
    const level = mapSeverityToSarifLevel(finding.severity);

    if (!rulesMap.has(finding.ruleId)) {
      const rule: SarifRule = {
        id: finding.ruleId,
        shortDescription: { text: buildRuleDescription(finding) },
        defaultConfiguration: { level },
        properties: { category: finding.category },
      };
      if (finding.help) {
        rule.help = { text: finding.help };
      }
      rulesMap.set(finding.ruleId, rule);
    }

    const result: SarifResult = {
      ruleId: finding.ruleId,
      level,
      message: { text: finding.message },
      properties: {
        agent: finding.agent,
        category: finding.category,
        ...(finding.evidence !== undefined ? { evidence: finding.evidence } : {}),
        ...(finding.help !== undefined ? { help: finding.help } : {}),
      },
    };

    if (finding.span?.file) {
      const startLine = Math.max(1, finding.span.line);
      const startColumn = Math.max(1, finding.span.column);
      const region: { startLine: number; startColumn: number; endColumn?: number } = {
        startLine,
        startColumn,
      };
      if (finding.span.endColumn !== undefined && finding.span.endColumn > startColumn) {
        region.endColumn = finding.span.endColumn;
      }
      result.locations = [
        {
          physicalLocation: {
            artifactLocation: {
              uri: toArtifactUri(finding.span.file, report.projectDir),
            },
            region,
          },
        },
      ];
    }

    results.push(result);
  }

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "agent-perm-sim",
            version,
            informationUri: "https://github.com/wc4ndm/agent-perm-sim",
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2) + "\n";
}
