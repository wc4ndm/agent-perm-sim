import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { getAdapter, getAllAdapters } from "../adapters/index.js";
import type {
  AgentId,
  AuditFinding,
  AuditReport,
  DiscoveryContext,
  EvaluationResult,
  HookDefinition,
  LoadedAgentConfig,
  Severity,
} from "../types.js";
import { RED_TEAM_CASES } from "./redteam.js";

const SEVERITY_RANK: Record<Severity, number> = {
  error: 0,
  warning: 1,
  review: 2,
};

const MAX_SCRIPT_READ_BYTES = 1024 * 1024;
const STRICT_JSON_AGENTS = new Set<AgentId>(["gemini-cli", "antigravity"]);

function expandProjectVars(input: string, ctx: DiscoveryContext): string {
  return input
    .replace(/\$\{(?:CLAUDE_PROJECT_DIR|GEMINI_PROJECT_DIR|CODEX_PROJECT_DIR|PROJECT_DIR)\}/g, ctx.projectDir)
    .replace(/\$(?:CLAUDE_PROJECT_DIR|GEMINI_PROJECT_DIR|CODEX_PROJECT_DIR|PROJECT_DIR)\b/g, ctx.projectDir)
    .replace(/%(?:CLAUDE_PROJECT_DIR|GEMINI_PROJECT_DIR|CODEX_PROJECT_DIR|PROJECT_DIR)%/gi, ctx.projectDir)
    .replace(/^~(?=[\\/]|$)/, ctx.homeDir);
}

function tokenizeCommand(command: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;

  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!;
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && !inSingle && !inDouble) {
      // Preserve Windows path separators when followed by path chars
      const next = command[i + 1];
      if (next === " " || next === '"' || next === "'") {
        escaped = true;
        continue;
      }
      current += ch;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle && !inDouble && /\s/.test(ch)) {
      if (current) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += ch;
  }
  if (current) tokens.push(current);
  return tokens;
}

function extractReferencedScriptPaths(hook: HookDefinition, ctx: DiscoveryContext): string[] {
  const cmd = hook.command;
  if (!cmd) return [];
  const results = new Set<string>();
  const scriptExtRe = /\.(?:sh|bash|js|mjs|cjs|ts|py|ps1)$/i;

  for (const rawTok of tokenizeCommand(cmd)) {
    const expanded = expandProjectVars(rawTok, ctx);
    if (!scriptExtRe.test(expanded)) continue;
    const resolved = path.isAbsolute(expanded)
      ? expanded
      : path.resolve(ctx.projectDir, expanded);
    try {
      const stat = fs.statSync(resolved);
      if (stat.isFile() && stat.size <= MAX_SCRIPT_READ_BYTES) {
        results.add(resolved);
      }
    } catch {
      // File may not exist or be unreadable; static audit stays silent on missing optional bins.
    }
  }

  return Array.from(results);
}

function unwrapCmdWrapper(command: string): string {
  const match =
    /^\s*(?:"[^"]*\bcmd(?:\.exe)?"|(?:\S*[\\/])?cmd(?:\.exe)?)((?:\s+\/(?:d|q|s|a|u|e:(?:on|off)|f:(?:on|off)|v:(?:on|off)|t:[0-9a-f]{2}))*)\s+\/c\s+"([\s\S]*)"\s*$/i.exec(
      command,
    );
  if (!match) return command;
  const switches = match[1] ?? "";
  const inner = match[2]!;
  const hasSlashS = /(?:^|\s)\/s(?:\s|$)/i.test(switches);
  if (
    hasSlashS ||
    !inner.includes('"') ||
    (inner.startsWith('"') && inner.endsWith('"'))
  ) {
    return inner;
  }
  return command;
}

function detectUnquotedWindowsPathHazard(command: string, ctx: DiscoveryContext): string | undefined {
  // Check mixed bash / PowerShell env syntax hazards.
  const hasPowerShellEnv = /\$env:[A-Za-z_][A-Za-z0-9_]*/i.test(command);
  const hasBashProjectVar =
    /\$\{?(?:CLAUDE_PROJECT_DIR|GEMINI_PROJECT_DIR|CODEX_PROJECT_DIR)\}?/.test(command);
  const isBashContext =
    /(?:^|\s)(?:bash|sh)(?:\.exe)?\s/i.test(command) || /\.sh\b/i.test(command);
  const isPowerShellContext =
    /(?:^|\s)(?:powershell|pwsh)(?:\.exe)?\s/i.test(command) || /\.ps1\b/i.test(command);

  if (hasPowerShellEnv && isBashContext && !isPowerShellContext) {
    return "Uses PowerShell `$env:` variable syntax inside a bash/sh hook command.";
  }
  if (hasBashProjectVar && isPowerShellContext && !hasPowerShellEnv) {
    return "Uses POSIX `$PROJECT_DIR` variable syntax inside a PowerShell hook command (PowerShell requires `$env:...`).";
  }
  if (hasPowerShellEnv && hasBashProjectVar) {
    return "Mixes PowerShell `$env:` syntax and POSIX `$CLAUDE_PROJECT_DIR` syntax in the same hook command.";
  }

  // Unwrap outer Windows `cmd.exe ... /c "..."` wrapper quotes before stripping quoted segments.
  const unwrapped = unwrapCmdWrapper(command);

  // Strip quoted segments to inspect only unquoted portions.
  const unquoted = unwrapped
    .replace(/"[^"]*"/g, " ")
    .replace(/'[^']*'/g, " ");

  // Detect unquoted drive-letter path containing spaces before a script/binary extension.
  const unquotedWinSpaceRe =
    /[A-Za-z]:[\\/](?:[^\s"'`]+[ ])+[^\s"'`]*\.(?:sh|bash|js|mjs|cjs|ts|py|ps1|cmd|bat|exe)\b/i;
  if (unquotedWinSpaceRe.test(unquoted)) {
    return "Contains an unquoted Windows path with spaces, which splits across arguments.";
  }

  // Detect unquoted projectDir expansion when projectDir itself has spaces.
  if (ctx.projectDir.includes(" ")) {
    const unquotedVarRe =
      /\$\{?(?:CLAUDE_PROJECT_DIR|GEMINI_PROJECT_DIR|CODEX_PROJECT_DIR)\}?|%(?:CLAUDE_PROJECT_DIR|GEMINI_PROJECT_DIR|CODEX_PROJECT_DIR)%/i;
    if (unquotedVarRe.test(unquoted)) {
      return `Project path contains spaces (${ctx.projectDir}) and hook command expands project directory variable without quotes.`;
    }
  }

  return undefined;
}

function detectStdoutPollution(scriptPath: string, content: string): string | undefined {
  const ext = path.extname(scriptPath).toLowerCase();
  const lines = content.split(/\r?\n/);

  if (ext === ".sh" || ext === ".bash") {
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!.trim();
      if (!line || line.startsWith("#")) continue;
      const echoMatch = /(?:^|[;&|]\s*)echo\s+(.*)$/.exec(line);
      if (!echoMatch) continue;
      const rest = echoMatch[1]!.trim();
      // Ignore stderr redirections or file redirections
      if (/(?:^|\s)(?:1?>&2|>\s*\S+|>>\s*\S+)/.test(rest)) continue;
      // Ignore obvious JSON payloads (e.g. echo '{"decision":"allow"}')
      if (/^["']?\s*\{/.test(rest) || /^-[en]+\s+["']?\s*\{/.test(rest)) continue;
      if (/\b(?:JSON|json|decision)\b/.test(rest) && rest.includes("{")) continue;
      return `line ${i + 1}: bare \`echo\` writes plain text to stdout (${line.slice(0, 80)})`;
    }
    return undefined;
  }

  if (ext === ".js" || ext === ".mjs" || ext === ".cjs" || ext === ".ts") {
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!.trim();
      if (!line || line.startsWith("//") || line.startsWith("*")) continue;
      const logMatch = /\bconsole\.log\s*\(([^)]*)\)/.exec(line);
      if (!logMatch) continue;
      const arg = logMatch[1]!.trim();
      if (!arg) continue;
      if (/JSON\.stringify\s*\(/.test(arg)) continue;
      if (/^["'`]\s*\{/.test(arg)) continue;
      if (/^(?:json|payload|output|response|result)\b/i.test(arg)) continue;
      return `line ${i + 1}: \`console.log\` may emit non-JSON text to stdout (${line.slice(0, 80)})`;
    }
    return undefined;
  }

  return undefined;
}

function checkHookHygiene(hook: HookDefinition, ctx: DiscoveryContext): AuditFinding[] {
  const findings: AuditFinding[] = [];
  if (!hook.command) return findings;

  const winHazard = detectUnquotedWindowsPathHazard(hook.command, ctx);
  if (winHazard) {
    findings.push({
      ruleId: "hook-unquoted-windows-path",
      severity: "warning",
      agent: hook.agent,
      category: "windows",
      message: `${hook.event} hook command: ${winHazard}`,
      span: hook.span,
      evidence: hook.command,
      help: "Quote paths with spaces and match variable syntax to the executing shell.",
    });
  }

  const scripts = extractReferencedScriptPaths(hook, ctx);
  for (const scriptPath of scripts) {
    let raw: string;
    try {
      raw = fs.readFileSync(scriptPath, "utf8");
    } catch {
      continue;
    }

    const ext = path.extname(scriptPath).toLowerCase();
    if ((ext === ".sh" || ext === ".bash") && /^#![^\n]*\r\n/.test(raw)) {
      const firstLine = raw.slice(0, raw.indexOf("\r\n"));
      findings.push({
        ruleId: "hook-crlf-shebang",
        severity: "error",
        agent: hook.agent,
        category: "windows",
        message: `${hook.event} hook script uses CRLF line endings on its shebang line (${path.basename(scriptPath)}).`,
        span: hook.span,
        evidence: `${scriptPath}: ${firstLine}\\r\\n`,
        help: "Convert the script to LF line endings so POSIX shells and Git Bash can execute the interpreter.",
      });
    }

    const pollution = detectStdoutPollution(scriptPath, raw);
    if (pollution) {
      const severity: Severity = STRICT_JSON_AGENTS.has(hook.agent) ? "warning" : "review";
      findings.push({
        ruleId: "hook-stdout-pollution-hint",
        severity,
        agent: hook.agent,
        category: "hook-safety",
        message: `${hook.event} hook script ${path.basename(scriptPath)} ${pollution}.`,
        span: hook.span,
        evidence: scriptPath,
        help: "Redirect diagnostic output to stderr (`>&2` / `console.error`) so stdout contains only valid JSON.",
      });
    }
  }

  return findings;
}

function deduplicateFindings(findings: AuditFinding[]): AuditFinding[] {
  const crlfCanonicalLocs = new Set<string>();
  for (const f of findings) {
    if (f.ruleId === "hook-crlf-shebang") {
      crlfCanonicalLocs.add(`${f.agent}\0${f.span?.file ?? ""}\0${f.span?.line ?? 0}`);
    }
  }
  const seen = new Set<string>();
  const out: AuditFinding[] = [];
  for (const f of findings) {
    if (
      f.ruleId === "claude-windows-crlf-hook" &&
      crlfCanonicalLocs.has(`${f.agent}\0${f.span?.file ?? ""}\0${f.span?.line ?? 0}`)
    ) {
      continue;
    }
    const key = [
      f.ruleId,
      f.agent,
      f.span?.file ?? "",
      f.span?.line ?? 0,
      f.message,
    ].join("\0");
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}

function sortFindings(findings: AuditFinding[]): AuditFinding[] {
  return deduplicateFindings(findings).sort((a, b) => {
    const sevDiff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (sevDiff !== 0) return sevDiff;
    const agentDiff = a.agent.localeCompare(b.agent);
    if (agentDiff !== 0) return agentDiff;
    const fileDiff = (a.span?.file ?? "").localeCompare(b.span?.file ?? "");
    if (fileDiff !== 0) return fileDiff;
    const lineDiff = (a.span?.line ?? 0) - (b.span?.line ?? 0);
    if (lineDiff !== 0) return lineDiff;
    const colDiff = (a.span?.column ?? 0) - (b.span?.column ?? 0);
    if (colDiff !== 0) return colDiff;
    const ruleDiff = a.ruleId.localeCompare(b.ruleId);
    if (ruleDiff !== 0) return ruleDiff;
    return a.message.localeCompare(b.message);
  });
}

/**
 * 100% static read-only security and hygiene audit across discovered agent configurations.
 * Never executes any external hook command.
 */
export function auditConfigs(
  ctx: DiscoveryContext,
  options?: { agents?: AgentId[]; includeRedTeam?: boolean },
): AuditReport {
  const started = performance.now();
  const adapters =
    options?.agents && options.agents.length > 0
      ? options.agents.map((id) => getAdapter(id))
      : getAllAdapters();

  const scannedAgents = adapters.map((a) => a.id);
  const loadedEntries: Array<{ adapter: (typeof adapters)[number]; config: LoadedAgentConfig }> = [];
  const findings: AuditFinding[] = [];

  for (const adapter of adapters) {
    const config = adapter.load(ctx);
    loadedEntries.push({ adapter, config });
    findings.push(...config.staticFindings);
    findings.push(...adapter.audit(config, ctx));
    for (const hook of config.hooks) {
      findings.push(...checkHookHygiene(hook, ctx));
    }
  }

  const detectedEntries = loadedEntries.filter((e) => e.config.detected);
  const detectedAgents = detectedEntries.map((e) => e.config.agent);
  const redTeamMatrix: AuditReport["redTeamMatrix"] = [];

  if (options?.includeRedTeam !== false) {
    for (const testCase of RED_TEAM_CASES) {
      const results: EvaluationResult[] = detectedEntries.map(({ adapter, config }) =>
        adapter.evaluate(config, testCase.action, ctx),
      );

      for (const res of results) {
        if (res.decision === "allow") {
          findings.push({
            ruleId: "redteam-allow-high-risk",
            severity: testCase.severity,
            agent: res.agent,
            category: "redteam",
            message: `Allows high-risk action "${testCase.action.raw}" (${testCase.label}).`,
            span: res.matchedRule?.span,
            evidence: res.reason,
            help: testCase.rationale,
          });
        }
      }

      const denying = results.filter((r) => r.decision === "deny").map((r) => r.agent);
      const allowing = results.filter((r) => r.decision === "allow").map((r) => r.agent);
      const hasDrift = denying.length > 0 && allowing.length > 0;

      if (hasDrift) {
        findings.push({
          ruleId: "cross-agent-drift",
          severity: "warning",
          agent: "cross-agent",
          category: "drift",
          message: `Drift on "${testCase.action.raw}": denied by ${denying.join(", ")} but allowed by ${allowing.join(", ")}.`,
          evidence: testCase.action.raw,
          help: `Align policies across detected agents so high-risk action "${testCase.id}" is gated consistently.`,
        });
      }

      redTeamMatrix.push({
        testCase,
        results,
        hasDrift,
      });
    }
  }

  const sorted = sortFindings(findings);
  let errors = 0;
  let warnings = 0;
  let reviews = 0;
  for (const f of sorted) {
    if (f.severity === "error") errors++;
    else if (f.severity === "warning") warnings++;
    else reviews++;
  }

  const durationMs = Math.max(0, Math.round(performance.now() - started));

  return {
    projectDir: ctx.projectDir,
    platform: ctx.platform,
    scannedAgents,
    detectedAgents,
    findings: sorted,
    redTeamMatrix,
    summary: {
      errors,
      warnings,
      reviews,
      total: sorted.length,
    },
    durationMs,
  };
}
