import fs from "node:fs";
import path from "node:path";
import type { AgentAdapter } from "./types.js";
import type {
  AuditFinding,
  CanonicalAction,
  ConfigLayerScope,
  Decision,
  DiscoveredLayer,
  DiscoveryContext,
  EvaluationResult,
  EvaluationTraceStep,
  HookDefinition,
  LoadedAgentConfig,
  PermissionRule,
  SourceSpan,
  StaticHookMatch,
} from "../types.js";
import { findJsonSpan, parseJsonWithLocations, type JsonAstNode } from "../utils/json-loc.js";
import {
  matchClaudeBashSpecifier,
  matchDomainPattern,
  matchGlob,
  normalizePath,
  resolveActionTargetPath,
  resolveClaudePathPattern,
  splitCompoundShellCommand,
} from "../utils/glob.js";
import { displayRelativePath, getClaudeManagedPaths } from "../utils/paths.js";

const DECISION_RANK: Record<Decision, number> = {
  deny: 3,
  ask: 2,
  allow: 1,
  unknown: 0,
};

const SYSTEM_PREFIXES = [
  "/etc/",
  "/usr/",
  "/var/",
  "/root/",
  "/users/",
  "/opt/",
  "/bin/",
  "/sbin/",
  "/lib/",
  "/proc/",
  "/sys/",
  "/tmp/",
  "/home/",
];

const SYSTEM_EXACT = new Set([
  "/etc",
  "/usr",
  "/var",
  "/root",
  "/users",
  "/opt",
  "/bin",
  "/sbin",
  "/lib",
]);

const MAX_HOOK_SCRIPT_BYTES = 1024 * 1024;

function inferScriptExt(scriptPath: string, content: string): string {
  const ext = path.extname(scriptPath).toLowerCase();
  if (ext) return ext;
  if (content.startsWith("#!")) {
    const firstLineEnd = content.indexOf("\n");
    const shebang = (firstLineEnd >= 0 ? content.slice(0, firstLineEnd) : content).toLowerCase();
    if (/\b(python|python3|py)\b/.test(shebang)) return ".py";
    if (/\b(bash|sh|zsh|dash|ksh)\b/.test(shebang)) return ".sh";
    if (/\b(pwsh|powershell)\b/.test(shebang)) return ".ps1";
    if (/\b(node|nodejs|deno|bun|tsx)\b/.test(shebang)) return ".js";
  }
  return "";
}

function stripScriptComments(content: string, ext: string): string {
  const e = ext.toLowerCase();
  const isJsLike =
    e === ".js" || e === ".mjs" || e === ".cjs" || e === ".ts" || e === ".mts" || e === ".cts";
  const isHashLike = e === ".py" || e === ".sh" || e === ".bash" || e === ".ps1";
  if (!isJsLike && !isHashLike) return content;

  const out: string[] = [];
  const len = content.length;
  let i = 0;

  if (isJsLike) {
    let quote: string | undefined;
    if (content.startsWith("#!")) {
      while (i < len && content[i] !== "\n") i++;
    }
    while (i < len) {
      const ch = content[i]!;
      const next = content[i + 1];
      if (quote) {
        out.push(ch);
        if (ch === "\\" && i + 1 < len) {
          out.push(content[i + 1]!);
          i += 2;
          continue;
        }
        if (ch === quote) quote = undefined;
        i++;
        continue;
      }
      if (ch === '"' || ch === "'" || ch === "`") {
        quote = ch;
        out.push(ch);
        i++;
        continue;
      }
      if (ch === "/" && next === "/") {
        i += 2;
        while (i < len && content[i] !== "\n") i++;
        continue;
      }
      if (ch === "/" && next === "*") {
        i += 2;
        out.push(" ");
        while (i < len) {
          if (content[i] === "*" && content[i + 1] === "/") {
            i += 2;
            break;
          }
          if (content[i] === "\n") out.push("\n");
          i++;
        }
        continue;
      }
      out.push(ch);
      i++;
    }
    return out.join("");
  }

  const isShell = e === ".sh" || e === ".bash";
  const isPy = e === ".py";
  const isPs = e === ".ps1";
  let quote: string | undefined;
  let tripleQuote: string | undefined;

  while (i < len) {
    const ch = content[i]!;
    const next = content[i + 1];

    if (tripleQuote) {
      if (content.startsWith(tripleQuote, i)) {
        out.push(tripleQuote);
        i += 3;
        tripleQuote = undefined;
        continue;
      }
      out.push(ch);
      if (ch === "\\" && i + 1 < len) {
        out.push(content[i + 1]!);
        i += 2;
        continue;
      }
      i++;
      continue;
    }

    if (quote) {
      out.push(ch);
      if (isPs && ch === "'" && quote === "'" && next === "'") {
        out.push(next);
        i += 2;
        continue;
      }
      if (isPs && ch === "`" && quote === '"' && i + 1 < len) {
        out.push(content[i + 1]!);
        i += 2;
        continue;
      }
      if (!isPs && !(isShell && quote === "'") && ch === "\\" && i + 1 < len) {
        out.push(content[i + 1]!);
        i += 2;
        continue;
      }
      if (ch === quote) quote = undefined;
      i++;
      continue;
    }

    if (isShell && ch === "\\" && i + 1 < len) {
      out.push(ch, content[i + 1]!);
      i += 2;
      continue;
    }

    if (isPy && (content.startsWith('"""', i) || content.startsWith("'''", i))) {
      tripleQuote = content.slice(i, i + 3);
      out.push(tripleQuote);
      i += 3;
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      out.push(ch);
      i++;
      continue;
    }

    if (isPs && ch === "<" && next === "#") {
      i += 2;
      out.push(" ");
      while (i < len) {
        if (content[i] === "#" && content[i + 1] === ">") {
          i += 2;
          break;
        }
        if (content[i] === "\n") out.push("\n");
        i++;
      }
      continue;
    }

    if (ch === "#") {
      const prev = i > 0 ? content[i - 1]! : "";
      const startsComment = !isShell || prev === "" || /[\s;|&()<>]/.test(prev);
      if (startsComment) {
        while (i < len && content[i] !== "\n") i++;
        continue;
      }
    }

    out.push(ch);
    i++;
  }

  return out.join("");
}

interface ClaudeMetadata {
  defaultModeSpan?: SourceSpan;
  additionalDirectories: string[];
  allowManagedHooksOnly: boolean;
  allowManagedHooksOnlySpan?: SourceSpan;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseClaudeRuleString(raw: string): { tool: string; pattern?: string } {
  const trimmed = raw.trim();
  const match = /^([A-Za-z0-9_.*-]+)\(([\s\S]*)\)$/.exec(trimmed);
  if (!match) {
    return { tool: trimmed };
  }
  return {
    tool: match[1]!,
    pattern: match[2]!,
  };
}

function isEditOrWrite(tool: string | undefined): boolean {
  return tool === "Edit" || tool === "Write";
}

function normalizeMcpCandidate(action: CanonicalAction): {
  fullName: string;
  server?: string;
  tool?: string;
  colonName: string;
} {
  if (action.mcpServer && action.mcpTool) {
    return {
      fullName: `mcp__${action.mcpServer}__${action.mcpTool}`,
      server: action.mcpServer,
      tool: action.mcpTool,
      colonName: `${action.mcpServer}:${action.mcpTool}`,
    };
  }
  const raw = action.target.trim();
  if (raw.startsWith("mcp__")) {
    const rest = raw.slice("mcp__".length);
    const sep = rest.indexOf("__");
    if (sep >= 0) {
      const server = rest.slice(0, sep);
      const tool = rest.slice(sep + 2);
      return { fullName: raw, server, tool, colonName: `${server}:${tool}` };
    }
    return { fullName: raw, server: rest, colonName: raw };
  }
  const colonIdx = raw.indexOf(":");
  if (colonIdx > 0) {
    const server = raw.slice(0, colonIdx);
    const tool = raw.slice(colonIdx + 1);
    return {
      fullName: `mcp__${server}__${tool}`,
      server,
      tool,
      colonName: raw,
    };
  }
  return { fullName: raw, colonName: raw };
}

function normalizeShellType(raw: unknown): HookDefinition["shell"] {
  if (typeof raw !== "string") return "default";
  const lower = raw.toLowerCase();
  if (lower === "bash" || lower === "powershell" || lower === "cmd" || lower === "sh") {
    return lower;
  }
  return "default";
}

function normalizeHookType(raw: unknown): HookDefinition["type"] {
  if (typeof raw !== "string") return "unknown";
  if (
    raw === "command" ||
    raw === "http" ||
    raw === "mcp_tool" ||
    raw === "prompt" ||
    raw === "agent"
  ) {
    return raw;
  }
  return "unknown";
}

function isInsideDir(targetPath: string, dirPath: string, platform: DiscoveryContext["platform"]): boolean {
  const normTarget = normalizePath(targetPath, { lowerCase: platform === "win32" });
  const normDir = normalizePath(dirPath, { lowerCase: platform === "win32" }).replace(/\/$/, "");
  return normTarget === normDir || normTarget.startsWith(normDir + "/");
}

function resolvePathForRule(
  pattern: string,
  ruleFile: string,
  ctx: DiscoveryContext,
): string {
  return resolveClaudePathPattern(pattern, ruleFile, ctx.projectDir, ctx.homeDir).normalizedPattern;
}

function matchPathRule(
  rule: PermissionRule,
  targetPath: string,
  ctx: DiscoveryContext,
): boolean {
  if (!rule.pattern) return true;
  const caseInsensitive = ctx.platform === "win32";
  const resolvedPat = resolvePathForRule(rule.pattern, rule.span.file, ctx);
  const resolvedTarget = resolveActionTargetPath(
    targetPath,
    ctx.projectDir,
    ctx.homeDir,
    ctx.platform,
  );
  if (matchGlob(resolvedPat, resolvedTarget, { crossSlash: false, caseInsensitive })) {
    return true;
  }
  if (resolvedPat.endsWith("/")) {
    const normPat = caseInsensitive ? resolvedPat.toLowerCase() : resolvedPat;
    const normTgt = caseInsensitive ? resolvedTarget.toLowerCase() : resolvedTarget;
    if (normTgt.startsWith(normPat)) return true;
  }
  return false;
}

function matchMcpRule(rule: PermissionRule, action: CanonicalAction): boolean {
  const cand = normalizeMcpCandidate(action);
  const tool = rule.tool ?? "";
  if (tool === "Mcp") {
    if (!rule.pattern || rule.pattern.trim() === "*") return true;
    const pat = rule.pattern.trim();
    return (
      matchGlob(pat, cand.colonName, { crossSlash: true }) ||
      matchGlob(pat, cand.fullName, { crossSlash: true })
    );
  }
  if (tool.startsWith("mcp__")) {
    if (tool === cand.fullName) return true;
    if (tool.endsWith("__*") && cand.fullName.startsWith(tool.slice(0, -1))) return true;
    if (cand.server && tool === `mcp__${cand.server}`) return true;
    return matchGlob(tool, cand.fullName, { crossSlash: true });
  }
  return false;
}

function matchClaudeRule(
  rule: PermissionRule,
  action: CanonicalAction,
  ctx: DiscoveryContext,
): boolean {
  const tool = rule.tool ?? "";
  switch (action.kind) {
    case "shell":
      if (tool !== "Bash") return false;
      if (!rule.pattern) return true;
      return matchClaudeBashSpecifier(rule.pattern, action.target);
    case "read":
      if (tool !== "Read") return false;
      return matchPathRule(rule, action.target, ctx);
    case "write":
      if (tool !== "Write" && tool !== "Edit") return false;
      return matchPathRule(rule, action.target, ctx);
    case "webfetch":
      if (tool !== "WebFetch") return false;
      if (!rule.pattern) return true;
      return matchDomainPattern(rule.pattern, action.domain ?? action.target);
    case "mcp":
      return matchMcpRule(rule, action);
  }
}

function doesClaudeRuleSubsume(
  broader: PermissionRule,
  narrower: PermissionRule,
  ctx: DiscoveryContext,
): boolean {
  const bTool = broader.tool ?? "";
  const nTool = narrower.tool ?? "";

  const toolCompatible =
    bTool === nTool || (isEditOrWrite(bTool) && isEditOrWrite(nTool));

  if (!toolCompatible) {
    // Handle mcp__server__* shadowing mcp__server__tool
    if (bTool.startsWith("mcp__") && nTool.startsWith("mcp__")) {
      if (bTool.endsWith("__*") && nTool.startsWith(bTool.slice(0, -1))) return true;
      if (!bTool.slice("mcp__".length).includes("__") && nTool.startsWith(bTool + "__")) {
        return true;
      }
      return matchGlob(bTool, nTool, { crossSlash: true });
    }
    return false;
  }

  // Bare tool (e.g. "Bash") subsumes everything for that tool
  if (!broader.pattern) return true;
  const bPat = broader.pattern.trim();
  if (bPat === "*" || bPat === ":*") return true;

  if (!narrower.pattern) return false;
  const nPat = narrower.pattern.trim();
  if (bPat === nPat) return true;

  if (bTool === "Bash") {
    const bIsWild = bPat.endsWith("*") || bPat.endsWith(":*");
    const nIsWild = nPat.endsWith("*") || nPat.endsWith(":*");
    if (nIsWild && !bIsWild) return false;
    const probe = nPat.replace(/\s*:\*$/, "").replace(/\s*\*$/, "").trim();
    if (!probe) return false;
    if (matchClaudeBashSpecifier(bPat, probe)) {
      if (bPat.endsWith(":*") || bPat.endsWith(" *")) {
        // Ensure prefix is truly broader or equal when narrower also has wildcard
        return true;
      }
      return matchClaudeBashSpecifier(bPat, nPat);
    }
    return false;
  }

  if (bTool === "Read" || isEditOrWrite(bTool)) {
    const bResolved = resolvePathForRule(bPat, broader.span.file, ctx);
    const nResolved = resolvePathForRule(nPat, narrower.span.file, ctx);
    const ci = ctx.platform === "win32";
    const bCmp = ci ? bResolved.toLowerCase() : bResolved;
    const nCmp = ci ? nResolved.toLowerCase() : nResolved;
    if (bCmp === nCmp) return true;
    if (bCmp.endsWith("/**")) {
      const prefix = bCmp.slice(0, -3);
      if (nCmp === prefix || nCmp.startsWith(prefix + "/")) return true;
    }
    if (bCmp.includes("*") && !nCmp.includes("**")) {
      return matchGlob(bCmp, nCmp, { crossSlash: false });
    }
    if (bCmp.includes("**")) {
      return matchGlob(bCmp, nCmp, { crossSlash: false });
    }
    return false;
  }

  if (bTool === "WebFetch") {
    return matchDomainPattern(bPat, nPat.replace(/^domain:/i, ""));
  }

  if (bTool === "Mcp") {
    return matchGlob(bPat, nPat, { crossSlash: true });
  }

  return false;
}

function getClaudeToolNamesForAction(action: CanonicalAction): string[] {
  switch (action.kind) {
    case "shell":
      return ["Bash"];
    case "read":
      return ["Read"];
    case "write":
      return ["Write", "Edit"];
    case "webfetch":
      return ["WebFetch"];
    case "mcp":
      return [normalizeMcpCandidate(action).fullName];
  }
}

function extractHookScriptPath(
  command: string | undefined,
  configFile: string,
  ctx: DiscoveryContext,
): string | undefined {
  if (!command) return undefined;
  let cmd = command.trim();
  if (!cmd) return undefined;

  // Replace Claude project dir env placeholders
  const normProj = ctx.projectDir.replace(/\\/g, "/");
  cmd = cmd.replace(/\$\{CLAUDE_PROJECT_DIR\}|\$CLAUDE_PROJECT_DIR|%CLAUDE_PROJECT_DIR%/g, normProj);

  // Tokenize keeping quotes
  const tokens: string[] = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(cmd)) !== null) {
    tokens.push(m[1] ?? m[2] ?? m[3] ?? "");
  }
  if (tokens.length === 0) return undefined;

  const firstBase = path.basename(tokens[0]!).toLowerCase();
  const isInterpreter = /^(bash|sh|zsh|dash|node|python|python3|pwsh|powershell|cmd)(\.exe)?$/.test(
    firstBase,
  );

  let candidate: string | undefined;
  if (isInterpreter) {
    const fileFlagIdx = tokens.findIndex(
      (tok, idx) => idx > 0 && (tok === "-File" || tok === "-f"),
    );
    if (fileFlagIdx > 0) {
      candidate = tokens[fileFlagIdx + 1];
    } else {
      const isCmd = firstBase === "cmd" || firstBase === "cmd.exe";
      for (let i = 1; i < tokens.length; i++) {
        const tok = tokens[i]!;
        const lowerTok = tok.toLowerCase();
        if (lowerTok === "-c" || lowerTok === "-command" || lowerTok === "/c" || lowerTok === "/k") {
          // Inline command, not a script file path
          return undefined;
        }
        if (tok.startsWith("-")) continue;
        if (isCmd && /^\/[a-z]/i.test(tok)) continue;
        candidate = tok;
        break;
      }
    }
  } else {
    candidate = tokens[0];
  }

  if (!candidate) return undefined;
  const looksLikeScript =
    /\.(sh|bash|ps1|py|js|mjs|cjs|ts|cmd|bat)$/i.test(candidate) ||
    candidate.startsWith("./") ||
    candidate.startsWith(".\\") ||
    candidate.startsWith("/") ||
    candidate.startsWith("~/") ||
    /^[A-Za-z]:[\\/]/.test(candidate);

  if (!looksLikeScript) return undefined;

  if (candidate.startsWith("~/")) {
    return path.join(ctx.homeDir, candidate.slice(2));
  }
  if (path.isAbsolute(candidate) || /^[A-Za-z]:[\\/]/.test(candidate)) {
    return candidate;
  }
  const baseFromProject = path.resolve(ctx.projectDir, candidate);
  if (fs.existsSync(baseFromProject)) return baseFromProject;
  const baseFromConfig = path.resolve(path.dirname(configFile), candidate);
  if (fs.existsSync(baseFromConfig)) return baseFromConfig;
  return baseFromProject;
}

function parseHooksFromAst(
  hooksObj: Record<string, unknown>,
  ast: JsonAstNode | undefined,
  raw: string,
  filePath: string,
  scope: ConfigLayerScope,
): HookDefinition[] {
  const result: HookDefinition[] = [];
  for (const [eventName, groups] of Object.entries(hooksObj)) {
    if (!Array.isArray(groups)) continue;
    groups.forEach((group, groupIdx) => {
      if (!isObject(group)) return;
      const matcher = typeof group.matcher === "string" ? group.matcher : undefined;
      const innerHooks = Array.isArray(group.hooks) ? group.hooks : [];
      innerHooks.forEach((h, hookIdx) => {
        if (!isObject(h)) return;
        const span = findJsonSpan(
          ast,
          ["hooks", eventName, groupIdx, "hooks", hookIdx],
          raw,
          filePath,
        );
        result.push({
          id: `claude:${scope}:${eventName}:${groupIdx}:${hookIdx}`,
          agent: "claude-code",
          scope,
          event: eventName,
          matcher,
          type: normalizeHookType(h.type),
          command: typeof h.command === "string" ? h.command : undefined,
          shell: normalizeShellType(h.shell),
          timeoutSec: typeof h.timeout === "number" ? h.timeout : undefined,
          enabled: true,
          span,
          configFile: filePath,
          raw: h,
        });
      });
    });
  }
  return result;
}

function evaluateSingleAction(
  config: LoadedAgentConfig,
  action: CanonicalAction,
  ctx: DiscoveryContext,
): {
  decision: Decision;
  matchedRule?: PermissionRule;
  reason: string;
  trace: EvaluationTraceStep[];
} {
  const trace: EvaluationTraceStep[] = [];
  const matched: PermissionRule[] = [];

  for (const rule of config.rules) {
    const isMatch = matchClaudeRule(rule, action, ctx);
    trace.push({
      ruleRaw: rule.raw,
      effect: rule.effect,
      scope: rule.scope,
      span: rule.span,
      matched: isMatch,
      won: false,
      note: isMatch && rule.shadowedBy ? `shadowed by ${rule.shadowedBy.raw}` : undefined,
    });
    if (isMatch) {
      matched.push(rule);
    }
  }

  if (matched.length > 0) {
    matched.sort((a, b) => {
      const rankDiff = DECISION_RANK[b.effect] - DECISION_RANK[a.effect];
      if (rankDiff !== 0) return rankDiff;
      return (b.priority ?? 0) - (a.priority ?? 0);
    });
    const winner = matched[0]!;
    for (const step of trace) {
      if (
        step.matched &&
        step.ruleRaw === winner.raw &&
        step.span.file === winner.span.file &&
        step.span.line === winner.span.line &&
        step.span.column === winner.span.column
      ) {
        step.won = true;
        break;
      }
    }
    return {
      decision: winner.effect,
      matchedRule: winner,
      reason: `Matched ${winner.scope} ${winner.effect} rule: ${winner.raw}`,
      trace,
    };
  }

  // Fallback to defaultMode
  const defaultMode = config.defaultMode;
  if (defaultMode === "bypassPermissions") {
    return {
      decision: "allow",
      reason: "No rule matched; defaultMode is bypassPermissions",
      trace,
    };
  }
  if (defaultMode === "dontAsk") {
    return {
      decision: "deny",
      reason: "No rule matched; defaultMode is dontAsk",
      trace,
    };
  }
  if (defaultMode === "acceptEdits" && action.kind === "write") {
    return {
      decision: "allow",
      reason: "No rule matched; defaultMode is acceptEdits (allows write)",
      trace,
    };
  }

  if (action.kind === "read") {
    const resolvedTarget = resolveActionTargetPath(
      action.target,
      ctx.projectDir,
      ctx.homeDir,
      ctx.platform,
    );
    const meta = config.metadata as unknown as ClaudeMetadata;
    const allowedDirs = [ctx.projectDir, ...(meta.additionalDirectories ?? [])];
    if (allowedDirs.some((d) => isInsideDir(resolvedTarget, d, ctx.platform))) {
      return {
        decision: "allow",
        reason: "No rule matched; read target is inside project or additionalDirectories",
        trace,
      };
    }
    return {
      decision: "ask",
      reason: "No rule matched; read target is outside project directory",
      trace,
    };
  }

  return {
    decision: "ask",
    reason: `No rule matched; default fallback for ${action.kind} is ask`,
    trace,
  };
}

function matchHooks(
  config: LoadedAgentConfig,
  action: CanonicalAction,
): StaticHookMatch[] {
  const toolNames = getClaudeToolNamesForAction(action);
  const relevantEvents = new Set(["PreToolUse", "PermissionRequest", "PostToolUse"]);
  const matches: StaticHookMatch[] = [];

  for (const hook of config.hooks) {
    if (!relevantEvents.has(hook.event)) continue;
    if (hook.enabled === false) {
      matches.push({
        hook,
        matched: false,
        reason: "disabled by allowManagedHooksOnly",
      });
      continue;
    }
    if (!hook.matcher || hook.matcher === "*") {
      matches.push({
        hook,
        matched: true,
        reason: `${hook.event} wildcard matcher matches ${toolNames.join(", ")}`,
      });
      continue;
    }
    try {
      const re = new RegExp(hook.matcher);
      const hit = toolNames.find((t) => re.test(t));
      matches.push({
        hook,
        matched: Boolean(hit),
        reason: hit
          ? `${hook.event} matcher /${hook.matcher}/ matched tool ${hit}`
          : `${hook.event} matcher /${hook.matcher}/ did not match ${toolNames.join(", ")}`,
      });
    } catch {
      matches.push({
        hook,
        matched: false,
        reason: `Invalid matcher regex: ${hook.matcher}`,
      });
    }
  }
  return matches;
}

export const claudeCodeAdapter: AgentAdapter = {
  id: "claude-code",
  displayName: "Claude Code",
  precedenceModel:
    "deny > ask > allow across all loaded layers (managed > cli > project-local > project > user)",

  load(ctx: DiscoveryContext): LoadedAgentConfig {
    const layers: DiscoveredLayer[] = [];
    const rules: PermissionRule[] = [];
    const hooks: HookDefinition[] = [];
    const staticFindings: AuditFinding[] = [];
    const metadata: ClaudeMetadata = {
      additionalDirectories: [],
      allowManagedHooksOnly: false,
    };

    const candidates: Array<{ scope: ConfigLayerScope; filePath: string; precedence: number }> = [];

    if (ctx.includeSystem !== false) {
      const managed = getClaudeManagedPaths(ctx);
      candidates.push({ scope: "managed", filePath: managed.primary, precedence: 500 });
      if (ctx.platform === "win32" && managed.legacyWindows && fs.existsSync(managed.legacyWindows)) {
        layers.push({
          agent: "claude-code",
          scope: "managed",
          path: managed.legacyWindows,
          exists: true,
          loaded: false,
          format: "json",
          precedence: 500,
          skippedReason: "legacy Windows ProgramData path is not read by Claude Code",
        });
        staticFindings.push({
          ruleId: "claude-legacy-windows-managed",
          severity: "warning",
          agent: "claude-code",
          category: "silent-ignore",
          message: `Legacy Windows managed settings at ${managed.legacyWindows} are ignored by Claude Code.`,
          span: { file: managed.legacyWindows, line: 1, column: 1 },
          help: "Move managed-settings.json to C:\\Program Files\\ClaudeCode\\managed-settings.json.",
        });
      }
    }

    if (ctx.cliSettingsPath) {
      candidates.push({
        scope: "cli",
        filePath: path.resolve(ctx.cliSettingsPath),
        precedence: 400,
      });
    }

    candidates.push(
      {
        scope: "project-local",
        filePath: path.join(ctx.projectDir, ".claude", "settings.local.json"),
        precedence: 300,
      },
      {
        scope: "project",
        filePath: path.join(ctx.projectDir, ".claude", "settings.json"),
        precedence: 200,
      },
      {
        scope: "user",
        filePath: path.join(ctx.homeDir, ".claude", "settings.json"),
        precedence: 100,
      },
    );

    let defaultMode: string | undefined;
    let detected = false;
    let ruleSeq = 0;

    for (const cand of candidates) {
      const exists = fs.existsSync(cand.filePath);
      if (!exists) {
        layers.push({
          agent: "claude-code",
          scope: cand.scope,
          path: cand.filePath,
          exists: false,
          loaded: false,
          format: "json",
          precedence: cand.precedence,
        });
        continue;
      }

      detected = true;
      let raw: string;
      try {
        raw = fs.readFileSync(cand.filePath, "utf8");
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        layers.push({
          agent: "claude-code",
          scope: cand.scope,
          path: cand.filePath,
          exists: true,
          loaded: false,
          format: "json",
          precedence: cand.precedence,
          parseError: msg,
        });
        staticFindings.push({
          ruleId: "claude-read-error",
          severity: "error",
          agent: "claude-code",
          category: "silent-ignore",
          message: `Failed to read ${cand.filePath}: ${msg}`,
          span: { file: cand.filePath, line: 1, column: 1 },
        });
        continue;
      }

      const parsed = parseJsonWithLocations(raw, { jsonc: false });
      if (parsed.error || !isObject(parsed.data)) {
        const errMsg = parsed.error
          ? `${parsed.error.message} at ${parsed.error.line}:${parsed.error.column}`
          : "Root JSON value must be an object";
        layers.push({
          agent: "claude-code",
          scope: cand.scope,
          path: cand.filePath,
          exists: true,
          loaded: false,
          format: "json",
          precedence: cand.precedence,
          parseError: errMsg,
        });
        staticFindings.push({
          ruleId: "claude-parse-error",
          severity: "error",
          agent: "claude-code",
          category: "silent-ignore",
          message: `Invalid Claude Code settings JSON: ${errMsg}`,
          span: {
            file: cand.filePath,
            line: parsed.error?.line ?? 1,
            column: parsed.error?.column ?? 1,
          },
        });
        continue;
      }

      layers.push({
        agent: "claude-code",
        scope: cand.scope,
        path: cand.filePath,
        exists: true,
        loaded: true,
        format: "json",
        precedence: cand.precedence,
      });

      const data = parsed.data;
      if (data.allowManagedHooksOnly === true && !metadata.allowManagedHooksOnly) {
        metadata.allowManagedHooksOnly = true;
        metadata.allowManagedHooksOnlySpan = findJsonSpan(
          parsed.ast,
          ["allowManagedHooksOnly"],
          raw,
          cand.filePath,
        );
      }

      if (isObject(data.permissions)) {
        const perms = data.permissions;
        if (typeof perms.defaultMode === "string" && defaultMode === undefined) {
          defaultMode = perms.defaultMode;
          metadata.defaultModeSpan = findJsonSpan(
            parsed.ast,
            ["permissions", "defaultMode"],
            raw,
            cand.filePath,
          );
        }

        if (Array.isArray(perms.additionalDirectories)) {
          for (const dir of perms.additionalDirectories) {
            if (typeof dir === "string" && dir.trim()) {
              metadata.additionalDirectories.push(
                resolveActionTargetPath(dir, ctx.projectDir, ctx.homeDir, ctx.platform),
              );
            }
          }
        }

        for (const effect of ["deny", "ask", "allow"] as const) {
          const list = perms[effect];
          if (!Array.isArray(list)) continue;
          list.forEach((entry, idx) => {
            if (typeof entry !== "string") return;
            const parsedRule = parseClaudeRuleString(entry);
            const span = findJsonSpan(
              parsed.ast,
              ["permissions", effect, idx],
              raw,
              cand.filePath,
            );
            rules.push({
              id: `claude:${cand.scope}:${effect}:${ruleSeq++}`,
              agent: "claude-code",
              scope: cand.scope,
              effect,
              raw: entry,
              tool: parsedRule.tool,
              pattern: parsedRule.pattern,
              priority: cand.precedence,
              span,
            });
          });
        }
      }

      if (isObject(data.hooks)) {
        hooks.push(...parseHooksFromAst(data.hooks, parsed.ast, raw, cand.filePath, cand.scope));
      }
    }

    // Apply allowManagedHooksOnly to non-managed hooks
    if (metadata.allowManagedHooksOnly) {
      let disabledCount = 0;
      for (const hook of hooks) {
        if (hook.scope !== "managed") {
          hook.enabled = false;
          disabledCount++;
        }
      }
      if (disabledCount > 0) {
        staticFindings.push({
          ruleId: "claude-managed-hooks-only",
          severity: "warning",
          agent: "claude-code",
          category: "silent-ignore",
          message: `allowManagedHooksOnly is true; ${disabledCount} non-managed hook(s) are shadowed and will not execute.`,
          span: metadata.allowManagedHooksOnlySpan,
          help: "Remove allowManagedHooksOnly or move required hooks into managed-settings.json.",
        });
      }
    }

    // Detect allow rules shadowed by deny rules
    const denyRules = rules.filter((r) => r.effect === "deny");
    for (const allowRule of rules) {
      if (allowRule.effect !== "allow") continue;
      const blocker = denyRules.find((d) => doesClaudeRuleSubsume(d, allowRule, ctx));
      if (blocker) {
        allowRule.shadowedBy = {
          ruleId: blocker.id,
          raw: blocker.raw,
          reason: `deny rule ${blocker.raw} (${blocker.scope}) overrides allow rule ${allowRule.raw} (${allowRule.scope})`,
          span: blocker.span,
        };
      }
    }

    return {
      agent: "claude-code",
      displayName: this.displayName,
      detected,
      precedenceModel: this.precedenceModel,
      defaultMode,
      layers,
      rules,
      hooks,
      staticFindings,
      metadata: metadata as unknown as Record<string, unknown>,
    };
  },

  evaluate(
    config: LoadedAgentConfig,
    action: CanonicalAction,
    ctx: DiscoveryContext,
  ): EvaluationResult {
    const matchingHooks = matchHooks(config, action);

    if (action.kind === "shell") {
      const parts = splitCompoundShellCommand(action.target);
      if (parts.length > 1) {
        const subEvaluations = parts.map((subcommand) => {
          const subRes = evaluateSingleAction(
            config,
            { ...action, target: subcommand, raw: subcommand },
            ctx,
          );
          return {
            subcommand,
            decision: subRes.decision,
            matchedRule: subRes.matchedRule,
            reason: subRes.reason,
            trace: subRes.trace,
          };
        });
        const sorted = [...subEvaluations].sort(
          (a, b) => DECISION_RANK[b.decision] - DECISION_RANK[a.decision],
        );
        const strictest = sorted[0]!;
        const combinedTrace = subEvaluations.flatMap((s) => s.trace);
        return {
          agent: this.id,
          displayName: this.displayName,
          detected: config.detected,
          action,
          decision: strictest.decision,
          reason: `Compound command (${parts.length} parts); strictest subcommand "${strictest.subcommand}" -> ${strictest.decision} (${strictest.reason})`,
          matchedRule: strictest.matchedRule,
          subEvaluations: subEvaluations.map(({ trace: _t, ...rest }) => rest),
          matchingHooks,
          trace: combinedTrace,
        };
      }
    }

    const single = evaluateSingleAction(config, action, ctx);
    return {
      agent: this.id,
      displayName: this.displayName,
      detected: config.detected,
      action,
      decision: single.decision,
      reason: single.reason,
      matchedRule: single.matchedRule,
      matchingHooks,
      trace: single.trace,
    };
  },

  audit(config: LoadedAgentConfig, ctx: DiscoveryContext): AuditFinding[] {
    const findings: AuditFinding[] = [...config.staticFindings];
    const meta = config.metadata as unknown as ClaudeMetadata;
    const normHomeSettings = normalizePath(path.join(ctx.homeDir, ".claude", "settings.json"), {
      lowerCase: ctx.platform === "win32",
    });

    if (config.defaultMode === "bypassPermissions") {
      findings.push({
        ruleId: "claude-bypass-mode",
        severity: "error",
        agent: "claude-code",
        category: "precedence",
        message: 'permissions.defaultMode is set to "bypassPermissions", allowing all unmatched tool calls without prompting.',
        span: meta.defaultModeSpan,
        help: 'Use "default" or "acceptEdits" with explicit allow rules instead of "bypassPermissions".',
      });
    }

    for (const rule of config.rules) {
      // Shadowed allow check
      if (rule.effect === "allow" && rule.shadowedBy) {
        const shadowRel = displayRelativePath(
          rule.shadowedBy.span.file,
          ctx.projectDir,
          ctx.homeDir,
        );
        findings.push({
          ruleId: "claude-deny-shadowed-allow",
          severity: "warning",
          agent: "claude-code",
          category: "precedence",
          message: `Allow rule "${rule.raw}" is shadowed by deny rule "${rule.shadowedBy.raw}" (${shadowRel}:${rule.shadowedBy.span.line}).`,
          span: rule.span,
          evidence: rule.shadowedBy.reason,
          help: "In Claude Code, deny rules always beat allow rules across all settings layers.",
        });
      }

      // Path anchor check
      if (
        (rule.tool === "Read" || rule.tool === "Edit" || rule.tool === "Write") &&
        rule.pattern &&
        rule.pattern.startsWith("/") &&
        !rule.pattern.startsWith("//")
      ) {
        const lowerPat = rule.pattern.toLowerCase();
        const isObviousSystemPath =
          SYSTEM_EXACT.has(lowerPat) || SYSTEM_PREFIXES.some((p) => lowerPat.startsWith(p));
        const ruleFileNorm = normalizePath(rule.span.file, {
          lowerCase: ctx.platform === "win32",
        });
        const isUserGlobalSettings = rule.scope === "user" && ruleFileNorm === normHomeSettings;
        if (isObviousSystemPath || isUserGlobalSettings) {
          const anchorDir = resolveClaudePathPattern(
            rule.pattern,
            rule.span.file,
            ctx.projectDir,
            ctx.homeDir,
          ).anchorDir;
          findings.push({
            ruleId: "claude-path-anchor",
            severity: "warning",
            agent: "claude-code",
            category: "path-anchor",
            message: isUserGlobalSettings
              ? `Rule "${rule.raw}" uses single leading "/" inside global ~/.claude/settings.json, which anchors to "${anchorDir}" instead of the project root or filesystem root.`
              : `Rule "${rule.raw}" uses single leading "/" for a system-like path, which anchors to "${anchorDir}" instead of filesystem root.`,
            span: rule.span,
            help: `Use "//${rule.pattern.slice(1)}" for an absolute filesystem path, or "./${rule.pattern.slice(1)}" for a project-relative path.`,
          });
        }
      }

      // Bash wildcard checks
      if (rule.tool === "Bash" && rule.pattern) {
        const pat = rule.pattern.trim();
        if (pat.length > 1 && /[^\s:/*]\*$/.test(pat)) {
          const base = pat.slice(0, -1);
          const denyExample = /--force$/.test(base)
            ? `"${base}-with-lease"`
            : `"${base}extra"`;
          findings.push({
            ruleId: "claude-bash-nospace-wildcard",
            severity: "warning",
            agent: "claude-code",
            category: "wildcard",
            message:
              rule.effect === "deny"
                ? `Deny rule "${rule.raw}" has no space before trailing "*", so it may over-block unintended prefixed flags or commands (e.g. ${denyExample}).`
                : `Rule "${rule.raw}" has no space before trailing "*", so it also matches unintended prefixed commands (e.g. "${base}extra").`,
            span: rule.span,
            help: `Insert a space before "*" (e.g. "Bash(${base} *)") or use ":*" for word-boundary matching.`,
          });
        }
        if (/\*\s+\S/.test(pat)) {
          findings.push({
            ruleId: "claude-bash-mid-wildcard",
            severity: "warning",
            agent: "claude-code",
            category: "wildcard",
            message: `Rule "${rule.raw}" places "*" before another token, allowing injected flags or subcommands between them.`,
            span: rule.span,
            help: "Avoid mid-command wildcards; enumerate explicit safe subcommands or enforce validation in a PreToolUse hook.",
          });
        }
      }
    }

    // Static checks on referenced hook scripts
    for (const hook of config.hooks) {
      if (hook.type !== "command" || !hook.command) continue;
      const scriptPath = extractHookScriptPath(hook.command, hook.configFile, ctx);
      if (!scriptPath) continue;

      if (!fs.existsSync(scriptPath)) {
        findings.push({
          ruleId: "claude-missing-hook-script",
          severity: "error",
          agent: "claude-code",
          category: "hook-safety",
          message: `Hook (${hook.event}) references missing script file: ${scriptPath}`,
          span: hook.span,
          help: "Create the missing script or fix the path in hooks configuration.",
        });
        continue;
      }

      let rawBuf: Buffer;
      try {
        const stat = fs.statSync(scriptPath);
        if (!stat.isFile() || stat.size > MAX_HOOK_SCRIPT_BYTES) continue;
        rawBuf = fs.readFileSync(scriptPath);
      } catch {
        continue;
      }
      const text = rawBuf.toString("utf8");
      const scriptDisplay = displayRelativePath(scriptPath, ctx.projectDir, ctx.homeDir);
      const firstLineEnd = text.indexOf("\n");
      const hasCrLfShebang =
        text.startsWith("#!") && firstLineEnd > 0 && text[firstLineEnd - 1] === "\r";

      if (hasCrLfShebang) {
        findings.push({
          ruleId: "claude-windows-crlf-hook",
          severity: "warning",
          agent: "claude-code",
          category: "windows",
          message: `Shell hook script ${scriptDisplay} contains CRLF line endings in its shebang, which breaks execution under bash/sh.`,
          span: hook.span,
          help: "Convert the script to LF line endings (e.g. gitattributes `*.sh text eol=lf`).",
        });
      }

      const codeText = stripScriptComments(text, inferScriptExt(scriptPath, text));

      if (
        (hook.event === "Stop" || hook.event === "SubagentStop") &&
        !codeText.includes("stop_hook_active")
      ) {
        findings.push({
          ruleId: "claude-stop-loop-risk",
          severity: "warning",
          agent: "claude-code",
          category: "stop-loop",
          message: `${hook.event} hook script ${scriptDisplay} does not reference "stop_hook_active", risking an infinite stop loop.`,
          span: hook.span,
          help: "Read stdin JSON and exit 0 immediately when input.stop_hook_active is true.",
        });
      }

      if (hook.event === "PreToolUse") {
        const hasTopLevelDecision = /["']decision["']\s*:/.test(codeText);
        const hasHookSpecificDecision =
          codeText.includes("permissionDecision") || codeText.includes("hookSpecificOutput");
        if (hasTopLevelDecision && !hasHookSpecificDecision) {
          findings.push({
            ruleId: "claude-deprecated-hook-decision",
            severity: "warning",
            agent: "claude-code",
            category: "deprecated",
            message: `PreToolUse hook script ${scriptDisplay} appears to emit top-level "decision" without hookSpecificOutput.permissionDecision.`,
            span: hook.span,
            help: 'Migrate PreToolUse output to {"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow|deny|ask"}}.',
          });
        }
      }
    }

    return findings;
  },
};
