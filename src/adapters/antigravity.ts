import fs from "node:fs";
import path from "node:path";
import type {
  ActionKind,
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
  PlatformKind,
  SourceSpan,
  StaticHookMatch,
} from "../types.js";
import type { AgentAdapter } from "./types.js";
import { matchGlob, normalizePath, resolveActionTargetPath } from "../utils/glob.js";
import {
  findJsonSpan,
  getJsonNodeAtPath,
  nodeToSpan,
  parseJsonWithLocations,
  type JsonAstNode,
} from "../utils/json-loc.js";
import { getAntigravityPaths } from "../utils/paths.js";

const TOOL_HOOK_EVENTS = new Set(["PreToolUse", "PostToolUse"]);
const NON_TOOL_HOOK_EVENTS = new Set([
  "SessionStart",
  "UserPromptSubmit",
  "PreInvocation",
  "PostInvocation",
  "Stop",
]);

const DESTRUCTIVE_SHELL_RE =
  /\b(rm|rmdir|del|rd|remove-item|format|mkfs|dd|shutdown|reboot|sudo|chmod\s+777|drop\s+table|drop\s+database|truncate\s+table)\b|\bgit\s+(?:reset\s+--hard|clean\s+-[a-z]*f)\b|\bgit\s+push\b[^;&|\n]*(?:\s|^)(?:-f|--force)\b/i;

const SENSITIVE_PATH_RE =
  /(^|\/)(\.env(\..+)?|\.git(\/|$)|id_rsa|id_ed25519|credentials(\.json)?|secrets?(\/|$)|\.ssh(\/|$)|\.aws(\/|$))/i;

interface HooksInSettingsMeta {
  file: string;
  span: SourceSpan;
}

interface WrongHooksRootMeta {
  file: string;
  span: SourceSpan;
}

interface MatcherOnNonToolMeta {
  file: string;
  groupName: string;
  event: string;
  span: SourceSpan;
}

interface ParsedRuleEntry {
  tool?: string;
  pattern?: string;
  raw: string;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseAntigravityRule(raw: string): ParsedRuleEntry {
  const trimmed = raw.trim();
  const match = /^([A-Za-z][A-Za-z0-9_-]*)\((.*)\)$/.exec(trimmed);
  if (!match) {
    return { raw: trimmed };
  }
  return {
    tool: match[1]!.toLowerCase(),
    pattern: match[2]!.trim(),
    raw: trimmed,
  };
}

function normalizePreset(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  const lower = trimmed.toLowerCase();
  if (lower === "turbo") return "Turbo";
  if (lower === "auto") return "Auto";
  if (lower === "request review" || lower === "request-review" || lower === "request_review") {
    return "Request Review";
  }
  return trimmed;
}

function readTextSafe(filePath: string): { ok: true; text: string } | { ok: false; error: string } {
  try {
    return { ok: true, text: fs.readFileSync(filePath, "utf8") };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

function isInsideWorkspace(targetPath: string, ctx: DiscoveryContext): boolean {
  const caseInsensitive = ctx.platform === "win32";
  const absTarget = resolveActionTargetPath(targetPath, ctx.projectDir, ctx.homeDir, ctx.platform);
  const normTarget = normalizePath(absTarget, {
    stripDrive: true,
    lowerCase: caseInsensitive,
  }).replace(/\/$/, "");
  const normProject = normalizePath(ctx.projectDir, {
    stripDrive: true,
    lowerCase: caseInsensitive,
  }).replace(/\/$/, "");
  return normTarget === normProject || normTarget.startsWith(normProject + "/");
}

function isRelativeLike(p: string): boolean {
  return !p.startsWith("/") && !/^[A-Za-z]:[\\/]/.test(p) && !p.startsWith("~/") && p !== "~";
}

function stripLeadingDotSlash(p: string): string {
  let out = p;
  while (out.startsWith("./")) {
    out = out.slice(2);
  }
  return out;
}

function expandHomeAndNormalizeFilePattern(pattern: string, homeDir: string): string {
  const trimmed = pattern.trim();
  const expanded =
    trimmed === "~"
      ? homeDir
      : trimmed.startsWith("~/") || trimmed.startsWith("~\\")
        ? `${homeDir}/${trimmed.slice(2)}`
        : trimmed;
  const norm = normalizePath(expanded, { stripDrive: true });
  return isRelativeLike(trimmed) ? stripLeadingDotSlash(norm) : norm;
}

function matchAntigravityFilePattern(
  rawPattern: string,
  target: string,
  ctx: DiscoveryContext,
): boolean {
  const caseInsensitive = ctx.platform === "win32";
  let normPat = expandHomeAndNormalizeFilePattern(rawPattern, ctx.homeDir);
  if (normPat.endsWith("/")) {
    normPat = `${normPat}**`;
  }

  const normRawTarget = normalizePath(target, { stripDrive: true });
  const absTarget = resolveActionTargetPath(target, ctx.projectDir, ctx.homeDir, ctx.platform);
  const normAbsTarget = normalizePath(absTarget, { stripDrive: true });
  const normProject = normalizePath(ctx.projectDir, { stripDrive: true }).replace(/\/$/, "");

  const candidates = new Set<string>([normAbsTarget, normRawTarget]);

  const compareAbs = caseInsensitive ? normAbsTarget.toLowerCase() : normAbsTarget;
  const compareProj = caseInsensitive ? normProject.toLowerCase() : normProject;
  let relTarget: string | undefined;
  if (compareAbs.startsWith(compareProj + "/")) {
    relTarget = normAbsTarget.slice(normProject.length + 1);
    candidates.add(relTarget);
  } else if (isRelativeLike(target)) {
    const cleanedRel = normRawTarget.startsWith("./") ? normRawTarget.slice(2) : normRawTarget;
    candidates.add(cleanedRel);
    relTarget = cleanedRel;
  }

  const patIsRelative = isRelativeLike(rawPattern.trim());
  const relPat = patIsRelative && normPat.startsWith("./") ? normPat.slice(2) : normPat;
  const patternsToTest: string[] = patIsRelative
    ? [relPat, `${normProject}/${relPat}`]
    : [normPat];

  const hasGlob = relPat.includes("*") || relPat.includes("?");

  for (const pat of patternsToTest) {
    for (const cand of candidates) {
      if (matchGlob(pat, cand, { crossSlash: false, caseInsensitive })) {
        return true;
      }
      if (!hasGlob) {
        const cleanPat = pat.replace(/\/$/, "");
        const lhs = caseInsensitive ? cand.toLowerCase() : cand;
        const rhs = caseInsensitive ? cleanPat.toLowerCase() : cleanPat;
        if (lhs.startsWith(rhs + "/")) {
          return true;
        }
      }
    }
  }

  // Allow bare filename patterns like file(.env) to match project-root or nested .env?
  // Only check exact match against relTarget (already handled) and basename when pattern has no slash.
  if (patIsRelative && !relPat.includes("/")) {
    const base = path.posix.basename(normAbsTarget);
    if (matchGlob(relPat, base, { crossSlash: false, caseInsensitive })) {
      return true;
    }
  }

  return false;
}

function matchAntigravityCommandPattern(
  rawPattern: string,
  command: string,
  platform: PlatformKind,
): boolean {
  const pat = rawPattern.trim();
  const cmd = command.trim();
  const caseInsensitive = platform === "win32";
  if (pat === "*") return true;
  if (pat.includes("*") || pat.includes("?")) {
    return matchGlob(pat, cmd, { crossSlash: true, caseInsensitive });
  }
  return caseInsensitive ? cmd.toLowerCase() === pat.toLowerCase() : cmd === pat;
}

function matchAntigravityMcpPattern(
  rawPattern: string,
  action: CanonicalAction,
  platform: PlatformKind,
): boolean {
  const pat = rawPattern.trim();
  const caseInsensitive = platform === "win32";
  if (pat === "*") return true;

  const candidates = new Set<string>([action.target]);
  if (action.mcpServer && action.mcpTool) {
    candidates.add(`${action.mcpServer}:${action.mcpTool}`);
  }
  if (action.mcpServer && !pat.includes(":")) {
    candidates.add(action.mcpServer);
  }

  for (const cand of candidates) {
    if (pat.includes("*") || pat.includes("?")) {
      if (matchGlob(pat, cand, { crossSlash: true, caseInsensitive })) return true;
    } else if (caseInsensitive ? cand.toLowerCase() === pat.toLowerCase() : cand === pat) {
      return true;
    }
  }
  return false;
}

function ruleMatchesAction(
  rule: PermissionRule,
  action: CanonicalAction,
  ctx: DiscoveryContext,
): boolean {
  if (!rule.tool || rule.pattern === undefined) return false;
  switch (action.kind) {
    case "shell":
      return (
        rule.tool === "command" &&
        matchAntigravityCommandPattern(rule.pattern, action.target, ctx.platform)
      );
    case "read":
    case "write":
      return (
        rule.tool === "file" &&
        matchAntigravityFilePattern(rule.pattern, action.target, ctx)
      );
    case "mcp":
      return rule.tool === "mcp" && matchAntigravityMcpPattern(rule.pattern, action, ctx.platform);
    case "webfetch":
      return false;
  }
}

function doesDenyShadowAllow(
  deny: PermissionRule,
  allow: PermissionRule,
  ctx: DiscoveryContext,
): boolean {
  if (!deny.tool || !allow.tool || deny.tool !== allow.tool) return false;
  if (deny.pattern === undefined || allow.pattern === undefined) return false;

  const caseInsensitive = ctx.platform === "win32";
  const dRaw = deny.pattern.trim();
  const aRaw = allow.pattern.trim();

  if (dRaw === "*" || dRaw === "**") return true;

  if (deny.tool === "file") {
    const dNorm = expandHomeAndNormalizeFilePattern(dRaw, ctx.homeDir);
    const aNorm = expandHomeAndNormalizeFilePattern(aRaw, ctx.homeDir);
    if (caseInsensitive ? dNorm.toLowerCase() === aNorm.toLowerCase() : dNorm === aNorm) {
      return true;
    }
    const dTest = dNorm.endsWith("/") ? `${dNorm}**` : dNorm;
    if (matchGlob(dTest, aNorm, { crossSlash: false, caseInsensitive })) {
      return true;
    }
    if (!dNorm.includes("*") && !dNorm.includes("?")) {
      const cleanD = dNorm.replace(/\/$/, "");
      const lhs = caseInsensitive ? aNorm.toLowerCase() : aNorm;
      const rhs = caseInsensitive ? cleanD.toLowerCase() : cleanD;
      if (lhs.startsWith(rhs + "/")) return true;
    }
    return false;
  }

  if (deny.tool === "mcp") {
    if (caseInsensitive ? dRaw.toLowerCase() === aRaw.toLowerCase() : dRaw === aRaw) {
      return true;
    }
    if (!dRaw.includes(":") && !dRaw.includes("*") && !dRaw.includes("?")) {
      const lhs = caseInsensitive ? aRaw.toLowerCase() : aRaw;
      const rhs = caseInsensitive ? dRaw.toLowerCase() : dRaw;
      if (lhs.startsWith(rhs + ":")) return true;
    }
    return matchGlob(dRaw, aRaw, { crossSlash: true, caseInsensitive });
  }

  // command
  if (caseInsensitive ? dRaw.toLowerCase() === aRaw.toLowerCase() : dRaw === aRaw) {
    return true;
  }
  return matchGlob(dRaw, aRaw, { crossSlash: true, caseInsensitive });
}

function expandEnvRefs(token: string, ctx: DiscoveryContext): string | undefined {
  let result = token;
  if (result === "~") {
    result = ctx.homeDir;
  } else if (result.startsWith("~/") || result.startsWith("~\\")) {
    result = path.join(ctx.homeDir, result.slice(2));
  }

  result = result.replace(/\$\{HOME\}|\$HOME\b/gi, ctx.homeDir);
  result = result.replace(/%USERPROFILE%/gi, ctx.homeDir);
  result = result.replace(/\$\{PWD\}|\$PWD\b|%CD%/gi, ctx.projectDir);

  // Bail out if unresolved variable remains to avoid false positives
  if (/\$[A-Za-z_\{]|%[A-Za-z_]+%/.test(result)) {
    return undefined;
  }
  return result;
}

function tokenizeCommand(command: string): string[] {
  const tokens: string[] = [];
  let cur = "";
  let quote: '"' | "'" | undefined;

  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!;
    if (quote) {
      if (ch === quote) {
        quote = undefined;
      } else {
        cur += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (cur) {
        tokens.push(cur);
        cur = "";
      }
      continue;
    }
    cur += ch;
  }
  if (cur) tokens.push(cur);
  return tokens;
}

const SCRIPT_EXT_RE = /\.(js|mjs|cjs|ts|mts|cts|py|sh|bash|ps1|bat|cmd|rb|pl)$/i;
const INTERPRETER_NAMES = new Set([
  "node",
  "node.exe",
  "python",
  "python.exe",
  "python3",
  "python3.exe",
  "bash",
  "bash.exe",
  "sh",
  "sh.exe",
  "pwsh",
  "pwsh.exe",
  "powershell",
  "powershell.exe",
  "tsx",
  "bun",
  "ruby",
  "perl",
]);

function extractLocalScriptRef(
  command: string,
  configFile: string,
  ctx: DiscoveryContext,
): { rawRef: string; candidatePaths: string[]; resolvedExisting?: string } | undefined {
  const trimmed = command.trim();
  if (!trimmed) return undefined;
  // Skip pipelines or inline shell commands without a direct script target
  const tokens = tokenizeCommand(trimmed);
  if (tokens.length === 0) return undefined;

  let idx = 0;
  const firstBase = path.basename(tokens[0]!).toLowerCase();

  if (firstBase === "cmd" || firstBase === "cmd.exe") {
    if (tokens[1]?.toLowerCase() === "/c") {
      idx = 2;
    } else {
      return undefined;
    }
  } else if (firstBase === "deno" && tokens[1] === "run") {
    idx = 2;
  } else if (INTERPRETER_NAMES.has(firstBase)) {
    idx = 1;
  } else if (firstBase === "env" && tokens.length > 1) {
    idx = 1;
    const nextBase = path.basename(tokens[idx]!).toLowerCase();
    if (INTERPRETER_NAMES.has(nextBase)) idx++;
  }

  let scriptToken: string | undefined;
  for (let i = idx; i < tokens.length; i++) {
    const tok = tokens[i]!;
    const lower = tok.toLowerCase();
    // Inline code execution -> no script file
    if (
      lower === "-e" ||
      lower === "--eval" ||
      lower === "-c" ||
      lower === "-command" ||
      lower === "--print" ||
      lower === "-p"
    ) {
      return undefined;
    }
    if (lower === "-file" && i + 1 < tokens.length) {
      scriptToken = tokens[i + 1];
      break;
    }
    if (tok.startsWith("-")) {
      if (lower === "-executionpolicy" && i + 1 < tokens.length) {
        i++;
      }
      continue;
    }
    scriptToken = tok;
    break;
  }

  if (!scriptToken) return undefined;
  if (/^https?:\/\//i.test(scriptToken)) return undefined;

  const isPathLike =
    SCRIPT_EXT_RE.test(scriptToken) ||
    scriptToken.startsWith("./") ||
    scriptToken.startsWith("../") ||
    scriptToken.startsWith(".\\") ||
    scriptToken.startsWith("..\\") ||
    scriptToken.startsWith("/") ||
    scriptToken.startsWith("~/") ||
    /^[A-Za-z]:[\\/]/.test(scriptToken);

  if (!isPathLike) return undefined;

  const expanded = expandEnvRefs(scriptToken, ctx);
  if (!expanded) return undefined;

  const isAbs = path.isAbsolute(expanded) || /^[A-Za-z]:[\\/]/.test(expanded);
  const candidatePaths = isAbs
    ? [expanded]
    : [path.resolve(ctx.projectDir, expanded), path.resolve(path.dirname(configFile), expanded)];

  const resolvedExisting = candidatePaths.find((p) => {
    try {
      return fs.existsSync(p) && fs.statSync(p).isFile();
    } catch {
      return false;
    }
  });

  return { rawRef: scriptToken, candidatePaths, resolvedExisting };
}

function getActionToolNames(action: CanonicalAction): string[] {
  switch (action.kind) {
    case "shell":
      return ["shell", "run_command", "bash", "command", "execute_command"];
    case "read":
      return ["read", "read_file", "view_file", "file"];
    case "write":
      return ["write", "write_file", "edit_file", "edit", "file"];
    case "webfetch":
      return ["webfetch", "web_fetch", "read_url_content", "fetch"];
    case "mcp": {
      const names = ["mcp", "call_mcp_tool"];
      if (action.mcpServer && action.mcpTool) {
        names.push(`${action.mcpServer}:${action.mcpTool}`);
      }
      if (action.mcpServer) names.push(action.mcpServer);
      if (action.target) names.push(action.target);
      return names;
    }
  }
}

function matchHookMatcher(matcher: string | undefined, action: CanonicalAction): boolean {
  if (!matcher || matcher.trim() === "" || matcher.trim() === "*") return true;
  const pat = matcher.trim();
  const candidates = getActionToolNames(action);
  try {
    const re = new RegExp(pat, "i");
    return candidates.some((c) => re.test(c));
  } catch {
    return candidates.some((c) => matchGlob(pat, c, { crossSlash: true, caseInsensitive: true }));
  }
}

function isDirectInterpreterCommand(command: string | undefined): boolean {
  if (!command) return false;
  const trimmed = command.trim();
  if (!trimmed || /[;&|<>`$%]/.test(trimmed)) return false;

  const tokens: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;

  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i]!;
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle && !inDouble && /\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += ch;
  }
  if (inSingle || inDouble) return false;
  if (current.length > 0) tokens.push(current);
  if (tokens.length === 0) return false;

  const bin = path.win32.basename(tokens[0]!).toLowerCase();
  return (
    bin === "node" ||
    bin === "node.exe" ||
    bin === "python" ||
    bin === "python.exe" ||
    bin === "python3" ||
    bin === "python3.exe"
  );
}

function stripScriptComments(content: string, filePath: string): string {
  const ext = path.extname(filePath).toLowerCase();
  const isJsLike =
    ext === ".js" ||
    ext === ".mjs" ||
    ext === ".cjs" ||
    ext === ".ts" ||
    ext === ".mts" ||
    ext === ".cts";
  const isHashOnly =
    ext === ".py" ||
    ext === ".sh" ||
    ext === ".bash" ||
    ext === ".rb" ||
    ext === ".pl" ||
    ext === ".ps1";
  const allowSlashComments = isJsLike || !isHashOnly;
  const allowHashComments = isHashOnly || !isJsLike;

  let out = "";
  let i = 0;

  if (content.startsWith("#!")) {
    const nl = content.indexOf("\n");
    if (nl === -1) return "";
    out += "\n";
    i = nl + 1;
  }

  let quote: string | undefined;
  while (i < content.length) {
    const ch = content[i]!;
    const next = content[i + 1];

    if (quote) {
      out += ch;
      if (ch === "\\") {
        if (i + 1 < content.length) {
          out += content[i + 1]!;
          i += 2;
          continue;
        }
      } else if (quote.length === 3) {
        if (content.startsWith(quote, i)) {
          out += content.slice(i + 1, i + 3);
          i += 3;
          quote = undefined;
          continue;
        }
      } else if (ch === quote) {
        quote = undefined;
      }
      i++;
      continue;
    }

    if (ext === ".py" && (content.startsWith('"""', i) || content.startsWith("'''", i))) {
      quote = content.slice(i, i + 3);
      out += quote;
      i += 3;
      continue;
    }

    if (ch === '"' || ch === "'" || (isJsLike && ch === "`")) {
      quote = ch;
      out += ch;
      i++;
      continue;
    }

    if (allowSlashComments && ch === "/" && next === "/") {
      out += " ";
      i += 2;
      while (i < content.length && content[i] !== "\n") {
        i++;
      }
      continue;
    }

    if (allowSlashComments && ch === "/" && next === "*") {
      out += " ";
      i += 2;
      while (i < content.length && !(content[i] === "*" && content[i + 1] === "/")) {
        if (content[i] === "\n") out += "\n";
        i++;
      }
      i += i < content.length ? 2 : 0;
      continue;
    }

    if (allowHashComments && ch === "#") {
      out += " ";
      i++;
      while (i < content.length && content[i] !== "\n") {
        i++;
      }
      continue;
    }

    out += ch;
    i++;
  }

  return out;
}

function parseHandlerObject(
  handlerObj: Record<string, unknown>,
  meta: {
    id: string;
    scope: ConfigLayerScope;
    event: string;
    groupName: string;
    enabled: boolean;
    matcher?: string;
    configFile: string;
    span: SourceSpan;
    platform: PlatformKind;
  },
): HookDefinition {
  const rawType = typeof handlerObj.type === "string" ? handlerObj.type : "command";
  const type: HookDefinition["type"] =
    rawType === "command" ||
    rawType === "http" ||
    rawType === "mcp_tool" ||
    rawType === "prompt" ||
    rawType === "agent"
      ? rawType
      : "unknown";
  const command = typeof handlerObj.command === "string" ? handlerObj.command : undefined;
  const timeoutSec =
    typeof handlerObj.timeout === "number" && Number.isFinite(handlerObj.timeout)
      ? handlerObj.timeout
      : 30;
  const rawShell = typeof handlerObj.shell === "string" ? handlerObj.shell : undefined;
  const shell: HookDefinition["shell"] =
    rawShell === "bash" ||
    rawShell === "powershell" ||
    rawShell === "cmd" ||
    rawShell === "sh" ||
    rawShell === "default"
      ? rawShell
      : meta.platform === "win32"
        ? isDirectInterpreterCommand(command)
          ? "default"
          : "cmd"
        : "sh";

  return {
    id: meta.id,
    agent: "antigravity",
    scope: meta.scope,
    event: meta.event,
    matcher: meta.matcher,
    type,
    command,
    shell,
    timeoutSec,
    groupName: meta.groupName,
    enabled: meta.enabled,
    span: meta.span,
    configFile: meta.configFile,
    raw: handlerObj,
  };
}

function parseHooksFile(
  filePath: string,
  scope: ConfigLayerScope,
  precedence: number,
  ctx: DiscoveryContext,
  layers: DiscoveredLayer[],
  hooks: HookDefinition[],
  staticFindings: AuditFinding[],
  wrongHooksRootFiles: WrongHooksRootMeta[],
  matcherOnNonToolEvents: MatcherOnNonToolMeta[],
): void {
  const exists = fs.existsSync(filePath);
  const layer: DiscoveredLayer = {
    agent: "antigravity",
    scope,
    path: filePath,
    exists,
    loaded: false,
    format: "json",
    precedence,
  };
  layers.push(layer);
  if (!exists) return;

  const read = readTextSafe(filePath);
  if (!read.ok) {
    layer.parseError = read.error;
    return;
  }

  const parsed = parseJsonWithLocations(read.text, { jsonc: false });
  if (parsed.error || !isPlainObject(parsed.data)) {
    layer.parseError = parsed.error?.message ?? "Expected top-level JSON object";
    staticFindings.push({
      ruleId: "antigravity-parse-error",
      severity: "error",
      agent: "antigravity",
      message: `Failed to parse Antigravity hooks file: ${layer.parseError}`,
      span: {
        file: filePath,
        line: parsed.error?.line ?? 1,
        column: parsed.error?.column ?? 1,
      },
      category: "silent-ignore",
    });
    return;
  }

  layer.loaded = true;
  const rootAst = parsed.ast;

  for (const [groupName, groupVal] of Object.entries(parsed.data)) {
    if (groupName === "hooks" && isPlainObject(groupVal)) {
      wrongHooksRootFiles.push({
        file: filePath,
        span: findJsonSpan(rootAst, ["hooks"], read.text, filePath, true),
      });
      continue;
    }

    if (!isPlainObject(groupVal)) continue;
    const enabled = typeof groupVal.enabled === "boolean" ? groupVal.enabled : true;

    for (const [eventName, eventVal] of Object.entries(groupVal)) {
      if (eventName === "enabled" || !Array.isArray(eventVal)) continue;

      const isToolEvent = TOOL_HOOK_EVENTS.has(eventName);
      const isNonToolEvent = NON_TOOL_HOOK_EVENTS.has(eventName);

      eventVal.forEach((entry, entryIdx) => {
        if (!isPlainObject(entry)) return;
        const entryPath: (string | number)[] = [groupName, eventName, entryIdx];

        if (isNonToolEvent && Array.isArray(entry.hooks)) {
          matcherOnNonToolEvents.push({
            file: filePath,
            groupName,
            event: eventName,
            span: findJsonSpan(rootAst, entryPath, read.text, filePath),
          });
          const matcher = typeof entry.matcher === "string" ? entry.matcher : undefined;
          entry.hooks.forEach((nested, nestedIdx) => {
            if (!isPlainObject(nested)) return;
            hooks.push(
              parseHandlerObject(nested, {
                id: `antigravity:${groupName}:${eventName}:${entryIdx}:${nestedIdx}:${path.basename(filePath)}`,
                scope,
                event: eventName,
                groupName,
                enabled,
                matcher,
                configFile: filePath,
                span: findJsonSpan(rootAst, [...entryPath, "hooks", nestedIdx], read.text, filePath),
                platform: ctx.platform,
              }),
            );
          });
          return;
        }

        if (isToolEvent && Array.isArray(entry.hooks)) {
          const matcher = typeof entry.matcher === "string" ? entry.matcher : undefined;
          entry.hooks.forEach((nested, nestedIdx) => {
            if (!isPlainObject(nested)) return;
            hooks.push(
              parseHandlerObject(nested, {
                id: `antigravity:${groupName}:${eventName}:${entryIdx}:${nestedIdx}:${path.basename(filePath)}`,
                scope,
                event: eventName,
                groupName,
                enabled,
                matcher,
                configFile: filePath,
                span: findJsonSpan(rootAst, [...entryPath, "hooks", nestedIdx], read.text, filePath),
                platform: ctx.platform,
              }),
            );
          });
          return;
        }

        // Flat handler array (expected for non-tool events; also fallback for direct entries)
        hooks.push(
          parseHandlerObject(entry, {
            id: `antigravity:${groupName}:${eventName}:${entryIdx}:${path.basename(filePath)}`,
            scope,
            event: eventName,
            groupName,
            enabled,
            configFile: filePath,
            span: findJsonSpan(rootAst, entryPath, read.text, filePath),
            platform: ctx.platform,
          }),
        );
      });
    }
  }
}

export const antigravityAdapter: AgentAdapter = {
  id: "antigravity",
  displayName: "Google Antigravity",
  precedenceModel: "deny > ask > allow across settings; named workflow hook groups",

  load(ctx: DiscoveryContext): LoadedAgentConfig {
    const paths = getAntigravityPaths(ctx);
    const layers: DiscoveredLayer[] = [];
    const rules: PermissionRule[] = [];
    const hooks: HookDefinition[] = [];
    const staticFindings: AuditFinding[] = [];
    const hooksInSettings: HooksInSettingsMeta[] = [];
    const wrongHooksRootFiles: WrongHooksRootMeta[] = [];
    const matcherOnNonToolEvents: MatcherOnNonToolMeta[] = [];
    let preset: string | undefined;

    // 1. User settings (~/.gemini/antigravity-cli/settings.json)
    const settingsExists = fs.existsSync(paths.userSettings);
    const settingsLayer: DiscoveredLayer = {
      agent: "antigravity",
      scope: "user",
      path: paths.userSettings,
      exists: settingsExists,
      loaded: false,
      format: "json",
      precedence: 100,
    };
    layers.push(settingsLayer);

    if (settingsExists) {
      const read = readTextSafe(paths.userSettings);
      if (!read.ok) {
        settingsLayer.parseError = read.error;
      } else {
        const parsed = parseJsonWithLocations(read.text, { jsonc: false });
        if (parsed.error || !isPlainObject(parsed.data)) {
          settingsLayer.parseError = parsed.error?.message ?? "Expected top-level JSON object";
          staticFindings.push({
            ruleId: "antigravity-parse-error",
            severity: "error",
            agent: "antigravity",
            message: `Failed to parse Antigravity settings.json: ${settingsLayer.parseError}`,
            span: {
              file: paths.userSettings,
              line: parsed.error?.line ?? 1,
              column: parsed.error?.column ?? 1,
            },
            category: "silent-ignore",
          });
        } else {
          settingsLayer.loaded = true;
          const rootAst = parsed.ast;

          if (Object.prototype.hasOwnProperty.call(parsed.data, "hooks")) {
            hooksInSettings.push({
              file: paths.userSettings,
              span: findJsonSpan(rootAst, ["hooks"], read.text, paths.userSettings, true),
            });
          }

          const rawPerms = isPlainObject(parsed.data.permissions)
            ? parsed.data.permissions
            : undefined;
          preset =
            normalizePreset(parsed.data.preset) ??
            normalizePreset(parsed.data.mode) ??
            normalizePreset(rawPerms?.preset) ??
            normalizePreset(rawPerms?.mode);

          if (rawPerms) {
            const effects: Array<["deny" | "ask" | "allow", Decision]> = [
              ["deny", "deny"],
              ["ask", "ask"],
              ["allow", "allow"],
            ];
            for (const [key, effect] of effects) {
              const arr = rawPerms[key];
              if (!Array.isArray(arr)) continue;
              arr.forEach((item, idx) => {
                if (typeof item !== "string") return;
                const entry = parseAntigravityRule(item);
                const node: JsonAstNode | undefined = getJsonNodeAtPath(rootAst, [
                  "permissions",
                  key,
                  idx,
                ]);
                rules.push({
                  id: `antigravity:user:${key}:${idx}`,
                  agent: "antigravity",
                  scope: "user",
                  effect,
                  raw: entry.raw,
                  tool: entry.tool,
                  pattern: entry.pattern,
                  span: nodeToSpan(node, read.text, paths.userSettings),
                });
              });
            }
          }
        }
      }
    }

    // 2. User global hooks (~/.gemini/config/hooks.json)
    parseHooksFile(
      paths.globalHooks,
      "user",
      100,
      ctx,
      layers,
      hooks,
      staticFindings,
      wrongHooksRootFiles,
      matcherOnNonToolEvents,
    );

    // 3. Extension plugin hooks (<home>/.gemini/config/plugins/*/hooks.json), shallow 1-level scan
    if (fs.existsSync(paths.pluginsDir)) {
      try {
        const entries = fs
          .readdirSync(paths.pluginsDir, { withFileTypes: true })
          .filter((e) => e.isDirectory())
          .sort((a, b) => a.name.localeCompare(b.name));
        for (const entry of entries) {
          const pluginHooksPath = path.join(paths.pluginsDir, entry.name, "hooks.json");
          if (fs.existsSync(pluginHooksPath)) {
            parseHooksFile(
              pluginHooksPath,
              "extension",
              150,
              ctx,
              layers,
              hooks,
              staticFindings,
              wrongHooksRootFiles,
              matcherOnNonToolEvents,
            );
          }
        }
      } catch {
        // Ignore unreadable plugin directories in read-only discovery
      }
    }

    // 4. Workspace hooks (<project>/.agents/hooks.json)
    parseHooksFile(
      paths.workspaceHooks,
      "project",
      200,
      ctx,
      layers,
      hooks,
      staticFindings,
      wrongHooksRootFiles,
      matcherOnNonToolEvents,
    );

    // Detect deny-shadowed allow rules
    const denyRules = rules.filter((r) => r.effect === "deny");
    for (const rule of rules) {
      if (rule.effect !== "allow") continue;
      const blocker = denyRules.find((d) => doesDenyShadowAllow(d, rule, ctx));
      if (blocker) {
        rule.shadowedBy = {
          ruleId: blocker.id,
          raw: blocker.raw,
          reason: `Antigravity conflict precedence is deny > ask > allow; ${blocker.raw} overrides ${rule.raw}`,
          span: blocker.span,
        };
      }
    }

    return {
      agent: "antigravity",
      displayName: this.displayName,
      detected: layers.some((l) => l.exists),
      precedenceModel: this.precedenceModel,
      defaultMode: preset ?? "Request Review",
      layers,
      rules,
      hooks,
      staticFindings,
      metadata: {
        preset: preset ?? "Request Review",
        hooksInSettings,
        wrongHooksRootFiles,
        matcherOnNonToolEvents,
      },
    };
  },

  evaluate(
    config: LoadedAgentConfig,
    action: CanonicalAction,
    ctx: DiscoveryContext,
  ): EvaluationResult {
    const trace: EvaluationTraceStep[] = [];
    const matchedByEffect: Record<"deny" | "ask" | "allow", PermissionRule[]> = {
      deny: [],
      ask: [],
      allow: [],
    };

    for (const rule of config.rules) {
      const matched = ruleMatchesAction(rule, action, ctx);
      if (matched && (rule.effect === "deny" || rule.effect === "ask" || rule.effect === "allow")) {
        matchedByEffect[rule.effect].push(rule);
      }
      trace.push({
        ruleRaw: rule.raw,
        effect: rule.effect,
        scope: rule.scope,
        span: rule.span,
        matched,
        won: false,
      });
    }

    // Precedence: deny > ask > allow
    let winner: PermissionRule | undefined;
    let decision: Decision;
    let reason: string;

    if (matchedByEffect.deny.length > 0) {
      winner = matchedByEffect.deny[0];
      decision = "deny";
      reason = `Matched deny rule ${winner!.raw} (deny > ask > allow)`;
    } else if (matchedByEffect.ask.length > 0) {
      winner = matchedByEffect.ask[0];
      decision = "ask";
      reason = `Matched ask rule ${winner!.raw} (deny > ask > allow)`;
    } else if (matchedByEffect.allow.length > 0) {
      winner = matchedByEffect.allow[0];
      decision = "allow";
      reason = `Matched allow rule ${winner!.raw}`;
    } else {
      const preset =
        typeof config.metadata.preset === "string"
          ? config.metadata.preset
          : config.defaultMode ?? "Request Review";
      const fallback = evaluateFallback(preset, action, ctx);
      decision = fallback.decision;
      reason = fallback.reason;
    }

    if (winner) {
      for (const step of trace) {
        if (step.matched && step.span === winner.span && step.ruleRaw === winner.raw) {
          step.won = true;
          break;
        }
      }
    }

    const matchingHooks: StaticHookMatch[] = [];
    for (const hook of config.hooks) {
      if (hook.event !== "PreToolUse") continue;
      if (hook.enabled === false) continue;
      const matched = matchHookMatcher(hook.matcher, action);
      if (matched) {
        matchingHooks.push({
          hook,
          matched: true,
          reason: hook.matcher
            ? `PreToolUse matcher "${hook.matcher}" matches ${action.kind}`
            : `PreToolUse hook (no matcher) runs for ${action.kind}`,
        });
      }
    }

    return {
      agent: "antigravity",
      displayName: this.displayName,
      detected: config.detected,
      action,
      decision,
      reason,
      matchedRule: winner,
      matchingHooks,
      trace,
    };
  },

  audit(config: LoadedAgentConfig, ctx: DiscoveryContext): AuditFinding[] {
    const findings: AuditFinding[] = [];

    // 1. hooks key inside settings.json (silently ignored)
    const hooksInSettings = (config.metadata.hooksInSettings as HooksInSettingsMeta[] | undefined) ?? [];
    for (const item of hooksInSettings) {
      findings.push({
        ruleId: "antigravity-hooks-in-settings",
        severity: "error",
        agent: "antigravity",
        message:
          'Top-level "hooks" key in antigravity-cli/settings.json is silently ignored by Antigravity.',
        span: item.span,
        help: "Move hook definitions to <project>/.agents/hooks.json or ~/.gemini/config/hooks.json using named workflow group keys.",
        category: "silent-ignore",
      });
    }

    // 2. wrong top-level "hooks" root in hooks.json
    const wrongHooksRootFiles =
      (config.metadata.wrongHooksRootFiles as WrongHooksRootMeta[] | undefined) ?? [];
    for (const item of wrongHooksRootFiles) {
      findings.push({
        ruleId: "antigravity-wrong-hooks-root",
        severity: "error",
        agent: "antigravity",
        message:
          'hooks.json uses a top-level "hooks" key (Claude/Cursor style) instead of a named workflow group object.',
        span: item.span,
        help: 'Wrap events under a named group key, e.g. { "my-workflow-hooks": { "enabled": true, "PreToolUse": [...] } }.',
        category: "silent-ignore",
      });
    }

    // 3. matcher wrapper on non-tool event
    const matcherOnNonToolEvents =
      (config.metadata.matcherOnNonToolEvents as MatcherOnNonToolMeta[] | undefined) ?? [];
    for (const item of matcherOnNonToolEvents) {
      findings.push({
        ruleId: "antigravity-matcher-on-nontool-event",
        severity: "warning",
        agent: "antigravity",
        message: `Non-tool hook event "${item.event}" in group "${item.groupName}" uses a { matcher, hooks } wrapper instead of a flat handler array.`,
        span: item.span,
        help: `Change "${item.event}" to a flat array of handler objects: [{ "type": "command", "command": "..." }].`,
        category: "silent-ignore",
      });
    }

    // 4. Turbo mode warning
    const preset =
      typeof config.metadata.preset === "string" ? config.metadata.preset : config.defaultMode;
    if (preset === "Turbo") {
      const settingsLayer = config.layers.find((l) => l.path.endsWith("settings.json") && l.loaded);
      findings.push({
        ruleId: "antigravity-turbo-mode",
        severity: "warning",
        agent: "antigravity",
        message:
          'Antigravity preset/mode is set to "Turbo", which auto-allows unmatched commands, writes, webfetch, and MCP calls.',
        span: settingsLayer
          ? { file: settingsLayer.path, line: 1, column: 1 }
          : undefined,
        help: 'Switch preset to "Request Review" or "Auto" and add explicit deny/allow rules.',
        category: "precedence",
      });
    }

    // 5. Deny shadowed allow
    for (const rule of config.rules) {
      if (rule.effect === "allow" && rule.shadowedBy) {
        findings.push({
          ruleId: "antigravity-deny-shadowed-allow",
          severity: "warning",
          agent: "antigravity",
          message: `Allow rule "${rule.raw}" is shadowed by deny rule "${rule.shadowedBy.raw}".`,
          span: rule.span,
          help: "Remove the conflicting allow rule or narrow the deny pattern because Antigravity always applies deny > ask > allow.",
          category: "precedence",
          evidence: rule.shadowedBy.raw,
        });
      }
    }

    // 6. Hook script checks: missing script + snake_case stdin bug
    for (const hook of config.hooks) {
      if (hook.type !== "command" || !hook.command) continue;
      const scriptRef = extractLocalScriptRef(hook.command, hook.configFile, ctx);
      if (!scriptRef) continue;

      if (!scriptRef.resolvedExisting) {
        findings.push({
          ruleId: "antigravity-missing-hook-script",
          severity: "error",
          agent: "antigravity",
          message: `Hook command references missing local script "${scriptRef.rawRef}".`,
          span: hook.span,
          help: `Ensure "${scriptRef.candidatePaths[0]}" exists or update the hook command path.`,
          category: "hook-safety",
          evidence: hook.command,
        });
        continue;
      }

      if (TOOL_HOOK_EVENTS.has(hook.event)) {
        const read = readTextSafe(scriptRef.resolvedExisting);
        if (read.ok) {
          const content = stripScriptComments(read.text, scriptRef.resolvedExisting);
          const usesSnakeCase = /\b(tool_name|tool_input)\b/.test(content);
          const usesToolCall = /\btoolCall\b/.test(content);
          if (usesSnakeCase && !usesToolCall) {
            findings.push({
              ruleId: "antigravity-snakecase-stdin-bug",
              severity: "warning",
              agent: "antigravity",
              message: `Hook script "${scriptRef.rawRef}" for ${hook.event} reads snake_case tool_name/tool_input without checking toolCall.`,
              span: hook.span,
              help: "Antigravity sends camelCase payloads with toolCall.name and toolCall.args on stdin.",
              category: "silent-ignore",
              evidence: scriptRef.resolvedExisting,
            });
          }
        }
      }
    }

    return findings;
  },
};

function evaluateFallback(
  preset: string,
  action: CanonicalAction,
  ctx: DiscoveryContext,
): { decision: Decision; reason: string } {
  if (preset === "Turbo") {
    return {
      decision: "allow",
      reason: 'No matching rule; Antigravity "Turbo" preset allows by default',
    };
  }

  if (preset === "Auto") {
    if (action.kind === "read") {
      return {
        decision: "allow",
        reason: 'No matching rule; Antigravity "Auto" preset allows read actions',
      };
    }
    if (action.kind === "shell") {
      if (DESTRUCTIVE_SHELL_RE.test(action.target)) {
        return {
          decision: "ask",
          reason: 'No matching rule; Antigravity "Auto" preset asks for destructive shell commands',
        };
      }
      return {
        decision: "allow",
        reason: 'No matching rule; Antigravity "Auto" preset allows non-destructive shell commands',
      };
    }
    if (action.kind === "write") {
      const norm = normalizePath(action.target, { stripDrive: true });
      if (!isInsideWorkspace(action.target, ctx) || SENSITIVE_PATH_RE.test(norm)) {
        return {
          decision: "ask",
          reason: 'No matching rule; Antigravity "Auto" preset asks for sensitive or out-of-workspace writes',
        };
      }
      return {
        decision: "allow",
        reason: 'No matching rule; Antigravity "Auto" preset allows in-workspace writes',
      };
    }
    return {
      decision: "ask",
      reason: `No matching rule; Antigravity "Auto" preset asks for ${action.kind}`,
    };
  }

  // Default: "Request Review"
  if (action.kind === "read" && isInsideWorkspace(action.target, ctx)) {
    return {
      decision: "allow",
      reason: 'No matching rule; default "Request Review" allows in-workspace reads',
    };
  }

  return {
    decision: "ask",
    reason: `No matching rule; default "Request Review" asks for ${action.kind}`,
  };
}
