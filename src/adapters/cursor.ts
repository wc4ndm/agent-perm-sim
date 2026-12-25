import fs from "node:fs";
import path from "node:path";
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
  PlatformKind,
  SourceSpan,
  StaticHookMatch,
} from "../types.js";
import type { AgentAdapter } from "./types.js";
import {
  matchDomainPattern,
  matchGlob,
  normalizePath,
  resolveActionTargetPath,
} from "../utils/glob.js";
import {
  findJsonSpan,
  getJsonNodeAtPath,
  nodeToSpan,
  parseJsonWithLocations,
} from "../utils/json-loc.js";
import { getCursorPaths } from "../utils/paths.js";

const PERMISSION_HOOK_EVENTS = new Set([
  "beforeShellExecution",
  "beforeReadFile",
  "beforeMCPExecution",
]);

interface UnsupportedAskMeta {
  file: string;
  span: SourceSpan;
}

interface ParsedCursorRule {
  tool?: string;
  pattern?: string;
  raw: string;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readTextSafe(filePath: string): { ok: true; text: string } | { ok: false; error: string } {
  try {
    return { ok: true, text: fs.readFileSync(filePath, "utf8") };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

function parseCursorRule(raw: string): ParsedCursorRule {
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

function isInsideWorkspace(targetPath: string, ctx: DiscoveryContext): boolean {
  const caseInsensitive = ctx.platform === "win32";
  const absTarget = resolveActionTargetPath(targetPath, ctx.projectDir, ctx.homeDir, ctx.platform);
  const normTarget = normalizePath(absTarget, { lowerCase: caseInsensitive }).replace(/\/$/, "");
  const normProject = normalizePath(ctx.projectDir, { lowerCase: caseInsensitive }).replace(
    /\/$/,
    "",
  );
  return normTarget === normProject || normTarget.startsWith(normProject + "/");
}

function isRelativeLike(p: string): boolean {
  return !p.startsWith("/") && !/^[A-Za-z]:[\\/]/.test(p) && !p.startsWith("~/") && p !== "~";
}

function matchCursorShellPattern(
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
  const lhs = caseInsensitive ? cmd.toLowerCase() : cmd;
  const rhs = caseInsensitive ? pat.toLowerCase() : pat;
  return lhs === rhs || lhs.startsWith(rhs + " ");
}

function stripLeadingDotSlash(p: string): string {
  let out = p;
  while (out.startsWith("./")) {
    out = out.slice(2);
  }
  return out;
}

function expandHomePath(p: string, homeDir: string): string {
  const trimmed = p.trim();
  if (trimmed === "~") return normalizePath(homeDir);
  if (trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
    return normalizePath(`${homeDir}/${trimmed.slice(2)}`);
  }
  const norm = normalizePath(trimmed);
  return isRelativeLike(trimmed) ? stripLeadingDotSlash(norm) : norm;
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

function matchCursorPathPattern(
  rawPattern: string,
  target: string,
  ctx: DiscoveryContext,
): boolean {
  const caseInsensitive = ctx.platform === "win32";
  let normPat = expandHomePath(rawPattern, ctx.homeDir);
  if (normPat.endsWith("/")) {
    normPat = `${normPat}**`;
  }

  const normRawTarget = normalizePath(target);
  const absTarget = resolveActionTargetPath(target, ctx.projectDir, ctx.homeDir, ctx.platform);
  const normAbsTarget = normalizePath(absTarget);
  const normProject = normalizePath(ctx.projectDir).replace(/\/$/, "");

  const candidates = new Set<string>([normAbsTarget, normRawTarget]);
  const cmpAbs = caseInsensitive ? normAbsTarget.toLowerCase() : normAbsTarget;
  const cmpProj = caseInsensitive ? normProject.toLowerCase() : normProject;
  if (cmpAbs.startsWith(cmpProj + "/")) {
    candidates.add(normAbsTarget.slice(normProject.length + 1));
  } else if (isRelativeLike(target)) {
    candidates.add(normRawTarget.startsWith("./") ? normRawTarget.slice(2) : normRawTarget);
  }

  const patIsRelative = isRelativeLike(rawPattern.trim());
  const relPat = patIsRelative && normPat.startsWith("./") ? normPat.slice(2) : normPat;
  const patternsToTest = patIsRelative ? [relPat, `${normProject}/${relPat}`] : [normPat];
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
        if (lhs.startsWith(rhs + "/")) return true;
      }
    }
  }

  if (patIsRelative && !relPat.includes("/")) {
    const base = path.posix.basename(normAbsTarget);
    if (matchGlob(relPat, base, { crossSlash: false, caseInsensitive })) {
      return true;
    }
  }

  return false;
}

function matchCursorMcpPattern(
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
    if (matchGlob(pat, cand, { crossSlash: true, caseInsensitive })) {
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
        rule.tool === "shell" &&
        matchCursorShellPattern(rule.pattern, action.target, ctx.platform)
      );
    case "read":
      return (
        rule.tool === "read" &&
        matchCursorPathPattern(rule.pattern, action.target, ctx)
      );
    case "write":
      return (
        rule.tool === "write" &&
        matchCursorPathPattern(rule.pattern, action.target, ctx)
      );
    case "webfetch":
      return (
        rule.tool === "webfetch" &&
        matchDomainPattern(rule.pattern, action.domain ?? action.target)
      );
    case "mcp":
      return (
        rule.tool === "mcp" &&
        matchCursorMcpPattern(rule.pattern, action, ctx.platform)
      );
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

  if (deny.tool === "shell") {
    const lhs = caseInsensitive ? aRaw.toLowerCase() : aRaw;
    const rhs = caseInsensitive ? dRaw.toLowerCase() : dRaw;
    if (lhs === rhs || lhs.startsWith(rhs + " ")) return true;
    return matchGlob(dRaw, aRaw, { crossSlash: true, caseInsensitive });
  }

  if (deny.tool === "read" || deny.tool === "write") {
    const dNorm = expandHomePath(dRaw, ctx.homeDir);
    const aNorm = expandHomePath(aRaw, ctx.homeDir);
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

  if (deny.tool === "webfetch") {
    return matchDomainPattern(dRaw, aRaw);
  }

  if (deny.tool === "mcp") {
    const lhs = caseInsensitive ? aRaw.toLowerCase() : aRaw;
    const rhs = caseInsensitive ? dRaw.toLowerCase() : dRaw;
    if (lhs === rhs) return true;
    if (!dRaw.includes(":") && !dRaw.includes("*") && !dRaw.includes("?")) {
      if (lhs.startsWith(rhs + ":")) return true;
    }
    return matchGlob(dRaw, aRaw, { crossSlash: true, caseInsensitive });
  }

  return false;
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
      if (ch === quote) quote = undefined;
      else cur += ch;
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
  const tokens = tokenizeCommand(trimmed);
  if (tokens.length === 0) return undefined;

  let idx = 0;
  const firstBase = path.basename(tokens[0]!).toLowerCase();
  if (firstBase === "cmd" || firstBase === "cmd.exe") {
    if (tokens[1]?.toLowerCase() === "/c") idx = 2;
    else return undefined;
  } else if (firstBase === "deno" && tokens[1] === "run") {
    idx = 2;
  } else if (INTERPRETER_NAMES.has(firstBase)) {
    idx = 1;
  } else if (firstBase === "env" && tokens.length > 1) {
    idx = 1;
    if (INTERPRETER_NAMES.has(path.basename(tokens[idx]!).toLowerCase())) idx++;
  }

  let scriptToken: string | undefined;
  for (let i = idx; i < tokens.length; i++) {
    const tok = tokens[i]!;
    const lower = tok.toLowerCase();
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
      if (lower === "-executionpolicy" && i + 1 < tokens.length) i++;
      continue;
    }
    scriptToken = tok;
    break;
  }

  if (!scriptToken || /^https?:\/\//i.test(scriptToken)) return undefined;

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

function parsePermissionFile(
  filePath: string,
  scope: ConfigLayerScope,
  precedence: number,
  options: { isMdm?: boolean; warnOnAskKey?: boolean },
  layers: DiscoveredLayer[],
  rules: PermissionRule[],
  staticFindings: AuditFinding[],
  unsupportedAskEntries: UnsupportedAskMeta[],
): void {
  const exists = fs.existsSync(filePath);
  const layer: DiscoveredLayer = {
    agent: "cursor",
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
      ruleId: "cursor-parse-error",
      severity: "error",
      agent: "cursor",
      message: `Failed to parse Cursor config file: ${layer.parseError}`,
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

  const perms = isPlainObject(parsed.data.permissions) ? parsed.data.permissions : undefined;
  if (perms) {
    if (options.warnOnAskKey && Object.prototype.hasOwnProperty.call(perms, "ask")) {
      unsupportedAskEntries.push({
        file: filePath,
        span: findJsonSpan(rootAst, ["permissions", "ask"], read.text, filePath, true),
      });
    }

    const keys: Array<["deny" | "allow", Decision]> = [
      ["deny", "deny"],
      ["allow", "allow"],
    ];
    for (const [key, effect] of keys) {
      const arr = perms[key];
      if (!Array.isArray(arr)) continue;
      arr.forEach((item, idx) => {
        if (typeof item !== "string") return;
        const entry = parseCursorRule(item);
        const node = getJsonNodeAtPath(rootAst, ["permissions", key, idx]);
        rules.push({
          id: `cursor:${scope}:${path.basename(filePath)}:${key}:${idx}`,
          agent: "cursor",
          scope,
          effect,
          raw: entry.raw,
          tool: entry.tool,
          pattern: entry.pattern,
          priority: precedence,
          span: nodeToSpan(node, read.text, filePath),
        });
      });
    }
  }

  if (options.isMdm) {
    const termAllow = parsed.data.terminalAllowlist;
    if (Array.isArray(termAllow)) {
      termAllow.forEach((item, idx) => {
        if (typeof item !== "string") return;
        const trimmed = item.trim();
        if (!trimmed) return;
        const node = getJsonNodeAtPath(rootAst, ["terminalAllowlist", idx]);
        rules.push({
          id: `cursor:mdm:terminalAllowlist:${idx}`,
          agent: "cursor",
          scope,
          effect: "allow",
          raw: `Shell(${trimmed})`,
          tool: "shell",
          pattern: trimmed,
          priority: precedence,
          span: nodeToSpan(node, read.text, filePath),
          notes: ["From MDM terminalAllowlist"],
        });
      });
    }

    const mcpAllow = parsed.data.mcpAllowlist;
    if (Array.isArray(mcpAllow)) {
      mcpAllow.forEach((item, idx) => {
        if (typeof item !== "string") return;
        const trimmed = item.trim();
        if (!trimmed) return;
        const node = getJsonNodeAtPath(rootAst, ["mcpAllowlist", idx]);
        rules.push({
          id: `cursor:mdm:mcpAllowlist:${idx}`,
          agent: "cursor",
          scope,
          effect: "allow",
          raw: `Mcp(${trimmed})`,
          tool: "mcp",
          pattern: trimmed,
          priority: precedence,
          span: nodeToSpan(node, read.text, filePath),
          notes: ["From MDM mcpAllowlist"],
        });
      });
    }
  }
}

function parseHooksFile(
  filePath: string,
  scope: ConfigLayerScope,
  precedence: number,
  ctx: DiscoveryContext,
  layers: DiscoveredLayer[],
  hooks: HookDefinition[],
  staticFindings: AuditFinding[],
): void {
  const exists = fs.existsSync(filePath);
  const layer: DiscoveredLayer = {
    agent: "cursor",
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
      ruleId: "cursor-parse-error",
      severity: "error",
      agent: "cursor",
      message: `Failed to parse Cursor hooks file: ${layer.parseError}`,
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
  const hooksObj = isPlainObject(parsed.data.hooks) ? parsed.data.hooks : undefined;
  if (!hooksObj) return;

  const rootAst = parsed.ast;
  for (const [eventName, eventList] of Object.entries(hooksObj)) {
    if (!Array.isArray(eventList)) continue;
    eventList.forEach((entry, idx) => {
      if (!isPlainObject(entry)) return;
      const command = typeof entry.command === "string" ? entry.command : undefined;
      const matcher = typeof entry.matcher === "string" ? entry.matcher : undefined;
      const timeoutSec =
        typeof entry.timeout === "number" && Number.isFinite(entry.timeout)
          ? entry.timeout
          : undefined;
      const failClosed = entry.failClosed === true;
      const rawType = typeof entry.type === "string" ? entry.type : "command";
      const type: HookDefinition["type"] =
        rawType === "command" ||
        rawType === "http" ||
        rawType === "mcp_tool" ||
        rawType === "prompt" ||
        rawType === "agent"
          ? rawType
          : "unknown";
      hooks.push({
        id: `cursor:${scope}:${eventName}:${idx}:${path.basename(filePath)}`,
        agent: "cursor",
        scope,
        event: eventName,
        matcher,
        type,
        command,
        shell:
          ctx.platform === "win32"
            ? isDirectInterpreterCommand(command)
              ? "default"
              : "cmd"
            : "sh",
        timeoutSec,
        failClosed,
        span: findJsonSpan(rootAst, ["hooks", eventName, idx], read.text, filePath),
        configFile: filePath,
        raw: entry,
      });
    });
  }
}

function matchCursorHookMatcher(matcher: string | undefined, action: CanonicalAction): boolean {
  if (!matcher || matcher.trim() === "" || matcher.trim() === "*") return true;
  const pat = matcher.trim();
  const candidates =
    action.kind === "mcp" && action.mcpServer && action.mcpTool
      ? [action.target, `${action.mcpServer}:${action.mcpTool}`, action.mcpServer]
      : [action.target];
  try {
    const re = new RegExp(pat, "i");
    return candidates.some((c) => re.test(c));
  } catch {
    return candidates.some((c) => matchGlob(pat, c, { crossSlash: true, caseInsensitive: true }));
  }
}

export const cursorAdapter: AgentAdapter = {
  id: "cursor",
  displayName: "Cursor",
  precedenceModel: "deny > allow across MDM/project/user configs; hooks default to fail-open",

  load(ctx: DiscoveryContext): LoadedAgentConfig {
    const paths = getCursorPaths(ctx);
    const layers: DiscoveredLayer[] = [];
    const rules: PermissionRule[] = [];
    const hooks: HookDefinition[] = [];
    const staticFindings: AuditFinding[] = [];
    const unsupportedAskEntries: UnsupportedAskMeta[] = [];

    // Load permissions: MDM (300), project (200), user (100), XDG fallback (95)
    parsePermissionFile(
      paths.mdmPermissions,
      "managed",
      300,
      { isMdm: true },
      layers,
      rules,
      staticFindings,
      unsupportedAskEntries,
    );
    parsePermissionFile(
      paths.projectCliConfig,
      "project",
      200,
      { warnOnAskKey: true },
      layers,
      rules,
      staticFindings,
      unsupportedAskEntries,
    );
    parsePermissionFile(
      paths.userCliConfig,
      "user",
      100,
      { warnOnAskKey: true },
      layers,
      rules,
      staticFindings,
      unsupportedAskEntries,
    );
    if (paths.xdgCliConfig) {
      parsePermissionFile(
        paths.xdgCliConfig,
        "user",
        95,
        { warnOnAskKey: true },
        layers,
        rules,
        staticFindings,
        unsupportedAskEntries,
      );
    }

    // Load hooks: project (200), user (100)
    parseHooksFile(paths.projectHooks, "project", 200, ctx, layers, hooks, staticFindings);
    parseHooksFile(paths.userHooks, "user", 100, ctx, layers, hooks, staticFindings);

    // Sort rules by priority descending for deterministic winner selection
    rules.sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0));

    // Mark allow rules shadowed by deny
    const denyRules = rules.filter((r) => r.effect === "deny");
    for (const rule of rules) {
      if (rule.effect !== "allow") continue;
      const blocker = denyRules.find((d) => doesDenyShadowAllow(d, rule, ctx));
      if (blocker) {
        rule.shadowedBy = {
          ruleId: blocker.id,
          raw: blocker.raw,
          reason: `Cursor conflict precedence is deny > allow; ${blocker.raw} blocks ${rule.raw}`,
          span: blocker.span,
        };
      }
    }

    return {
      agent: "cursor",
      displayName: this.displayName,
      detected: layers.some((l) => l.exists),
      precedenceModel: this.precedenceModel,
      layers,
      rules,
      hooks,
      staticFindings,
      metadata: {
        unsupportedAskEntries,
      },
    };
  },

  evaluate(
    config: LoadedAgentConfig,
    action: CanonicalAction,
    ctx: DiscoveryContext,
  ): EvaluationResult {
    const trace: EvaluationTraceStep[] = [];
    const matchedDeny: PermissionRule[] = [];
    const matchedAllow: PermissionRule[] = [];

    for (const rule of config.rules) {
      const matched = ruleMatchesAction(rule, action, ctx);
      if (matched) {
        if (rule.effect === "deny") matchedDeny.push(rule);
        else if (rule.effect === "allow") matchedAllow.push(rule);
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

    let winner: PermissionRule | undefined;
    let decision: Decision;
    let reason: string;

    if (matchedDeny.length > 0) {
      winner = matchedDeny[0];
      decision = "deny";
      reason = `Matched deny rule ${winner!.raw} (deny > allow)`;
    } else if (matchedAllow.length > 0) {
      winner = matchedAllow[0];
      decision = "allow";
      reason = `Matched allow rule ${winner!.raw}`;
    } else if (action.kind === "read" && isInsideWorkspace(action.target, ctx)) {
      decision = "allow";
      reason = "No matching rule; Cursor allows in-workspace reads by default";
    } else {
      decision = "ask";
      reason = `No matching rule; Cursor asks for ${action.kind} by default`;
    }

    if (winner) {
      for (const step of trace) {
        if (step.matched && step.span === winner.span && step.ruleRaw === winner.raw) {
          step.won = true;
          break;
        }
      }
    }

    const eventForKind =
      action.kind === "shell"
        ? "beforeShellExecution"
        : action.kind === "read"
          ? "beforeReadFile"
          : action.kind === "mcp"
            ? "beforeMCPExecution"
            : undefined;

    const matchingHooks: StaticHookMatch[] = [];
    if (eventForKind) {
      for (const hook of config.hooks) {
        if (hook.event !== eventForKind) continue;
        if (matchCursorHookMatcher(hook.matcher, action)) {
          const modeLabel = hook.failClosed ? "fail-closed" : "fail-open";
          matchingHooks.push({
            hook,
            matched: true,
            reason: hook.matcher
              ? `${eventForKind} matcher "${hook.matcher}" matches ${action.kind} (${modeLabel})`
              : `${eventForKind} hook runs for ${action.kind} (${modeLabel})`,
          });
        }
      }
    }

    return {
      agent: "cursor",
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

    // 1. Unsupported permissions.ask in cli.json
    const unsupportedAsk =
      (config.metadata.unsupportedAskEntries as UnsupportedAskMeta[] | undefined) ?? [];
    for (const item of unsupportedAsk) {
      findings.push({
        ruleId: "cursor-ask-unsupported-note",
        severity: "review",
        agent: "cursor",
        message:
          'Cursor cli.json contains a "permissions.ask" key; Cursor documents allow/deny and may ignore ask.',
        span: item.span,
        help: "Verify whether your Cursor version honors permissions.ask, or express restrictions with permissions.deny or a fail-closed hook.",
        category: "silent-ignore",
      });
    }

    // 2. Deny shadowed allow
    for (const rule of config.rules) {
      if (rule.effect === "allow" && rule.shadowedBy) {
        findings.push({
          ruleId: "cursor-deny-shadowed-allow",
          severity: "warning",
          agent: "cursor",
          message: `Allow rule "${rule.raw}" is blocked by deny rule "${rule.shadowedBy.raw}".`,
          span: rule.span,
          help: "Remove the shadowed allow rule or narrow the deny pattern because Cursor evaluates deny > allow.",
          category: "precedence",
          evidence: rule.shadowedBy.raw,
        });
      }
    }

    // 3. Hook checks: fail-open permission hooks, stop loop risk, missing script
    for (const hook of config.hooks) {
      if (PERMISSION_HOOK_EVENTS.has(hook.event) && hook.failClosed !== true) {
        findings.push({
          ruleId: "cursor-hook-fail-open",
          severity: "warning",
          agent: "cursor",
          message: `Security hook "${hook.event}" does not set "failClosed": true and defaults to fail-open on exit 1 or crash.`,
          span: hook.span,
          help: 'Add "failClosed": true to this hook entry so errors fail safely instead of allowing execution.',
          category: "hook-safety",
          evidence: hook.command,
        });
      }

      if (hook.type !== "command" || !hook.command) continue;
      const scriptRef = extractLocalScriptRef(hook.command, hook.configFile, ctx);
      if (!scriptRef) continue;

      if (!scriptRef.resolvedExisting) {
        findings.push({
          ruleId: "cursor-missing-hook-script",
          severity: "error",
          agent: "cursor",
          message: `Cursor hook command references missing local script "${scriptRef.rawRef}".`,
          span: hook.span,
          help: `Ensure "${scriptRef.candidatePaths[0]}" exists or update the hook command path.`,
          category: "hook-safety",
          evidence: hook.command,
        });
        continue;
      }

      if (hook.event === "stop") {
        const read = readTextSafe(scriptRef.resolvedExisting);
        if (read.ok) {
          const content = stripScriptComments(read.text, scriptRef.resolvedExisting);
          const emitsFollowup = /\bfollowup_message\b/.test(content);
          const checksLoopGuard = /\b(loop_count|loop_limit)\b/.test(content);
          if (emitsFollowup && !checksLoopGuard) {
            findings.push({
              ruleId: "cursor-stop-loop-risk",
              severity: "warning",
              agent: "cursor",
              message: `Cursor stop hook script "${scriptRef.rawRef}" emits followup_message without checking loop_count or loop_limit.`,
              span: hook.span,
              help: "Guard followup_message output with a check against input.loop_count / input.loop_limit to prevent infinite stop loops.",
              category: "stop-loop",
              evidence: scriptRef.resolvedExisting,
            });
          }
        }
      }
    }

    return findings;
  },
};
