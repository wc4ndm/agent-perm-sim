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
import { findJsonSpan, parseJsonWithLocations } from "../utils/json-loc.js";
import { findTomlSpan, parseCodexRulesFile, parseTomlSafe } from "../utils/toml-loc.js";
import {
  matchDomainPattern,
  matchGlob,
  normalizePath,
  resolveActionTargetPath,
  splitCompoundShellCommand,
} from "../utils/glob.js";
import { displayRelativePath, getCodexPaths } from "../utils/paths.js";

const DECISION_RANK: Record<Decision, number> = {
  deny: 3,
  ask: 2,
  allow: 1,
  unknown: 0,
};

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

interface LayerPolicyValue {
  scope: ConfigLayerScope;
  file: string;
  value: string;
  span: SourceSpan;
}

interface CodexPrefixEntry {
  rule: PermissionRule;
  tokens: string[][];
  source: "starlark" | "requirements";
}

interface CodexPermissionProfile {
  name: string;
  filesystem: Array<{
    pattern: string;
    access: "read" | "write" | "deny";
    rule: PermissionRule;
  }>;
  networkEnabled?: boolean;
  networkDomains: Array<{
    pattern: string;
    access: "allow" | "deny";
    rule: PermissionRule;
  }>;
}

interface CodexMetadata {
  allowedSandboxModes?: string[];
  allowedApprovalPolicies?: string[];
  requirementsSpan?: SourceSpan;
  layerSandboxModes: LayerPolicyValue[];
  layerApprovalPolicies: LayerPolicyValue[];
  prefixRules: CodexPrefixEntry[];
  permissionProfiles: Record<string, CodexPermissionProfile>;
  activeProfileName?: string;
  networkAccess: boolean;
  writableRoots: string[];
  featuresHooks?: boolean;
  featuresCodexHooks?: boolean;
  codexHooksFlagSpan?: SourceSpan;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function normalizeForCompare(p: string, platform: DiscoveryContext["platform"]): string {
  return normalizePath(p, { lowerCase: platform === "win32" }).replace(/\/+$/, "");
}

function isInsideDir(target: string, dir: string, platform: DiscoveryContext["platform"]): boolean {
  const t = normalizeForCompare(target, platform);
  const d = normalizeForCompare(dir, platform);
  return t === d || t.startsWith(d + "/");
}

function tokenizeShellCommand(command: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  let hasToken = false;

  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!;
    if (escaped) {
      current += ch;
      escaped = false;
      hasToken = true;
      continue;
    }
    if (ch === "\\" && !inSingle) {
      const next = command[i + 1];
      if (next !== undefined && (/\s/.test(next) || next === '"' || next === "'")) {
        escaped = true;
        hasToken = true;
        continue;
      }
      current += ch;
      hasToken = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      hasToken = true;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      hasToken = true;
      continue;
    }
    if (!inSingle && !inDouble && /\s/.test(ch)) {
      if (hasToken) {
        tokens.push(current);
        current = "";
        hasToken = false;
      }
      continue;
    }
    current += ch;
    hasToken = true;
  }
  if (hasToken) tokens.push(current);
  return tokens;
}

function matchesTokenPrefix(patternTokens: string[][], commandTokens: string[]): boolean {
  if (patternTokens.length === 0) return false;
  if (commandTokens.length < patternTokens.length) return false;
  return patternTokens.every((alternatives, index) => alternatives.includes(commandTokens[index]!));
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

function extractHookScriptPath(
  command: string | undefined,
  configFile: string,
  ctx: DiscoveryContext,
): string | undefined {
  if (!command) return undefined;
  const tokens: string[] = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(command.trim())) !== null) {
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
      for (let i = 1; i < tokens.length; i++) {
        const tok = tokens[i]!;
        if (tok === "-c" || tok === "-Command" || tok === "/c") return undefined;
        if (tok.startsWith("-")) continue;
        candidate = tok;
        break;
      }
    }
  } else {
    candidate = tokens[0];
  }
  if (!candidate) return undefined;
  if (
    !/\.(sh|bash|ps1|py|js|mjs|cjs|ts|cmd|bat)$/i.test(candidate) &&
    !candidate.startsWith("./") &&
    !candidate.startsWith(".\\") &&
    !candidate.startsWith("/") &&
    !candidate.startsWith("~/") &&
    !/^[A-Za-z]:[\\/]/.test(candidate)
  ) {
    return undefined;
  }
  if (candidate.startsWith("~/")) return path.join(ctx.homeDir, candidate.slice(2));
  if (path.isAbsolute(candidate) || /^[A-Za-z]:[\\/]/.test(candidate)) return candidate;
  const projPath = path.resolve(ctx.projectDir, candidate);
  if (fs.existsSync(projPath)) return projPath;
  return path.resolve(path.dirname(configFile), candidate);
}

function isRiskyOrOutsideShellCommand(command: string): boolean {
  const lower = command.toLowerCase();
  const patterns = [
    /\bsudo\b/,
    /\bsu\b/,
    /\brm\s+-[a-z]*r/,
    /\bchmod\b/,
    /\bchown\b/,
    /\bcurl\b/,
    /\bwget\b/,
    /\bssh\b/,
    /\bscp\b/,
    /\bgit\s+push\b/,
    /\bgit\s+clone\b/,
    /\bgit\s+reset\s+--hard\b/,
    /\bgit\s+clean\s+-[a-z]*f/,
    /\bnpm\s+install\b/,
    /\bnpm\s+publish\b/,
    /\bpnpm\s+add\b/,
    /\bpip\s+install\b/,
    /\bmkfs(\.\w+)?\b/,
    /\bdd\s+/,
    /(^|\s)\.\.\//,
    /(^|\s)\/(etc|usr|var|root|system)\b/,
  ];
  return patterns.some((re) => re.test(lower));
}

function parseHooksJsonFile(
  filePath: string,
  scope: ConfigLayerScope,
  precedence: number,
  layers: DiscoveredLayer[],
  hooks: HookDefinition[],
  staticFindings: AuditFinding[],
): boolean {
  if (!fs.existsSync(filePath)) {
    layers.push({
      agent: "codex",
      scope,
      path: filePath,
      exists: false,
      loaded: false,
      format: "json",
      precedence,
    });
    return false;
  }

  let raw: string;
  try {
    raw = fs.readFileSync(filePath, "utf8");
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    layers.push({
      agent: "codex",
      scope,
      path: filePath,
      exists: true,
      loaded: false,
      format: "json",
      precedence,
      parseError: msg,
    });
    return true;
  }

  const parsed = parseJsonWithLocations(raw, { jsonc: false });
  if (parsed.error || !isObject(parsed.data)) {
    const msg = parsed.error
      ? `${parsed.error.message} at ${parsed.error.line}:${parsed.error.column}`
      : "Root JSON value must be an object";
    layers.push({
      agent: "codex",
      scope,
      path: filePath,
      exists: true,
      loaded: false,
      format: "json",
      precedence,
      parseError: msg,
    });
    staticFindings.push({
      ruleId: "codex-parse-error",
      severity: "error",
      agent: "codex",
      category: "silent-ignore",
      message: `Invalid Codex hooks JSON in ${filePath}: ${msg}`,
      span: { file: filePath, line: parsed.error?.line ?? 1, column: parsed.error?.column ?? 1 },
    });
    return true;
  }

  layers.push({
    agent: "codex",
    scope,
    path: filePath,
    exists: true,
    loaded: true,
    format: "json",
    precedence,
  });

  const rootData = parsed.data;
  const hasWrapper = isObject(rootData.hooks);
  const hooksMap = hasWrapper ? (rootData.hooks as Record<string, unknown>) : rootData;

  for (const [eventName, entries] of Object.entries(hooksMap)) {
    if (!Array.isArray(entries)) continue;
    entries.forEach((entry, groupIdx) => {
      if (!isObject(entry)) return;
      const matcher = typeof entry.matcher === "string" ? entry.matcher : undefined;
      if (Array.isArray(entry.hooks)) {
        entry.hooks.forEach((h, hookIdx) => {
          if (!isObject(h)) return;
          const spanPath = hasWrapper
            ? ["hooks", eventName, groupIdx, "hooks", hookIdx]
            : [eventName, groupIdx, "hooks", hookIdx];
          hooks.push({
            id: `codex:${scope}:${eventName}:${groupIdx}:${hookIdx}`,
            agent: "codex",
            scope,
            event: eventName,
            matcher,
            type: normalizeHookType(h.type ?? "command"),
            command: typeof h.command === "string" ? h.command : undefined,
            shell: normalizeShellType(h.shell),
            timeoutSec: typeof h.timeout === "number" ? h.timeout : undefined,
            enabled: true,
            span: findJsonSpan(parsed.ast, spanPath, raw, filePath),
            configFile: filePath,
            raw: h,
          });
        });
      } else if (typeof entry.command === "string" || typeof entry.type === "string") {
        const spanPath = hasWrapper
          ? ["hooks", eventName, groupIdx]
          : [eventName, groupIdx];
        hooks.push({
          id: `codex:${scope}:${eventName}:${groupIdx}`,
          agent: "codex",
          scope,
          event: eventName,
          matcher,
          type: normalizeHookType(entry.type ?? "command"),
          command: typeof entry.command === "string" ? entry.command : undefined,
          shell: normalizeShellType(entry.shell),
          timeoutSec: typeof entry.timeout === "number" ? entry.timeout : undefined,
          enabled: true,
          span: findJsonSpan(parsed.ast, spanPath, raw, filePath),
          configFile: filePath,
          raw: entry,
        });
      }
    });
  }

  return true;
}

function parseRulesDir(
  dirPath: string,
  scope: ConfigLayerScope,
  precedence: number,
  layers: DiscoveredLayer[],
  rules: PermissionRule[],
  prefixEntries: CodexPrefixEntry[],
  trusted: boolean,
  untrustedCallback: (p: string) => void,
): boolean {
  if (!fs.existsSync(dirPath)) return false;
  let files: string[];
  try {
    files = fs
      .readdirSync(dirPath)
      .filter((f) => f.endsWith(".rules"))
      .sort();
  } catch {
    return false;
  }
  if (files.length === 0) return false;

  let seq = 0;
  for (const name of files) {
    const filePath = path.join(dirPath, name);
    if (!trusted) {
      layers.push({
        agent: "codex",
        scope,
        path: filePath,
        exists: true,
        loaded: false,
        format: "starlark",
        precedence,
        skippedReason: "project not trusted in user config.toml",
      });
      untrustedCallback(filePath);
      continue;
    }

    let raw: string;
    try {
      raw = fs.readFileSync(filePath, "utf8");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      layers.push({
        agent: "codex",
        scope,
        path: filePath,
        exists: true,
        loaded: false,
        format: "starlark",
        precedence,
        parseError: msg,
      });
      continue;
    }

    layers.push({
      agent: "codex",
      scope,
      path: filePath,
      exists: true,
      loaded: true,
      format: "starlark",
      precedence,
    });

    const parsedRules = parseCodexRulesFile(raw, filePath);
    for (const pr of parsedRules) {
      const effect: Decision =
        pr.decision === "forbidden" ? "deny" : pr.decision === "prompt" ? "ask" : "allow";
      const pattern = pr.pattern.map((alternatives) =>
        alternatives.length === 1 ? alternatives[0]! : alternatives,
      );
      const rule: PermissionRule = {
        id: `codex:${scope}:rules:${name}:${seq++}`,
        agent: "codex",
        scope,
        effect,
        raw: `prefix_rule(pattern=[${pattern.map((p) => JSON.stringify(p)).join(", ")}], decision="${pr.decision}")`,
        tool: "shell",
        pattern: pattern.map((p) => (typeof p === "string" ? p : JSON.stringify(p))).join(" "),
        priority: precedence,
        span: pr.span,
        notes: pr.justification ? [pr.justification] : undefined,
      };
      rules.push(rule);
      prefixEntries.push({
        rule,
        tokens: pr.pattern,
        source: "starlark",
      });
    }
  }
  return true;
}

function getCodexToolNamesForAction(action: CanonicalAction): string[] {
  switch (action.kind) {
    case "shell":
      return ["Bash", "shell", "local_shell", "exec_command"];
    case "read":
      return ["Read", "read_file"];
    case "write":
      return ["Write", "Edit", "write_file", "apply_patch"];
    case "webfetch":
      return ["WebFetch", "web_fetch"];
    case "mcp":
      return action.mcpServer && action.mcpTool
        ? [`mcp__${action.mcpServer}__${action.mcpTool}`, `${action.mcpServer}:${action.mcpTool}`]
        : [action.target];
  }
}

function matchCodexHooks(
  config: LoadedAgentConfig,
  action: CanonicalAction,
): StaticHookMatch[] {
  const meta = config.metadata as unknown as CodexMetadata;
  const hooksEnabled =
    meta.featuresHooks === true ||
    meta.featuresCodexHooks === true ||
    meta.featuresHooks === undefined;
  const relevantEvents = new Set(["PreToolUse", "PostToolUse"]);
  const toolNames = getCodexToolNamesForAction(action);
  const matches: StaticHookMatch[] = [];

  for (const hook of config.hooks) {
    if (!relevantEvents.has(hook.event)) continue;
    if (!hooksEnabled && meta.featuresHooks === false && !meta.featuresCodexHooks) {
      matches.push({
        hook,
        matched: false,
        reason: "hooks disabled in config.toml [features]",
      });
      continue;
    }
    if (!hook.matcher || hook.matcher === "*") {
      matches.push({
        hook,
        matched: true,
        reason: `${hook.event} wildcard matcher matches ${toolNames[0]}`,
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
          ? `${hook.event} matcher /${hook.matcher}/ matched ${hit}`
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

function parseFilesystemPattern(
  pattern: string,
  roots: string[],
  ctx: DiscoveryContext,
): string[] {
  if (pattern === ":workspace_roots") {
    return roots.map((r) => `${normalizeForCompare(r, ctx.platform)}/**`);
  }
  if (pattern.startsWith(":workspace_roots/")) {
    const suffix = pattern.slice(":workspace_roots/".length);
    return roots.map((r) => `${normalizeForCompare(r, ctx.platform)}/${suffix}`);
  }
  return [normalizePath(resolveActionTargetPath(pattern, ctx.projectDir, ctx.homeDir, ctx.platform))];
}

function matchProfileFilesystem(
  profile: CodexPermissionProfile,
  action: CanonicalAction,
  roots: string[],
  ctx: DiscoveryContext,
): { decision?: Decision; rule?: PermissionRule; traces: EvaluationTraceStep[] } {
  const traces: EvaluationTraceStep[] = [];
  const ci = ctx.platform === "win32";
  const target = normalizeForCompare(
    resolveActionTargetPath(action.target, ctx.projectDir, ctx.homeDir, ctx.platform),
    ctx.platform,
  );

  const hits: Array<{ decision: Decision; rule: PermissionRule; specificity: number }> = [];
  for (const entry of profile.filesystem) {
    const expanded = parseFilesystemPattern(entry.pattern, roots, ctx);
    const matched = expanded.some((pat) => {
      const normPat = ci ? pat.toLowerCase() : pat;
      if (matchGlob(normPat, target, { crossSlash: false })) return true;
      if (target === normPat || target.startsWith(normPat.replace(/\/$/, "") + "/")) return true;
      return false;
    });
    const eff: Decision =
      entry.access === "deny"
        ? "deny"
        : entry.access === "write"
          ? "allow"
          : action.kind === "read"
            ? "allow"
            : "deny";
    traces.push({
      ruleRaw: entry.rule.raw,
      effect: eff,
      scope: entry.rule.scope,
      span: entry.rule.span,
      matched,
      won: false,
    });
    if (matched) {
      hits.push({ decision: eff, rule: entry.rule, specificity: entry.pattern.length });
    }
  }

  if (hits.length === 0) return { traces };
  hits.sort((a, b) => {
    const r = DECISION_RANK[b.decision] - DECISION_RANK[a.decision];
    if (r !== 0) return r;
    return b.specificity - a.specificity;
  });
  const winner = hits[0]!;
  for (const t of traces) {
    if (t.matched && t.ruleRaw === winner.rule.raw && t.span.line === winner.rule.span.line) {
      t.won = true;
      break;
    }
  }
  return { decision: winner.decision, rule: winner.rule, traces };
}

export const codexAdapter: AgentAdapter = {
  id: "codex",
  displayName: "OpenAI Codex CLI",
  precedenceModel:
    "requirements.toml ceiling > project (if trusted) > profile > user > legacy managed > system; rules: forbidden > prompt > allow",

  load(ctx: DiscoveryContext): LoadedAgentConfig {
    const paths = getCodexPaths(ctx);
    const layers: DiscoveredLayer[] = [];
    const rules: PermissionRule[] = [];
    const hooks: HookDefinition[] = [];
    const staticFindings: AuditFinding[] = [];
    const metadata: CodexMetadata = {
      layerSandboxModes: [],
      layerApprovalPolicies: [],
      prefixRules: [],
      permissionProfiles: {},
      activeProfileName: ctx.codexProfile,
      networkAccess: false,
      writableRoots: [],
    };

    let detected = false;
    let trustStatus: LoadedAgentConfig["trustStatus"] = "not-configured";
    let isProjectTrusted = false;
    let sandboxMode: string | undefined;
    let approvalPolicy: string | undefined;
    let ruleSeq = 0;

    // 1. requirements.toml ceiling
    if (ctx.includeSystem !== false) {
      if (fs.existsSync(paths.systemRequirements)) {
        detected = true;
        let raw: string | undefined;
        try {
          raw = fs.readFileSync(paths.systemRequirements, "utf8");
        } catch (err) {
          layers.push({
            agent: "codex",
            scope: "system",
            path: paths.systemRequirements,
            exists: true,
            loaded: false,
            format: "toml",
            precedence: 500,
            parseError: err instanceof Error ? err.message : String(err),
          });
        }
        const parsed = raw !== undefined ? parseTomlSafe(raw) : undefined;
        if (raw === undefined || !parsed) {
          // Read failure already recorded on the layer
        } else if (parsed.error || !parsed.data) {
          layers.push({
            agent: "codex",
            scope: "system",
            path: paths.systemRequirements,
            exists: true,
            loaded: false,
            format: "toml",
            precedence: 500,
            parseError: parsed.error?.message ?? "Invalid TOML",
          });
          staticFindings.push({
            ruleId: "codex-parse-error",
            severity: "error",
            agent: "codex",
            category: "silent-ignore",
            message: `Invalid requirements.toml: ${parsed.error?.message ?? "Invalid TOML"}`,
            span: {
              file: paths.systemRequirements,
              line: parsed.error?.line ?? 1,
              column: parsed.error?.column ?? 1,
            },
          });
        } else {
          layers.push({
            agent: "codex",
            scope: "system",
            path: paths.systemRequirements,
            exists: true,
            loaded: true,
            format: "toml",
            precedence: 500,
          });
          const data = parsed.data;
          metadata.requirementsSpan = { file: paths.systemRequirements, line: 1, column: 1 };
          if (Array.isArray(data.allowed_sandbox_modes)) {
            metadata.allowedSandboxModes = data.allowed_sandbox_modes.filter(
              (v): v is string => typeof v === "string",
            );
          }
          if (Array.isArray(data.allowed_approval_policies)) {
            metadata.allowedApprovalPolicies = data.allowed_approval_policies.filter(
              (v): v is string => typeof v === "string",
            );
          }
          if (isObject(data.rules)) {
            const rTable = data.rules;
            for (const bucket of ["forbidden", "prompt"] as const) {
              const items = rTable[bucket];
              if (!Array.isArray(items)) continue;
              items.forEach((item) => {
                if (typeof item !== "string" && !Array.isArray(item)) return;
                const tokens = Array.isArray(item)
                  ? item.filter((x): x is string => typeof x === "string")
                  : tokenizeShellCommand(item);
                const eff: Decision = bucket === "forbidden" ? "deny" : "ask";
                const rule: PermissionRule = {
                  id: `codex:requirements:${bucket}:${ruleSeq++}`,
                  agent: "codex",
                  scope: "system",
                  effect: eff,
                  raw: `requirements [rules].${bucket}: ${tokens.join(" ")}`,
                  tool: "shell",
                  pattern: tokens.join(" "),
                  priority: 500,
                  span: findTomlSpan(raw, paths.systemRequirements, {
                    section: "rules",
                    key: bucket,
                  }),
                };
                rules.push(rule);
                metadata.prefixRules.push({
                  rule,
                  tokens: tokens.map((token) => [token]),
                  source: "requirements",
                });
              });
            }
            if (Array.isArray(rTable.prefix_rules)) {
              rTable.prefix_rules.forEach((entry, idx) => {
                if (!isObject(entry) || !Array.isArray(entry.pattern)) return;
                const tokens = entry.pattern.filter((x): x is string => typeof x === "string");
                const dec =
                  entry.decision === "forbidden"
                    ? "deny"
                    : entry.decision === "prompt"
                      ? "ask"
                      : "allow";
                const rule: PermissionRule = {
                  id: `codex:requirements:prefix:${ruleSeq++}`,
                  agent: "codex",
                  scope: "system",
                  effect: dec,
                  raw: `requirements prefix_rule([${tokens.join(", ")}], "${String(entry.decision)}")`,
                  tool: "shell",
                  pattern: tokens.join(" "),
                  priority: 500,
                  span: findTomlSpan(raw, paths.systemRequirements, {
                    section: "rules.prefix_rules",
                    tableOccurrence: idx,
                  }),
                };
                rules.push(rule);
                metadata.prefixRules.push({
                  rule,
                  tokens: tokens.map((token) => [token]),
                  source: "requirements",
                });
              });
            }
          }
        }
      } else {
        layers.push({
          agent: "codex",
          scope: "system",
          path: paths.systemRequirements,
          exists: false,
          loaded: false,
          format: "toml",
          precedence: 500,
        });
      }
    }

    // Helper to load a config.toml layer (low -> high precedence so higher overwrites)
    const loadConfigToml = (
      filePath: string,
      scope: ConfigLayerScope,
      precedence: number,
      allowReadTrust: boolean,
    ): Record<string, unknown> | undefined => {
      if (!fs.existsSync(filePath)) {
        layers.push({
          agent: "codex",
          scope,
          path: filePath,
          exists: false,
          loaded: false,
          format: "toml",
          precedence,
        });
        return undefined;
      }
      detected = true;
      let raw: string;
      try {
        raw = fs.readFileSync(filePath, "utf8");
      } catch (err) {
        layers.push({
          agent: "codex",
          scope,
          path: filePath,
          exists: true,
          loaded: false,
          format: "toml",
          precedence,
          parseError: err instanceof Error ? err.message : String(err),
        });
        return undefined;
      }
      const parsed = parseTomlSafe(raw);
      if (parsed.error || !parsed.data) {
        layers.push({
          agent: "codex",
          scope,
          path: filePath,
          exists: true,
          loaded: false,
          format: "toml",
          precedence,
          parseError: parsed.error?.message ?? "Invalid TOML",
        });
        staticFindings.push({
          ruleId: "codex-parse-error",
          severity: "error",
          agent: "codex",
          category: "silent-ignore",
          message: `Invalid Codex TOML in ${filePath}: ${parsed.error?.message ?? "Invalid TOML"}`,
          span: { file: filePath, line: parsed.error?.line ?? 1, column: parsed.error?.column ?? 1 },
        });
        return undefined;
      }

      layers.push({
        agent: "codex",
        scope,
        path: filePath,
        exists: true,
        loaded: true,
        format: "toml",
        precedence,
      });

      const data = parsed.data;
      if (allowReadTrust && isObject(data.projects)) {
        const targetProj = normalizeForCompare(ctx.projectDir, ctx.platform);
        for (const [projKey, val] of Object.entries(data.projects)) {
          if (!isObject(val)) continue;
          const normKey = normalizeForCompare(projKey, ctx.platform);
          if (normKey === targetProj) {
            if (val.trust_level === "trusted") {
              isProjectTrusted = true;
              trustStatus = "trusted";
            } else if (val.trust_level === "untrusted") {
              isProjectTrusted = false;
              trustStatus = "untrusted";
            }
          }
        }
      }

      if (typeof data.sandbox_mode === "string") {
        sandboxMode = data.sandbox_mode;
        metadata.layerSandboxModes.push({
          scope,
          file: filePath,
          value: data.sandbox_mode,
          span: findTomlSpan(raw, filePath, { key: "sandbox_mode" }),
        });
      }
      if (typeof data.approval_policy === "string") {
        approvalPolicy = data.approval_policy;
        metadata.layerApprovalPolicies.push({
          scope,
          file: filePath,
          value: data.approval_policy,
          span: findTomlSpan(raw, filePath, { key: "approval_policy" }),
        });
      }
      if (typeof data.default_permissions === "string") {
        metadata.activeProfileName = data.default_permissions;
      } else if (typeof data.permissions_profile === "string") {
        metadata.activeProfileName = data.permissions_profile;
      }

      if (isObject(data.sandbox_workspace_write)) {
        if (typeof data.sandbox_workspace_write.network_access === "boolean") {
          metadata.networkAccess = data.sandbox_workspace_write.network_access;
        }
        if (Array.isArray(data.sandbox_workspace_write.writable_roots)) {
          for (const r of data.sandbox_workspace_write.writable_roots) {
            if (typeof r === "string") {
              metadata.writableRoots.push(
                resolveActionTargetPath(r, ctx.projectDir, ctx.homeDir, ctx.platform),
              );
            }
          }
        }
      }

      if (isObject(data.features)) {
        if (typeof data.features.hooks === "boolean") {
          metadata.featuresHooks = data.features.hooks;
        }
        if (typeof data.features.codex_hooks === "boolean") {
          metadata.featuresCodexHooks = data.features.codex_hooks;
          metadata.codexHooksFlagSpan = findTomlSpan(raw, filePath, {
            section: "features",
            key: "codex_hooks",
          });
        }
      }

      // Parse [permissions.<profile>]
      if (isObject(data.permissions)) {
        for (const [profileName, profileVal] of Object.entries(data.permissions)) {
          if (!isObject(profileVal)) continue;
          const profile: CodexPermissionProfile =
            metadata.permissionProfiles[profileName] ?? {
              name: profileName,
              filesystem: [],
              networkDomains: [],
            };
          if (isObject(profileVal.filesystem)) {
            for (const [fsPat, accessVal] of Object.entries(profileVal.filesystem)) {
              if (accessVal !== "read" && accessVal !== "write" && accessVal !== "deny") continue;
              const eff: Decision = accessVal === "deny" ? "deny" : "allow";
              const rule: PermissionRule = {
                id: `codex:${scope}:perm:${profileName}:fs:${ruleSeq++}`,
                agent: "codex",
                scope,
                effect: eff,
                raw: `[permissions.${profileName}.filesystem] "${fsPat}" = "${accessVal}"`,
                tool: accessVal === "read" ? "read" : accessVal === "write" ? "write" : "filesystem",
                pattern: fsPat,
                priority: precedence,
                span: findTomlSpan(raw, filePath, {
                  section: `permissions.${profileName}.filesystem`,
                  key: fsPat,
                }),
              };
              rules.push(rule);
              profile.filesystem.push({ pattern: fsPat, access: accessVal, rule });
            }
          }
          if (isObject(profileVal.network)) {
            if (typeof profileVal.network.enabled === "boolean") {
              profile.networkEnabled = profileVal.network.enabled;
            }
            if (isObject(profileVal.network.domains)) {
              for (const [dom, accessVal] of Object.entries(profileVal.network.domains)) {
                if (accessVal !== "allow" && accessVal !== "deny") continue;
                const rule: PermissionRule = {
                  id: `codex:${scope}:perm:${profileName}:net:${ruleSeq++}`,
                  agent: "codex",
                  scope,
                  effect: accessVal,
                  raw: `[permissions.${profileName}.network.domains] "${dom}" = "${accessVal}"`,
                  tool: "webfetch",
                  pattern: dom,
                  priority: precedence,
                  span: findTomlSpan(raw, filePath, {
                    section: `permissions.${profileName}.network`,
                    key: "domains",
                    valueSubstring: dom,
                  }),
                };
                rules.push(rule);
                profile.networkDomains.push({ pattern: dom, access: accessVal, rule });
              }
            } else if (Array.isArray(profileVal.network.domains)) {
              for (const dom of profileVal.network.domains) {
                if (typeof dom !== "string") continue;
                const rule: PermissionRule = {
                  id: `codex:${scope}:perm:${profileName}:net:${ruleSeq++}`,
                  agent: "codex",
                  scope,
                  effect: "allow",
                  raw: `[permissions.${profileName}.network] domain "${dom}"`,
                  tool: "webfetch",
                  pattern: dom,
                  priority: precedence,
                  span: findTomlSpan(raw, filePath, {
                    section: `permissions.${profileName}.network`,
                    key: "domains",
                    valueSubstring: dom,
                  }),
                };
                rules.push(rule);
                profile.networkDomains.push({ pattern: dom, access: "allow", rule });
              }
            }
          }
          metadata.permissionProfiles[profileName] = profile;
        }
      }

      // Inline [hooks] in config.toml
      if (isObject(data.hooks)) {
        for (const [eventName, entries] of Object.entries(data.hooks)) {
          if (!Array.isArray(entries)) continue;
          entries.forEach((entry, idx) => {
            if (!isObject(entry)) return;
            hooks.push({
              id: `codex:${scope}:inline:${eventName}:${idx}`,
              agent: "codex",
              scope,
              event: eventName,
              matcher: typeof entry.matcher === "string" ? entry.matcher : undefined,
              type: normalizeHookType(entry.type ?? "command"),
              command: typeof entry.command === "string" ? entry.command : undefined,
              shell: normalizeShellType(entry.shell),
              timeoutSec: typeof entry.timeout === "number" ? entry.timeout : undefined,
              enabled: true,
              span: findTomlSpan(raw, filePath, {
                section: `hooks.${eventName}`,
                tableOccurrence: idx,
              }),
              configFile: filePath,
              raw: entry,
            });
          });
        }
      }

      return data;
    };

    // 2. Load system, legacy managed, user, profile config.toml
    if (ctx.includeSystem !== false) {
      loadConfigToml(paths.systemConfig, "system", 100, false);
      if (paths.legacyManagedConfig) {
        loadConfigToml(paths.legacyManagedConfig, "managed", 150, false);
      }
    }
    loadConfigToml(paths.userConfig, "user", 200, true);
    if (paths.profileConfig) {
      loadConfigToml(paths.profileConfig, "profile", 250, false);
    }

    // 3. Project config.toml (gated by trust)
    const untrustedFiles: string[] = [];
    if (fs.existsSync(paths.projectConfig)) {
      detected = true;
      if (isProjectTrusted) {
        loadConfigToml(paths.projectConfig, "project", 300, false);
      } else {
        if (trustStatus === "not-configured") trustStatus = "untrusted";
        layers.push({
          agent: "codex",
          scope: "project",
          path: paths.projectConfig,
          exists: true,
          loaded: false,
          format: "toml",
          precedence: 300,
          skippedReason: "project not trusted in user config.toml",
        });
        untrustedFiles.push(paths.projectConfig);
      }
    } else {
      layers.push({
        agent: "codex",
        scope: "project",
        path: paths.projectConfig,
        exists: false,
        loaded: false,
        format: "toml",
        precedence: 300,
      });
    }

    // 4. Starlark .rules files
    if (parseRulesDir(paths.userRulesDir, "user", 220, layers, rules, metadata.prefixRules, true, () => {})) {
      detected = true;
    }
    if (
      parseRulesDir(
        paths.projectRulesDir,
        "project",
        320,
        layers,
        rules,
        metadata.prefixRules,
        isProjectTrusted,
        (f) => {
          if (trustStatus === "not-configured") trustStatus = "untrusted";
          untrustedFiles.push(f);
        },
      )
    ) {
      detected = true;
    }

    // 5. Hooks JSON files
    if (ctx.includeSystem !== false) {
      if (parseHooksJsonFile(paths.systemHooks, "system", 100, layers, hooks, staticFindings)) {
        detected = true;
      }
    }
    if (parseHooksJsonFile(paths.userHooks, "user", 200, layers, hooks, staticFindings)) {
      detected = true;
    }
    if (fs.existsSync(paths.projectHooks)) {
      detected = true;
      if (isProjectTrusted) {
        parseHooksJsonFile(paths.projectHooks, "project", 300, layers, hooks, staticFindings);
      } else {
        if (trustStatus === "not-configured") trustStatus = "untrusted";
        layers.push({
          agent: "codex",
          scope: "project",
          path: paths.projectHooks,
          exists: true,
          loaded: false,
          format: "json",
          precedence: 300,
          skippedReason: "project not trusted in user config.toml",
        });
        untrustedFiles.push(paths.projectHooks);
      }
    }

    if (untrustedFiles.length > 0) {
      const userConfigDisplay = displayRelativePath(paths.userConfig, ctx.projectDir, ctx.homeDir);
      staticFindings.push({
        ruleId: "codex-untrusted-project",
        severity: "warning",
        agent: "codex",
        category: "silent-ignore",
        message: `Project contains Codex config/rules/hooks (${untrustedFiles.map((f) => path.basename(f)).join(", ")}), but this directory is not marked trusted in ${userConfigDisplay}.`,
        span: { file: untrustedFiles[0]!, line: 1, column: 1 },
        evidence: untrustedFiles.join(", "),
        help: `Add [projects."${ctx.projectDir.replace(/\\/g, "/")}"] with trust_level = "trusted" to ${userConfigDisplay} if you trust this repository.`,
      });
    }

    return {
      agent: "codex",
      displayName: this.displayName,
      detected,
      precedenceModel: this.precedenceModel,
      trustStatus,
      sandboxMode,
      approvalPolicy,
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
    const meta = config.metadata as unknown as CodexMetadata;
    const matchingHooks = matchCodexHooks(config, action);
    const trace: EvaluationTraceStep[] = [];
    const notes: string[] = [];

    const effectiveSandbox = config.sandboxMode ?? "workspace-write";
    const effectiveApproval = config.approvalPolicy ?? "on-request";
    const writableRoots = [ctx.projectDir, ...meta.writableRoots];

    if (
      meta.allowedSandboxModes &&
      config.sandboxMode &&
      !meta.allowedSandboxModes.includes(config.sandboxMode)
    ) {
      notes.push(
        `Configured sandbox_mode="${config.sandboxMode}" violates requirements.toml allowed_sandbox_modes=[${meta.allowedSandboxModes.join(", ")}]`,
      );
    }
    if (
      meta.allowedApprovalPolicies &&
      config.approvalPolicy &&
      !meta.allowedApprovalPolicies.includes(config.approvalPolicy)
    ) {
      notes.push(
        `Configured approval_policy="${config.approvalPolicy}" violates requirements.toml allowed_approval_policies=[${meta.allowedApprovalPolicies.join(", ")}]`,
      );
    }

    // 1. Shell prefix_rules (requirements.toml ceiling + Starlark .rules)
    if (action.kind === "shell") {
      const subcommands = splitCompoundShellCommand(action.target);
      const reqHits: Array<{ decision: Decision; rule: PermissionRule; sub: string }> = [];
      const ruleHits: Array<{ decision: Decision; rule: PermissionRule; sub: string }> = [];

      for (const entry of meta.prefixRules) {
        let entryMatched = false;
        let hitSub = "";
        for (const sub of subcommands) {
          const tokens = tokenizeShellCommand(sub);
          if (matchesTokenPrefix(entry.tokens, tokens)) {
            entryMatched = true;
            hitSub = sub;
            break;
          }
        }
        trace.push({
          ruleRaw: entry.rule.raw,
          effect: entry.rule.effect,
          scope: entry.rule.scope,
          span: entry.rule.span,
          matched: entryMatched,
          won: false,
          note: entryMatched ? `matched "${hitSub}"` : undefined,
        });
        if (entryMatched) {
          if (entry.source === "requirements") {
            reqHits.push({ decision: entry.rule.effect, rule: entry.rule, sub: hitSub });
          } else {
            ruleHits.push({ decision: entry.rule.effect, rule: entry.rule, sub: hitSub });
          }
        }
      }

      if (reqHits.length > 0) {
        reqHits.sort((a, b) => DECISION_RANK[b.decision] - DECISION_RANK[a.decision]);
        const winner = reqHits[0]!;
        for (const t of trace) {
          if (
            t.matched &&
            t.ruleRaw === winner.rule.raw &&
            t.span.file === winner.rule.span.file &&
            t.span.line === winner.rule.span.line &&
            t.span.column === winner.rule.span.column
          ) {
            t.won = true;
            break;
          }
        }
        return {
          agent: this.id,
          displayName: this.displayName,
          detected: config.detected,
          action,
          decision: winner.decision,
          reason: `Matched requirements.toml ceiling rule: ${winner.rule.raw}`,
          matchedRule: winner.rule,
          matchingHooks,
          trace,
          notes: notes.length > 0 ? notes : undefined,
        };
      }

      if (ruleHits.length > 0) {
        ruleHits.sort((a, b) => DECISION_RANK[b.decision] - DECISION_RANK[a.decision]);
        const winner = ruleHits[0]!;
        for (const t of trace) {
          if (
            t.matched &&
            t.ruleRaw === winner.rule.raw &&
            t.span.file === winner.rule.span.file &&
            t.span.line === winner.rule.span.line &&
            t.span.column === winner.rule.span.column
          ) {
            t.won = true;
            break;
          }
        }
        return {
          agent: this.id,
          displayName: this.displayName,
          detected: config.detected,
          action,
          decision: winner.decision,
          reason: `Matched Starlark prefix rule: ${winner.rule.raw}`,
          matchedRule: winner.rule,
          matchingHooks,
          trace,
          notes: notes.length > 0 ? notes : undefined,
        };
      }
    }

    // 2. [permissions.<profile>]
    const profileNames = Object.keys(meta.permissionProfiles);
    const activeProfile =
      (meta.activeProfileName && meta.permissionProfiles[meta.activeProfileName]) ||
      (profileNames.length === 1 ? meta.permissionProfiles[profileNames[0]!] : undefined);

    if (activeProfile) {
      if (action.kind === "read" || action.kind === "write") {
        const fsEval = matchProfileFilesystem(activeProfile, action, writableRoots, ctx);
        trace.push(...fsEval.traces);
        if (fsEval.decision) {
          return {
            agent: this.id,
            displayName: this.displayName,
            detected: config.detected,
            action,
            decision: fsEval.decision,
            reason: `Matched [permissions.${activeProfile.name}.filesystem]: ${fsEval.rule?.raw}`,
            matchedRule: fsEval.rule,
            matchingHooks,
            trace,
            notes: notes.length > 0 ? notes : undefined,
          };
        }
      } else if (action.kind === "webfetch") {
        const targetDom = action.domain ?? action.target;
        const domHits: Array<{ decision: Decision; rule: PermissionRule }> = [];
        for (const dom of activeProfile.networkDomains) {
          const hit = matchDomainPattern(dom.pattern, targetDom);
          trace.push({
            ruleRaw: dom.rule.raw,
            effect: dom.access,
            scope: dom.rule.scope,
            span: dom.rule.span,
            matched: hit,
            won: false,
          });
          if (hit) domHits.push({ decision: dom.access, rule: dom.rule });
        }
        if (domHits.length > 0) {
          domHits.sort((a, b) => DECISION_RANK[b.decision] - DECISION_RANK[a.decision]);
          const winner = domHits[0]!;
          for (const t of trace) {
            if (t.matched && t.ruleRaw === winner.rule.raw) {
              t.won = true;
              break;
            }
          }
          return {
            agent: this.id,
            displayName: this.displayName,
            detected: config.detected,
            action,
            decision: winner.decision,
            reason: `Matched [permissions.${activeProfile.name}.network.domains]: ${winner.rule.raw}`,
            matchedRule: winner.rule,
            matchingHooks,
            trace,
            notes: notes.length > 0 ? notes : undefined,
          };
        }
        if (activeProfile.networkEnabled === false) {
          return {
            agent: this.id,
            displayName: this.displayName,
            detected: config.detected,
            action,
            decision: "deny",
            reason: `[permissions.${activeProfile.name}.network] sets enabled = false`,
            matchingHooks,
            trace,
            notes: notes.length > 0 ? notes : undefined,
          };
        }
        if (activeProfile.networkEnabled === true && activeProfile.networkDomains.length === 0) {
          return {
            agent: this.id,
            displayName: this.displayName,
            detected: config.detected,
            action,
            decision: "allow",
            reason: `[permissions.${activeProfile.name}.network] sets enabled = true`,
            matchingHooks,
            trace,
            notes: notes.length > 0 ? notes : undefined,
          };
        }
      }
    }

    // 3. Fallback to requirements.toml sandbox ceiling + sandbox_mode + approval_policy
    if (
      action.kind === "write" &&
      meta.allowedSandboxModes &&
      meta.allowedSandboxModes.length > 0 &&
      meta.allowedSandboxModes.every((m) => m === "read-only")
    ) {
      return {
        agent: this.id,
        displayName: this.displayName,
        detected: config.detected,
        action,
        decision: "deny",
        reason: 'requirements.toml restricts allowed_sandbox_modes to ["read-only"]',
        matchingHooks,
        trace,
        notes: notes.length > 0 ? notes : undefined,
      };
    }

    let decision: Decision = "ask";
    let reason = "";

    if (action.kind === "write") {
      if (effectiveSandbox === "read-only") {
        decision = "deny";
        reason = 'sandbox_mode = "read-only" denies write operations';
      } else if (effectiveSandbox === "danger-full-access") {
        decision = "allow";
        reason = 'sandbox_mode = "danger-full-access" allows write operations';
      } else {
        const targetAbs = resolveActionTargetPath(
          action.target,
          ctx.projectDir,
          ctx.homeDir,
          ctx.platform,
        );
        const inWorkspace = writableRoots.some((r) => isInsideDir(targetAbs, r, ctx.platform));
        if (inWorkspace) {
          decision = "allow";
          reason = 'sandbox_mode = "workspace-write" allows writes inside workspace roots';
        } else if (effectiveApproval === "never") {
          decision = "deny";
          reason = 'Target is outside workspace-write roots and approval_policy = "never" prevents escalation';
        } else {
          decision = "ask";
          reason = `Target is outside workspace-write roots; approval_policy = "${effectiveApproval}" prompts for approval`;
        }
      }
    } else if (action.kind === "read") {
      const targetAbs = resolveActionTargetPath(
        action.target,
        ctx.projectDir,
        ctx.homeDir,
        ctx.platform,
      );
      if (
        writableRoots.some((r) => isInsideDir(targetAbs, r, ctx.platform)) ||
        effectiveSandbox === "danger-full-access" ||
        effectiveApproval === "never"
      ) {
        decision = "allow";
        reason = `Read allowed under sandbox_mode="${effectiveSandbox}", approval_policy="${effectiveApproval}"`;
      } else {
        decision = "ask";
        reason = `Read outside project directory asks under approval_policy="${effectiveApproval}"`;
      }
    } else if (action.kind === "webfetch") {
      if (effectiveSandbox === "danger-full-access" || meta.networkAccess) {
        decision = "allow";
        reason = `Network allowed (sandbox_mode="${effectiveSandbox}", network_access=${meta.networkAccess})`;
      } else if (effectiveApproval === "never") {
        decision = "deny";
        reason = 'Network disabled in sandbox and approval_policy = "never" prevents escalation';
      } else {
        decision = "ask";
        reason = `Network disabled in sandbox; approval_policy = "${effectiveApproval}" prompts for approval`;
      }
    } else if (action.kind === "shell") {
      const isRisky = isRiskyOrOutsideShellCommand(action.target);
      if (effectiveSandbox === "danger-full-access") {
        decision = "allow";
        reason = 'sandbox_mode = "danger-full-access" allows shell execution';
      } else if (effectiveSandbox === "read-only" && isRisky) {
        if (effectiveApproval === "never") {
          decision = "deny";
          reason = 'sandbox_mode = "read-only" blocks destructive/mutating shell command and approval_policy = "never" prevents escalation';
        } else {
          decision = "ask";
          reason = `Destructive/mutating shell command prompts because sandbox_mode = "read-only" and approval_policy = "${effectiveApproval}"`;
        }
      } else if (effectiveApproval === "never") {
        decision = "allow";
        reason = 'approval_policy = "never" allows shell execution without prompting';
      } else if (effectiveApproval === "on-request") {
        if (isRisky) {
          decision = "ask";
          reason = 'Risky/outside-sandbox command prompts under approval_policy = "on-request"';
        } else {
          decision = "allow";
          reason = `Command runs inside ${effectiveSandbox} sandbox under approval_policy = "on-request"`;
        }
      } else {
        decision = "ask";
        reason = `Shell command asks under sandbox_mode="${effectiveSandbox}", approval_policy="${effectiveApproval}"`;
      }
    } else {
      // mcp
      if (effectiveApproval === "never" || effectiveSandbox === "danger-full-access") {
        decision = "allow";
        reason = `MCP allowed under sandbox_mode="${effectiveSandbox}", approval_policy="${effectiveApproval}"`;
      } else {
        decision = "ask";
        reason = `MCP prompts under approval_policy="${effectiveApproval}"`;
      }
    }

    return {
      agent: this.id,
      displayName: this.displayName,
      detected: config.detected,
      action,
      decision,
      reason,
      matchingHooks,
      trace,
      notes: notes.length > 0 ? notes : undefined,
    };
  },

  audit(config: LoadedAgentConfig, ctx: DiscoveryContext): AuditFinding[] {
    const findings: AuditFinding[] = [...config.staticFindings];
    const meta = config.metadata as unknown as CodexMetadata;

    for (const pol of meta.layerApprovalPolicies) {
      if (pol.value === "untrusted") {
        findings.push({
          ruleId: "codex-retired-untrusted-policy",
          severity: "error",
          agent: "codex",
          category: "deprecated",
          message: `approval_policy = "untrusted" was retired in Codex CLI v0.149.0+ (${pol.file}).`,
          span: pol.span,
          help: 'Replace approval_policy = "untrusted" with "on-request" and use Starlark prefix_rule decisions for strict commands.',
        });
      } else if (pol.value === "on-failure") {
        findings.push({
          ruleId: "codex-deprecated-on-failure",
          severity: "warning",
          agent: "codex",
          category: "deprecated",
          message: `approval_policy = "on-failure" is deprecated (${pol.file}).`,
          span: pol.span,
          help: 'Migrate approval_policy to "on-request".',
        });
      }

      if (
        meta.allowedApprovalPolicies &&
        !meta.allowedApprovalPolicies.includes(pol.value)
      ) {
        findings.push({
          ruleId: "codex-requirements-violation",
          severity: "error",
          agent: "codex",
          category: "precedence",
          message: `${pol.scope} config sets approval_policy = "${pol.value}", outside requirements.toml allowed_approval_policies [${meta.allowedApprovalPolicies.join(", ")}].`,
          span: pol.span,
          help: "Update config.toml to one of the policies permitted by requirements.toml.",
        });
      }
    }

    for (const sb of meta.layerSandboxModes) {
      if (meta.allowedSandboxModes && !meta.allowedSandboxModes.includes(sb.value)) {
        findings.push({
          ruleId: "codex-requirements-violation",
          severity: "error",
          agent: "codex",
          category: "precedence",
          message: `${sb.scope} config sets sandbox_mode = "${sb.value}", outside requirements.toml allowed_sandbox_modes [${meta.allowedSandboxModes.join(", ")}].`,
          span: sb.span,
          help: "Update config.toml to one of the sandbox modes permitted by requirements.toml.",
        });
      }
    }

    if (meta.featuresCodexHooks === true && meta.featuresHooks !== true) {
      findings.push({
        ruleId: "codex-deprecated-hooks-flag",
        severity: "warning",
        agent: "codex",
        category: "deprecated",
        message: "[features] codex_hooks = true is deprecated; use hooks = true instead.",
        span: meta.codexHooksFlagSpan,
        help: "Replace codex_hooks = true with hooks = true under [features].",
      });
    }

    if (
      config.sandboxMode === "danger-full-access" ||
      (config.approvalPolicy === "never" &&
        config.sandboxMode === "workspace-write" &&
        meta.networkAccess)
    ) {
      const span =
        meta.layerSandboxModes[meta.layerSandboxModes.length - 1]?.span ??
        meta.layerApprovalPolicies[meta.layerApprovalPolicies.length - 1]?.span;
      findings.push({
        ruleId: "codex-danger-full-access",
        severity: "warning",
        agent: "codex",
        category: "precedence",
        message:
          config.sandboxMode === "danger-full-access"
            ? 'sandbox_mode = "danger-full-access" disables filesystem and network sandboxing.'
            : 'approval_policy = "never" combined with workspace-write and network_access = true allows unattended networked commands.',
        span,
        help: 'Prefer sandbox_mode = "workspace-write" with approval_policy = "on-request" and restricted network access.',
      });
    }

    // Hook static checks
    for (const hook of config.hooks) {
      if (hook.type !== "command" || !hook.command) continue;
      const usesPowerShell =
        hook.shell === "powershell" ||
        /\b(powershell|pwsh)(\.exe)?\b|\.ps1\b/i.test(hook.command);
      if (usesPowerShell) {
        findings.push({
          ruleId: "codex-windows-ps-exit2",
          severity: "warning",
          agent: "codex",
          category: "windows",
          message: `Hook (${hook.event}) on Windows/PowerShell may suffer PowerShell 5.1 exit-code 2 -> 1 coercion if it blocks via exit code without stdout JSON.`,
          span: hook.span,
          help: "Emit structured JSON on stdout (e.g. decision/continue) instead of relying solely on exit code 2.",
        });
      }

      if (hook.event === "Stop") {
        const scriptPath = extractHookScriptPath(hook.command, hook.configFile, ctx);
        if (scriptPath && fs.existsSync(scriptPath)) {
          try {
            const stat = fs.statSync(scriptPath);
            if (!stat.isFile() || stat.size > MAX_HOOK_SCRIPT_BYTES) continue;
            const text = fs.readFileSync(scriptPath, "utf8");
            const codeText = stripScriptComments(text, inferScriptExt(scriptPath, text));
            if (!codeText.includes("stop_hook_active")) {
              findings.push({
                ruleId: "codex-stop-loop-risk",
                severity: "warning",
                agent: "codex",
                category: "stop-loop",
                message: `Stop hook script ${scriptPath} does not check "stop_hook_active", risking an infinite stop loop.`,
                span: hook.span,
                help: "Check stop_hook_active in stdin JSON and allow exit when true.",
              });
            }
          } catch {
            // ignore unreadable file
          }
        }
      }
    }

    return findings;
  },
};
