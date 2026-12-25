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
import { findTomlSpan, parseTomlSafe } from "../utils/toml-loc.js";
import { matchGlob, normalizePath, resolveActionTargetPath } from "../utils/glob.js";
import { getGeminiPaths } from "../utils/paths.js";

const DECISION_RANK: Record<Decision, number> = {
  deny: 3,
  ask: 2,
  allow: 1,
  unknown: 0,
};

interface GeminiTomlRule {
  rule: PermissionRule;
  tier: number;
  rawPriority: number;
  effectiveScore: number;
  toolNames: string[];
  commandPrefixes?: string[];
  commandRegex?: string;
  argsPattern?: string;
}

interface GeminiMetadata {
  folderTrustEnabled: boolean;
  folderTrusted: boolean;
  tomlRules: GeminiTomlRule[];
  legacyToolsRules: PermissionRule[];
  toolsExcludeSpans: Array<{ raw: string; span: SourceSpan }>;
  workspacePolicyFiles: string[];
  hooksEnabled: boolean;
  disabledHooks: Set<string>;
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

function getGeminiToolNames(action: CanonicalAction): string[] {
  switch (action.kind) {
    case "shell":
      return ["run_shell_command"];
    case "read":
      return ["read_file"];
    case "write":
      return ["write_file", "replace"];
    case "webfetch":
      return ["web_fetch"];
    case "mcp": {
      const names: string[] = [];
      if (action.mcpTool) names.push(action.mcpTool);
      if (action.mcpServer && action.mcpTool) {
        names.push(`${action.mcpServer}__${action.mcpTool}`);
        names.push(`mcp__${action.mcpServer}__${action.mcpTool}`);
      }
      names.push(action.target);
      return Array.from(new Set(names));
    }
  }
}

function buildArgsJsonForAction(action: CanonicalAction): string {
  switch (action.kind) {
    case "shell":
      return JSON.stringify({ command: action.target });
    case "read":
      return JSON.stringify({ file_path: action.target, absolute_path: action.target });
    case "write":
      return JSON.stringify({ file_path: action.target, absolute_path: action.target });
    case "webfetch":
      return JSON.stringify({ url: action.target, domain: action.domain ?? action.target });
    case "mcp":
      return JSON.stringify({
        server: action.mcpServer,
        tool: action.mcpTool,
        target: action.target,
      });
  }
}

function checkTrustedFolders(
  trustedFoldersPath: string,
  projectDir: string,
  platform: DiscoveryContext["platform"],
): boolean {
  if (!fs.existsSync(trustedFoldersPath)) return false;
  try {
    const raw = fs.readFileSync(trustedFoldersPath, "utf8");
    const parsed = parseJsonWithLocations(raw, { jsonc: false });
    if (parsed.error || !isObject(parsed.data)) return false;
    const normProj = normalizeForCompare(projectDir, platform);
    for (const [folderKey, trustVal] of Object.entries(parsed.data)) {
      const normKey = normalizeForCompare(folderKey, platform);
      if (normKey === normProj) {
        if (trustVal === "TRUST_FOLDER" || trustVal === "TRUST_PARENT" || trustVal === true) {
          return true;
        }
        if (trustVal === "DO_NOT_TRUST" || trustVal === false) {
          return false;
        }
      }
      if (
        trustVal === "TRUST_PARENT" &&
        normProj.startsWith(normKey + "/")
      ) {
        return true;
      }
    }
  } catch {
    return false;
  }
  return false;
}

function parseHooksObject(
  hooksObj: Record<string, unknown>,
  ast: JsonAstNode | undefined,
  raw: string,
  filePath: string,
  scope: ConfigLayerScope,
): HookDefinition[] {
  const result: HookDefinition[] = [];
  for (const [eventName, entries] of Object.entries(hooksObj)) {
    if (!Array.isArray(entries)) continue;
    entries.forEach((entry, groupIdx) => {
      if (!isObject(entry)) return;
      const matcher = typeof entry.matcher === "string" ? entry.matcher : undefined;
      if (Array.isArray(entry.hooks)) {
        entry.hooks.forEach((h, hookIdx) => {
          if (!isObject(h)) return;
          const span = findJsonSpan(
            ast,
            ["hooks", eventName, groupIdx, "hooks", hookIdx],
            raw,
            filePath,
          );
          result.push({
            id: `gemini:${scope}:${eventName}:${groupIdx}:${hookIdx}`,
            agent: "gemini-cli",
            scope,
            event: eventName,
            matcher,
            type: normalizeHookType(h.type ?? "command"),
            command: typeof h.command === "string" ? h.command : undefined,
            shell: normalizeShellType(h.shell),
            timeoutSec: typeof h.timeout === "number" ? h.timeout : undefined,
            groupName: typeof h.name === "string" ? h.name : undefined,
            enabled: true,
            span,
            configFile: filePath,
            raw: h,
          });
        });
      } else {
        const span = findJsonSpan(ast, ["hooks", eventName, groupIdx], raw, filePath);
        result.push({
          id: `gemini:${scope}:${eventName}:${groupIdx}`,
          agent: "gemini-cli",
          scope,
          event: eventName,
          matcher,
          type: normalizeHookType(entry.type ?? "command"),
          command: typeof entry.command === "string" ? entry.command : undefined,
          shell: normalizeShellType(entry.shell),
          timeoutSec: typeof entry.timeout === "number" ? entry.timeout : undefined,
          groupName: typeof entry.name === "string" ? entry.name : undefined,
          enabled: true,
          span,
          configFile: filePath,
          raw: entry,
        });
      }
    });
  }
  return result;
}

function matchTomlRule(entry: GeminiTomlRule, action: CanonicalAction): boolean {
  const candidates = getGeminiToolNames(action);
  const toolMatch = entry.toolNames.some((tn) => {
    if (tn === "*") return true;
    return candidates.some(
      (c) => c === tn || matchGlob(tn, c, { crossSlash: true }),
    );
  });
  if (!toolMatch) return false;

  if (entry.commandPrefixes && entry.commandPrefixes.length > 0) {
    if (action.kind !== "shell") return false;
    const cmd = action.target.trim();
    const prefixHit = entry.commandPrefixes.some((p) => {
      if (p.endsWith(" ")) return cmd.startsWith(p);
      return cmd === p || cmd.startsWith(p + " ");
    });
    if (!prefixHit) return false;
  }

  if (entry.commandRegex) {
    if (action.kind !== "shell") return false;
    try {
      const re = new RegExp(entry.commandRegex);
      if (!re.test(action.target)) return false;
    } catch {
      return false;
    }
  }

  if (entry.argsPattern) {
    try {
      const re = new RegExp(entry.argsPattern);
      const argsJson = buildArgsJsonForAction(action);
      if (!re.test(action.target) && !re.test(argsJson)) return false;
    } catch {
      return false;
    }
  }

  return true;
}

function matchLegacyToolRule(rule: PermissionRule, action: CanonicalAction): boolean {
  const raw = rule.raw.trim();
  const candidates = getGeminiToolNames(action);
  const specMatch = /^([A-Za-z0-9_.*-]+)\(([\s\S]*)\)$/.exec(raw);
  if (specMatch) {
    const tool = specMatch[1]!;
    const arg = specMatch[2]!.trim();
    const toolOk =
      candidates.includes(tool) ||
      (tool === "ShellTool" && action.kind === "shell") ||
      (tool === "ReadFileTool" && action.kind === "read") ||
      (tool === "WriteFileTool" && action.kind === "write");
    if (!toolOk) return false;
    if (action.kind === "shell") {
      const cmd = action.target.trim();
      return cmd === arg || cmd.startsWith(arg + " ") || matchGlob(arg, cmd, { crossSlash: true });
    }
    return matchGlob(arg, action.target, { crossSlash: true });
  }

  if (raw === "*") return true;
  if (candidates.includes(raw)) return true;
  if (raw === "ShellTool" && action.kind === "shell") return true;
  if (raw === "ReadFileTool" && action.kind === "read") return true;
  if (raw === "WriteFileTool" && action.kind === "write") return true;
  return false;
}

function doTomlRulesOverlap(a: GeminiTomlRule, b: GeminiTomlRule): boolean {
  const sharesTool = a.toolNames.some(
    (at) => at === "*" || b.toolNames.some((bt) => bt === "*" || bt === at),
  );
  if (!sharesTool) return false;

  // If either has no prefix/regex/args filter, it covers the whole tool
  const aHasFilter =
    Boolean(a.commandPrefixes?.length) || Boolean(a.commandRegex) || Boolean(a.argsPattern);
  const bHasFilter =
    Boolean(b.commandPrefixes?.length) || Boolean(b.commandRegex) || Boolean(b.argsPattern);
  if (!aHasFilter || !bHasFilter) return true;

  if (a.commandPrefixes && b.commandPrefixes) {
    return a.commandPrefixes.some((ap) =>
      b.commandPrefixes!.some(
        (bp) =>
          ap === bp ||
          bp.startsWith(ap + " ") ||
          ap.startsWith(bp + " "),
      ),
    );
  }
  if (a.commandRegex && b.commandRegex && a.commandRegex === b.commandRegex) return true;
  if (a.argsPattern && b.argsPattern && a.argsPattern === b.argsPattern) return true;
  return false;
}

function formatScore(score: number): string {
  return score.toFixed(3);
}

function parseSettingsLayer(
  filePath: string,
  scope: ConfigLayerScope,
  precedence: number,
  layers: DiscoveredLayer[],
  rules: PermissionRule[],
  hooks: HookDefinition[],
  staticFindings: AuditFinding[],
  metadata: GeminiMetadata,
): { folderTrustEnabled?: boolean; loaded: boolean } {
  if (!fs.existsSync(filePath)) {
    layers.push({
      agent: "gemini-cli",
      scope,
      path: filePath,
      exists: false,
      loaded: false,
      format: "json",
      precedence,
    });
    return { loaded: false };
  }

  let raw: string;
  try {
    raw = fs.readFileSync(filePath, "utf8");
  } catch (err) {
    layers.push({
      agent: "gemini-cli",
      scope,
      path: filePath,
      exists: true,
      loaded: false,
      format: "json",
      precedence,
      parseError: err instanceof Error ? err.message : String(err),
    });
    return { loaded: false };
  }

  const parsed = parseJsonWithLocations(raw, { jsonc: false });
  if (parsed.error || !isObject(parsed.data)) {
    const msg = parsed.error
      ? `${parsed.error.message} at ${parsed.error.line}:${parsed.error.column}`
      : "Root JSON value must be an object";
    layers.push({
      agent: "gemini-cli",
      scope,
      path: filePath,
      exists: true,
      loaded: false,
      format: "json",
      precedence,
      parseError: msg,
    });
    staticFindings.push({
      ruleId: "gemini-parse-error",
      severity: "error",
      agent: "gemini-cli",
      category: "silent-ignore",
      message: `Invalid Gemini CLI settings JSON in ${filePath}: ${msg}`,
      span: { file: filePath, line: parsed.error?.line ?? 1, column: parsed.error?.column ?? 1 },
    });
    return { loaded: false };
  }

  layers.push({
    agent: "gemini-cli",
    scope,
    path: filePath,
    exists: true,
    loaded: true,
    format: "json",
    precedence,
  });

  const data = parsed.data;
  let folderTrustEnabled: boolean | undefined;
  if (isObject(data.security) && isObject(data.security.folderTrust)) {
    if (typeof data.security.folderTrust.enabled === "boolean") {
      folderTrustEnabled = data.security.folderTrust.enabled;
    }
  }

  if (isObject(data.tools)) {
    if (Array.isArray(data.tools.allowed)) {
      data.tools.allowed.forEach((entry, idx) => {
        if (typeof entry !== "string") return;
        const rule: PermissionRule = {
          id: `gemini:${scope}:tools-allowed:${idx}`,
          agent: "gemini-cli",
          scope,
          effect: "allow",
          raw: entry,
          tool: entry,
          priority: precedence,
          span: findJsonSpan(parsed.ast, ["tools", "allowed", idx], raw, filePath),
          notes: ["legacy tools.allowed"],
        };
        rules.push(rule);
        metadata.legacyToolsRules.push(rule);
      });
    }
    if (Array.isArray(data.tools.exclude)) {
      data.tools.exclude.forEach((entry, idx) => {
        if (typeof entry !== "string") return;
        const span = findJsonSpan(parsed.ast, ["tools", "exclude", idx], raw, filePath);
        const rule: PermissionRule = {
          id: `gemini:${scope}:tools-exclude:${idx}`,
          agent: "gemini-cli",
          scope,
          effect: "deny",
          raw: entry,
          tool: entry,
          priority: precedence,
          span,
          notes: ["legacy tools.exclude"],
        };
        rules.push(rule);
        metadata.legacyToolsRules.push(rule);
        metadata.toolsExcludeSpans.push({ raw: entry, span });
      });
    }
  }

  if (isObject(data.hooksConfig)) {
    if (typeof data.hooksConfig.enabled === "boolean") {
      metadata.hooksEnabled = data.hooksConfig.enabled;
    }
    if (Array.isArray(data.hooksConfig.disabled)) {
      for (const name of data.hooksConfig.disabled) {
        if (typeof name === "string") metadata.disabledHooks.add(name);
      }
    }
  }

  if (isObject(data.hooks)) {
    hooks.push(...parseHooksObject(data.hooks, parsed.ast, raw, filePath, scope));
  }

  return { folderTrustEnabled, loaded: true };
}

function parsePoliciesDir(
  dirPath: string,
  tier: number,
  scope: ConfigLayerScope,
  precedence: number,
  trusted: boolean,
  layers: DiscoveredLayer[],
  rules: PermissionRule[],
  staticFindings: AuditFinding[],
  metadata: GeminiMetadata,
): boolean {
  if (!fs.existsSync(dirPath)) return false;
  let files: string[];
  try {
    files = fs
      .readdirSync(dirPath)
      .filter((f) => f.endsWith(".toml"))
      .sort();
  } catch {
    return false;
  }
  if (files.length === 0) return false;

  let seq = 0;
  for (const name of files) {
    const filePath = path.join(dirPath, name);
    if (tier === 3) {
      metadata.workspacePolicyFiles.push(filePath);
    }
    if (!trusted) {
      layers.push({
        agent: "gemini-cli",
        scope,
        path: filePath,
        exists: true,
        loaded: false,
        format: "toml",
        precedence,
        skippedReason: "folder not trusted in trustedFolders.json",
      });
      continue;
    }

    let raw: string;
    try {
      raw = fs.readFileSync(filePath, "utf8");
    } catch (err) {
      layers.push({
        agent: "gemini-cli",
        scope,
        path: filePath,
        exists: true,
        loaded: false,
        format: "toml",
        precedence,
        parseError: err instanceof Error ? err.message : String(err),
      });
      continue;
    }

    const parsed = parseTomlSafe(raw);
    if (parsed.error || !parsed.data) {
      layers.push({
        agent: "gemini-cli",
        scope,
        path: filePath,
        exists: true,
        loaded: false,
        format: "toml",
        precedence,
        parseError: parsed.error?.message ?? "Invalid TOML",
      });
      staticFindings.push({
        ruleId: "gemini-parse-error",
        severity: "error",
        agent: "gemini-cli",
        category: "silent-ignore",
        message: `Invalid Gemini CLI policy TOML in ${filePath}: ${parsed.error?.message ?? "Invalid TOML"}`,
        span: { file: filePath, line: parsed.error?.line ?? 1, column: parsed.error?.column ?? 1 },
      });
      continue;
    }

    layers.push({
      agent: "gemini-cli",
      scope,
      path: filePath,
      exists: true,
      loaded: true,
      format: "toml",
      precedence,
    });

    const ruleArr = parsed.data.rule;
    if (!Array.isArray(ruleArr)) continue;

    ruleArr.forEach((entry, idx) => {
      if (!isObject(entry)) return;
      const span = findTomlSpan(raw, filePath, { section: "rule", tableOccurrence: idx });

      const rawTool = entry.toolName;
      const toolNames = Array.isArray(rawTool)
        ? rawTool.filter((t): t is string => typeof t === "string")
        : typeof rawTool === "string"
          ? [rawTool]
          : ["*"];

      const hasPrefix = entry.commandPrefix !== undefined;
      const hasRegex = entry.commandRegex !== undefined;
      if (hasPrefix && hasRegex) {
        staticFindings.push({
          ruleId: "gemini-rule-conflict-keys",
          severity: "error",
          agent: "gemini-cli",
          category: "precedence",
          message: `TOML [[rule]] in ${name} specifies both commandPrefix and commandRegex, which are mutually exclusive.`,
          span,
          help: "Keep either commandPrefix or commandRegex on each [[rule]] entry, not both.",
        });
      }

      const commandPrefixes = Array.isArray(entry.commandPrefix)
        ? entry.commandPrefix.filter((p): p is string => typeof p === "string")
        : typeof entry.commandPrefix === "string"
          ? [entry.commandPrefix]
          : undefined;
      const commandRegex = typeof entry.commandRegex === "string" ? entry.commandRegex : undefined;
      const argsPattern = typeof entry.argsPattern === "string" ? entry.argsPattern : undefined;

      const decRaw = typeof entry.decision === "string" ? entry.decision : "ask_user";
      const effect: Decision =
        decRaw === "allow" ? "allow" : decRaw === "deny" ? "deny" : "ask";

      const rawPriority = typeof entry.priority === "number" ? entry.priority : 100;
      const isOutOfRange =
        !Number.isFinite(rawPriority) || rawPriority < 0 || rawPriority >= 1000;
      const clampedPriority = Number.isFinite(rawPriority)
        ? Math.min(999, Math.max(0, rawPriority))
        : 100;
      const effectiveScore = tier + clampedPriority / 1000;

      if (isOutOfRange) {
        staticFindings.push({
          ruleId: "gemini-priority-out-of-range",
          severity: "warning",
          agent: "gemini-cli",
          category: "precedence",
          message: `TOML [[rule]] in ${name} specifies priority=${rawPriority}, outside [0, 999]; clamped to ${clampedPriority} for tier-${tier} scoring (${formatScore(effectiveScore)}).`,
          span,
          help: "Use a priority value in [0, 999] so rules remain within their tier band.",
        });
      }

      const parts = [`toolName=${toolNames.join("|")}`];
      if (commandPrefixes?.length) parts.push(`commandPrefix=[${commandPrefixes.join(", ")}]`);
      if (commandRegex) parts.push(`commandRegex=${commandRegex}`);
      if (argsPattern) parts.push(`argsPattern=${argsPattern}`);
      parts.push(`decision=${decRaw}`, `priority=${rawPriority}`);

      const rule: PermissionRule = {
        id: `gemini:tier${tier}:${name}:${seq++}`,
        agent: "gemini-cli",
        scope,
        effect,
        raw: `[[rule]] ${parts.join(" ")}`,
        tool: toolNames.join(","),
        pattern: commandPrefixes?.join(", ") ?? commandRegex ?? argsPattern,
        priority: effectiveScore,
        span,
        notes: [`score=${formatScore(effectiveScore)} (tier ${tier}, priority ${rawPriority})`],
      };

      rules.push(rule);
      metadata.tomlRules.push({
        rule,
        tier,
        rawPriority,
        effectiveScore,
        toolNames,
        commandPrefixes,
        commandRegex,
        argsPattern,
      });
    });
  }

  return true;
}

function matchGeminiHooks(
  config: LoadedAgentConfig,
  action: CanonicalAction,
): StaticHookMatch[] {
  const meta = config.metadata as unknown as GeminiMetadata;
  const toolNames = getGeminiToolNames(action);
  const relevantEvents = new Set(["BeforeTool", "AfterTool"]);
  const matches: StaticHookMatch[] = [];

  for (const hook of config.hooks) {
    if (!relevantEvents.has(hook.event)) continue;
    if (!meta.hooksEnabled || hook.enabled === false) {
      matches.push({
        hook,
        matched: false,
        reason: !meta.hooksEnabled
          ? "hooks disabled via hooksConfig.enabled = false"
          : "hook disabled via hooksConfig.disabled",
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

export const geminiCliAdapter: AgentAdapter = {
  id: "gemini-cli",
  displayName: "Gemini CLI",
  precedenceModel:
    "5-tier policy score: tier + (priority ?? 100) / 1000 (admin=5 > user=4 > workspace=3 > extension=2 > default=1); tie-breaker: deny > ask > allow",

  load(ctx: DiscoveryContext): LoadedAgentConfig {
    const paths = getGeminiPaths(ctx);
    const layers: DiscoveredLayer[] = [];
    const rules: PermissionRule[] = [];
    const hooks: HookDefinition[] = [];
    const staticFindings: AuditFinding[] = [];
    const metadata: GeminiMetadata = {
      folderTrustEnabled: false,
      folderTrusted: false,
      tomlRules: [],
      legacyToolsRules: [],
      toolsExcludeSpans: [],
      workspacePolicyFiles: [],
      hooksEnabled: true,
      disabledHooks: new Set<string>(),
    };

    let detected = false;
    let folderTrustEnabled = false;

    // 1. systemDefaults
    if (ctx.includeSystem !== false) {
      const defRes = parseSettingsLayer(
        paths.systemDefaults,
        "default",
        100,
        layers,
        rules,
        hooks,
        staticFindings,
        metadata,
      );
      if (defRes.loaded) detected = true;
      if (defRes.folderTrustEnabled !== undefined) folderTrustEnabled = defRes.folderTrustEnabled;
    }

    // 2. userSettings
    const userRes = parseSettingsLayer(
      paths.userSettings,
      "user",
      200,
      layers,
      rules,
      hooks,
      staticFindings,
      metadata,
    );
    if (userRes.loaded) detected = true;
    if (userRes.folderTrustEnabled !== undefined) folderTrustEnabled = userRes.folderTrustEnabled;

    // Peek systemSettings for folderTrust override BEFORE deciding whether to load projectSettings
    if (ctx.includeSystem !== false && fs.existsSync(paths.systemSettings)) {
      try {
        const sysRaw = fs.readFileSync(paths.systemSettings, "utf8");
        const sysParsed = parseJsonWithLocations(sysRaw, { jsonc: false });
        if (
          !sysParsed.error &&
          isObject(sysParsed.data) &&
          isObject(sysParsed.data.security) &&
          isObject(sysParsed.data.security.folderTrust) &&
          typeof sysParsed.data.security.folderTrust.enabled === "boolean"
        ) {
          folderTrustEnabled = sysParsed.data.security.folderTrust.enabled;
        }
      } catch {
        // full error reported below
      }
    }

    const folderTrusted = checkTrustedFolders(paths.trustedFolders, ctx.projectDir, ctx.platform);
    metadata.folderTrustEnabled = folderTrustEnabled;
    metadata.folderTrusted = folderTrusted;

    const allowProjectLoad = !folderTrustEnabled || folderTrusted;
    let trustStatus: LoadedAgentConfig["trustStatus"] = folderTrustEnabled
      ? folderTrusted
        ? "trusted"
        : "untrusted"
      : "not-configured";

    // 3. projectSettings
    if (fs.existsSync(paths.projectSettings)) {
      detected = true;
      if (allowProjectLoad) {
        parseSettingsLayer(
          paths.projectSettings,
          "project",
          300,
          layers,
          rules,
          hooks,
          staticFindings,
          metadata,
        );
      } else {
        layers.push({
          agent: "gemini-cli",
          scope: "project",
          path: paths.projectSettings,
          exists: true,
          loaded: false,
          format: "json",
          precedence: 300,
          skippedReason: "folder not trusted in trustedFolders.json",
        });
        staticFindings.push({
          ruleId: "gemini-untrusted-folder",
          severity: "warning",
          agent: "gemini-cli",
          category: "silent-ignore",
          message: `Project settings ${paths.projectSettings} exist, but folderTrust is enabled and "${ctx.projectDir}" is not trusted in ${paths.trustedFolders}.`,
          span: { file: paths.projectSettings, line: 1, column: 1 },
          help: `Add "${ctx.projectDir.replace(/\\/g, "/")}": "TRUST_FOLDER" to ${paths.trustedFolders} if you trust this workspace.`,
        });
      }
    } else {
      layers.push({
        agent: "gemini-cli",
        scope: "project",
        path: paths.projectSettings,
        exists: false,
        loaded: false,
        format: "json",
        precedence: 300,
      });
    }

    // 4. systemSettings override (full parse)
    if (ctx.includeSystem !== false) {
      const sysRes = parseSettingsLayer(
        paths.systemSettings,
        "system",
        500,
        layers,
        rules,
        hooks,
        staticFindings,
        metadata,
      );
      if (sysRes.loaded) detected = true;
    }

    // Apply hooksConfig.disabled
    for (const hook of hooks) {
      if (
        (hook.groupName && metadata.disabledHooks.has(hook.groupName)) ||
        (hook.command && metadata.disabledHooks.has(hook.command)) ||
        metadata.disabledHooks.has(hook.event)
      ) {
        hook.enabled = false;
      }
    }

    // 5. TOML Policy Engine layers (admin=5, user=4, workspace=3)
    if (ctx.includeSystem !== false) {
      if (
        parsePoliciesDir(
          paths.adminPoliciesDir,
          5,
          "managed",
          5000,
          true,
          layers,
          rules,
          staticFindings,
          metadata,
        )
      ) {
        detected = true;
      }
    }
    if (
      parsePoliciesDir(
        paths.userPoliciesDir,
        4,
        "user",
        4000,
        true,
        layers,
        rules,
        staticFindings,
        metadata,
      )
    ) {
      detected = true;
    }
    if (
      parsePoliciesDir(
        paths.workspacePoliciesDir,
        3,
        "project",
        3000,
        allowProjectLoad,
        layers,
        rules,
        staticFindings,
        metadata,
      )
    ) {
      detected = true;
      if (!allowProjectLoad && !fs.existsSync(paths.projectSettings)) {
        trustStatus = "untrusted";
        staticFindings.push({
          ruleId: "gemini-untrusted-folder",
          severity: "warning",
          agent: "gemini-cli",
          category: "silent-ignore",
          message: `Workspace policies exist in ${paths.workspacePoliciesDir}, but folderTrust is enabled and "${ctx.projectDir}" is not trusted in ${paths.trustedFolders}.`,
          span: { file: metadata.workspacePolicyFiles[0]!, line: 1, column: 1 },
          help: `Add "${ctx.projectDir.replace(/\\/g, "/")}": "TRUST_FOLDER" to ${paths.trustedFolders} if you trust this workspace.`,
        });
      }
    }

    return {
      agent: "gemini-cli",
      displayName: this.displayName,
      detected,
      precedenceModel: this.precedenceModel,
      trustStatus,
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
    const meta = config.metadata as unknown as GeminiMetadata;
    const matchingHooks = matchGeminiHooks(config, action);
    const trace: EvaluationTraceStep[] = [];

    // 1. Evaluate TOML Policy Engine rules using exact 5-tier decimal score
    const matchedToml: GeminiTomlRule[] = [];
    for (const entry of meta.tomlRules) {
      const hit = matchTomlRule(entry, action);
      trace.push({
        ruleRaw: entry.rule.raw,
        effect: entry.rule.effect,
        scope: entry.rule.scope,
        span: entry.rule.span,
        matched: hit,
        won: false,
        note: `score=${formatScore(entry.effectiveScore)}`,
      });
      if (hit) matchedToml.push(entry);
    }

    let tomlWinner: GeminiTomlRule | undefined;
    if (matchedToml.length > 0) {
      matchedToml.sort((a, b) => {
        if (b.effectiveScore !== a.effectiveScore) {
          return b.effectiveScore - a.effectiveScore;
        }
        return DECISION_RANK[b.rule.effect] - DECISION_RANK[a.rule.effect];
      });
      tomlWinner = matchedToml[0]!;
    }

    // 2. Legacy settings.json tools.allowed / tools.exclude
    // Legacy tools.exclude (deny) still takes effect when no TOML deny matched (deny > ask > allow).
    const legacyCandidates = tomlWinner
      ? tomlWinner.rule.effect !== "deny"
        ? meta.legacyToolsRules.filter((r) => r.effect === "deny")
        : []
      : meta.legacyToolsRules;
    const matchedLegacy: PermissionRule[] = [];
    for (const rule of legacyCandidates) {
      const hit = matchLegacyToolRule(rule, action);
      trace.push({
        ruleRaw: rule.raw,
        effect: rule.effect,
        scope: rule.scope,
        span: rule.span,
        matched: hit,
        won: false,
        note: rule.notes?.[0],
      });
      if (hit) matchedLegacy.push(rule);
    }

    if (matchedLegacy.length > 0) {
      matchedLegacy.sort((a, b) => {
        const rankDiff = DECISION_RANK[b.effect] - DECISION_RANK[a.effect];
        if (rankDiff !== 0) return rankDiff;
        return (b.priority ?? 0) - (a.priority ?? 0);
      });
      const winner = matchedLegacy[0]!;
      for (const t of trace) {
        if (
          t.matched &&
          t.ruleRaw === winner.raw &&
          t.span.file === winner.span.file &&
          t.span.line === winner.span.line &&
          t.span.column === winner.span.column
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
        decision: winner.effect,
        reason: tomlWinner
          ? `Matched legacy ${winner.notes?.[0] ?? "tools.exclude"} (overrode tier-${tomlWinner.tier} TOML ${tomlWinner.rule.effect} rule ${tomlWinner.rule.raw}): ${winner.raw}`
          : `Matched legacy ${winner.notes?.[0] ?? "tools rule"}: ${winner.raw}`,
        matchedRule: winner,
        matchingHooks,
        trace,
      };
    }

    if (tomlWinner) {
      for (const t of trace) {
        if (
          t.matched &&
          t.ruleRaw === tomlWinner.rule.raw &&
          t.span.file === tomlWinner.rule.span.file &&
          t.span.line === tomlWinner.rule.span.line &&
          t.span.column === tomlWinner.rule.span.column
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
        decision: tomlWinner.rule.effect,
        reason: `Matched tier-${tomlWinner.tier} policy (score ${formatScore(tomlWinner.effectiveScore)}, ${tomlWinner.rule.effect})`,
        matchedRule: tomlWinner.rule,
        matchingHooks,
        trace,
      };
    }

    // 3. Default fallback
    if (action.kind === "read") {
      const targetAbs = resolveActionTargetPath(
        action.target,
        ctx.projectDir,
        ctx.homeDir,
        ctx.platform,
      );
      if (isInsideDir(targetAbs, ctx.projectDir, ctx.platform)) {
        return {
          agent: this.id,
          displayName: this.displayName,
          detected: config.detected,
          action,
          decision: "allow",
          reason: "No policy rule matched; read target is inside workspace directory",
          matchingHooks,
          trace,
        };
      }
      return {
        agent: this.id,
        displayName: this.displayName,
        detected: config.detected,
        action,
        decision: "ask",
        reason: "No policy rule matched; read target is outside workspace directory",
        matchingHooks,
        trace,
      };
    }

    return {
      agent: this.id,
      displayName: this.displayName,
      detected: config.detected,
      action,
      decision: "ask",
      reason: `No policy rule matched; default fallback for ${action.kind} is ask`,
      matchingHooks,
      trace,
    };
  },

  audit(config: LoadedAgentConfig, _ctx: DiscoveryContext): AuditFinding[] {
    const findings: AuditFinding[] = [...config.staticFindings];
    const meta = config.metadata as unknown as GeminiMetadata;

    for (const ex of meta.toolsExcludeSpans) {
      findings.push({
        ruleId: "gemini-deprecated-tools-exclude",
        severity: "warning",
        agent: "gemini-cli",
        category: "deprecated",
        message: `Legacy tools.exclude entry "${ex.raw}" is deprecated in favor of TOML Policy Engine rules.`,
        span: ex.span,
        help: 'Migrate tools.exclude entries to [[rule]] blocks with decision = "deny" in ~/.gemini/policies/*.toml.',
      });
    }

    if (meta.workspacePolicyFiles.length > 0) {
      findings.push({
        ruleId: "gemini-workspace-policy-caveat",
        severity: "review",
        agent: "gemini-cli",
        category: "silent-ignore",
        message: `Workspace policy file(s) found (${meta.workspacePolicyFiles.map((f) => path.basename(f)).join(", ")}). Note that workspace policies may be disabled or ignored in some Gemini CLI versions.`,
        span: { file: meta.workspacePolicyFiles[0]!, line: 1, column: 1 },
        help: "Verify your Gemini CLI version honors .gemini/policies/*.toml and mirror critical rules in user/admin policies.",
      });
    }

    // Detect Admin tier-5 rule shadowing a higher-priority-number User tier-4 rule
    const adminRules = meta.tomlRules.filter((r) => r.tier === 5);
    const userRules = meta.tomlRules.filter((r) => r.tier === 4);
    for (const admin of adminRules) {
      for (const user of userRules) {
        if (user.rawPriority > admin.rawPriority && doTomlRulesOverlap(admin, user)) {
          findings.push({
            ruleId: "gemini-tier-override-shadow",
            severity: "warning",
            agent: "gemini-cli",
            category: "precedence",
            message: `Admin tier-5 rule (priority ${admin.rawPriority}, score ${formatScore(admin.effectiveScore)}) shadows User tier-4 rule (priority ${user.rawPriority}, score ${formatScore(user.effectiveScore)}).`,
            span: user.rule.span,
            evidence: `${admin.rule.raw} [${formatScore(admin.effectiveScore)}] > ${user.rule.raw} [${formatScore(user.effectiveScore)}]`,
            help: "Remember Gemini CLI scores rules by tier + priority/1000, so any admin rule always outranks any user rule regardless of numeric priority.",
          });
        }
      }
    }

    return findings;
  },
};
