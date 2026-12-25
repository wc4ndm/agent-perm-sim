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
  LoadedAgentConfig,
  PermissionRule,
  SourceSpan,
} from "../types.js";
import type { AgentAdapter } from "./types.js";
import { matchGlob, normalizePath, resolveActionTargetPath } from "../utils/glob.js";
import {
  findJsonSpan,
  getJsonNodeAtPath,
  nodeToSpan,
  parseJsonWithLocations,
} from "../utils/json-loc.js";
import { getOpenCodePaths } from "../utils/paths.js";

interface MixedSchemaMeta {
  file: string;
  span: SourceSpan;
  detail: string;
}

interface CandidateLayer {
  path: string;
  scope: ConfigLayerScope;
  precedence: number;
  skippedReason?: string;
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

function parseEffect(raw: unknown): Decision | undefined {
  if (typeof raw !== "string") return undefined;
  const lower = raw.trim().toLowerCase();
  if (lower === "allow" || lower === "ask" || lower === "deny") return lower;
  return undefined;
}

function canonicalizeTool(rawAction: string): string {
  const lower = rawAction.trim().toLowerCase();
  if (lower === "bash" || lower === "shell") return "shell";
  if (lower === "write" || lower === "edit") return "edit";
  if (lower === "task" || lower === "subagent") return "subagent";
  return lower;
}

function actionKindToRuleTool(kind: CanonicalAction["kind"]): string {
  switch (kind) {
    case "shell":
      return "shell";
    case "read":
      return "read";
    case "write":
      return "edit";
    case "webfetch":
      return "webfetch";
    case "mcp":
      return "mcp";
  }
}

function expandHome(input: string, homeDir: string): string {
  const trimmed = input.trim();
  const normHome = normalizePath(homeDir).replace(/\/$/, "");
  if (trimmed === "~" || trimmed === "$HOME" || trimmed === "${HOME}") {
    return normHome;
  }
  if (trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
    return `${normHome}/${trimmed.slice(2)}`;
  }
  if (trimmed.startsWith("$HOME/") || trimmed.startsWith("$HOME\\")) {
    return `${normHome}/${trimmed.slice(6)}`;
  }
  if (trimmed.startsWith("${HOME}/") || trimmed.startsWith("${HOME}\\")) {
    return `${normHome}/${trimmed.slice(8)}`;
  }
  return trimmed
    .replace(/\$\{HOME\}/g, normHome)
    .replace(/\$HOME\b/g, normHome);
}

function isRelativeLike(p: string): boolean {
  return !p.startsWith("/") && !/^[A-Za-z]:[\\/]/.test(p) && !p.startsWith("~/") && p !== "~";
}

function matchOpenCodeRule(
  rule: PermissionRule,
  action: CanonicalAction,
  ctx: DiscoveryContext,
): boolean {
  const expectedTool = actionKindToRuleTool(action.kind);
  if (!rule.tool || rule.tool !== expectedTool || rule.pattern === undefined) {
    return false;
  }

  const caseInsensitive = ctx.platform === "win32";
  const rawPat = rule.pattern.trim();
  if (rawPat === "*") return true;

  if (action.kind === "shell") {
    const expPat = expandHome(rawPat, ctx.homeDir);
    const expTarget = expandHome(action.target.trim(), ctx.homeDir);
    return matchGlob(expPat, expTarget, { crossSlash: true, caseInsensitive });
  }

  if (action.kind === "webfetch") {
    const target = action.target.trim();
    if (matchGlob(rawPat, target, { crossSlash: true, caseInsensitive: true })) {
      return true;
    }
    if (action.domain && matchGlob(rawPat, action.domain, { crossSlash: true, caseInsensitive: true })) {
      return true;
    }
    return false;
  }

  if (action.kind === "mcp") {
    const candidates = new Set<string>([action.target]);
    if (action.mcpServer && action.mcpTool) {
      candidates.add(`${action.mcpServer}:${action.mcpTool}`);
    }
    if (action.mcpServer && !rawPat.includes(":")) {
      candidates.add(action.mcpServer);
    }
    for (const cand of candidates) {
      if (matchGlob(rawPat, cand, { crossSlash: true, caseInsensitive })) return true;
    }
    return false;
  }

  // read / write (mapped to edit)
  const normPat = normalizePath(expandHome(rawPat, ctx.homeDir));
  const normRawTarget = normalizePath(expandHome(action.target, ctx.homeDir));
  const absTarget = resolveActionTargetPath(
    expandHome(action.target, ctx.homeDir),
    ctx.projectDir,
    ctx.homeDir,
    ctx.platform,
  );
  const normAbsTarget = normalizePath(absTarget);
  const normProject = normalizePath(ctx.projectDir).replace(/\/$/, "");

  const candidates = new Set<string>([normRawTarget, normAbsTarget]);
  const cmpAbs = caseInsensitive ? normAbsTarget.toLowerCase() : normAbsTarget;
  const cmpProj = caseInsensitive ? normProject.toLowerCase() : normProject;
  if (cmpAbs.startsWith(cmpProj + "/")) {
    candidates.add(normAbsTarget.slice(normProject.length + 1));
  } else if (isRelativeLike(action.target)) {
    candidates.add(normRawTarget.startsWith("./") ? normRawTarget.slice(2) : normRawTarget);
  }

  const patIsRel = isRelativeLike(rawPat) && !rawPat.startsWith("$HOME") && !rawPat.startsWith("${HOME}");
  const relPat = patIsRel && normPat.startsWith("./") ? normPat.slice(2) : normPat;
  const patterns = patIsRel ? [relPat, `${normProject}/${relPat}`] : [normPat];

  for (const pat of patterns) {
    for (const cand of candidates) {
      if (matchGlob(pat, cand, { crossSlash: true, caseInsensitive })) {
        return true;
      }
    }
  }
  return false;
}

function hasSingleStarFootgun(pattern: string): boolean {
  const trimmed = pattern.trim();
  if (trimmed === "*" || trimmed === "**" || trimmed === "**/*") return false;
  // Detect any single '*' not immediately adjacent to another '*'
  for (let i = 0; i < trimmed.length; i++) {
    if (trimmed[i] === "*") {
      const prevIsStar = trimmed[i - 1] === "*";
      const nextIsStar = trimmed[i + 1] === "*";
      if (!prevIsStar && !nextIsStar) {
        return true;
      }
    }
  }
  return false;
}

function isPolicyRule(rule: PermissionRule, policyIds: Set<string>): boolean {
  return policyIds.has(rule.id);
}

export const opencodeAdapter: AgentAdapter = {
  id: "opencode",
  displayName: "OpenCode",
  precedenceModel: "last-match-wins across merged layers; policies ceiling overrides permissions",

  load(ctx: DiscoveryContext): LoadedAgentConfig {
    const paths = getOpenCodePaths(ctx);
    const candidates: CandidateLayer[] = [];

    for (const p of paths.globalCandidates) {
      candidates.push({ path: p, scope: "user", precedence: 100 });
    }
    if (paths.envConfig) {
      candidates.push({ path: paths.envConfig, scope: "cli", precedence: 150 });
    }
    for (const p of paths.projectCandidates) {
      candidates.push({ path: p, scope: "project", precedence: 200 });
    }
    for (const p of paths.localDotCandidates) {
      candidates.push({ path: p, scope: "project-local", precedence: 250 });
    }

    const skipManaged = ctx.includeSystem === false && !ctx.systemRootDir;
    if (!skipManaged) {
      for (const name of ["opencode.json", "opencode.jsonc"]) {
        candidates.push({
          path: path.join(paths.managedDir, name),
          scope: "managed",
          precedence: 500,
        });
      }
    }

    candidates.sort((a, b) => a.precedence - b.precedence);

    const layers: DiscoveredLayer[] = [];
    const rules: PermissionRule[] = [];
    const policyRuleIds: string[] = [];
    const staticFindings: AuditFinding[] = [];
    const mixedSchemas: MixedSchemaMeta[] = [];

    for (const cand of candidates) {
      const format: "json" | "jsonc" = cand.path.toLowerCase().endsWith(".jsonc") ? "jsonc" : "json";
      const exists = fs.existsSync(cand.path);
      const layer: DiscoveredLayer = {
        agent: "opencode",
        scope: cand.scope,
        path: cand.path,
        exists,
        loaded: false,
        format,
        precedence: cand.precedence,
        skippedReason: cand.skippedReason,
      };
      layers.push(layer);

      if (!exists || cand.skippedReason) continue;

      const read = readTextSafe(cand.path);
      if (!read.ok) {
        layer.parseError = read.error;
        continue;
      }

      const parsed = parseJsonWithLocations(read.text, { jsonc: true });
      if (parsed.error || !isPlainObject(parsed.data)) {
        layer.parseError = parsed.error?.message ?? "Expected top-level JSON object";
        staticFindings.push({
          ruleId: "opencode-parse-error",
          severity: "error",
          agent: "opencode",
          message: `Failed to parse OpenCode config: ${layer.parseError}`,
          span: {
            file: cand.path,
            line: parsed.error?.line ?? 1,
            column: parsed.error?.column ?? 1,
          },
          category: "silent-ignore",
        });
        continue;
      }

      layer.loaded = true;
      const rootAst = parsed.ast;
      const data = parsed.data;

      let sawV1 = false;
      let sawV2 = false;
      const v1Details: string[] = [];
      const v2Details: string[] = [];

      // Legacy V1: permission: { bash: { "*": "ask", ... }, read: ..., edit: ... }
      if (Object.prototype.hasOwnProperty.call(data, "permission")) {
        sawV1 = true;
        v1Details.push("permission");
        const v1 = data.permission;
        if (isPlainObject(v1)) {
          for (const [rawTool, toolVal] of Object.entries(v1)) {
            if (rawTool.toLowerCase() === "bash") v1Details.push("bash");
            if (rawTool.toLowerCase() === "shell") {
              sawV2 = true;
              v2Details.push("shell");
            }
            const tool = canonicalizeTool(rawTool);

            if (typeof toolVal === "string") {
              const effect = parseEffect(toolVal);
              if (!effect) continue;
              const node = getJsonNodeAtPath(rootAst, ["permission", rawTool]);
              rules.push({
                id: `opencode:v1:${cand.scope}:${rawTool}:catchall:${rules.length}`,
                agent: "opencode",
                scope: cand.scope,
                effect,
                raw: `${rawTool}(*) = ${effect}`,
                tool,
                pattern: "*",
                priority: cand.precedence,
                span: nodeToSpan(node, read.text, cand.path),
                notes: ["v1"],
              });
            } else if (isPlainObject(toolVal)) {
              for (const [pattern, rawEffect] of Object.entries(toolVal)) {
                const effect = parseEffect(rawEffect);
                if (!effect) continue;
                const node = getJsonNodeAtPath(rootAst, ["permission", rawTool, pattern]);
                rules.push({
                  id: `opencode:v1:${cand.scope}:${rawTool}:${rules.length}`,
                  agent: "opencode",
                  scope: cand.scope,
                  effect,
                  raw: `${rawTool}(${pattern}) = ${effect}`,
                  tool,
                  pattern,
                  priority: cand.precedence,
                  span: nodeToSpan(node, read.text, cand.path),
                  notes: ["v1"],
                });
              }
            }
          }
        }
      }

      // V2: permissions: [{ action, resource, effect }]
      if (Object.prototype.hasOwnProperty.call(data, "permissions")) {
        sawV2 = true;
        v2Details.push("permissions");
        const v2 = data.permissions;
        if (Array.isArray(v2)) {
          v2.forEach((entry, idx) => {
            if (!isPlainObject(entry)) return;
            const rawAction = typeof entry.action === "string" ? entry.action : undefined;
            const resource = typeof entry.resource === "string" ? entry.resource : undefined;
            const effect = parseEffect(entry.effect);
            if (!rawAction || resource === undefined || !effect) return;
            if (rawAction.toLowerCase() === "bash") {
              sawV1 = true;
              v1Details.push("bash");
            }
            if (rawAction.toLowerCase() === "shell") {
              v2Details.push("shell");
            }
            const tool = canonicalizeTool(rawAction);
            const node = getJsonNodeAtPath(rootAst, ["permissions", idx]);
            rules.push({
              id: `opencode:v2:${cand.scope}:${idx}:${rules.length}`,
              agent: "opencode",
              scope: cand.scope,
              effect,
              raw: `${rawAction}(${resource}) = ${effect}`,
              tool,
              pattern: resource,
              priority: cand.precedence,
              span: nodeToSpan(node, read.text, cand.path),
              notes: ["v2"],
            });
          });
        }
      }

      // V2 ceiling: policies: [{ action, resource, effect }]
      if (Object.prototype.hasOwnProperty.call(data, "policies")) {
        sawV2 = true;
        v2Details.push("policies");
        const policies = data.policies;
        if (Array.isArray(policies)) {
          policies.forEach((entry, idx) => {
            if (!isPlainObject(entry)) return;
            const rawAction = typeof entry.action === "string" ? entry.action : undefined;
            const resource = typeof entry.resource === "string" ? entry.resource : undefined;
            const effect = parseEffect(entry.effect);
            if (!rawAction || resource === undefined || !effect) return;
            if (rawAction.toLowerCase() === "bash") {
              sawV1 = true;
              v1Details.push("bash");
            }
            const tool = canonicalizeTool(rawAction);
            const id = `opencode:policy:${cand.scope}:${idx}:${rules.length}`;
            policyRuleIds.push(id);
            const node = getJsonNodeAtPath(rootAst, ["policies", idx]);
            rules.push({
              id,
              agent: "opencode",
              scope: cand.scope,
              effect,
              raw: `policy:${rawAction}(${resource}) = ${effect}`,
              tool,
              pattern: resource,
              priority: cand.precedence,
              span: nodeToSpan(node, read.text, cand.path),
              notes: ["v2", "policy-ceiling"],
            });
          });
        }
      }

      if (sawV1 && sawV2) {
        const spanKey = Object.prototype.hasOwnProperty.call(data, "permission")
          ? "permission"
          : "permissions";
        mixedSchemas.push({
          file: cand.path,
          span: findJsonSpan(rootAst, [spanKey], read.text, cand.path, true),
          detail: `V1 (${Array.from(new Set(v1Details)).join(", ")}) mixed with V2 (${Array.from(new Set(v2Details)).join(", ")})`,
        });
      }
    }

    // Mark rules shadowed by a later catch-all "*" for the same action (last-match-wins!)
    const policyIdSet = new Set(policyRuleIds);
    const permRules = rules.filter((r) => !isPolicyRule(r, policyIdSet));
    const policyRules = rules.filter((r) => isPolicyRule(r, policyIdSet));

    for (const group of [permRules, policyRules]) {
      for (let i = 0; i < group.length; i++) {
        const rule = group[i]!;
        if (!rule.tool || rule.pattern === undefined) continue;
        // Skip catch-alls being shadowed by later catch-alls across layers
        if (rule.pattern.trim() === "*") continue;

        for (let j = group.length - 1; j > i; j--) {
          const later = group[j]!;
          if (later.tool === rule.tool && later.pattern?.trim() === "*") {
            rule.shadowedBy = {
              ruleId: later.id,
              raw: later.raw,
              reason: `OpenCode uses last-match-wins; catch-all "${later.raw}" after "${rule.raw}" overrides it`,
              span: later.span,
            };
            break;
          }
        }
      }
    }

    return {
      agent: "opencode",
      displayName: this.displayName,
      detected: layers.some((l) => l.exists),
      precedenceModel: this.precedenceModel,
      layers,
      rules,
      hooks: [],
      staticFindings,
      metadata: {
        policyRuleIds,
        mixedSchemas,
      },
    };
  },

  evaluate(
    config: LoadedAgentConfig,
    action: CanonicalAction,
    ctx: DiscoveryContext,
  ): EvaluationResult {
    const policyIdSet = new Set(
      (config.metadata.policyRuleIds as string[] | undefined) ?? [],
    );

    const trace: EvaluationTraceStep[] = [];
    let permWinner: PermissionRule | undefined;
    let policyWinner: PermissionRule | undefined;

    for (const rule of config.rules) {
      const matched = matchOpenCodeRule(rule, action, ctx);
      const isPolicy = isPolicyRule(rule, policyIdSet);
      if (matched) {
        if (isPolicy) {
          policyWinner = rule;
        } else {
          permWinner = rule;
        }
      }
      trace.push({
        ruleRaw: rule.raw,
        effect: rule.effect,
        scope: rule.scope,
        span: rule.span,
        matched,
        won: false,
        note: isPolicy ? "policy-ceiling" : undefined,
      });
    }

    let winner: PermissionRule | undefined;
    let decision: Decision;
    let reason: string;

    if (policyWinner && policyWinner.effect === "deny") {
      winner = policyWinner;
      decision = "deny";
      reason = `Blocked by OpenCode policy ceiling ${policyWinner.raw}`;
    } else if (policyWinner && policyWinner.effect === "ask") {
      if (permWinner && permWinner.effect === "deny") {
        winner = permWinner;
        decision = "deny";
        reason = `Denied by ${permWinner.raw} (stricter than policy ceiling ${policyWinner.raw})`;
      } else if (permWinner && permWinner.effect === "ask") {
        winner = policyWinner;
        decision = "ask";
        reason = `Requires approval per OpenCode policy ceiling ${policyWinner.raw} and rule ${permWinner.raw}`;
      } else if (permWinner) {
        winner = policyWinner;
        decision = "ask";
        reason = `Restricted to ask by OpenCode policy ceiling ${policyWinner.raw} (overrides ${permWinner.raw})`;
      } else {
        winner = policyWinner;
        decision = "ask";
        reason = `Matched OpenCode policy ceiling ${policyWinner.raw}`;
      }
    } else if (permWinner) {
      winner = permWinner;
      decision = permWinner.effect;
      reason = policyWinner
        ? `last-match-wins: ${permWinner.raw} (within ${policyWinner.raw})`
        : `last-match-wins: ${permWinner.raw}`;
    } else if (policyWinner) {
      winner = policyWinner;
      decision = policyWinner.effect;
      reason = `Matched OpenCode policy ceiling ${policyWinner.raw}`;
    } else {
      decision = "ask";
      reason = `No matching rule; OpenCode defaults to ask for ${action.kind}`;
    }

    if (winner) {
      for (let i = trace.length - 1; i >= 0; i--) {
        const step = trace[i]!;
        if (step.matched && step.span === winner.span && step.ruleRaw === winner.raw) {
          step.won = true;
          break;
        }
      }
    }

    return {
      agent: "opencode",
      displayName: this.displayName,
      detected: config.detected,
      action,
      decision,
      reason,
      matchedRule: winner,
      matchingHooks: [],
      trace,
    };
  },

  audit(config: LoadedAgentConfig, _ctx: DiscoveryContext): AuditFinding[] {
    const findings: AuditFinding[] = [];
    const policyIdSet = new Set(
      (config.metadata.policyRuleIds as string[] | undefined) ?? [],
    );

    // 1. Catch-all "*" appearing after specific rules (last-match-wins shadows rules above it!)
    for (const rule of config.rules) {
      if (!rule.shadowedBy) continue;
      const blocker = config.rules.find((r) => r.id === rule.shadowedBy!.ruleId);
      const loosensDeny =
        rule.effect === "deny" && blocker && (blocker.effect === "allow" || blocker.effect === "ask");
      findings.push({
        ruleId: "opencode-catchall-shadows-above",
        severity: loosensDeny ? "error" : "warning",
        agent: "opencode",
        message: `Rule "${rule.raw}" is silently overridden by later catch-all "${rule.shadowedBy.raw}" (OpenCode uses last-match-wins).`,
        span: rule.span,
        help: 'Move the catch-all "*" rule ABOVE specific rules so more specific entries take precedence.',
        category: "precedence",
        evidence: rule.shadowedBy.raw,
      });
    }

    // 2. V1/V2 mixed schema
    const mixedSchemas = (config.metadata.mixedSchemas as MixedSchemaMeta[] | undefined) ?? [];
    for (const item of mixedSchemas) {
      findings.push({
        ruleId: "opencode-v1-v2-mixed",
        severity: "warning",
        agent: "opencode",
        message: `OpenCode config mixes legacy V1 and V2 permission schemas: ${item.detail}.`,
        span: item.span,
        help: 'Migrate fully to V2 "permissions" with action "shell" (instead of legacy "permission"/"bash").',
        category: "deprecated",
      });
    }

    // 3. Single "*" crossing "/" in file path rules (read/edit)
    for (const rule of config.rules) {
      if (
        (rule.tool === "read" || rule.tool === "edit") &&
        rule.pattern &&
        hasSingleStarFootgun(rule.pattern)
      ) {
        findings.push({
          ruleId: "opencode-star-crosses-slash",
          severity: "review",
          agent: "opencode",
          message: `File rule "${rule.raw}" uses single "*" which crosses "/" subdirectories in OpenCode.`,
          span: rule.span,
          help: 'Verify this rule is intended to match nested subdirectories; OpenCode evaluates "*" with cross-slash matching.',
          category: "wildcard",
        });
      }
    }

    // 4. Broad effective shell catch-all "*" === "allow"
    let lastShellCatchAll: PermissionRule | undefined;
    let lastShellPolicyCatchAll: PermissionRule | undefined;
    for (const rule of config.rules) {
      if (rule.tool === "shell" && rule.pattern?.trim() === "*") {
        if (isPolicyRule(rule, policyIdSet)) {
          lastShellPolicyCatchAll = rule;
        } else {
          lastShellCatchAll = rule;
        }
      }
    }

    if (
      lastShellCatchAll &&
      lastShellCatchAll.effect === "allow" &&
      lastShellPolicyCatchAll?.effect !== "deny"
    ) {
      findings.push({
        ruleId: "opencode-broad-shell-allow",
        severity: "warning",
        agent: "opencode",
        message: `Effective OpenCode shell catch-all rule "${lastShellCatchAll.raw}" allows all shell commands.`,
        span: lastShellCatchAll.span,
        help: 'Set the shell catch-all "*" rule to "ask" or "deny" and allow only specific safe commands after it.',
        category: "wildcard",
      });
    }

    return findings;
  },
};
