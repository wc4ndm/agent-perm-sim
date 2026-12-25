import { performance } from "node:perf_hooks";
import { getAdapter, getAllAdapters } from "../adapters/index.js";
import type { AgentAdapter } from "../adapters/types.js";
import type {
  AgentId,
  CanonicalAction,
  CheckReport,
  DiscoveryContext,
  EvaluationResult,
  InspectReport,
} from "../types.js";
import { parseAction } from "./action-parser.js";

function selectAdapters(agents?: AgentId[]): AgentAdapter[] {
  if (agents && agents.length > 0) {
    return agents.map((id) => getAdapter(id));
  }
  return getAllAdapters();
}

export function hasDecisionDrift(results: readonly EvaluationResult[]): boolean {
  const decided = results.filter((r) => r.detected && r.decision !== "unknown");
  if (decided.length < 2) return false;
  const distinct = new Set(decided.map((r) => r.decision));
  return distinct.size > 1;
}

/**
 * 100% static read-only inspection of discovered agent configurations, rules, and hooks.
 */
export function inspectConfigs(
  ctx: DiscoveryContext,
  options?: { agents?: AgentId[] },
): InspectReport {
  const started = performance.now();
  const adapters = selectAdapters(options?.agents);
  const agents = adapters.map((adapter) => adapter.load(ctx));
  const durationMs = Math.max(0, Math.round(performance.now() - started));

  return {
    projectDir: ctx.projectDir,
    platform: ctx.platform,
    agents,
    durationMs,
  };
}

/**
 * 100% static read-only simulation of a canonical action across discovered agents.
 */
export function simulateAction(
  actionOrRaw: string | CanonicalAction,
  ctx: DiscoveryContext,
  options?: { agents?: AgentId[]; includeUndetected?: boolean },
): CheckReport {
  const started = performance.now();
  const action = typeof actionOrRaw === "string" ? parseAction(actionOrRaw) : actionOrRaw;
  const adapters = selectAdapters(options?.agents);
  const allResults = adapters.map((adapter) => {
    const config = adapter.load(ctx);
    return adapter.evaluate(config, action, ctx);
  });

  const results = options?.includeUndetected
    ? allResults
    : allResults.filter((r) => r.detected);
  const hasDrift = hasDecisionDrift(allResults);
  const durationMs = Math.max(0, Math.round(performance.now() - started));

  return {
    projectDir: ctx.projectDir,
    platform: ctx.platform,
    action,
    results,
    hasDrift,
    durationMs,
  };
}
