import type {
  AgentId,
  AuditFinding,
  CanonicalAction,
  DiscoveryContext,
  EvaluationResult,
  LoadedAgentConfig,
} from "../types.js";

export interface AgentAdapter {
  readonly id: AgentId;
  readonly displayName: string;
  readonly precedenceModel: string;

  /**
   * 100% static, read-only config discovery and parsing.
   * Must NEVER execute any external script or hook.
   */
  load(ctx: DiscoveryContext): LoadedAgentConfig;

  /**
   * Deterministic permission & static hook evaluation for a canonical action.
   */
  evaluate(
    config: LoadedAgentConfig,
    action: CanonicalAction,
    ctx: DiscoveryContext,
  ): EvaluationResult;

  /**
   * Agent-specific static audit checks (footguns, shadowing, deprecated keys, Windows hazards).
   */
  audit(config: LoadedAgentConfig, ctx: DiscoveryContext): AuditFinding[];
}
