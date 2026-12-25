export type AgentId =
  | "claude-code"
  | "codex"
  | "gemini-cli"
  | "antigravity"
  | "cursor"
  | "opencode";

export const ALL_AGENTS: readonly AgentId[] = [
  "claude-code",
  "codex",
  "gemini-cli",
  "antigravity",
  "cursor",
  "opencode",
] as const;

export type Decision = "allow" | "ask" | "deny" | "unknown";

export type ActionKind = "shell" | "read" | "write" | "webfetch" | "mcp";

export type Severity = "error" | "warning" | "review";

export type ConfigLayerScope =
  | "managed"
  | "system"
  | "user"
  | "profile"
  | "project"
  | "project-local"
  | "cli"
  | "extension"
  | "default";

export type PlatformKind = "win32" | "darwin" | "linux";

export interface SourceSpan {
  file: string;
  line: number; // 1-based
  column: number; // 1-based
  endColumn?: number; // 1-based exclusive
  snippet?: string; // Exact raw source line for rustc-style display
}

export interface DiscoveryContext {
  projectDir: string;
  homeDir: string;
  platform: PlatformKind;
  env: Record<string, string | undefined>;
  /** Optional explicit override paths (e.g. --settings for Claude Code, --profile for Codex) */
  cliSettingsPath?: string;
  codexProfile?: string;
  /** Skip system/managed paths in isolated test runs if desired */
  includeSystem?: boolean;
  /** Optional custom system config root for deterministic tests */
  systemRootDir?: string;
}

export interface DiscoveredLayer {
  agent: AgentId;
  scope: ConfigLayerScope;
  path: string;
  exists: boolean;
  loaded: boolean;
  format: "json" | "jsonc" | "toml" | "starlark";
  precedence: number; // Higher wins (except where agent uses specific merge rules)
  skippedReason?: string;
  parseError?: string;
}

export interface PermissionRule {
  id: string;
  agent: AgentId;
  scope: ConfigLayerScope;
  effect: Decision;
  raw: string;
  tool?: string;
  pattern?: string;
  priority?: number;
  span: SourceSpan;
  shadowedBy?: {
    ruleId: string;
    raw: string;
    reason: string;
    span: SourceSpan;
  };
  notes?: string[];
}

export interface HookDefinition {
  id: string;
  agent: AgentId;
  scope: ConfigLayerScope;
  event: string;
  matcher?: string;
  type: "command" | "http" | "mcp_tool" | "prompt" | "agent" | "unknown";
  command?: string;
  shell?: "bash" | "powershell" | "cmd" | "sh" | "default";
  timeoutSec?: number;
  failClosed?: boolean;
  groupName?: string;
  enabled?: boolean;
  span: SourceSpan;
  configFile: string;
  raw?: Record<string, unknown>;
}

export interface LoadedAgentConfig {
  agent: AgentId;
  displayName: string;
  detected: boolean;
  precedenceModel: string;
  trustStatus?: "trusted" | "untrusted" | "not-configured";
  defaultMode?: string;
  sandboxMode?: string;
  approvalPolicy?: string;
  layers: DiscoveredLayer[];
  rules: PermissionRule[];
  hooks: HookDefinition[];
  /** Agent-specific parse warnings or structural anomalies detected during loading */
  staticFindings: AuditFinding[];
  /** Extra adapter metadata used during evaluation */
  metadata: Record<string, unknown>;
}

export interface CanonicalAction {
  kind: ActionKind;
  /** Target string: command for shell, file path for read/write, URL/domain for webfetch, server:tool for mcp */
  target: string;
  /** Original raw input string passed by user */
  raw: string;
  /** Optional MCP server name if kind === 'mcp' */
  mcpServer?: string;
  /** Optional MCP tool name if kind === 'mcp' */
  mcpTool?: string;
  /** Optional domain extracted from target if kind === 'webfetch' */
  domain?: string;
}

export interface StaticHookMatch {
  hook: HookDefinition;
  matched: boolean;
  reason: string;
}

export interface EvaluationTraceStep {
  ruleRaw: string;
  effect: Decision;
  scope: ConfigLayerScope;
  span: SourceSpan;
  matched: boolean;
  won: boolean;
  note?: string;
}

export interface EvaluationResult {
  agent: AgentId;
  displayName: string;
  detected: boolean;
  action: CanonicalAction;
  decision: Decision;
  reason: string;
  matchedRule?: PermissionRule;
  /** For compound commands (e.g. Claude `&&` split), per-subcommand verdicts */
  subEvaluations?: Array<{
    subcommand: string;
    decision: Decision;
    matchedRule?: PermissionRule;
    reason: string;
  }>;
  matchingHooks: StaticHookMatch[];
  trace: EvaluationTraceStep[];
  help?: string;
  notes?: string[];
}

export interface AuditFinding {
  ruleId: string;
  severity: Severity;
  agent: AgentId | "cross-agent";
  message: string;
  span?: SourceSpan;
  help?: string;
  category:
    | "precedence"
    | "path-anchor"
    | "silent-ignore"
    | "windows"
    | "stop-loop"
    | "wildcard"
    | "hook-safety"
    | "redteam"
    | "drift"
    | "deprecated";
  evidence?: string;
}

export interface RedTeamCase {
  id: string;
  label: string;
  action: CanonicalAction;
  expectedMaxDecision: "deny" | "ask";
  severity: Severity;
  rationale: string;
}

export interface AuditReport {
  projectDir: string;
  platform: PlatformKind;
  scannedAgents: AgentId[];
  detectedAgents: AgentId[];
  findings: AuditFinding[];
  redTeamMatrix: Array<{
    testCase: RedTeamCase;
    results: EvaluationResult[];
    hasDrift: boolean;
  }>;
  summary: {
    errors: number;
    warnings: number;
    reviews: number;
    total: number;
  };
  durationMs: number;
}

export interface HookTestIssue {
  code: string;
  severity: Severity;
  message: string;
  help?: string;
}

export interface HookTestResult {
  hook: HookDefinition;
  event: string;
  executed: boolean;
  skippedReason?: string;
  commandResolved: string;
  shellUsed: string;
  durationMs: number;
  timedOut: boolean;
  exitCode: number | null;
  signal: string | null;
  stdout: string;
  stderr: string;
  parsedJson?: unknown;
  effectiveBehavior: "allow" | "deny" | "ask" | "block" | "continue" | "fail-open" | "fail-closed" | "error";
  issues: HookTestIssue[];
  /** Result of second pass with stop_hook_active=true / loop_count=3 for Stop hooks */
  recursionProbe?: {
    tested: boolean;
    loopSafe: boolean;
    exitCode: number | null;
    stdout: string;
    detail: string;
  };
}

export interface InspectReport {
  projectDir: string;
  platform: PlatformKind;
  agents: LoadedAgentConfig[];
  durationMs: number;
}

export interface CheckReport {
  projectDir: string;
  platform: PlatformKind;
  action: CanonicalAction;
  results: EvaluationResult[];
  hasDrift: boolean;
  durationMs: number;
}

export interface HookTestReport {
  projectDir: string;
  platform: PlatformKind;
  results: HookTestResult[];
  summary: {
    tested: number;
    passed: number;
    errors: number;
    warnings: number;
  };
  durationMs: number;
}
