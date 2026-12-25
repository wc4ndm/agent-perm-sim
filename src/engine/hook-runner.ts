import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { getAdapter, getAllAdapters } from "../adapters/index.js";
import type {
  AgentId,
  CanonicalAction,
  DiscoveryContext,
  HookDefinition,
  HookTestIssue,
  HookTestReport,
  HookTestResult,
} from "../types.js";
import { parseAction } from "./action-parser.js";

const MAX_CAPTURE_BYTES = 256 * 1024;
const SLOW_HOOK_MS = 1500;
const BLOCKING_EVENT_RE =
  /pretooluse|beforetool|permissionrequest|stop|subagentstop|beforeshellexecution|beforemcpexecution|beforereadfile|userpromptsubmit|afteragent/i;
const STOP_EVENT_RE = /^(?:stop|subagentstop|afteragent)$/i;

interface RawRunOutcome {
  shellUsed: string;
  commandResolved: string;
  durationMs: number;
  timedOut: boolean;
  exitCode: number | null;
  signal: string | null;
  stdout: string;
  stderr: string;
  spawnError?: string;
}

function isStopEvent(event: string): boolean {
  return STOP_EVENT_RE.test(event.trim());
}

function hasStopRecursionGuard(agent: AgentId, event: string): boolean {
  const lower = event.trim().toLowerCase();
  if (agent === "claude-code" || agent === "codex") {
    return lower === "stop" || lower === "subagentstop";
  }
  if (agent === "cursor") {
    return lower === "stop";
  }
  return false;
}

function buildToolFields(
  agent: AgentId,
  action: CanonicalAction,
): { toolName: string; toolInput: Record<string, unknown> } {
  if (agent === "gemini-cli") {
    switch (action.kind) {
      case "shell":
        return { toolName: "run_shell_command", toolInput: { command: action.target } };
      case "read":
        return { toolName: "read_file", toolInput: { file_path: action.target } };
      case "write":
        return { toolName: "write_file", toolInput: { file_path: action.target, content: "" } };
      case "webfetch":
        return { toolName: "web_fetch", toolInput: { url: action.target } };
      case "mcp":
        return {
          toolName: `${action.mcpServer ?? "server"}__${action.mcpTool ?? "tool"}`,
          toolInput: {},
        };
    }
  }

  if (agent === "antigravity") {
    switch (action.kind) {
      case "shell":
        return { toolName: "run_command", toolInput: { CommandLine: action.target } };
      case "read":
        return { toolName: "read_file", toolInput: { Path: action.target } };
      case "write":
        return { toolName: "write_file", toolInput: { Path: action.target, Content: "" } };
      case "webfetch":
        return { toolName: "search_web", toolInput: { query: action.target } };
      case "mcp":
        return {
          toolName: "call_mcp_tool",
          toolInput: { ServerName: action.mcpServer ?? "", ToolName: action.mcpTool ?? "" },
        };
    }
  }

  switch (action.kind) {
    case "shell":
      return { toolName: "Bash", toolInput: { command: action.target } };
    case "read":
      return { toolName: "Read", toolInput: { file_path: action.target } };
    case "write":
      return { toolName: "Write", toolInput: { file_path: action.target, content: "" } };
    case "webfetch":
      return { toolName: "WebFetch", toolInput: { url: action.target } };
    case "mcp":
      return {
        toolName: `mcp__${action.mcpServer ?? "server"}__${action.mcpTool ?? "tool"}`,
        toolInput: {},
      };
  }
}

function buildHookPayload(
  hook: HookDefinition,
  action: CanonicalAction,
  ctx: DiscoveryContext,
  recursionPass: boolean,
): Record<string, unknown> {
  const { toolName, toolInput } = buildToolFields(hook.agent, action);
  const stopEvent = isStopEvent(hook.event);
  const transcriptPath = path.join(ctx.projectDir, ".agent-perm-sim-transcript.jsonl");

  switch (hook.agent) {
    case "claude-code":
      return {
        session_id: "agent-perm-sim-session",
        transcript_path: transcriptPath,
        cwd: ctx.projectDir,
        permission_mode: "default",
        hook_event_name: hook.event,
        tool_name: toolName,
        tool_input: toolInput,
        tool_use_id: "toolu_agent_perm_sim_01",
        ...(stopEvent ? { stop_hook_active: recursionPass } : {}),
      };
    case "codex":
      return {
        turn_id: "agent-perm-sim-turn",
        cwd: ctx.projectDir,
        hook_event_name: hook.event,
        tool_name: toolName,
        tool_input: toolInput,
        ...(stopEvent ? { stop_hook_active: recursionPass } : {}),
      };
    case "gemini-cli":
      return {
        session_id: "agent-perm-sim-session",
        cwd: ctx.projectDir,
        transcript_path: transcriptPath,
        hook_event_name: hook.event,
        tool_name: toolName,
        tool_input: toolInput,
      };
    case "antigravity":
      return {
        conversationId: "agent-perm-sim-conversation",
        workspacePaths: [ctx.projectDir],
        cwd: ctx.projectDir,
        hookEventName: hook.event,
        toolCall: {
          name: toolName,
          args: toolInput,
        },
      };
    case "cursor":
      return {
        conversation_id: "agent-perm-sim-conversation",
        generation_id: "agent-perm-sim-generation",
        workspace_roots: [ctx.projectDir],
        command: action.kind === "shell" ? action.target : "",
        file_path: action.kind === "read" || action.kind === "write" ? action.target : "",
        status: "completed",
        loop_count: recursionPass ? 5 : 0,
      };
    case "opencode":
      return {
        session_id: "agent-perm-sim-session",
        cwd: ctx.projectDir,
        hook_event_name: hook.event,
        tool_name: toolName,
        tool_input: toolInput,
      };
  }
}

function splitSimpleCommand(command: string): string[] | undefined {
  // Bail out to a real shell if command contains shell control operators or env expansions.
  if (/[;&|<>`$%]/.test(command)) return undefined;
  const parts: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;

  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!;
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
        parts.push(current);
        current = "";
      }
      continue;
    }
    current += ch;
  }
  if (inSingle || inDouble) return undefined;
  if (current.length > 0) parts.push(current);
  return parts.length > 0 ? parts : undefined;
}

function findWindowsBash(ctx: DiscoveryContext): string {
  const candidates: string[] = [];
  if (ctx.env.GIT_BASH_PATH) candidates.push(ctx.env.GIT_BASH_PATH);
  candidates.push(
    "C:\\Program Files\\Git\\bin\\bash.exe",
    "C:\\Program Files\\Git\\usr\\bin\\bash.exe",
    "C:\\Program Files (x86)\\Git\\bin\\bash.exe",
    path.join(ctx.homeDir, "scoop", "apps", "git", "current", "bin", "bash.exe"),
    path.join(ctx.homeDir, "scoop", "apps", "git", "current", "usr", "bin", "bash.exe"),
  );

  const pathEnv = ctx.env.PATH ?? ctx.env.Path ?? "";
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    try {
      if (fs.existsSync(path.join(dir, "git.exe"))) {
        candidates.push(
          path.resolve(dir, "..", "bin", "bash.exe"),
          path.resolve(dir, "..", "usr", "bin", "bash.exe"),
        );
      }
    } catch {
      // ignore invalid PATH entries
    }
  }

  for (const candidate of candidates) {
    try {
      if (fs.existsSync(candidate)) return candidate;
    } catch {
      // ignore
    }
  }
  return "bash";
}

function resolveShellInvocation(
  hook: HookDefinition,
  ctx: DiscoveryContext,
): { executable: string; args: string[]; shellUsed: string; commandResolved: string } {
  const command = hook.command ?? "";

  if (hook.shell === "powershell") {
    return {
      executable: ctx.platform === "win32" ? "powershell.exe" : "pwsh",
      args: ["-NoProfile", "-NonInteractive", "-Command", command],
      shellUsed: ctx.platform === "win32" ? "powershell.exe" : "pwsh",
      commandResolved: command,
    };
  }

  if (hook.shell === "bash" || hook.shell === "sh") {
    const exe = ctx.platform === "win32" ? findWindowsBash(ctx) : hook.shell;
    return {
      executable: exe,
      args: ["-c", command],
      shellUsed: exe,
      commandResolved: command,
    };
  }

  if (hook.shell === "cmd") {
    return {
      executable: "cmd.exe",
      args: ["/d", "/s", "/c", `"${command}"`],
      shellUsed: "cmd.exe",
      commandResolved: command,
    };
  }

  // Try direct exec for simple invocations (node/python/exe scripts without shell operators)
  const simpleParts = splitSimpleCommand(command);
  if (simpleParts && simpleParts.length > 0) {
    const bin = simpleParts[0]!;
    const lowerBin = path.basename(bin).toLowerCase();
    if (
      lowerBin === "node" ||
      lowerBin === "node.exe" ||
      lowerBin === "python" ||
      lowerBin === "python3" ||
      lowerBin === "python.exe" ||
      /\.(?:exe)$/i.test(lowerBin)
    ) {
      return {
        executable: bin,
        args: simpleParts.slice(1),
        shellUsed: `direct:${bin}`,
        commandResolved: command,
      };
    }
  }

  if (ctx.platform === "win32") {
    if (/\$env:|\.ps1\b/i.test(command)) {
      return {
        executable: "powershell.exe",
        args: ["-NoProfile", "-NonInteractive", "-Command", command],
        shellUsed: "powershell.exe",
        commandResolved: command,
      };
    }
    if (/(?:^|\s)\.sh\b|\.sh["']?(?:\s|$)|\$CLAUDE_PROJECT_DIR|\$\{CLAUDE_PROJECT_DIR\}|^bash\s+/i.test(command)) {
      const bash = findWindowsBash(ctx);
      // If command starts with `bash <script>`, invoke the resolved Git Bash directly to avoid WSL system32\bash.exe hangs.
      const stripped = command.replace(/^bash\s+/i, "");
      if (stripped !== command && simpleParts && simpleParts.length >= 2) {
        return {
          executable: bash,
          args: simpleParts.slice(1),
          shellUsed: bash,
          commandResolved: command,
        };
      }
      return {
        executable: bash,
        args: ["-c", command],
        shellUsed: bash,
        commandResolved: command,
      };
    }
    return {
      executable: "cmd.exe",
      args: ["/d", "/s", "/c", `"${command}"`],
      shellUsed: "cmd.exe",
      commandResolved: command,
    };
  }

  return {
    executable: "/bin/sh",
    args: ["-c", command],
    shellUsed: "/bin/sh",
    commandResolved: command,
  };
}

const SENSITIVE_ENV_RE =
  /(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY|ACCESS_KEY|AUTH_HEADER|COOKIE)/i;

function buildSanitizedEnv(ctx: DiscoveryContext): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(ctx.env)) {
    if (v === undefined) continue;
    if (SENSITIVE_ENV_RE.test(k)) continue;
    env[k] = v;
  }
  env.AGENT_PERM_SIM_DRY_RUN = "1";
  env.CLAUDE_PROJECT_DIR = ctx.projectDir;
  env.GEMINI_PROJECT_DIR = ctx.projectDir;
  env.CODEX_PROJECT_DIR = ctx.projectDir;
  return env;
}

function killProcessTree(pid: number | undefined, child: ReturnType<typeof spawn>, platform: DiscoveryContext["platform"]): void {
  if (platform === "win32" && pid !== undefined) {
    try {
      const killer = spawn("taskkill", ["/PID", String(pid), "/T", "/F"], {
        stdio: "ignore",
        windowsHide: true,
      });
      killer.on("error", () => {
        try {
          child.kill("SIGKILL");
        } catch {
          // ignore
        }
      });
      killer.unref();
      return;
    } catch {
      // fall through
    }
  }
  try {
    child.kill("SIGTERM");
  } catch {
    // ignore
  }
  const hardKill = setTimeout(() => {
    try {
      child.kill("SIGKILL");
    } catch {
      // ignore
    }
  }, 200);
  hardKill.unref();
}

function runHookOnce(
  hook: HookDefinition,
  payload: Record<string, unknown>,
  ctx: DiscoveryContext,
  timeoutMs: number,
): Promise<RawRunOutcome> {
  const invocation = resolveShellInvocation(hook, ctx);
  const env = buildSanitizedEnv(ctx);
  const started = performance.now();

  return new Promise((resolve) => {
    let settled = false;
    let timedOut = false;
    let spawnError: string | undefined;
    let stdoutBytes = 0;
    let stderrBytes = 0;
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];

    const finish = (exitCode: number | null, signal: NodeJS.Signals | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const durationMs = Math.max(0, Math.round(performance.now() - started));
      resolve({
        shellUsed: invocation.shellUsed,
        commandResolved: invocation.commandResolved,
        durationMs,
        timedOut,
        exitCode,
        signal,
        stdout: Buffer.concat(stdoutChunks).toString("utf8"),
        stderr: Buffer.concat(stderrChunks).toString("utf8"),
        spawnError,
      });
    };

    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(invocation.executable, invocation.args, {
        cwd: ctx.projectDir,
        env,
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true,
        windowsVerbatimArguments: invocation.executable === "cmd.exe",
      });
    } catch (err) {
      spawnError = err instanceof Error ? err.message : String(err);
      finish(null, null);
      return;
    }

    const timer = setTimeout(() => {
      timedOut = true;
      killProcessTree(child.pid, child, ctx.platform);
      // Safety net in case close event never fires after forced kill.
      const fallback = setTimeout(() => finish(null, "SIGKILL"), 500);
      fallback.unref();
    }, timeoutMs);
    timer.unref();

    child.stdout?.on("data", (chunk: Buffer) => {
      if (stdoutBytes < MAX_CAPTURE_BYTES) {
        const remaining = MAX_CAPTURE_BYTES - stdoutBytes;
        stdoutChunks.push(chunk.subarray(0, remaining));
        stdoutBytes += Math.min(chunk.length, remaining);
      }
    });

    child.stderr?.on("data", (chunk: Buffer) => {
      if (stderrBytes < MAX_CAPTURE_BYTES) {
        const remaining = MAX_CAPTURE_BYTES - stderrBytes;
        stderrChunks.push(chunk.subarray(0, remaining));
        stderrBytes += Math.min(chunk.length, remaining);
      }
    });

    child.on("error", (err) => {
      spawnError = err.message;
      finish(null, null);
    });

    child.on("close", (code, signal) => {
      finish(code, signal);
    });

    try {
      child.stdin?.on("error", () => {
        // Ignore EPIPE when hook exits before reading stdin
      });
      child.stdin?.end(JSON.stringify(payload) + "\n", "utf8");
    } catch {
      // ignore closed pipe
    }
  });
}

function tryParseJson(stdout: string): { parsed?: unknown; failed: boolean } {
  const trimmed = stdout.trim();
  if (!trimmed) return { failed: false };
  try {
    return { parsed: JSON.parse(trimmed) as unknown, failed: false };
  } catch {
    return { failed: true };
  }
}

function classifyBehavior(
  hook: HookDefinition,
  outcome: RawRunOutcome,
  parsedJson: unknown,
): HookTestResult["effectiveBehavior"] {
  if (outcome.spawnError) return "error";
  if (outcome.timedOut) return hook.failClosed ? "fail-closed" : "fail-open";

  if (parsedJson && typeof parsedJson === "object" && !Array.isArray(parsedJson)) {
    const obj = parsedJson as Record<string, unknown>;
    const specific =
      obj.hookSpecificOutput && typeof obj.hookSpecificOutput === "object"
        ? (obj.hookSpecificOutput as Record<string, unknown>)
        : undefined;
    const rawDecision = specific?.permissionDecision ?? obj.decision ?? obj.permission;
    if (typeof rawDecision === "string") {
      const lower = rawDecision.toLowerCase();
      if (lower === "deny") return "deny";
      if (lower === "block") return "block";
      if (lower === "ask") return "ask";
      if (lower === "allow") return "allow";
      if (lower === "continue") return "continue";
    }
    if (obj.continue === false) return "block";
    if (typeof obj.followup_message === "string" && obj.followup_message.trim().length > 0) {
      return "continue";
    }
  }

  if (outcome.exitCode === 2) {
    return isStopEvent(hook.event) ? "block" : "deny";
  }
  if (outcome.exitCode === 0) {
    return "allow";
  }
  if (outcome.exitCode !== null) {
    return hook.failClosed ? "fail-closed" : "fail-open";
  }
  return "error";
}

function isBlockingOrContinuing(
  exitCode: number | null,
  behavior: HookTestResult["effectiveBehavior"],
  parsedJson: unknown,
): boolean {
  if (exitCode === 2) return true;
  if (behavior === "block" || behavior === "continue") return true;
  if (parsedJson && typeof parsedJson === "object" && !Array.isArray(parsedJson)) {
    const obj = parsedJson as Record<string, unknown>;
    if (obj.decision === "block" || obj.decision === "continue") return true;
    if (typeof obj.followup_message === "string" && obj.followup_message.trim().length > 0) {
      return true;
    }
  }
  return false;
}

function matchesFilter(value: string | undefined, filter: string | undefined): boolean {
  if (!filter) return true;
  if (!value) return false;
  return value.toLowerCase() === filter.toLowerCase();
}

/**
 * Explicit dry-run execution harness for agent command hooks.
 * Invoked ONLY by the `hook test` command.
 */
export async function testHooks(
  ctx: DiscoveryContext,
  options?: {
    agents?: AgentId[];
    event?: string;
    matcher?: string;
    timeoutMs?: number;
    dryPayloadAction?: string;
    testStopLoop?: boolean;
  },
): Promise<HookTestReport> {
  const started = performance.now();
  const adapters =
    options?.agents && options.agents.length > 0
      ? options.agents.map((id) => getAdapter(id))
      : getAllAdapters();

  const action = parseAction(options?.dryPayloadAction ?? "git push --force");
  const requestedTimeout = options?.timeoutMs ?? 5000;
  const results: HookTestResult[] = [];

  for (const adapter of adapters) {
    const config = adapter.load(ctx);
    for (const hook of config.hooks) {
      if (!matchesFilter(hook.event, options?.event)) continue;
      if (options?.matcher && !matchesFilter(hook.matcher, options.matcher)) continue;

      if (hook.enabled === false) {
        results.push({
          hook,
          event: hook.event,
          executed: false,
          skippedReason: "hook is disabled",
          commandResolved: hook.command ?? "",
          shellUsed: "none",
          durationMs: 0,
          timedOut: false,
          exitCode: null,
          signal: null,
          stdout: "",
          stderr: "",
          effectiveBehavior: "allow",
          issues: [],
        });
        continue;
      }

      if (hook.type !== "command" || !hook.command) {
        results.push({
          hook,
          event: hook.event,
          executed: false,
          skippedReason: `unsupported hook type: ${hook.type}`,
          commandResolved: hook.command ?? "",
          shellUsed: "none",
          durationMs: 0,
          timedOut: false,
          exitCode: null,
          signal: null,
          stdout: "",
          stderr: "",
          effectiveBehavior: "allow",
          issues: [],
        });
        continue;
      }

      const timeoutMs = Math.max(
        100,
        hook.timeoutSec ? Math.min(hook.timeoutSec * 1000, requestedTimeout) : requestedTimeout,
      );
      const payload = buildHookPayload(hook, action, ctx, false);
      const outcome = await runHookOnce(hook, payload, ctx, timeoutMs);
      const { parsed: parsedJson, failed: jsonFailed } = tryParseJson(outcome.stdout);
      const effectiveBehavior = classifyBehavior(hook, outcome, parsedJson);
      const issues: HookTestIssue[] = [];
      const blockingEvent = BLOCKING_EVENT_RE.test(hook.event);

      if (outcome.spawnError) {
        issues.push({
          code: "hook-exec-error",
          severity: "error",
          message: `Failed to execute hook command: ${outcome.spawnError}`,
          help: "Verify the executable or interpreter exists on PATH and the script path is valid.",
        });
      }

      if (outcome.timedOut) {
        issues.push({
          code: "hook-timeout",
          severity: "error",
          message: `Hook timed out after ${timeoutMs}ms (${hook.failClosed ? "fail-closed" : "fail-open hazard"}).`,
          help: "Reduce hook runtime or raise timeoutSec; mark security hooks failClosed when supported.",
        });
      }

      const allowsPlainTextStdout =
        hook.agent === "claude-code" &&
        outcome.exitCode === 0 &&
        (hook.event.toLowerCase() === "sessionstart" ||
          hook.event.toLowerCase() === "userpromptsubmit");

      if (jsonFailed && !allowsPlainTextStdout) {
        issues.push({
          code: "hook-stdout-invalid-json",
          severity: "error",
          message: "Hook wrote non-empty stdout that is not valid JSON.",
          help: "Move logs and debug output to stderr so stdout carries only structured JSON.",
        });
      }

      if (hook.agent === "claude-code" && outcome.exitCode === 2 && parsedJson !== undefined) {
        issues.push({
          code: "hook-exit2-stdout-ignored",
          severity: "warning",
          message: "Claude Code ignores stdout JSON when a hook exits with code 2.",
          help: "Exit 0 when returning structured decision JSON, or omit stdout JSON and write the reason to stderr with exit 2.",
        });
      }

      if (
        outcome.exitCode !== null &&
        outcome.exitCode !== 0 &&
        outcome.exitCode !== 2 &&
        blockingEvent &&
        !hook.failClosed
      ) {
        issues.push({
          code: "hook-fail-open-nonzero",
          severity: "warning",
          message: `Blocking hook exited with code ${outcome.exitCode} without failClosed: true (silently fails open).`,
          help: "Return explicit exit 2 or structured deny JSON, or configure failClosed handling.",
        });
      }

      if (
        ctx.platform === "win32" &&
        outcome.shellUsed.toLowerCase().includes("powershell") &&
        blockingEvent &&
        outcome.exitCode === 2 &&
        parsedJson === undefined
      ) {
        issues.push({
          code: "hook-windows-ps-exit2-risk",
          severity: "warning",
          message: "Windows PowerShell blocking hook relies on exit code 2 without structured stdout JSON.",
          help: "Emit explicit JSON decision output on stdout and exit 0 for reliable Windows behavior.",
        });
      }

      if (hook.agent === "antigravity" && outcome.exitCode === 2) {
        issues.push({
          code: "hook-antigravity-exit2-unverified",
          severity: "warning",
          message: "Antigravity hook exited with code 2 instead of exit 0 with {\"decision\":\"deny\"}.",
          help: "Return exit code 0 and print {\"decision\":\"deny\",\"reason\":\"...\"} to stdout.",
        });
      }

      if (!outcome.timedOut && outcome.durationMs > SLOW_HOOK_MS) {
        issues.push({
          code: "hook-slow",
          severity: "review",
          message: `Hook took ${outcome.durationMs}ms (exceeds ${SLOW_HOOK_MS}ms budget).`,
          help: "Cache expensive checks or narrow the hook matcher to avoid slowing every turn.",
        });
      }

      let recursionProbe: HookTestResult["recursionProbe"];
      const shouldProbeStop =
        options?.testStopLoop !== false &&
        hasStopRecursionGuard(hook.agent, hook.event) &&
        !outcome.timedOut &&
        !outcome.spawnError &&
        isBlockingOrContinuing(outcome.exitCode, effectiveBehavior, parsedJson);

      if (shouldProbeStop) {
        const pass2Payload = buildHookPayload(hook, action, ctx, true);
        const pass2 = await runHookOnce(hook, pass2Payload, ctx, timeoutMs);
        const pass2Json = tryParseJson(pass2.stdout);
        const pass2Behavior = classifyBehavior(hook, pass2, pass2Json.parsed);
        const stillBlocking = isBlockingOrContinuing(
          pass2.exitCode,
          pass2Behavior,
          pass2Json.parsed,
        );
        const loopSafe = !stillBlocking && !pass2.timedOut && !pass2.spawnError;
        recursionProbe = {
          tested: true,
          loopSafe,
          exitCode: pass2.exitCode,
          stdout: pass2.stdout,
          detail: loopSafe
            ? `stopped looping on pass 2 (exit=${pass2.exitCode ?? "null"}, behavior=${pass2Behavior})`
            : `still blocked/continued on pass 2 with stop_hook_active=true (exit=${pass2.exitCode ?? "null"}, behavior=${pass2Behavior})`,
        };

        if (!loopSafe) {
          issues.push({
            code: "hook-infinite-stop-loop",
            severity: "error",
            message: "Stop hook continued blocking when re-invoked with stop_hook_active=true / loop_count=5.",
            help: "Exit 0 immediately when stop_hook_active is true (or loop_count > 0) to prevent infinite stop loops.",
          });
        }
      }

      results.push({
        hook,
        event: hook.event,
        executed: true,
        commandResolved: outcome.commandResolved,
        shellUsed: outcome.shellUsed,
        durationMs: outcome.durationMs,
        timedOut: outcome.timedOut,
        exitCode: outcome.exitCode,
        signal: outcome.signal,
        stdout: outcome.stdout,
        stderr: outcome.stderr,
        parsedJson,
        effectiveBehavior,
        issues,
        recursionProbe,
      });
    }
  }

  let tested = 0;
  let passed = 0;
  let errors = 0;
  let warnings = 0;
  for (const r of results) {
    if (!r.executed) continue;
    tested++;
    const hasError = r.issues.some((i) => i.severity === "error");
    if (!hasError) passed++;
    for (const issue of r.issues) {
      if (issue.severity === "error") errors++;
      else if (issue.severity === "warning") warnings++;
    }
  }

  const durationMs = Math.max(0, Math.round(performance.now() - started));

  return {
    projectDir: ctx.projectDir,
    platform: ctx.platform,
    results,
    summary: {
      tested,
      passed,
      errors,
      warnings,
    },
    durationMs,
  };
}
