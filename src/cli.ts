import path from "node:path";
import { Command } from "commander";
import {
  ALL_AGENTS,
  type AgentId,
  type DiscoveryContext,
  type Severity,
} from "./types.js";
import { createDefaultDiscoveryContext } from "./utils/paths.js";
import { createStyler, shouldUseColor, type ColorMode } from "./utils/ansi.js";
import { inspectConfigs, simulateAction } from "./engine/simulator.js";
import { auditConfigs } from "./engine/auditor.js";
import { testHooks } from "./engine/hook-runner.js";
import {
  formatAuditHuman,
  formatCheckHuman,
  formatHookTestHuman,
  formatInspectHuman,
} from "./formatters/human.js";
import { formatJson, getCliJsonSchema } from "./formatters/json.js";
import { formatAuditSarif } from "./formatters/sarif.js";

const VERSION = "0.1.0";

interface GlobalOptions {
  dir?: string;
  home?: string;
  agent?: string;
  color?: string | boolean;
  noColor?: boolean;
  system?: boolean;
  settings?: string;
  profile?: string;
}

function parseAgentsList(raw?: string): AgentId[] | undefined {
  if (!raw) return undefined;
  const items = raw
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  const valid = new Set<string>(ALL_AGENTS);
  const out: AgentId[] = [];
  for (const item of items) {
    if (!valid.has(item)) {
      throw new CliUsageError(
        `Unknown agent '${item}'. Valid agents: ${ALL_AGENTS.join(", ")}`,
      );
    }
    out.push(item as AgentId);
  }
  return out.length > 0 ? out : undefined;
}

function resolveColorMode(opts: GlobalOptions): ColorMode {
  if (opts.noColor || opts.color === false) return "never";
  if (opts.color === true) return "always";
  if (opts.color === "always" || opts.color === "never" || opts.color === "auto") {
    return opts.color;
  }
  if (opts.color !== undefined) {
    throw new CliUsageError(
      `Invalid --color value '${String(opts.color)}'. Expected auto, always, or never.`,
    );
  }
  return "auto";
}

function buildContext(opts: GlobalOptions): DiscoveryContext {
  return createDefaultDiscoveryContext({
    projectDir: opts.dir ? path.resolve(opts.dir) : process.cwd(),
    homeDir: opts.home ? path.resolve(opts.home) : undefined,
    includeSystem: opts.system !== false,
    cliSettingsPath: opts.settings ? path.resolve(opts.settings) : undefined,
    codexProfile: opts.profile,
  });
}

class CliUsageError extends Error {
  readonly code = "USAGE_ERROR";
}

function writeJsonOut(out: string): void {
  process.stdout.write(out.endsWith("\n") ? out : out + "\n");
}

function writeError(err: unknown, jsonMode: boolean): number {
  const isUsage = err instanceof CliUsageError;
  const rawMessage = err instanceof Error ? err.message : String(err);
  const message = rawMessage.replace(/^error:\s*/i, "");
  const exitCode = isUsage ? 2 : 1;
  if (jsonMode) {
    writeJsonOut(
      formatJson({
        ok: false,
        error: {
          code: isUsage ? "USAGE_ERROR" : "RUNTIME_ERROR",
          message,
        },
      }),
    );
  } else {
    process.stderr.write(`error: ${message}\n`);
  }
  return exitCode;
}

const VALID_FAIL_ON = new Set(["none", "error", "warning", "review"]);

function validateFailOn(failOn: string): void {
  if (!VALID_FAIL_ON.has(failOn)) {
    throw new CliUsageError(
      `Invalid --fail-on value '${failOn}'. Expected error, warning, review, or none.`,
    );
  }
}

function exceedsFailThreshold(
  findings: readonly { severity: Severity }[],
  failOn: string,
): boolean {
  validateFailOn(failOn);
  if (failOn === "none") return false;
  if (failOn === "error") return findings.some((f) => f.severity === "error");
  if (failOn === "warning") {
    return findings.some((f) => f.severity === "error" || f.severity === "warning");
  }
  return findings.length > 0;
}

export async function runCli(argv: string[] = process.argv): Promise<number> {
  const program = new Command();
  let exitCode = 0;

  program
    .name("agent-perm-sim")
    .description(
      "Cross-agent permissions and hooks simulator, static policy auditor, and explicit hook dry-run harness.",
    )
    .version(VERSION)
    .option("-d, --dir <path>", "Target project directory (defaults to cwd)")
    .option("--home <path>", "Override user home directory for config discovery")
    .option(
      "-a, --agent <list>",
      `Comma-separated agents (${ALL_AGENTS.join(",")})`,
    )
    .option("--color <mode>", "Color mode: auto, always, never", "auto")
    .option("--no-color", "Disable ANSI color output")
    .option("--no-system", "Skip system and managed enterprise config locations")
    .option("--settings <path>", "Additional Claude Code --settings file")
    .option("--profile <name>", "Codex CLI --profile name")
    .showHelpAfterError(false)
    .configureOutput({ outputError: () => {} })
    .exitOverride();

  program
    .command("inspect")
    .description("Discover config layers, precedence order, rules, and hooks (100% static read-only)")
    .option("--json", "Emit machine-readable JSON on stdout")
    .action((cmdOpts: { json?: boolean }) => {
      const globalOpts = program.opts<GlobalOptions>();
      try {
        const ctx = buildContext(globalOpts);
        const agents = parseAgentsList(globalOpts.agent);
        const report = inspectConfigs(ctx, { agents });
        if (cmdOpts.json) {
          writeJsonOut(formatJson(report));
        } else {
          const styler = createStyler(
            shouldUseColor(resolveColorMode(globalOpts), Boolean(process.stdout.isTTY)),
          );
          process.stdout.write(formatInspectHuman(report, styler, ctx.homeDir) + "\n");
        }
      } catch (err) {
        exitCode = writeError(err, Boolean(cmdOpts.json));
      }
    });

  program
    .command("check")
    .description(
      'Simulate an action across agents (e.g. "git push --force", "read:.env", "write:.github/workflows/ci.yml")',
    )
    .argument("<action>", "Action to simulate (bare shell command, prefix kind:target, or Tool(target))")
    .option("--json", "Emit machine-readable JSON on stdout")
    .option("--all", "Include agents with no discovered config")
    .option("--strict", "Exit with code 1 if any detected agent allows the action or agents drift")
    .action((action: string, cmdOpts: { json?: boolean; all?: boolean; strict?: boolean }) => {
      const globalOpts = program.opts<GlobalOptions>();
      try {
        const ctx = buildContext(globalOpts);
        const agents = parseAgentsList(globalOpts.agent);
        const report = simulateAction(action, ctx, {
          agents,
          includeUndetected: Boolean(cmdOpts.all),
        });
        if (cmdOpts.json) {
          writeJsonOut(formatJson(report));
        } else {
          const styler = createStyler(
            shouldUseColor(resolveColorMode(globalOpts), Boolean(process.stdout.isTTY)),
          );
          process.stdout.write(formatCheckHuman(report, styler, ctx.homeDir) + "\n");
        }
        if (cmdOpts.strict) {
          const anyAllow = report.results.some((r) => r.detected && r.decision === "allow");
          if (anyAllow || report.hasDrift) {
            exitCode = 1;
          }
        }
      } catch (err) {
        exitCode = writeError(err, Boolean(cmdOpts.json));
      }
    });

  program
    .command("audit")
    .description(
      "Run static policy footgun checks and 18 red-team scenarios (100% static read-only; never executes hooks)",
    )
    .option("--json", "Emit machine-readable JSON on stdout")
    .option("--sarif", "Emit SARIF 2.1.0 JSON on stdout (for GitHub Code Scanning)")
    .option("--no-redteam", "Skip built-in 18 red-team permission scenarios")
    .option(
      "--fail-on <level>",
      "Exit code 1 threshold: error, warning, review, none",
      "error",
    )
    .action(
      (cmdOpts: {
        json?: boolean;
        sarif?: boolean;
        redteam?: boolean;
        failOn: string;
      }) => {
        const globalOpts = program.opts<GlobalOptions>();
        const isMachine = Boolean(cmdOpts.json || cmdOpts.sarif);
        try {
          if (cmdOpts.json && cmdOpts.sarif) {
            throw new CliUsageError("Specify either --json or --sarif, not both.");
          }
          validateFailOn(cmdOpts.failOn);
          const ctx = buildContext(globalOpts);
          const agents = parseAgentsList(globalOpts.agent);
          const report = auditConfigs(ctx, {
            agents,
            includeRedTeam: cmdOpts.redteam !== false,
          });
          if (cmdOpts.sarif) {
            writeJsonOut(formatAuditSarif(report, VERSION));
          } else if (cmdOpts.json) {
            writeJsonOut(formatJson(report));
          } else {
            const styler = createStyler(
              shouldUseColor(resolveColorMode(globalOpts), Boolean(process.stdout.isTTY)),
            );
            process.stdout.write(formatAuditHuman(report, styler, ctx.homeDir) + "\n");
          }
          if (exceedsFailThreshold(report.findings, cmdOpts.failOn)) {
            exitCode = 1;
          }
        } catch (err) {
          exitCode = writeError(err, isMachine);
        }
      },
    );

  const hookCmd = program
    .command("hook")
    .description("Explicit local hook testing tools");

  hookCmd
    .command("test")
    .description(
      "Execute discovered command hooks against synthetic agent stdin JSON with timeout and loop probing",
    )
    .option("-e, --event <name>", "Filter by hook event name (e.g. PreToolUse, Stop, beforeShellExecution)")
    .option("--action <action>", 'Synthetic tool action payload (default: "git push --force")')
    .option("--timeout <ms>", "Per-hook timeout in milliseconds (default: 5000)", "5000")
    .option("--no-loop-probe", "Skip second-pass stop_hook_active / loop_count recursion probe")
    .option("--json", "Emit machine-readable JSON on stdout")
    .action(
      async (cmdOpts: {
        event?: string;
        action?: string;
        timeout: string;
        loopProbe?: boolean;
        json?: boolean;
      }) => {
        const globalOpts = program.opts<GlobalOptions>();
        try {
          const timeoutMs = Number(cmdOpts.timeout);
          if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
            throw new CliUsageError(`Invalid --timeout value '${cmdOpts.timeout}'.`);
          }
          const ctx = buildContext(globalOpts);
          const agents = parseAgentsList(globalOpts.agent);
          const report = await testHooks(ctx, {
            agents,
            event: cmdOpts.event,
            dryPayloadAction: cmdOpts.action,
            timeoutMs,
            testStopLoop: cmdOpts.loopProbe !== false,
          });
          if (cmdOpts.json) {
            writeJsonOut(formatJson(report));
          } else {
            const styler = createStyler(
              shouldUseColor(resolveColorMode(globalOpts), Boolean(process.stdout.isTTY)),
            );
            process.stdout.write(formatHookTestHuman(report, styler, ctx.homeDir) + "\n");
          }
          if (report.summary.errors > 0) {
            exitCode = 1;
          }
        } catch (err) {
          exitCode = writeError(err, Boolean(cmdOpts.json));
        }
      },
    );

  program
    .command("schema")
    .description("Print JSON Schema describing CLI commands, flags, and output envelopes")
    .option("--json", "Emit JSON Schema on stdout (default)", true)
    .action(() => {
      writeJsonOut(formatJson(getCliJsonSchema()));
    });

  try {
    await program.parseAsync(argv);
  } catch (err) {
    const e = err as { code?: string; exitCode?: number; message?: string };
    if (e.code === "commander.helpDisplayed" || e.code === "commander.version") {
      return 0;
    }
    const jsonRequested = argv.includes("--json") || argv.includes("--sarif");
    if (e.code?.startsWith("commander.")) {
      return writeError(new CliUsageError(e.message ?? "Invalid command arguments"), jsonRequested);
    }
    return writeError(err, jsonRequested);
  }

  return exitCode;
}

// Direct invocation check (safe on Windows & POSIX, bundled or tsx)
const invokedDirectly =
  typeof process !== "undefined" &&
  Array.isArray(process.argv) &&
  process.argv[1] !== undefined &&
  (process.argv[1].endsWith("cli.js") ||
    process.argv[1].endsWith("cli.ts") ||
    process.argv[1].endsWith("agent-perm-sim") ||
    process.argv[1].endsWith("agent-perm-sim.cmd") ||
    process.argv[1].endsWith("agent-perm-sim.ps1"));

if (invokedDirectly) {
  runCli(process.argv).then((code) => {
    process.exitCode = code;
  });
}
