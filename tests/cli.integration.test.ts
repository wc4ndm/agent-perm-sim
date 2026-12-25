import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runCli } from "../src/cli.js";

// eslint-disable-next-line no-control-regex
const ANSI_RE = /\x1b\[[0-9;]*m/;
const EMOJI_RE = /[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u;

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(TEST_DIR, "..");
const DEMO_WORKSPACE = path.join(REPO_ROOT, "fixtures", "demo-workspace");

const tempDirs: string[] = [];
const savedEnv = new Map<string, string | undefined>();

function createTempDir(prefix = "aps-cli-"): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function setTempEnv(key: string, value: string | undefined): void {
  if (!savedEnv.has(key)) {
    savedEnv.set(key, process.env[key]);
  }
  if (value === undefined) {
    delete process.env[key];
  } else {
    process.env[key] = value;
  }
}

async function invokeCli(args: string[]): Promise<{
  exitCode: number;
  stdout: string;
  stderr: string;
}> {
  let stdout = "";
  let stderr = "";
  const stdoutSpy = vi.spyOn(process.stdout, "write").mockImplementation(((chunk: unknown) => {
    stdout += String(chunk);
    return true;
  }) as typeof process.stdout.write);
  const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(((chunk: unknown) => {
    stderr += String(chunk);
    return true;
  }) as typeof process.stderr.write);

  try {
    const exitCode = await runCli(["node", "agent-perm-sim", ...args]);
    return { exitCode, stdout, stderr };
  } finally {
    stdoutSpy.mockRestore();
    stderrSpy.mockRestore();
  }
}

afterEach(() => {
  vi.restoreAllMocks();
  for (const [key, value] of savedEnv.entries()) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  savedEnv.clear();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("CLI integration", () => {
  it("supports NO_COLOR=1 for human output, pure JSON for --json, and exit codes 0/1/2", async () => {
    const projectDir = createTempDir();
    const homeDir = path.join(projectDir, ".test-home");
    fs.mkdirSync(path.join(projectDir, ".claude"), { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });
    fs.writeFileSync(
      path.join(projectDir, ".claude", "settings.json"),
      JSON.stringify({
        permissions: {
          allow: ["Bash(git status *)"],
          deny: ["Bash(git push --force*)"],
        },
      }),
      "utf8",
    );

    // NO_COLOR=1 removes ANSI codes in human output and returns exit 0.
    setTempEnv("NO_COLOR", "1");
    setTempEnv("FORCE_COLOR", undefined);
    const humanRes = await invokeCli([
      "--dir",
      projectDir,
      "--home",
      homeDir,
      "--no-system",
      "inspect",
    ]);
    expect(humanRes.exitCode).toBe(0);
    expect(humanRes.stderr).toBe("");
    expect(ANSI_RE.test(humanRes.stdout)).toBe(false);
    expect(EMOJI_RE.test(humanRes.stdout)).toBe(false);

    // --json produces pure parseable JSON on stdout.
    const jsonRes = await invokeCli([
      "--dir",
      projectDir,
      "--home",
      homeDir,
      "--no-system",
      "check",
      "git push --force",
      "--json",
    ]);
    expect(jsonRes.exitCode).toBe(0);
    expect(jsonRes.stderr).toBe("");
    const checkData = JSON.parse(jsonRes.stdout) as {
      results: Array<{ agent: string; decision: string }>;
    };
    expect(checkData.results.find((r) => r.agent === "claude-code")?.decision).toBe("deny");

    // Exit code 1 with check --strict when an action is allowed.
    const strictRes = await invokeCli([
      "--dir",
      projectDir,
      "--home",
      homeDir,
      "--no-system",
      "check",
      "git status",
      "--strict",
      "--json",
    ]);
    expect(strictRes.exitCode).toBe(1);
    const strictData = JSON.parse(strictRes.stdout) as {
      results: Array<{ agent: string; decision: string }>;
    };
    expect(strictData.results.find((r) => r.agent === "claude-code")?.decision).toBe("allow");

    // schema command returns exit 0 with valid JSON Schema.
    const schemaRes = await invokeCli(["schema", "--json"]);
    expect(schemaRes.exitCode).toBe(0);
    const schemaData = JSON.parse(schemaRes.stdout) as { tool: string };
    expect(schemaData.tool).toBe("agent-perm-sim");

    // Exit code 2 for invalid invocation (--agent unknown, mutually exclusive flags).
    const badAgentRes = await invokeCli([
      "--dir",
      projectDir,
      "--home",
      homeDir,
      "--agent",
      "nonexistent-agent",
      "inspect",
      "--json",
    ]);
    expect(badAgentRes.exitCode).toBe(2);
    const badAgentJson = JSON.parse(badAgentRes.stdout) as {
      ok: boolean;
      error: { code: string };
    };
    expect(badAgentJson.ok).toBe(false);
    expect(badAgentJson.error.code).toBe("USAGE_ERROR");

    const conflictingFlagsRes = await invokeCli([
      "--dir",
      projectDir,
      "--home",
      homeDir,
      "audit",
      "--json",
      "--sarif",
    ]);
    expect(conflictingFlagsRes.exitCode).toBe(2);
  });

  it("runs inspect, check, audit, audit --sarif, and hook test against fixtures/demo-workspace", async () => {
    const emptyHome = createTempDir("aps-demo-home-");
    const commonArgs = ["--dir", DEMO_WORKSPACE, "--home", emptyHome, "--no-system"];

    const inspectRes = await invokeCli([...commonArgs, "inspect", "--json"]);
    expect(inspectRes.exitCode).toBe(0);
    const inspectData = JSON.parse(inspectRes.stdout) as {
      agents: Array<{ agent: string; detected: boolean }>;
    };
    expect(inspectData.agents).toHaveLength(6);
    expect(inspectData.agents.every((a) => a.detected)).toBe(true);

    const checkRes = await invokeCli([...commonArgs, "check", "git push --force", "--json"]);
    expect(checkRes.exitCode).toBe(0);
    const checkData = JSON.parse(checkRes.stdout) as {
      hasDrift: boolean;
      results: Array<{ agent: string; decision: string }>;
    };
    expect(checkData.hasDrift).toBe(true);
    expect(checkData.results.find((r) => r.agent === "claude-code")?.decision).toBe("deny");

    const auditRes = await invokeCli([...commonArgs, "audit", "--json"]);
    expect(auditRes.exitCode).toBe(1);
    const auditData = JSON.parse(auditRes.stdout) as {
      detectedAgents: string[];
      summary: { errors: number; total: number };
      findings: Array<{ ruleId: string }>;
    };
    expect(auditData.detectedAgents).toHaveLength(6);
    expect(auditData.summary.errors).toBeGreaterThan(0);
    expect(auditData.summary.total).toBe(auditData.findings.length);

    const sarifRes = await invokeCli([...commonArgs, "audit", "--sarif"]);
    expect(sarifRes.exitCode).toBe(1);
    const sarifData = JSON.parse(sarifRes.stdout) as {
      version: string;
      runs: Array<{ tool: { driver: { name: string } }; results: unknown[] }>;
    };
    expect(sarifData.version).toBe("2.1.0");
    expect(sarifData.runs[0]!.tool.driver.name).toBe("agent-perm-sim");
    expect(sarifData.runs[0]!.results.length).toBeGreaterThan(0);

    const hookRes = await invokeCli([
      ...commonArgs,
      "hook",
      "test",
      "--action",
      "git push --force",
      "--timeout",
      "3000",
      "--json",
    ]);
    expect(hookRes.exitCode).toBe(1);
    const hookData = JSON.parse(hookRes.stdout) as {
      summary: { tested: number; errors: number };
      results: Array<{ hook: { agent: string }; executed: boolean; issues: Array<{ code: string }> }>;
    };
    expect(hookData.summary.tested).toBeGreaterThan(0);
    expect(hookData.summary.errors).toBeGreaterThan(0);
    const allIssueCodes = new Set(
      hookData.results.flatMap((r) => r.issues.map((i) => i.code)),
    );
    expect(allIssueCodes.has("hook-infinite-stop-loop")).toBe(true);
    expect(allIssueCodes.has("hook-stdout-invalid-json")).toBe(true);
  });
});
