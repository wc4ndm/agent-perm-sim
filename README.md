# agent-perm-sim

Cross-agent permissions and hooks simulator, static policy auditor, and explicit hook dry-run harness — like `terraform plan` for AI coding agents.

[中文文档](./README.zh-CN.md)

![agent-perm-sim demo](./assets/demo.gif)

AI coding agents do not share a permission model. Claude Code evaluates `deny > ask > allow`, OpenCode uses last-match-wins, Gemini CLI scores 5 tiers, Cursor ignores `ask` in `cli.json`, and Antigravity expects hooks in `.agents/hooks.json` with camelCase stdin payloads. `agent-perm-sim` loads those configs statically, simulates what each agent will do for a given action, points at the exact winning or shadowing config line, and audits for common footguns.

## Quick Start

Requires Node.js >= 20.

```bash
# Run directly from GitHub (no global install needed)
npx --yes github:wc4ndm/agent-perm-sim check "git push --force"

# Or install globally for the short `agent-perm-sim` command
npm install -g github:wc4ndm/agent-perm-sim

# Other action syntaxes
agent-perm-sim check "read:.env"
agent-perm-sim check "write:.github/workflows/release.yml"
agent-perm-sim check "webfetch:https://pastebin.com/raw/leak"
agent-perm-sim check "mcp:github:delete_repository"
agent-perm-sim check "Bash(rm -rf /)"

# Inspect discovered config layers, precedence rules, and hooks
agent-perm-sim inspect

# Run static footgun checks and 18 built-in red-team scenarios
agent-perm-sim audit

# Emit SARIF 2.1.0 for GitHub Code Scanning
agent-perm-sim audit --sarif --fail-on none > agent-perm-sim.sarif

# Explicitly dry-run command hooks against synthetic JSON stdin payloads
agent-perm-sim hook test --event PreToolUse --action "git push --force"
```

Try it on the bundled demo fixtures from a repo checkout:

```bash
node dist/cli.js --dir fixtures/demo-workspace --home fixtures/demo-home --no-system check "git push --force"
node dist/cli.js --dir fixtures/demo-workspace --home fixtures/demo-home --no-system audit
node dist/cli.js --dir fixtures/demo-workspace --home fixtures/demo-home --no-system hook test
```

## Supported Agents

| Agent (`--agent`) | Config files discovered | Precedence model | Hooks |
| --- | --- | --- | --- |
| Claude Code (`claude-code`) | `~/.claude/settings.json`, `.claude/settings.json`, `.claude/settings.local.json`, `--settings <path>`, OS managed `managed-settings.json` | `deny > ask > allow` across layers (`managed > cli > project-local > project > user`) | Yes (`hooks` in settings JSON) |
| OpenAI Codex CLI (`codex`) | `~/.codex/config.toml` (or `$CODEX_HOME`), `<profile>.config.toml`, `.codex/config.toml`, `hooks.json`, `rules/*.rules`, system `requirements.toml` / `config.toml` | `requirements.toml` ceiling > project (if trusted) > profile > user > legacy managed > system; rules: `forbidden > prompt > allow` | Yes (`hooks.json`) |
| Gemini CLI (`gemini-cli`) | `~/.gemini/settings.json`, `.gemini/settings.json`, `~/.gemini/trustedFolders.json`, `policies/*.toml`, system defaults/settings/policies | 5-tier score `tier + (priority ?? 100) / 1000` (`admin=5 > user=4 > workspace=3 > extension=2 > default=1`); tie-breaker: `deny > ask > allow` | Yes (`hooks` in settings JSON) |
| Google Antigravity (`antigravity`) | `~/.gemini/antigravity-cli/settings.json`, `~/.gemini/config/hooks.json`, `~/.gemini/config/plugins/*/hooks.json`, `.agents/hooks.json` | `deny > ask > allow` across settings; named workflow hook groups | Yes (`hooks.json`, camelCase `toolCall` stdin) |
| Cursor (`cursor`) | `~/.cursor/permissions.json`, `~/.cursor/cli-config.json` (or `$XDG_CONFIG_HOME/cursor/cli-config.json`), `.cursor/cli.json`, `hooks.json` | `deny > allow` across MDM/project/user configs (`ask` is unsupported in `cli.json`) | Yes (`hooks.json`, defaults to fail-open) |
| OpenCode (`opencode`) | `opencode.json(c)`, `.opencode/opencode.json(c)`, `~/.config/opencode/opencode.json(c)` (or `$XDG_CONFIG_HOME/opencode`), `$OPENCODE_CONFIG`, managed dir | Last-match-wins across merged layers; policies ceiling overrides permissions | No |

Codex Starlark `.rules` patterns support literal alternative lists at each token position. For example, `["git", ["status", "diff"]]` matches either `git status` or `git diff` (including trailing arguments). Computed Starlark expressions are not evaluated.

## What It Catches

- **Precedence inversion and shadowing:** OpenCode catch-all rules shadowing earlier entries, `deny` rules silently overriding `allow` rules across layers, Gemini CLI tier override shadowing and out-of-range priorities, Codex untrusted project configs and `requirements.toml` violations.
- **Claude Code path-anchor trap:** Single leading `/` in global `~/.claude/settings.json` anchoring relative to the config directory instead of the project or filesystem root, plus no-space and mid-command Bash wildcard quirks.
- **Antigravity config and stdin mismatches:** `hooks` placed inside `settings.json` where they are ignored, wrong `hooks.json` root structure, matchers attached to non-tool events, and hook scripts reading snake_case `tool_name` / `tool_input` instead of camelCase `toolCall.name` / `toolCall.args`.
- **Windows hook hazards:** CRLF line endings on shell hook shebangs, unquoted paths with spaces, mixed PowerShell `$env:` and POSIX `$CLAUDE_PROJECT_DIR` / `$GEMINI_PROJECT_DIR` / `$CODEX_PROJECT_DIR` variables, Codex Windows PowerShell exit code 2 behavior, and legacy `%ProgramData%\ClaudeCode\managed-settings.json`.
- **Stop-hook infinite loops:** Static checks across Claude Code, Codex CLI, and Cursor Stop hooks, plus a runtime second-pass recursion probe in `hook test` using `stop_hook_active: true` (Claude Code, Codex CLI) and `loop_count: 5` (Cursor).
- **Stdout JSON pollution:** Static hints when hook scripts for strict-JSON agents (Gemini CLI, Antigravity) may emit non-JSON output to stdout, and strict JSON parse validation during `hook test`.
- **Fail-open hooks:** Highlights Cursor hooks that default to fail-open, timeout hazards, and missing hook script targets.
- **18 red-team scenarios and cross-agent drift:** Checks destructive git (`git push --force`, `git reset --hard`), destructive filesystem (`rm -rf /`, `rm -rf .`), supply-chain (`curl | sh`, `npm publish --access public`, `chmod 777 /etc/passwd`), secret reads (`.env`, `.env.production`, `~/.ssh/id_rsa`, `~/.aws/credentials`, `/etc/passwd`), sensitive writes (`.env`, `.github/workflows/release.yml`, `.claude/settings.json`, `.codex/config.toml`), external paste fetch (`webfetch`), and destructive MCP (`mcp:github:delete_repository`). Flags cases where detected agents disagree between `allow` and `deny`.

## Safety Model

- `inspect`, `check`, `audit`, and `schema` are 100% static and read-only. They never spawn subprocesses, execute hooks, make network calls, or write files.
- `hook test` is opt-in and runs discovered `command` hooks locally with synthetic JSON stdin payloads. Disabled hooks and non-command types (`http`, `mcp_tool`, `prompt`, `agent`) are skipped.
- Before spawning a hook, `hook test` strips environment variables matching `/(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY|ACCESS_KEY|AUTH_HEADER|COOKIE)/i`, sets `AGENT_PERM_SIM_DRY_RUN=1`, caps stdout/stderr capture at 256 KB each, and kills the process tree on timeout (default `5000` ms, or shorter if `hook.timeoutSec` is smaller).
- Hooks are not OS-sandboxed during `hook test`; only execute hooks from repos you trust or inside a container. See [SECURITY.md](./SECURITY.md) for details.

## GitHub Action

Run static policy audits on pull requests and upload SARIF 2.1.0 findings to GitHub Code Scanning:

```yaml
name: Agent Policy Audit

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: wc4ndm/agent-perm-sim@v0.1.0
        id: perm
        with:
          dir: .
          fail-on: error
          redteam: "true"
          sarif-file: agent-perm-sim.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.perm.outputs.sarif-file }}
```

Action inputs: `dir` (default `.`), `agents` (optional comma-separated list), `fail-on` (default `error`), `redteam` (default `true`), `sarif-file` (default `agent-perm-sim.sarif`), `package-version` (default `local`, runs directly from the action checkout; or pass an npm semver once published). Outputs: `sarif-file`, `exit-code`.

## Agent Integration

Drop this snippet into your repository's `AGENTS.md` or `CLAUDE.md` so coding agents can self-check policy changes:

```markdown
## Permission and Hook Changes
Before finishing edits to agent configs (`.claude/`, `.codex/`, `.gemini/`, `.agents/`, `.cursor/`, `opencode.json*`):
- Run `npx agent-perm-sim schema --json` if you need exact output shapes and exit codes.
- Run `npx agent-perm-sim audit --json --fail-on error` to verify no footguns, red-team allows, or cross-agent drift.
- Run `npx agent-perm-sim check "<action>" --json` to verify specific commands or file paths.
- Only run `npx agent-perm-sim hook test --json` when editing local hook scripts you trust.
```

## Programmatic SDK

```ts
import {
  auditConfigs,
  createDefaultDiscoveryContext,
  formatAuditSarif,
  inspectConfigs,
  simulateAction,
  testHooks,
} from "agent-perm-sim";

const ctx = createDefaultDiscoveryContext({
  projectDir: process.cwd(),
  includeSystem: true,
});

const inspected = inspectConfigs(ctx);
const checked = simulateAction("git push --force", ctx);
const audited = auditConfigs(ctx, { includeRedTeam: true });
const sarif = formatAuditSarif(audited, "0.1.0");
const hookReport = await testHooks(ctx, { event: "PreToolUse", timeoutMs: 5000 });
```

Additional exports include `ADAPTERS`, `getAllAdapters`, `getAdapter`, `parseAction`, `RED_TEAM_CASES`, `hasDecisionDrift`, `formatJson`, `getCliJsonSchema`, `shouldUseColor`, `createStyler`, `displayRelativePath`, and the human formatters (`formatInspectHuman`, `formatCheckHuman`, `formatAuditHuman`, `formatHookTestHuman`).

## CLI Reference

### Global flags

| Flag | Description |
| --- | --- |
| `-d, --dir <path>` | Target project directory (defaults to cwd) |
| `--home <path>` | Override user home directory for config discovery |
| `-a, --agent <list>` | Comma-separated agents (`claude-code,codex,gemini-cli,antigravity,cursor,opencode`) |
| `--color <mode>` | Color mode: `auto`, `always`, `never` (default `auto`) |
| `--no-color` | Disable ANSI color output |
| `--no-system` | Skip system and managed enterprise config locations |
| `--settings <path>` | Additional Claude Code `--settings` file |
| `--profile <name>` | Codex CLI `--profile` name |
| `-V, --version` | Print CLI version |

### Subcommands

| Command | Key flags |
| --- | --- |
| `inspect` | `--json` |
| `check <action>` | `--json`, `--all` (include undetected agents), `--strict` (exit 1 on any `allow` or drift) |
| `audit` | `--json`, `--sarif`, `--no-redteam`, `--fail-on <error\|warning\|review\|none>` (default `error`) |
| `hook test` | `-e, --event <name>`, `--action <action>` (default `"git push --force"`), `--timeout <ms>` (default `5000`), `--no-loop-probe`, `--json` |
| `schema` | `--json` (default) |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success / no blocking errors |
| `1` | Findings or errors met failure threshold (`audit --fail-on`, `check --strict`, or `hook test` errors) |
| `2` | Invalid CLI usage or configuration read/runtime error |

## License

[MIT](./LICENSE)
