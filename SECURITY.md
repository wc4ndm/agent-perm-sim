# Security Policy

## Trust model and execution boundary

`agent-perm-sim` separates static analysis from hook execution:

| Command | Spawns subprocesses | Reads local files | Modifies files |
| --- | --- | --- | --- |
| `inspect` | No | Yes (agent configs) | No |
| `check` | No | Yes (agent configs) | No |
| `audit` | No | Yes (agent configs and referenced hook scripts for static checks) | No |
| `schema` | No | No | No |
| `hook test` | Yes (explicitly runs configured command hooks) | Yes | Depends on the hook scripts being tested |

### Static commands (`inspect`, `check`, `audit`)

`inspect`, `check`, and `audit` are strictly static and read-only. They do not spawn shells, execute hooks, make network requests, or write files. Static script checks in `audit` (such as CRLF shebang detection and stdout-pollution hints) read referenced script files as plain text up to 1 MB.

### Explicit hook execution (`hook test`)

`hook test` executes discovered `command` hooks against synthetic JSON stdin payloads. Disabled hooks and non-command hook types (`http`, `mcp_tool`, `prompt`, `agent`) are skipped.

Protections applied during `hook test`:

- **Environment scrubbing:** Environment variables whose names match `/(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY|ACCESS_KEY|AUTH_HEADER|COOKIE)/i` are removed before spawning the hook process.
- **Dry-run marker:** `AGENT_PERM_SIM_DRY_RUN=1` is set in the child environment, along with `CLAUDE_PROJECT_DIR`, `GEMINI_PROJECT_DIR`, and `CODEX_PROJECT_DIR`.
- **Timeout cap:** Default timeout is `5000` ms (`--timeout <ms>`), clamped to at least `100` ms and capped by `hook.timeoutSec * 1000` when the hook configures a shorter timeout. Timed-out processes have their process tree terminated.
- **Output cap:** Captured `stdout` and `stderr` are capped at 256 KB each.

Limitations to keep in mind:

- `hook test` does not run hooks inside an OS sandbox, container, or seccomp profile. Hooks execute as the current user and can access files, the network, and non-matching environment variables. Do not run `hook test` against untrusted repositories on a workstation; inspect configs statically with `inspect` and `audit` first, or isolate execution in a disposable container.
- Environment scrubbing matches variable names only. Secrets stored under unconventional variable names or inside files readable by the current user are not hidden from a malicious hook.

## Reporting a vulnerability

Do not open public issues for security vulnerabilities. Report them privately via GitHub Security Advisories:

https://github.com/wc4ndm/agent-perm-sim/security/advisories/new

Include the `agent-perm-sim` version, OS/shell, affected command or adapter, reproduction steps, and impact.
