# Contributing

Contributions are welcome, especially new agent adapters, parser edge-case fixes, and regression tests based on real config files.

## Local setup

Requires Node.js >= 20.

```bash
npm ci
npm run typecheck
npm run test
npm run build
```

Run the CLI from source with `tsx`:

```bash
npm run dev -- --dir fixtures/demo-workspace --home fixtures/demo-home --no-system inspect
```

Or run the built bundle:

```bash
node dist/cli.js --dir fixtures/demo-workspace --home fixtures/demo-home --no-system audit
```

## Non-negotiable rules

1. **Static-only by default.** Adapters (`src/adapters/*.ts`), `inspect`, `check`, and `audit` must never spawn subprocesses or execute hook commands. Only `src/engine/hook-runner.ts` (invoked by `hook test`) executes commands, and it enforces timeouts and environment scrubbing.
2. **Deterministic tests.** Tests must use isolated temp directories or `fixtures/` with explicit `homeDir` and `includeSystem: false` (or `systemRootDir`). Never depend on the contributor's real home directory.
3. **Accurate source spans.** Preserve 1-based line and column locations via `src/utils/json-loc.ts` and `src/utils/toml-loc.ts` so human diagnostics and SARIF output point at the exact config line.
4. **CLI output style.** Use `src/utils/ansi.ts` (standard 16-color SGR codes only, honoring `NO_COLOR`, `FORCE_COLOR`, `TERM=dumb`, and `--color`). Use pure ASCII glyphs and zero emojis.
5. **Cross-platform paths.** Handle Windows (`win32`), macOS (`darwin`), and Linux (`linux`) path rules and config locations cleanly.

## Adding a new agent adapter

Good first targets: Windsurf, Cline, Roo Code, Kiro, and Aider. Open or check an issue with the `adapter request` template before writing code if precedence rules are ambiguous.

Steps:

1. Add the new ID to `AgentId` and `ALL_AGENTS` in `src/types.ts`.
2. Add a path discovery helper in `src/utils/paths.ts` covering `linux`, `darwin`, and `win32` plus any documented environment variable overrides.
3. Implement `AgentAdapter` (`id`, `displayName`, `precedenceModel`, `load`, `evaluate`, `audit`) in `src/adapters/<agent>.ts`. Keep `load`, `evaluate`, and `audit` strictly read-only.
4. Register the adapter in `ADAPTERS` and `getAllAdapters()` in `src/adapters/index.ts`.
5. If the agent supports lifecycle hooks, add its stdin payload shape and Stop-hook recursion guard (if applicable) in `src/engine/hook-runner.ts`.
6. Add unit tests in `tests/adapters/<agent>.test.ts` covering precedence resolution, shadowing, malformed config handling, and agent-specific audit rules.
7. Run `npm run typecheck && npm run test && npm run build`.
8. Update the Supported Agents table in `README.md` and `README.zh-CN.md`.

## Reporting bugs in evaluation logic

When an adapter disagrees with the real agent, include the minimal redacted config snippet, OS/shell, agent version, and expected vs actual verdict. Regression tests belong in `tests/adapters/` or `tests/qa-regressions.test.ts`.
