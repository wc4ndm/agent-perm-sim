# AGENTS.md

Repository guide for AI coding agents working in `agent-perm-sim`.

## Layout

- `src/cli.ts`: Commander CLI entry (`inspect`, `check`, `audit`, `hook test`, `schema`). Exit codes: `0` clean, `1` findings/errors or threshold met, `2` usage/runtime error.
- `src/index.ts`: Public ESM SDK exports.
- `src/types.ts`: Shared report, rule, hook, span, and agent types (`ALL_AGENTS`).
- `src/adapters/`: One static read-only adapter per agent (`claude-code.ts`, `codex.ts`, `gemini-cli.ts`, `antigravity.ts`, `cursor.ts`, `opencode.ts`), registered in `index.ts`.
- `src/engine/`:
  - `action-parser.ts`: Normalizes bare shell commands, `kind:target`, and `Tool(args)` inputs into `CanonicalAction`.
  - `simulator.ts`: `inspectConfigs`, `simulateAction`, `hasDecisionDrift`.
  - `auditor.ts`: Cross-agent static checks, 18 red-team cases, drift detection.
  - `redteam.ts`: `RED_TEAM_CASES` (18 scenarios across `shell`, `read`, `write`, `webfetch`, `mcp`).
  - `hook-runner.ts`: Explicit `hook test` subprocess runner with env scrubbing, timeout termination, and Stop recursion probes.
- `src/formatters/`: `human.ts` (16-color ASCII), `json.ts` (`getCliJsonSchema`), `sarif.ts` (SARIF 2.1.0).
- `src/utils/`: `paths.ts`, `ansi.ts`, `glob.ts`, `json-loc.ts`, `toml-loc.ts`.
- `tests/`: Vitest unit and integration tests (`tests/adapters/*.test.ts`, `tests/qa-regressions.test.ts`, etc.).
- `fixtures/`: `demo-workspace/` and `demo-home/` used for smoke tests and demos.

## Invariants

- Keep `src/adapters/*.ts`, `inspect`, `check`, and `audit` 100% static and read-only. Never call `child_process` outside `src/engine/hook-runner.ts`.
- Preserve 1-based `SourceSpan` locations when parsing JSON/JSONC/TOML so terminal carets and SARIF `region` offsets stay accurate.
- Never write non-JSON text to stdout when `--json` or `--sarif` is passed. Errors go to stderr in human mode and JSON envelope `{ ok: false, error: { code, message } }` in machine mode.
- Keep `src/utils/ansi.ts` strictly 16-color SGR, pure ASCII glyphs, zero emojis.
- Keep `package.json` `exports` / `bin` aligned with `src/index.ts` and `src/cli.ts`.

## Verification commands

Run after code changes:

```bash
npm run typecheck
npm run test
npm run build
```

Quick CLI smoke test (uses isolated fixtures, never touches user home):

```bash
node dist/cli.js --dir fixtures/demo-workspace --home fixtures/demo-home --no-system audit --sarif --fail-on none
```

## Release process

1. Ensure `version` in `package.json` and `VERSION` in `src/cli.ts` match.
2. Run `npm run typecheck && npm run test && npm run build`.
3. Update `action.yml` default `package-version` and README snippets if tagging a new release.
4. Commit and push tag `vX.Y.Z`. `.github/workflows/release.yml` validates, publishes to npm with provenance, and creates the GitHub Release.

## Writing discipline

- Zero emojis in code, CLI output, docs, and templates.
- Keep prose direct, concrete, and free of filler or marketing slogans.
- When documenting flags, exit codes, rule IDs, or SDK exports, verify directly against `src/cli.ts`, `src/index.ts`, and the relevant module.
