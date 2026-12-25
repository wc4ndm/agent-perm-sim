## Summary

Describe what changed and why. Link the related issue if one exists.

## Checklist

- [ ] `npm run typecheck` passes
- [ ] `npm run test` passes
- [ ] `npm run build` passes
- [ ] Adapters and static commands (`inspect`, `check`, `audit`) remain 100% static read-only (zero subprocess spawning)
- [ ] CLI output uses 16-color ANSI only, pure ASCII glyphs, and zero emojis
- [ ] Tests cover new behavior or regressions (synthetic temp fixtures; no real user config dependency)
- [ ] Docs updated if CLI flags, exit codes, schemas, or supported adapters changed
