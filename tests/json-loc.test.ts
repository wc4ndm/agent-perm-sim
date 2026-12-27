import { describe, expect, it } from "vitest";
import {
  findJsonSpan,
  parseJsonWithLocations,
  stripJsoncPreservingOffsets,
} from "../src/utils/json-loc.js";
import {
  findTomlSpan,
  parseCodexRulesFile,
  parseTomlSafe,
} from "../src/utils/toml-loc.js";

describe("json-loc", () => {
  it("strips JSONC comments and trailing commas while preserving exact offsets", () => {
    const raw = [
      "{",
      '  // line comment about allow rules',
      '  "url": "https://example.com//not-a-comment",',
      "  /* multi-line",
      "     comment */",
      '  "items": [',
      '    "first",',
      "  ],",
      "}",
    ].join("\n");

    const stripped = stripJsoncPreservingOffsets(raw);
    expect(stripped.length).toBe(raw.length);
    expect(stripped.split("\n").length).toBe(raw.split("\n").length);
    expect(stripped).toContain("https://example.com//not-a-comment");
    expect(stripped).not.toContain("line comment");
    expect(stripped).not.toContain("multi-line");

    const parsed = parseJsonWithLocations(raw, { jsonc: true });
    expect(parsed.error).toBeUndefined();
    expect(parsed.data).toEqual({
      url: "https://example.com//not-a-comment",
      items: ["first"],
    });
  });

  it("tracks exact 1-based line and column spans for keys and array elements", () => {
    const raw = [
      "{",
      "  // comment keeps line numbers intact",
      '  "permissions": {',
      '    "deny": [',
      '      "Bash(rm -rf /)",',
      '      "Read(.env)"',
      "    ]",
      "  }",
      "}",
    ].join("\n");

    const parsed = parseJsonWithLocations(raw, { jsonc: true });
    expect(parsed.ast).toBeDefined();

    const keySpan = findJsonSpan(parsed.ast, ["permissions", "deny"], raw, "settings.json", true);
    expect(keySpan.line).toBe(4);
    expect(keySpan.column).toBe(5);
    expect(keySpan.endColumn).toBe(11);
    expect(keySpan.snippet).toBe('    "deny": [');

    const elSpan = findJsonSpan(parsed.ast, ["permissions", "deny", 1], raw, "settings.json");
    expect(elSpan.line).toBe(6);
    expect(elSpan.column).toBe(7);
    expect(elSpan.endColumn).toBe(19);
    expect(elSpan.snippet).toBe('      "Read(.env)"');
  });

  it("reports accurate line and column on invalid JSON", () => {
    const raw = '{\n  "ok": true,\n  "bad": @\n}';
    const parsed = parseJsonWithLocations(raw);
    expect(parsed.error).toBeDefined();
    expect(parsed.error?.line).toBe(3);
    expect(parsed.error?.column).toBe(10);
  });
});

describe("toml-loc", () => {
  it("parses valid TOML and locates spans across sections and array tables", () => {
    const raw = [
      "# top comment",
      'approval_policy = "on-request" # inline note',
      "",
      "[[rules]]",
      'name = "allow-git" # note with # hash',
      'decision = "allow"',
      "",
      "[[rules]]",
      'name = "deny-rm"',
      'decision = "deny"',
    ].join("\n");

    const parsed = parseTomlSafe(raw);
    expect(parsed.error).toBeUndefined();
    expect(parsed.data?.approval_policy).toBe("on-request");

    const topSpan = findTomlSpan(raw, "config.toml", { key: "approval_policy" });
    expect(topSpan.line).toBe(2);
    expect(topSpan.column).toBe(1);
    expect(topSpan.endColumn).toBe('approval_policy = "on-request"'.length + 1);

    const secondTableSpan = findTomlSpan(raw, "config.toml", {
      section: "rules",
      tableOccurrence: 1,
      key: "decision",
    });
    expect(secondTableSpan.line).toBe(10);
    expect(secondTableSpan.column).toBe(1);
    expect(secondTableSpan.snippet).toBe('decision = "deny"');

    const headerSpan = findTomlSpan(raw, "config.toml", {
      section: "rules",
      tableOccurrence: 1,
    });
    expect(headerSpan.line).toBe(8);
    expect(headerSpan.column).toBe(1);
  });

  it("returns parse error for invalid TOML", () => {
    const parsed = parseTomlSafe("key = [unterminated");
    expect(parsed.error).toBeDefined();
    expect(parsed.error?.line).toBeGreaterThanOrEqual(1);
  });

  it("preserves literal alternatives at each Starlark prefix position", () => {
    const raw = [
      "prefix_rule(",
      '  pattern = ["git", ["status", "diff"],',
      '    # A comment containing "]" must not end a list.',
      "    ['--short', r'--stat',],",
      "  ],",
      '  decision = "prompt",',
      ")",
      'prefix_rule(pattern=["echo", ["a,b", "]", ""]], decision="allow")',
    ].join("\n");
    expect(parseCodexRulesFile(raw, "union.rules")).toMatchObject([
      {
        pattern: [["git"], ["status", "diff"], ["--short", "--stat"]],
        decision: "prompt",
        span: { file: "union.rules", line: 1, column: 1 },
      },
      {
        pattern: [["echo"], ["a,b", "]", ""]],
        decision: "allow",
        span: { file: "union.rules", line: 8, column: 1 },
      },
    ]);
  });

  it.each([
    '["git", []]',
    '["git", [["status"]]]',
    '["git", variable]',
    '["git"] + ["status"]',
  ])("does not approximate unsupported pattern %s as a broader literal rule", (pattern) => {
    expect(parseCodexRulesFile(`prefix_rule(pattern=${pattern}, decision="allow")`, "invalid.rules")).toEqual([]);
  });

  it("parses Codex Starlark prefix_rule entries with exact spans", () => {
    const raw = [
      "# prefix_rule(pattern=['ignored'], decision='allow')",
      'prefix_rule(pattern=["git", "status"], decision="allow")',
      "",
      "prefix_rule(",
      '  pattern = ["git", "push", "--force"],',
      '  decision = "forbidden",',
      '  justification = "protect shared branches",',
      ")",
    ].join("\n");

    const rules = parseCodexRulesFile(raw, "default.rules");
    expect(rules).toHaveLength(2);

    expect(rules[0]).toMatchObject({
      pattern: [["git"], ["status"]],
      decision: "allow",
      span: {
        file: "default.rules",
        line: 2,
        column: 1,
      },
    });

    expect(rules[1]).toMatchObject({
      pattern: [["git"], ["push"], ["--force"]],
      decision: "forbidden",
      justification: "protect shared branches",
      span: {
        file: "default.rules",
        line: 4,
        column: 1,
      },
    });
  });
});
