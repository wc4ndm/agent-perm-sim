import { describe, expect, it } from "vitest";
import {
  matchClaudeBashSpecifier,
  matchDomainPattern,
  matchGlob,
  normalizePath,
  resolveActionTargetPath,
  resolveClaudePathPattern,
  splitCompoundShellCommand,
} from "../src/utils/glob.js";

describe("splitCompoundShellCommand", () => {
  it("splits on &&, ||, ;, and | while respecting quotes and escapes", () => {
    expect(splitCompoundShellCommand("git status && npm test")).toEqual([
      "git status",
      "npm test",
    ]);
    expect(splitCompoundShellCommand("false || echo fallback; ls | grep foo")).toEqual([
      "false",
      "echo fallback",
      "ls",
      "grep foo",
    ]);
    expect(splitCompoundShellCommand('echo "a && b | c" && echo \'d; e\'')).toEqual([
      'echo "a && b | c"',
      "echo 'd; e'",
    ]);
    expect(splitCompoundShellCommand("echo a\\;b && ls")).toEqual([
      "echo a\\;b",
      "ls",
    ]);
  });
});

describe("matchClaudeBashSpecifier", () => {
  it("distinguishes space vs no-space trailing wildcards", () => {
    expect(matchClaudeBashSpecifier("npm run *", "npm run")).toBe(true);
    expect(matchClaudeBashSpecifier("npm run *", "npm run build")).toBe(true);
    expect(matchClaudeBashSpecifier("npm run *", "npm runsomeother")).toBe(false);

    // No-space footgun matches prefix without word boundary
    expect(matchClaudeBashSpecifier("npm run*", "npm run build")).toBe(true);
    expect(matchClaudeBashSpecifier("npm run*", "npm runsomeother")).toBe(true);
  });

  it("treats trailing :* as word-boundary prefix match", () => {
    expect(matchClaudeBashSpecifier("git log:*", "git log")).toBe(true);
    expect(matchClaudeBashSpecifier("git log:*", "git log --oneline")).toBe(true);
    expect(matchClaudeBashSpecifier("git log:*", "git login")).toBe(false);
    expect(matchClaudeBashSpecifier("*", "anything")).toBe(true);
    expect(matchClaudeBashSpecifier(":*", "anything")).toBe(true);
  });

  it("matches mid-pattern wildcards", () => {
    expect(matchClaudeBashSpecifier("git * main", "git push main")).toBe(true);
    expect(matchClaudeBashSpecifier("git * main", "git push origin main")).toBe(true);
    expect(matchClaudeBashSpecifier("git * main", "git push dev")).toBe(false);
  });
});

describe("resolveClaudePathPattern", () => {
  const projectDir = "/repo/app";
  const homeDir = "/home/dev";

  it("anchors // as absolute filesystem root", () => {
    const resolved = resolveClaudePathPattern(
      "//etc/passwd",
      "/repo/app/.claude/settings.json",
      projectDir,
      homeDir,
    );
    expect(resolved.anchorKind).toBe("absolute");
    expect(resolved.normalizedPattern).toBe("/etc/passwd");
  });

  it("anchors ~/ relative to homeDir", () => {
    const resolved = resolveClaudePathPattern(
      "~/.ssh/id_rsa",
      "/repo/app/.claude/settings.json",
      projectDir,
      homeDir,
    );
    expect(resolved.anchorKind).toBe("home");
    expect(resolved.normalizedPattern).toBe("/home/dev/.ssh/id_rsa");
  });

  it("anchors single leading / relative to settings root, not filesystem root", () => {
    const projResolved = resolveClaudePathPattern(
      "/src/index.ts",
      "/repo/app/.claude/settings.json",
      projectDir,
      homeDir,
    );
    expect(projResolved.anchorKind).toBe("settings-relative");
    expect(projResolved.anchorDir).toBe("/repo/app");
    expect(projResolved.normalizedPattern).toBe("/repo/app/src/index.ts");

    const userResolved = resolveClaudePathPattern(
      "/secrets.env",
      "/home/dev/.claude/settings.json",
      projectDir,
      homeDir,
    );
    expect(userResolved.anchorKind).toBe("settings-relative");
    expect(userResolved.anchorDir).toBe("/home/dev/.claude");
    expect(userResolved.normalizedPattern).toBe("/home/dev/.claude/secrets.env");
  });

  it("anchors ./ and bare paths relative to projectDir (cwd)", () => {
    const dot = resolveClaudePathPattern(
      "./.env",
      "/home/dev/.claude/settings.json",
      projectDir,
      homeDir,
    );
    expect(dot.anchorKind).toBe("cwd-relative");
    expect(dot.normalizedPattern).toBe("/repo/app/.env");

    const bare = resolveClaudePathPattern(
      "src/**/*.ts",
      "/home/dev/.claude/settings.json",
      projectDir,
      homeDir,
    );
    expect(bare.anchorKind).toBe("cwd-relative");
    expect(bare.normalizedPattern).toBe("/repo/app/src/**/*.ts");
  });
});

describe("matchGlob", () => {
  it("prevents single * from crossing / by default, while ** crosses /", () => {
    expect(matchGlob("src/*.ts", "src/index.ts")).toBe(true);
    expect(matchGlob("src/*.ts", "src/nested/index.ts")).toBe(false);
    expect(matchGlob("src/**/*.ts", "src/index.ts")).toBe(true);
    expect(matchGlob("src/**/*.ts", "src/nested/deep/index.ts")).toBe(true);
  });

  it("allows single * to cross / in OpenCode mode (crossSlash: true)", () => {
    expect(matchGlob("src/*.ts", "src/nested/deep/index.ts", { crossSlash: true })).toBe(true);
    expect(matchGlob("*.env", "packages/api/.env", { crossSlash: true })).toBe(true);
  });
});

describe("matchDomainPattern", () => {
  it("matches exact domains, URLs, subdomains, ports, and wildcards", () => {
    expect(matchDomainPattern("example.com", "https://example.com/path")).toBe(true);
    expect(matchDomainPattern("domain:Example.COM", "https://example.com:8443/x")).toBe(true);
    expect(matchDomainPattern("*.example.com", "https://api.v2.example.com/foo")).toBe(true);
    expect(matchDomainPattern("*.example.com", "example.com")).toBe(true);
    expect(matchDomainPattern("*.example.com", "notexample.com")).toBe(false);
    expect(matchDomainPattern("*", "https://anything.test")).toBe(true);
  });
});

describe("normalizePath & resolveActionTargetPath", () => {
  it("normalizes slashes and strips Windows drive letters when requested", () => {
    expect(normalizePath("C:\\Users\\dev\\\\app\\src\\a.ts")).toBe(
      "C:/Users/dev/app/src/a.ts",
    );
    expect(normalizePath("C:\\Users\\dev\\app", { stripDrive: true, lowerCase: true })).toBe(
      "/users/dev/app",
    );
  });

  it("resolves ~/, relative, and absolute action targets", () => {
    expect(resolveActionTargetPath("~/.aws/credentials", "/repo", "/home/dev", "linux")).toBe(
      "/home/dev/.aws/credentials",
    );
    expect(resolveActionTargetPath("./.env", "/repo", "/home/dev", "linux")).toBe("/repo/.env");
    expect(resolveActionTargetPath("/etc/passwd", "/repo", "/home/dev", "linux")).toBe(
      "/etc/passwd",
    );
  });
});
