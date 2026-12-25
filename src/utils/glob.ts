import path from "node:path";
import type { PlatformKind } from "../types.js";

/**
 * Normalizes a filesystem path to forward slashes.
 * Optionally strips Windows drive letters (e.g. `C:` -> ``) as Google Antigravity does.
 */
export function normalizePath(
  input: string,
  options?: { stripDrive?: boolean; lowerCase?: boolean },
): string {
  let p = input.replace(/\\/g, "/");
  if (options?.stripDrive) {
    p = p.replace(/^[A-Za-z]:/, "");
  }
  // Collapse redundant slashes except leading //
  p = p.replace(/([^/])\/+/g, "$1/");
  if (options?.lowerCase) {
    p = p.toLowerCase();
  }
  return p;
}

function normalizePosixPreservingDrive(p: string): string {
  const driveMatch = /^([A-Za-z]:)(\/.*)?$/.exec(p);
  if (driveMatch) {
    const drive = driveMatch[1]!;
    const rest = driveMatch[2] ?? "/";
    const normalizedRest = path.posix.normalize(rest.startsWith("/") ? rest : "/" + rest);
    return drive + (normalizedRest.startsWith("/") ? normalizedRest : "/" + normalizedRest);
  }
  return path.posix.normalize(p);
}

/**
 * Splits a shell command line on compound operators (`&&`, `||`, `;`, `|`)
 * while respecting single quotes, double quotes, and backslash escapes.
 */
export function splitCompoundShellCommand(command: string): string[] {
  const parts: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;

  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!;
    const next = command[i + 1];

    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }

    if (ch === "\\" && !inSingle) {
      current += ch;
      escaped = true;
      continue;
    }

    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      current += ch;
      continue;
    }

    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      current += ch;
      continue;
    }

    if (!inSingle && !inDouble) {
      if ((ch === "&" && next === "&") || (ch === "|" && next === "|")) {
        if (current.trim()) parts.push(current.trim());
        current = "";
        i++;
        continue;
      }
      if (ch === ";" || ch === "|" || ch === "\n" || ch === "\r") {
        if (current.trim()) parts.push(current.trim());
        current = "";
        continue;
      }
    }

    current += ch;
  }

  if (current.trim()) parts.push(current.trim());
  return parts.length > 0 ? parts : [command.trim()];
}

/**
 * Converts a glob pattern to a RegExp.
 * - When `crossSlash` is false (default): `*` matches non-slash chars, `**` matches across slashes.
 * - When `crossSlash` is true (OpenCode & shell globs): `*` matches any char including `/`.
 */
export function globToRegExp(
  pattern: string,
  options?: { crossSlash?: boolean; caseInsensitive?: boolean },
): RegExp {
  const crossSlash = options?.crossSlash ?? false;
  const flags = options?.caseInsensitive ? "i" : "";
  let re = "^";
  let i = 0;

  while (i < pattern.length) {
    const ch = pattern[i]!;
    const next = pattern[i + 1];

    if (!crossSlash && ch === "*" && next === "*") {
      if (pattern[i + 2] === "/") {
        re += "(?:.*/)?";
        i += 3;
      } else {
        re += ".*";
        i += 2;
      }
      continue;
    }

    if (ch === "*") {
      re += crossSlash ? ".*" : "[^/]*";
      i++;
      continue;
    }

    if (ch === "?") {
      re += crossSlash ? "." : "[^/]";
      i++;
      continue;
    }

    // Escape regex metacharacters
    if (/[.+^${}()|[\]\\]/.test(ch)) {
      re += "\\" + ch;
    } else {
      re += ch;
    }
    i++;
  }

  re += "$";
  return new RegExp(re, flags);
}

export function matchGlob(
  pattern: string,
  target: string,
  options?: { crossSlash?: boolean; caseInsensitive?: boolean },
): boolean {
  return globToRegExp(pattern, options).test(target);
}

/**
 * Evaluates a Claude Code `Bash(...)` specifier against a single shell command.
 * Exact documented semantics:
 * - Trailing `:*` is equivalent to ` *` (word-boundary prefix match, also matching bare prefix).
 * - `Bash(npm run *)` (with space) matches `npm run` or `npm run <args>`, NOT `npm runsomeother`.
 * - `Bash(npm run*)` (no space) matches `npm runsomeother` as well (common footgun!).
 * - Wildcard `*` anywhere else matches zero or more arbitrary characters.
 */
export function matchClaudeBashSpecifier(specifier: string, command: string): boolean {
  const cmd = command.trim();
  const spec = specifier.trim();
  if (spec === "*" || spec === ":*") return true;

  // Trailing `:*` => equivalent to ` *` (matches `prefix` or `prefix <anything>`)
  if (spec.endsWith(":*")) {
    const prefix = spec.slice(0, -2);
    return cmd === prefix || cmd.startsWith(prefix + " ");
  }

  // Trailing ` *` (with space) => matches `prefix` or `prefix <anything>`
  if (spec.endsWith(" *") && !spec.slice(0, -2).includes("*")) {
    const prefix = spec.slice(0, -2);
    return cmd === prefix || cmd.startsWith(prefix + " ");
  }

  return matchGlob(spec, cmd, { crossSlash: true });
}

export interface ClaudeResolvedPathRule {
  normalizedPattern: string;
  anchorKind: "absolute" | "home" | "settings-relative" | "cwd-relative";
  anchorDir: string;
}

/**
 * Resolves a Claude Code Read/Edit/Write path specifier according to official path-anchor semantics:
 * - `//path` -> absolute from filesystem root (`/path`)
 * - `~/path` -> relative to homeDir
 * - `/path`  -> relative to the settings file's project/root dir (NOT filesystem root!)
 * - `./path` or `path` -> relative to current working directory (projectDir)
 */
export function resolveClaudePathPattern(
  rawPattern: string,
  settingsFile: string,
  projectDir: string,
  homeDir: string,
): ClaudeResolvedPathRule {
  const normHome = normalizePath(homeDir).replace(/\/$/, "");
  const normProject = normalizePath(projectDir).replace(/\/$/, "");
  const settingsDir = normalizePath(path.dirname(settingsFile)).replace(/\/$/, "");

  if (rawPattern.startsWith("//")) {
    return {
      normalizedPattern: normalizePosixPreservingDrive("/" + rawPattern.slice(2)),
      anchorKind: "absolute",
      anchorDir: "/",
    };
  }

  if (rawPattern.startsWith("~/")) {
    return {
      normalizedPattern: normalizePosixPreservingDrive(`${normHome}/${rawPattern.slice(2)}`),
      anchorKind: "home",
      anchorDir: normHome,
    };
  }

  if (rawPattern.startsWith("/")) {
    // Project .claude/settings.json anchors to project root; ~/.claude/settings.json anchors to ~/.claude
    const base =
      settingsDir.endsWith("/.claude") && settingsDir !== `${normHome}/.claude`
        ? settingsDir.slice(0, -"/.claude".length)
        : settingsDir;
    return {
      normalizedPattern: normalizePosixPreservingDrive(`${base}/${rawPattern.slice(1)}`),
      anchorKind: "settings-relative",
      anchorDir: base,
    };
  }

  const stripped = rawPattern.startsWith("./") ? rawPattern.slice(2) : rawPattern;
  return {
    normalizedPattern: normalizePosixPreservingDrive(`${normProject}/${stripped}`),
    anchorKind: "cwd-relative",
    anchorDir: normProject,
  };
}

/**
 * Normalizes a target path (from user CLI action) into an absolute forward-slash path for matching.
 */
export function resolveActionTargetPath(
  target: string,
  projectDir: string,
  homeDir: string,
  platform: PlatformKind,
): string {
  const normHome = normalizePath(homeDir).replace(/\/$/, "");
  const normProject = normalizePath(projectDir).replace(/\/$/, "");

  if (target.startsWith("~/") || target === "~") {
    return normalizePosixPreservingDrive(
      target === "~" ? normHome : `${normHome}/${target.slice(2)}`,
    );
  }

  const normTarget = normalizePath(target);
  if (normTarget.startsWith("/") || /^[A-Za-z]:\//.test(normTarget)) {
    return normalizePosixPreservingDrive(normTarget);
  }

  const stripped = normTarget.startsWith("./") ? normTarget.slice(2) : normTarget;
  const joined = `${normProject}/${stripped}`;
  return normalizePosixPreservingDrive(platform === "win32" ? normalizePath(joined) : joined);
}

export function matchDomainPattern(pattern: string, targetUrlOrDomain: string): boolean {
  let domain = targetUrlOrDomain.trim().toLowerCase();
  try {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(domain)) {
      domain = new URL(domain).hostname.toLowerCase();
    } else {
      domain = domain.split("/")[0]!.split(":")[0]!;
    }
  } catch {
    domain = domain.split("/")[0]!;
  }

  const pat = pattern.trim().toLowerCase().replace(/^domain:/, "");
  if (pat === "*") return true;
  if (pat.startsWith("*.")) {
    const base = pat.slice(2);
    return domain === base || domain.endsWith("." + base);
  }
  return matchGlob(pat, domain, { crossSlash: false, caseInsensitive: true });
}
