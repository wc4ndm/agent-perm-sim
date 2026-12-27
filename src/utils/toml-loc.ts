import { parse as parseToml } from "smol-toml";
import type { SourceSpan } from "../types.js";
import { getSourceLine } from "./json-loc.js";

export interface TomlParseResult {
  data?: Record<string, unknown>;
  error?: { message: string; line: number; column: number };
}

export function parseTomlSafe(raw: string): TomlParseResult {
  try {
    const data = parseToml(raw) as Record<string, unknown>;
    return { data };
  } catch (err) {
    const e = err as Error & { line?: number; column?: number };
    return {
      error: {
        message: e.message || "Invalid TOML",
        line: e.line ?? 1,
        column: e.column ?? 1,
      },
    };
  }
}

export interface TomlSpanQuery {
  section?: string;
  key?: string;
  valueSubstring?: string;
  /** 0-based index when multiple tables share the same header (e.g. `[[rule]]`) */
  tableOccurrence?: number;
}

/**
 * Locates an accurate 1-based SourceSpan inside a TOML document for a section/key/value.
 */
export function findTomlSpan(
  raw: string,
  file: string,
  query: TomlSpanQuery,
): SourceSpan {
  const lines = raw.split(/\r?\n/);
  let currentSection = "";
  let inTargetSection = !query.section;
  let seenSectionCount = 0;

  for (let i = 0; i < lines.length; i++) {
    const lineText = lines[i]!;
    const trimmed = lineText.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    // Detect table headers: [section] or [[array_table]]
    const headerMatch = /^\[\[?\s*(.+?)\s*\]\]?(\s*#.*)?$/.exec(trimmed);
    if (headerMatch) {
      currentSection = headerMatch[1]!.trim();
      if (query.section) {
        const normalizedTarget = query.section.trim();
        const isMatch =
          currentSection === normalizedTarget ||
          currentSection.replace(/["']/g, "") === normalizedTarget.replace(/["']/g, "");
        if (isMatch) {
          const wantedOcc = query.tableOccurrence ?? 0;
          inTargetSection = seenSectionCount === wantedOcc;
          seenSectionCount++;
          if (inTargetSection && !query.key && !query.valueSubstring) {
            const col = lineText.indexOf("[") + 1;
            return {
              file,
              line: i + 1,
              column: Math.max(1, col),
              endColumn: Math.max(1, col) + headerMatch[0].replace(/\s*#.*$/, "").length,
              snippet: lineText,
            };
          }
        } else {
          inTargetSection = false;
        }
      }
      continue;
    }

    if (!inTargetSection) continue;

    if (query.key) {
      const escapedKey = query.key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const keyRegex = new RegExp(`^\\s*(?:"${escapedKey}"|'${escapedKey}'|${escapedKey})\\s*=`);
      if (keyRegex.test(lineText)) {
        if (!query.valueSubstring || lineText.includes(query.valueSubstring)) {
          const col = lineText.search(/\S/) + 1;
          const noComment = stripInlineTomlComment(lineText).trimEnd();
          return {
            file,
            line: i + 1,
            column: Math.max(1, col),
            endColumn: Math.max(col + 1, noComment.length + 1),
            snippet: lineText,
          };
        }
      }
    } else if (query.valueSubstring && lineText.includes(query.valueSubstring)) {
      const idx = lineText.indexOf(query.valueSubstring);
      return {
        file,
        line: i + 1,
        column: idx + 1,
        endColumn: idx + 1 + query.valueSubstring.length,
        snippet: lineText,
      };
    }
  }

  return {
    file,
    line: 1,
    column: 1,
    endColumn: Math.max(2, getSourceLine(raw, 1).length + 1),
    snippet: getSourceLine(raw, 1),
  };
}

function stripInlineTomlComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inDouble = false;
    } else if (inSingle) {
      if (ch === "'") inSingle = false;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === "#") {
      return line.slice(0, i);
    }
  }
  return line;
}

export interface CodexPrefixRule {
  /** Each position contains its literal token alternatives. */
  pattern: string[][];
  decision: "allow" | "prompt" | "forbidden";
  justification?: string;
  match?: string[];
  notMatch?: string[];
  span: SourceSpan;
}

function skipStarlarkString(src: string, start: number): number {
  const ch = src[start];
  if (ch !== '"' && ch !== "'") return start + 1;
  const triple = src.slice(start, start + 3);
  if (triple === '"""' || triple === "'''") {
    let idx = start + 3;
    while (idx < src.length) {
      if (src[idx] === "\\") {
        idx += 2;
        continue;
      }
      if (src.startsWith(triple, idx)) return idx + 3;
      idx++;
    }
    return src.length;
  }
  let idx = start + 1;
  while (idx < src.length) {
    if (src[idx] === "\\") {
      idx += 2;
      continue;
    }
    if (src[idx] === ch) return idx + 1;
    if (src[idx] === "\n") return idx;
    idx++;
  }
  return src.length;
}

function skipStarlarkComment(src: string, start: number): number {
  const nl = src.indexOf("\n", start);
  return nl === -1 ? src.length : nl;
}

function unquoteStarlarkString(rawToken: string): string | undefined {
  let s = rawToken.trim();
  let isRaw = false;
  if ((s.startsWith("r") || s.startsWith("R")) && (s[1] === '"' || s[1] === "'")) {
    isRaw = true;
    s = s.slice(1);
  }
  let inner: string | undefined;
  if (
    (s.startsWith('"""') && s.endsWith('"""') && s.length >= 6) ||
    (s.startsWith("'''") && s.endsWith("'''") && s.length >= 6)
  ) {
    inner = s.slice(3, -3);
  } else if (
    (s.startsWith('"') && s.endsWith('"') && s.length >= 2) ||
    (s.startsWith("'") && s.endsWith("'") && s.length >= 2)
  ) {
    inner = s.slice(1, -1);
  }
  if (inner === undefined) return undefined;
  if (isRaw) return inner;
  return inner.replace(/\\(.)/gs, (_match, esc: string) => {
    switch (esc) {
      case "n":
        return "\n";
      case "r":
        return "\r";
      case "t":
        return "\t";
      case "\\":
        return "\\";
      case '"':
        return '"';
      case "'":
        return "'";
      case "\n":
        return "";
      default:
        return esc;
    }
  });
}

function extractTopLevelNamedArgs(callExpr: string): Map<string, string> {
  const args = new Map<string, string>();
  const end = callExpr.length - 1;
  let i = 1;

  while (i < end) {
    while (i < end) {
      const ch = callExpr[i]!;
      if (/\s/.test(ch) || ch === ",") {
        i++;
        continue;
      }
      if (ch === "#") {
        i = Math.min(end, skipStarlarkComment(callExpr, i));
        continue;
      }
      break;
    }
    if (i >= end) break;

    const keyMatch = /^([A-Za-z_][A-Za-z0-9_]*)\s*=/.exec(callExpr.slice(i, end));
    if (!keyMatch) {
      const ch = callExpr[i]!;
      if (ch === '"' || ch === "'") {
        i = Math.min(end, skipStarlarkString(callExpr, i));
      } else if (ch === "(" || ch === "[" || ch === "{") {
        let depth = 1;
        i++;
        while (i < end && depth > 0) {
          const c = callExpr[i]!;
          if (c === "#") {
            i = Math.min(end, skipStarlarkComment(callExpr, i));
          } else if (c === '"' || c === "'") {
            i = Math.min(end, skipStarlarkString(callExpr, i));
          } else if (c === "(" || c === "[" || c === "{") {
            depth++;
            i++;
          } else if (c === ")" || c === "]" || c === "}") {
            depth--;
            i++;
          } else {
            i++;
          }
        }
      } else {
        i++;
      }
      continue;
    }

    const key = keyMatch[1]!;
    i += keyMatch[0].length;
    const valStart = i;
    let parenDepth = 0;
    let bracketDepth = 0;
    let braceDepth = 0;

    while (i < end) {
      const c = callExpr[i]!;
      if (c === "#") {
        i = Math.min(end, skipStarlarkComment(callExpr, i));
        continue;
      }
      if (c === '"' || c === "'") {
        i = Math.min(end, skipStarlarkString(callExpr, i));
        continue;
      }
      if (c === "(") parenDepth++;
      else if (c === ")") parenDepth = Math.max(0, parenDepth - 1);
      else if (c === "[") bracketDepth++;
      else if (c === "]") bracketDepth = Math.max(0, bracketDepth - 1);
      else if (c === "{") braceDepth++;
      else if (c === "}") braceDepth = Math.max(0, braceDepth - 1);
      else if (c === "," && parenDepth === 0 && bracketDepth === 0 && braceDepth === 0) {
        break;
      }
      i++;
    }

    args.set(key, callExpr.slice(valStart, i).trim());
    if (i < end && callExpr[i] === ",") i++;
  }

  return args;
}

function parsePatternTokens(expr: string): string[][] | undefined {
  let i = 0;

  const skipTrivia = (): void => {
    while (i < expr.length) {
      if (/\s/.test(expr[i]!)) i++;
      else if (expr[i] === "#") i = skipStarlarkComment(expr, i);
      else break;
    }
  };

  const take = (ch: string): boolean => {
    skipTrivia();
    if (expr[i] !== ch) return false;
    i++;
    return true;
  };

  const readString = (): string | undefined => {
    skipTrivia();
    const start = i;
    const quote = expr[i] === "r" || expr[i] === "R" ? i + 1 : i;
    if (expr[quote] !== '"' && expr[quote] !== "'") return undefined;
    i = skipStarlarkString(expr, quote);
    return unquoteStarlarkString(expr.slice(start, i));
  };

  // Parse literal lists only. Unknown expressions, missing commas, or nested
  // lists inside an alternative must not be approximated as shorter prefixes.
  function readList<T>(readItem: () => T | undefined): T[] | undefined {
    if (!take("[")) return undefined;
    const items: T[] = [];
    if (take("]")) return items;
    while (i < expr.length) {
      const item = readItem();
      if (item === undefined) return undefined;
      items.push(item);
      if (take("]")) return items;
      if (!take(",")) return undefined;
      if (take("]")) return items; // trailing comma
    }
    return undefined;
  }

  function readPosition(): string[] | undefined {
    skipTrivia();
    if (expr[i] === "[") {
      const alternatives = readList(readString);
      return alternatives?.length ? alternatives : undefined;
    }
    const token = readString();
    return token === undefined ? undefined : [token];
  }

  const positions = readList(readPosition);
  skipTrivia();
  return i === expr.length ? positions : undefined;
}

/**
 * Deterministic parser for OpenAI Codex Starlark `.rules` files (`prefix_rule(...)`).
 */
export function parseCodexRulesFile(raw: string, file: string): CodexPrefixRule[] {
  const results: CodexPrefixRule[] = [];
  let line = 1;
  let lineStart = 0;

  const advanceTo = (from: number, to: number): void => {
    for (let p = from; p < to; p++) {
      if (raw[p] === "\n") {
        line++;
        lineStart = p + 1;
      }
    }
  };

  let i = 0;
  while (i < raw.length) {
    const ch = raw[i]!;
    if (ch === "\n") {
      line++;
      lineStart = i + 1;
      i++;
      continue;
    }
    if (ch === "#") {
      const next = skipStarlarkComment(raw, i);
      advanceTo(i, next);
      i = next;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const next = skipStarlarkString(raw, i);
      advanceTo(i, next);
      i = next;
      continue;
    }

    if (
      raw.startsWith("prefix_rule", i) &&
      (i === 0 || !/[A-Za-z0-9_]/.test(raw[i - 1]!))
    ) {
      const afterName = i + "prefix_rule".length;
      const openMatch = /^\s*\(/.exec(raw.slice(afterName));
      if (openMatch) {
        const callLine = line;
        const callLineStart = lineStart;
        const callCol = i - callLineStart + 1;
        const openParenPos = afterName + openMatch[0].length - 1;

        let depth = 0;
        let j = openParenPos;
        let closed = false;
        while (j < raw.length) {
          const c = raw[j]!;
          if (c === "#") {
            j = skipStarlarkComment(raw, j);
            continue;
          }
          if (c === '"' || c === "'") {
            j = skipStarlarkString(raw, j);
            continue;
          }
          if (c === "(") {
            depth++;
          } else if (c === ")") {
            depth--;
            if (depth === 0) {
              closed = true;
              break;
            }
          }
          j++;
        }

        if (!closed) break;

        const callExpr = raw.slice(openParenPos, j + 1);
        const args = extractTopLevelNamedArgs(callExpr);
        const patternRaw = args.get("pattern");
        const decisionRaw = args.get("decision");
        const justificationRaw = args.get("justification");

        const patternItems = patternRaw ? parsePatternTokens(patternRaw) : undefined;
        const decisionVal = decisionRaw ? unquoteStarlarkString(decisionRaw) : undefined;
        const justificationVal = justificationRaw
          ? unquoteStarlarkString(justificationRaw)
          : undefined;

        if (
          patternItems &&
          (decisionVal === "allow" || decisionVal === "prompt" || decisionVal === "forbidden")
        ) {
          let callLineEnd = raw.indexOf("\n", callLineStart);
          if (callLineEnd === -1) callLineEnd = raw.length;
          if (callLineEnd > callLineStart && raw[callLineEnd - 1] === "\r") {
            callLineEnd--;
          }
          const snippet = raw.slice(callLineStart, callLineEnd);
          results.push({
            pattern: patternItems,
            decision: decisionVal,
            justification: justificationVal,
            span: {
              file,
              line: callLine,
              column: callCol,
              endColumn: snippet.trimEnd().length + 1,
              snippet,
            },
          });
        }

        advanceTo(i, j + 1);
        i = j + 1;
        continue;
      }
    }

    i++;
  }

  return results;
}
