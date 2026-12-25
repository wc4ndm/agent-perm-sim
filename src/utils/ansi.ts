import type { SourceSpan } from "../types.js";
import { displayRelativePath } from "./paths.js";

export type ColorMode = "auto" | "always" | "never";

/**
 * Standard 16-color SGR resolution honoring:
 * 1. Explicit CLI flag (--color=always|never|auto)
 * 2. NO_COLOR (present and non-empty disables color)
 * 3. FORCE_COLOR (non-empty and !== "0" enables; "0" disables)
 * 4. TERM=dumb disables color
 * 5. Target stream isTTY
 */
export function shouldUseColor(
  mode: ColorMode = "auto",
  isTTY = Boolean(process.stdout.isTTY),
  env: Record<string, string | undefined> = process.env,
): boolean {
  if (mode === "always") return true;
  if (mode === "never") return false;
  if (env.NO_COLOR !== undefined && env.NO_COLOR !== "") return false;
  if (env.FORCE_COLOR !== undefined && env.FORCE_COLOR !== "") {
    return env.FORCE_COLOR !== "0";
  }
  if (env.TERM === "dumb") return false;
  return isTTY;
}

export interface Styler {
  readonly enabled: boolean;
  bold(text: string): string;
  dim(text: string): string;
  green(text: string): string;
  yellow(text: string): string;
  red(text: string): string;
  cyan(text: string): string;
  boldGreen(text: string): string;
  boldYellow(text: string): string;
  boldRed(text: string): string;
  boldCyan(text: string): string;
}

export function createStyler(enabled: boolean): Styler {
  const wrap = (code: string, text: string) => (enabled ? `\x1b[${code}m${text}\x1b[0m` : text);
  return {
    enabled,
    bold: (t) => wrap("1", t),
    dim: (t) => wrap("2", t),
    green: (t) => wrap("32", t),
    yellow: (t) => wrap("33", t),
    red: (t) => wrap("31", t),
    cyan: (t) => wrap("36", t),
    boldGreen: (t) => wrap("1;32", t),
    boldYellow: (t) => wrap("1;33", t),
    boldRed: (t) => wrap("1;31", t),
    boldCyan: (t) => wrap("1;36", t),
  };
}

/**
 * Renders a restrained rustc/biome-style source pointer and caret span using pure ASCII glyphs.
 */
export function formatSourceSnippet(
  span: SourceSpan,
  annotation: string,
  styler: Styler,
  accent: "red" | "yellow" | "green" | "cyan",
  projectDir: string,
  homeDir: string,
  indent = "  ",
): string[] {
  const relFile = displayRelativePath(span.file, projectDir, homeDir);
  const lineStr = String(span.line);
  const gutterPad = " ".repeat(lineStr.length);
  const lines: string[] = [];

  lines.push(`${indent}${styler.dim("-->")} ${styler.cyan(`${relFile}:${span.line}:${span.column}`)}`);

  if (span.snippet !== undefined && span.snippet.length > 0) {
    const expandTabs = (text: string) => text.replace(/\t/g, "  ");
    const rawLine = expandTabs(span.snippet);
    const rawColStart = Math.max(0, Math.min(span.snippet.length, span.column - 1));
    const colStart = expandTabs(span.snippet.slice(0, rawColStart)).length;
    const rawSpanLen =
      span.endColumn !== undefined
        ? expandTabs(
            span.snippet.slice(rawColStart, Math.min(span.snippet.length, span.endColumn - 1)),
          ).length
        : rawLine.trim().length;
    const spanLen = Math.max(
      1,
      Math.min(
        Math.max(1, rawLine.length - colStart),
        Math.max(1, rawSpanLen),
      ),
    );
    const carets = "^".repeat(spanLen);
    const coloredCarets =
      accent === "red"
        ? styler.red(carets)
        : accent === "yellow"
          ? styler.yellow(carets)
          : accent === "green"
            ? styler.green(carets)
            : styler.cyan(carets);

    lines.push(`${indent}${gutterPad} ${styler.dim("|")}`);
    lines.push(`${indent}${styler.dim(lineStr)} ${styler.dim("|")} ${rawLine}`);
    lines.push(
      `${indent}${gutterPad} ${styler.dim("|")} ${" ".repeat(colStart)}${coloredCarets} ${annotation}`,
    );
  }

  return lines;
}
