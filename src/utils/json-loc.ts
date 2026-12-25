import type { SourceSpan } from "../types.js";

export interface JsonAstNode {
  type: "object" | "array" | "string" | "number" | "boolean" | "null";
  value: unknown;
  start: number;
  end: number;
  line: number; // 1-based
  column: number; // 1-based
  endLine: number;
  endColumn: number; // 1-based exclusive
  properties?: Map<string, { keyNode: JsonAstNode; valueNode: JsonAstNode }>;
  elements?: JsonAstNode[];
}

export interface JsonParseResult {
  data: unknown;
  ast?: JsonAstNode;
  error?: { message: string; line: number; column: number };
}

export function getSourceLine(raw: string, line: number): string {
  const lines = raw.split(/\r?\n/);
  return lines[line - 1] ?? "";
}

/**
 * Replaces JSONC comments (`// ...` and `/* ... *\/`) and trailing commas with spaces
 * while preserving exact line breaks and character offsets for 1-based line:col mapping.
 */
export function stripJsoncPreservingOffsets(raw: string): string {
  const chars = Array.from(raw);
  const out = new Array<string>(chars.length);
  let i = 0;
  let inString = false;
  let escaped = false;

  while (i < chars.length) {
    const ch = chars[i]!;
    const next = chars[i + 1];

    if (inString) {
      out[i] = ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      i++;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out[i] = ch;
      i++;
      continue;
    }

    if (ch === "/" && next === "/") {
      while (i < chars.length && chars[i] !== "\n" && chars[i] !== "\r") {
        out[i] = " ";
        i++;
      }
      continue;
    }

    if (ch === "/" && next === "*") {
      out[i] = " ";
      out[i + 1] = " ";
      i += 2;
      while (i < chars.length) {
        if (chars[i] === "*" && chars[i + 1] === "/") {
          out[i] = " ";
          out[i + 1] = " ";
          i += 2;
          break;
        }
        out[i] = chars[i] === "\n" || chars[i] === "\r" ? chars[i]! : " ";
        i++;
      }
      continue;
    }

    out[i] = ch;
    i++;
  }

  // Strip trailing commas before } or ] while preserving offsets
  inString = false;
  escaped = false;
  for (let j = 0; j < out.length; j++) {
    const ch = out[j]!;
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      continue;
    }
    if (ch === ",") {
      let k = j + 1;
      while (k < out.length && /\s/.test(out[k]!)) k++;
      if (out[k] === "}" || out[k] === "]") {
        out[j] = " ";
      }
    }
  }

  return out.join("");
}

function buildLineIndex(text: string): number[] {
  const starts = [0];
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "\n") {
      starts.push(i + 1);
    }
  }
  return starts;
}

function offsetToLineCol(starts: number[], offset: number): { line: number; column: number } {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (starts[mid]! <= offset) lo = mid + 1;
    else hi = mid - 1;
  }
  const lineIdx = Math.max(0, hi);
  return {
    line: lineIdx + 1,
    column: offset - starts[lineIdx]! + 1,
  };
}

class JsonParser {
  private pos = 0;
  private readonly lineStarts: number[];

  constructor(private readonly text: string) {
    this.lineStarts = buildLineIndex(text);
  }

  parse(): JsonAstNode {
    this.skipWs();
    const node = this.parseValue();
    this.skipWs();
    if (this.pos < this.text.length) {
      this.fail(`Unexpected trailing token '${this.text[this.pos]}'`);
    }
    return node;
  }

  private skipWs(): void {
    while (this.pos < this.text.length) {
      const ch = this.text[this.pos]!;
      if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\uFEFF") {
        this.pos++;
      } else {
        break;
      }
    }
  }

  private fail(msg: string): never {
    const lc = offsetToLineCol(this.lineStarts, this.pos);
    const err = new Error(msg) as Error & { line: number; column: number };
    err.line = lc.line;
    err.column = lc.column;
    throw err;
  }

  private makeNode(
    type: JsonAstNode["type"],
    value: unknown,
    start: number,
    end: number,
    extra?: Partial<JsonAstNode>,
  ): JsonAstNode {
    const s = offsetToLineCol(this.lineStarts, start);
    const e = offsetToLineCol(this.lineStarts, end);
    return {
      type,
      value,
      start,
      end,
      line: s.line,
      column: s.column,
      endLine: e.line,
      endColumn: e.column,
      ...extra,
    };
  }

  private parseValue(): JsonAstNode {
    this.skipWs();
    if (this.pos >= this.text.length) this.fail("Unexpected end of JSON input");
    const ch = this.text[this.pos]!;
    if (ch === "{") return this.parseObject();
    if (ch === "[") return this.parseArray();
    if (ch === '"') return this.parseString();
    if (ch === "-" || (ch >= "0" && ch <= "9")) return this.parseNumber();
    if (this.text.startsWith("true", this.pos)) {
      const start = this.pos;
      this.pos += 4;
      return this.makeNode("boolean", true, start, this.pos);
    }
    if (this.text.startsWith("false", this.pos)) {
      const start = this.pos;
      this.pos += 5;
      return this.makeNode("boolean", false, start, this.pos);
    }
    if (this.text.startsWith("null", this.pos)) {
      const start = this.pos;
      this.pos += 4;
      return this.makeNode("null", null, start, this.pos);
    }
    this.fail(`Unexpected token '${ch}'`);
  }

  private parseObject(): JsonAstNode {
    const start = this.pos;
    this.pos++; // '{'
    const obj: Record<string, unknown> = {};
    const properties = new Map<string, { keyNode: JsonAstNode; valueNode: JsonAstNode }>();
    this.skipWs();
    if (this.text[this.pos] === "}") {
      this.pos++;
      return this.makeNode("object", obj, start, this.pos, { properties });
    }
    while (this.pos < this.text.length) {
      this.skipWs();
      if (this.text[this.pos] !== '"') this.fail("Expected string property name");
      const keyNode = this.parseString();
      const key = keyNode.value as string;
      this.skipWs();
      if (this.text[this.pos] !== ":") this.fail(`Expected ':' after property '${key}'`);
      this.pos++;
      const valueNode = this.parseValue();
      obj[key] = valueNode.value;
      properties.set(key, { keyNode, valueNode });
      this.skipWs();
      if (this.text[this.pos] === ",") {
        this.pos++;
        continue;
      }
      if (this.text[this.pos] === "}") {
        this.pos++;
        return this.makeNode("object", obj, start, this.pos, { properties });
      }
      this.fail("Expected ',' or '}' in object");
    }
    this.fail("Unterminated object");
  }

  private parseArray(): JsonAstNode {
    const start = this.pos;
    this.pos++; // '['
    const arr: unknown[] = [];
    const elements: JsonAstNode[] = [];
    this.skipWs();
    if (this.text[this.pos] === "]") {
      this.pos++;
      return this.makeNode("array", arr, start, this.pos, { elements });
    }
    while (this.pos < this.text.length) {
      const el = this.parseValue();
      arr.push(el.value);
      elements.push(el);
      this.skipWs();
      if (this.text[this.pos] === ",") {
        this.pos++;
        continue;
      }
      if (this.text[this.pos] === "]") {
        this.pos++;
        return this.makeNode("array", arr, start, this.pos, { elements });
      }
      this.fail("Expected ',' or ']' in array");
    }
    this.fail("Unterminated array");
  }

  private parseString(): JsonAstNode {
    const start = this.pos;
    this.pos++; // opening '"'
    while (this.pos < this.text.length) {
      const ch = this.text[this.pos]!;
      if (ch === "\\") {
        this.pos += 2;
        continue;
      }
      if (ch === '"') {
        this.pos++;
        const rawSlice = this.text.slice(start, this.pos);
        let parsed: string;
        try {
          parsed = JSON.parse(rawSlice) as string;
        } catch {
          this.fail(`Invalid string literal: ${rawSlice}`);
        }
        return this.makeNode("string", parsed, start, this.pos);
      }
      if (ch === "\n" || ch === "\r") {
        this.fail("Unterminated string literal");
      }
      this.pos++;
    }
    this.fail("Unterminated string literal");
  }

  private parseNumber(): JsonAstNode {
    const start = this.pos;
    const slice = this.text.slice(this.pos);
    const m = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(slice);
    if (!m) this.fail("Invalid number literal");
    this.pos += m[0].length;
    return this.makeNode("number", Number(m[0]), start, this.pos);
  }
}

export function parseJsonWithLocations(
  raw: string,
  options?: { jsonc?: boolean },
): JsonParseResult {
  const input = options?.jsonc ? stripJsoncPreservingOffsets(raw) : raw;
  try {
    const parser = new JsonParser(input);
    const ast = parser.parse();
    return { data: ast.value, ast };
  } catch (err) {
    const e = err as Error & { line?: number; column?: number };
    return {
      data: undefined,
      error: {
        message: e.message || "Invalid JSON",
        line: e.line ?? 1,
        column: e.column ?? 1,
      },
    };
  }
}

export function getJsonNodeAtPath(
  root: JsonAstNode | undefined,
  path: readonly (string | number)[],
): JsonAstNode | undefined {
  let curr = root;
  for (const seg of path) {
    if (!curr) return undefined;
    if (typeof seg === "number") {
      curr = curr.elements?.[seg];
    } else {
      curr = curr.properties?.get(seg)?.valueNode;
    }
  }
  return curr;
}

export function getJsonKeyNodeAtPath(
  root: JsonAstNode | undefined,
  path: readonly (string | number)[],
): JsonAstNode | undefined {
  if (path.length === 0) return root;
  const parent = getJsonNodeAtPath(root, path.slice(0, -1));
  const last = path[path.length - 1];
  if (typeof last === "string") {
    return parent?.properties?.get(last)?.keyNode;
  }
  return getJsonNodeAtPath(root, path);
}

export function nodeToSpan(
  node: JsonAstNode | undefined,
  raw: string,
  file: string,
): SourceSpan {
  if (!node) {
    return { file, line: 1, column: 1, snippet: getSourceLine(raw, 1) };
  }
  const snippet = getSourceLine(raw, node.line);
  const endColumn =
    node.endLine === node.line
      ? Math.max(node.column + 1, node.endColumn)
      : Math.max(node.column + 1, snippet.length + 1);
  return {
    file,
    line: node.line,
    column: node.column,
    endColumn,
    snippet,
  };
}

export function findJsonSpan(
  root: JsonAstNode | undefined,
  path: readonly (string | number)[],
  raw: string,
  file: string,
  preferKey = false,
): SourceSpan {
  const node = preferKey
    ? getJsonKeyNodeAtPath(root, path) ?? getJsonNodeAtPath(root, path)
    : getJsonNodeAtPath(root, path);
  return nodeToSpan(node, raw, file);
}
