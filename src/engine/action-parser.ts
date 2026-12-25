import type { ActionKind, CanonicalAction } from "../types.js";

const TOOL_CALL_KINDS: Record<string, ActionKind> = {
  bash: "shell",
  shell: "shell",
  command: "shell",
  run_command: "shell",
  terminal: "shell",
  exec: "shell",
  sh: "shell",
  powershell: "shell",
  cmd: "shell",
  read: "read",
  file: "read",
  read_file: "read",
  view: "read",
  cat: "read",
  write: "write",
  edit: "write",
  multiedit: "write",
  write_file: "write",
  edit_file: "write",
  patch: "write",
  str_replace: "write",
  replace: "write",
  webfetch: "webfetch",
  web_fetch: "webfetch",
  fetch: "webfetch",
  http: "webfetch",
  url: "webfetch",
  mcp: "mcp",
  mcp_tool: "mcp",
};

const PREFIX_KINDS: Record<string, ActionKind> = {
  shell: "shell",
  bash: "shell",
  command: "shell",
  cmd: "shell",
  sh: "shell",
  exec: "shell",
  run: "shell",
  read: "read",
  file: "read",
  read_file: "read",
  write: "write",
  edit: "write",
  write_file: "write",
  edit_file: "write",
  patch: "write",
  webfetch: "webfetch",
  web_fetch: "webfetch",
  fetch: "webfetch",
  url: "webfetch",
  mcp: "mcp",
};

export function extractDomain(target: string): string | undefined {
  const trimmed = target.trim();
  if (!trimmed) return undefined;
  try {
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
      const host = new URL(trimmed).hostname.toLowerCase();
      return host || undefined;
    }
  } catch {
    // Fall through to simple host parsing
  }
  const withoutPath = trimmed.split("/")[0]?.split("?")[0]?.split("#")[0] ?? "";
  const host = withoutPath.split(":")[0]?.trim().toLowerCase();
  return host || undefined;
}

function parseMcpTarget(target: string): { mcpServer?: string; mcpTool?: string } {
  const trimmed = target.trim();
  if (!trimmed) return {};
  const colonIdx = trimmed.indexOf(":");
  if (colonIdx !== -1) {
    const server = trimmed.slice(0, colonIdx).trim();
    const tool = trimmed.slice(colonIdx + 1).trim();
    return {
      mcpServer: server || undefined,
      mcpTool: tool || undefined,
    };
  }
  if (trimmed.startsWith("mcp__")) {
    const parts = trimmed.slice("mcp__".length).split("__");
    if (parts.length >= 2) {
      const server = parts[0]?.trim();
      const tool = parts.slice(1).join("__").trim();
      return {
        mcpServer: server || undefined,
        mcpTool: tool || undefined,
      };
    }
  }
  return { mcpServer: trimmed };
}

function matchToolCallSyntax(trimmed: string): { name: string; args: string } | undefined {
  const openIdx = trimmed.indexOf("(");
  if (openIdx <= 0 || !trimmed.endsWith(")")) return undefined;

  const name = trimmed.slice(0, openIdx).trim();
  if (!/^[A-Za-z][A-Za-z0-9_-]*$/.test(name)) return undefined;

  // Verify the opening '(' closes at the final character (avoid matching `cmd(a) && cmd(b)`).
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = openIdx; i < trimmed.length; i++) {
    const ch = trimmed[i]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && !inSingle) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle && !inDouble) {
      if (ch === "(") depth++;
      else if (ch === ")") {
        depth--;
        if (depth === 0 && i < trimmed.length - 1) {
          return undefined;
        }
      }
    }
  }
  if (depth !== 0) return undefined;

  return {
    name,
    args: trimmed.slice(openIdx + 1, -1).trim(),
  };
}

function buildAction(kind: ActionKind, target: string, raw: string): CanonicalAction {
  const cleanTarget = target.trim();
  if (kind === "webfetch") {
    return {
      kind,
      target: cleanTarget,
      raw,
      domain: extractDomain(cleanTarget),
    };
  }
  if (kind === "mcp") {
    const { mcpServer, mcpTool } = parseMcpTarget(cleanTarget);
    return {
      kind,
      target: cleanTarget,
      raw,
      mcpServer,
      mcpTool,
    };
  }
  return {
    kind,
    target: cleanTarget,
    raw,
  };
}

/**
 * Parses ergonomic CLI action strings into a normalized CanonicalAction.
 * Supports:
 * - Tool-call syntax: `Bash(git push --force)`, `Read(.env)`, `Mcp(github:delete_repo)`
 * - Explicit prefix syntax: `shell:git push --force`, `read:.env`, `webfetch:https://...`, `mcp:srv:tool`
 * - Bare shell command default: `git push --force`
 */
export function parseAction(raw: string): CanonicalAction {
  const trimmed = raw.trim();

  const toolCall = matchToolCallSyntax(trimmed);
  if (toolCall) {
    const kind = TOOL_CALL_KINDS[toolCall.name.toLowerCase()];
    if (kind) {
      return buildAction(kind, toolCall.args, raw);
    }
  }

  const colonIdx = trimmed.indexOf(":");
  if (colonIdx > 0) {
    const prefix = trimmed.slice(0, colonIdx).trim().toLowerCase();
    const kind = PREFIX_KINDS[prefix];
    if (kind && /^[a-z][a-z0-9_-]*$/.test(prefix)) {
      return buildAction(kind, trimmed.slice(colonIdx + 1), raw);
    }
  }

  return buildAction("shell", trimmed, raw);
}
