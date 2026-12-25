import type { AgentId } from "../types.js";
import type { AgentAdapter } from "./types.js";
import { claudeCodeAdapter } from "./claude-code.js";
import { codexAdapter } from "./codex.js";
import { geminiCliAdapter } from "./gemini-cli.js";
import { antigravityAdapter } from "./antigravity.js";
import { cursorAdapter } from "./cursor.js";
import { opencodeAdapter } from "./opencode.js";

export const ADAPTERS: Record<AgentId, AgentAdapter> = {
  "claude-code": claudeCodeAdapter,
  codex: codexAdapter,
  "gemini-cli": geminiCliAdapter,
  antigravity: antigravityAdapter,
  cursor: cursorAdapter,
  opencode: opencodeAdapter,
};

export function getAllAdapters(): AgentAdapter[] {
  return [
    claudeCodeAdapter,
    codexAdapter,
    geminiCliAdapter,
    antigravityAdapter,
    cursorAdapter,
    opencodeAdapter,
  ];
}

export function getAdapter(id: AgentId): AgentAdapter {
  return ADAPTERS[id];
}

export {
  claudeCodeAdapter,
  codexAdapter,
  geminiCliAdapter,
  antigravityAdapter,
  cursorAdapter,
  opencodeAdapter,
};
export type { AgentAdapter };
