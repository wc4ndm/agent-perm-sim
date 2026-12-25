import os from "node:os";
import path from "node:path";
import type { DiscoveryContext, PlatformKind } from "../types.js";

export function createDefaultDiscoveryContext(
  overrides?: Partial<DiscoveryContext>,
): DiscoveryContext {
  const platform = (overrides?.platform ??
    (process.platform === "win32" || process.platform === "darwin"
      ? process.platform
      : "linux")) as PlatformKind;
  return {
    projectDir: path.resolve(overrides?.projectDir ?? process.cwd()),
    homeDir: path.resolve(overrides?.homeDir ?? os.homedir()),
    platform,
    env: overrides?.env ?? (process.env as Record<string, string | undefined>),
    cliSettingsPath: overrides?.cliSettingsPath,
    codexProfile: overrides?.codexProfile,
    includeSystem: overrides?.includeSystem ?? true,
    systemRootDir: overrides?.systemRootDir,
  };
}

export function joinPlatformPath(platform: PlatformKind, ...segments: string[]): string {
  return platform === "win32" ? path.win32.join(...segments) : path.posix.join(...segments);
}

export function getClaudeManagedPaths(ctx: DiscoveryContext): {
  primary: string;
  legacyWindows?: string;
} {
  if (ctx.systemRootDir) {
    return { primary: path.join(ctx.systemRootDir, "claude-code", "managed-settings.json") };
  }
  if (ctx.platform === "win32") {
    const programFiles = ctx.env.ProgramFiles ?? "C:\\Program Files";
    const programData = ctx.env.ProgramData ?? "C:\\ProgramData";
    return {
      primary: path.join(programFiles, "ClaudeCode", "managed-settings.json"),
      legacyWindows: path.join(programData, "ClaudeCode", "managed-settings.json"),
    };
  }
  if (ctx.platform === "darwin") {
    return {
      primary: "/Library/Application Support/ClaudeCode/managed-settings.json",
    };
  }
  return { primary: "/etc/claude-code/managed-settings.json" };
}

export function getCodexPaths(ctx: DiscoveryContext): {
  codexHome: string;
  systemRequirements: string;
  systemConfig: string;
  legacyManagedConfig?: string;
  systemHooks: string;
  userConfig: string;
  profileConfig?: string;
  projectConfig: string;
  userHooks: string;
  projectHooks: string;
  userRulesDir: string;
  projectRulesDir: string;
} {
  const codexHome = ctx.env.CODEX_HOME
    ? path.resolve(ctx.env.CODEX_HOME)
    : path.join(ctx.homeDir, ".codex");

  const sysBase = ctx.systemRootDir
    ? path.join(ctx.systemRootDir, "codex")
    : ctx.platform === "win32"
      ? path.join(ctx.env.ProgramData ?? "C:\\ProgramData", "OpenAI", "Codex")
      : "/etc/codex";

  return {
    codexHome,
    systemRequirements: path.join(sysBase, "requirements.toml"),
    systemConfig: path.join(sysBase, "config.toml"),
    legacyManagedConfig:
      ctx.platform !== "win32" ? path.join(sysBase, "managed_config.toml") : undefined,
    systemHooks: path.join(sysBase, "hooks.json"),
    userConfig: path.join(codexHome, "config.toml"),
    profileConfig: ctx.codexProfile
      ? path.join(codexHome, `${ctx.codexProfile}.config.toml`)
      : undefined,
    projectConfig: path.join(ctx.projectDir, ".codex", "config.toml"),
    userHooks: path.join(codexHome, "hooks.json"),
    projectHooks: path.join(ctx.projectDir, ".codex", "hooks.json"),
    userRulesDir: path.join(codexHome, "rules"),
    projectRulesDir: path.join(ctx.projectDir, ".codex", "rules"),
  };
}

export function getGeminiPaths(ctx: DiscoveryContext): {
  systemDefaults: string;
  systemSettings: string;
  userSettings: string;
  projectSettings: string;
  trustedFolders: string;
  adminPoliciesDir: string;
  userPoliciesDir: string;
  workspacePoliciesDir: string;
} {
  const sysBase = ctx.systemRootDir
    ? path.join(ctx.systemRootDir, "gemini-cli")
    : ctx.platform === "win32"
      ? path.join(ctx.env.ProgramData ?? "C:\\ProgramData", "gemini-cli")
      : ctx.platform === "darwin"
        ? "/Library/Application Support/GeminiCli"
        : "/etc/gemini-cli";

  return {
    systemDefaults:
      ctx.env.GEMINI_CLI_SYSTEM_DEFAULTS_PATH ?? path.join(sysBase, "system-defaults.json"),
    systemSettings:
      ctx.env.GEMINI_CLI_SYSTEM_SETTINGS_PATH ?? path.join(sysBase, "settings.json"),
    userSettings: path.join(ctx.homeDir, ".gemini", "settings.json"),
    projectSettings: path.join(ctx.projectDir, ".gemini", "settings.json"),
    trustedFolders:
      ctx.env.GEMINI_CLI_TRUSTED_FOLDERS_PATH ??
      path.join(ctx.homeDir, ".gemini", "trustedFolders.json"),
    adminPoliciesDir: path.join(sysBase, "policies"),
    userPoliciesDir: path.join(ctx.homeDir, ".gemini", "policies"),
    workspacePoliciesDir: path.join(ctx.projectDir, ".gemini", "policies"),
  };
}

export function getAntigravityPaths(ctx: DiscoveryContext): {
  userSettings: string;
  globalHooks: string;
  workspaceHooks: string;
  pluginsDir: string;
} {
  return {
    userSettings: path.join(ctx.homeDir, ".gemini", "antigravity-cli", "settings.json"),
    globalHooks: path.join(ctx.homeDir, ".gemini", "config", "hooks.json"),
    workspaceHooks: path.join(ctx.projectDir, ".agents", "hooks.json"),
    pluginsDir: path.join(ctx.homeDir, ".gemini", "config", "plugins"),
  };
}

export function getCursorPaths(ctx: DiscoveryContext): {
  mdmPermissions: string;
  userCliConfig: string;
  xdgCliConfig?: string;
  projectCliConfig: string;
  userHooks: string;
  projectHooks: string;
} {
  const xdg = ctx.env.XDG_CONFIG_HOME
    ? path.join(ctx.env.XDG_CONFIG_HOME, "cursor", "cli-config.json")
    : undefined;
  return {
    mdmPermissions: path.join(ctx.homeDir, ".cursor", "permissions.json"),
    userCliConfig: path.join(ctx.homeDir, ".cursor", "cli-config.json"),
    xdgCliConfig: xdg,
    projectCliConfig: path.join(ctx.projectDir, ".cursor", "cli.json"),
    userHooks: path.join(ctx.homeDir, ".cursor", "hooks.json"),
    projectHooks: path.join(ctx.projectDir, ".cursor", "hooks.json"),
  };
}

export function getOpenCodePaths(ctx: DiscoveryContext): {
  globalCandidates: string[];
  envConfig?: string;
  projectCandidates: string[];
  localDotCandidates: string[];
  managedDir: string;
} {
  const configBase = ctx.env.XDG_CONFIG_HOME
    ? path.join(ctx.env.XDG_CONFIG_HOME, "opencode")
    : path.join(ctx.homeDir, ".config", "opencode");

  const managedDir = ctx.systemRootDir
    ? path.join(ctx.systemRootDir, "opencode")
    : ctx.platform === "win32"
      ? path.join(ctx.env.ProgramData ?? "C:\\ProgramData", "opencode")
      : ctx.platform === "darwin"
        ? "/Library/Application Support/opencode"
        : "/etc/opencode";

  return {
    globalCandidates: [
      path.join(configBase, "opencode.json"),
      path.join(configBase, "opencode.jsonc"),
    ],
    envConfig: ctx.env.OPENCODE_CONFIG,
    projectCandidates: [
      path.join(ctx.projectDir, "opencode.json"),
      path.join(ctx.projectDir, "opencode.jsonc"),
    ],
    localDotCandidates: [
      path.join(ctx.projectDir, ".opencode", "opencode.json"),
      path.join(ctx.projectDir, ".opencode", "opencode.jsonc"),
    ],
    managedDir,
  };
}

export function displayRelativePath(filePath: string, projectDir: string, homeDir: string): string {
  const normFile = filePath.replace(/\\/g, "/");
  const normProject = projectDir.replace(/\\/g, "/").replace(/\/$/, "");
  const normHome = homeDir.replace(/\\/g, "/").replace(/\/$/, "");

  if (normFile.toLowerCase().startsWith(normProject.toLowerCase() + "/")) {
    return normFile.slice(normProject.length + 1);
  }
  if (normFile.toLowerCase().startsWith(normHome.toLowerCase() + "/")) {
    return "~/" + normFile.slice(normHome.length + 1);
  }
  return normFile;
}
