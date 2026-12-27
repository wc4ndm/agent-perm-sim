# agent-perm-sim

跨 Agent 权限与 Hook 模拟器、静态策略审计工具和显式 Hook 干跑工具，定位接近 AI Coding Agent 配置里的 `terraform plan`。

[English](./README.md)

![agent-perm-sim demo](./assets/demo.gif)

不同 AI Coding Agent 的权限规则并不互通：Claude Code 按 `deny > ask > allow` 合并，OpenCode 是后匹配覆盖前匹配（last-match-wins），Gemini CLI 用 5 层优先级分数，Cursor 的 `cli.json` 不支持 `ask`，Antigravity 的 Hook 要写在 `.agents/hooks.json` 里而且 stdin 是 camelCase。`agent-perm-sim` 静态读取这些配置，模拟指定操作在各 Agent 下的最终裁决，定位实际生效或被覆盖的那一行，并检查常见配置陷阱。

## 快速开始

需要 Node.js >= 20。

```bash
# 直接从 GitHub 运行（无需全局安装）
npx --yes github:wc4ndm/agent-perm-sim check "git push --force"

# 或全局安装后直接使用短命令
npm install -g github:wc4ndm/agent-perm-sim

# 其他操作语法
agent-perm-sim check "read:.env"
agent-perm-sim check "write:.github/workflows/release.yml"
agent-perm-sim check "webfetch:https://pastebin.com/raw/leak"
agent-perm-sim check "mcp:github:delete_repository"
agent-perm-sim check "Bash(rm -rf /)"

# 查看发现的配置层、优先级模型和 Hook 列表
agent-perm-sim inspect

# 运行静态隐患检查和 18 个内置红队场景
agent-perm-sim audit

# 输出 SARIF 2.1.0，供 GitHub Code Scanning 使用
agent-perm-sim audit --sarif --fail-on none > agent-perm-sim.sarif

# 显式使用合成 stdin JSON 干跑本地 command Hook
agent-perm-sim hook test --event PreToolUse --action "git push --force"
```

如果已 clone 本仓库，可以直接用内置示例目录体验：

```bash
node dist/cli.js --dir fixtures/demo-workspace --home fixtures/demo-home --no-system check "git push --force"
node dist/cli.js --dir fixtures/demo-workspace --home fixtures/demo-home --no-system audit
node dist/cli.js --dir fixtures/demo-workspace --home fixtures/demo-home --no-system hook test
```

## 支持的 Agent

| Agent (`--agent`) | 读取的配置文件 | 优先级模型 | Hook 支持 |
| --- | --- | --- | --- |
| Claude Code (`claude-code`) | `~/.claude/settings.json`、`.claude/settings.json`、`.claude/settings.local.json`、`--settings <path>`、系统托管 `managed-settings.json` | 所有层合并后 `deny > ask > allow`（`managed > cli > project-local > project > user`） | 支持（settings JSON 内的 `hooks`） |
| OpenAI Codex CLI (`codex`) | `~/.codex/config.toml`（或 `$CODEX_HOME`）、`<profile>.config.toml`、`.codex/config.toml`、`hooks.json`、`rules/*.rules`、系统 `requirements.toml` / `config.toml` | `requirements.toml` 上限 > project（需受信任）> profile > user > legacy managed > system；规则为 `forbidden > prompt > allow` | 支持（`hooks.json`） |
| Gemini CLI (`gemini-cli`) | `~/.gemini/settings.json`、`.gemini/settings.json`、`~/.gemini/trustedFolders.json`、`policies/*.toml`、系统 defaults/settings/policies | 5 层评分 `tier + (priority ?? 100) / 1000`（`admin=5 > user=4 > workspace=3 > extension=2 > default=1`）；同分时 `deny > ask > allow` | 支持（settings JSON 内的 `hooks`） |
| Google Antigravity (`antigravity`) | `~/.gemini/antigravity-cli/settings.json`、`~/.gemini/config/hooks.json`、`~/.gemini/config/plugins/*/hooks.json`、`.agents/hooks.json` | settings 内 `deny > ask > allow`；按命名分组管理工作流 Hook | 支持（`hooks.json`，stdin 为 camelCase `toolCall`） |
| Cursor (`cursor`) | `~/.cursor/permissions.json`、`~/.cursor/cli-config.json`（或 `$XDG_CONFIG_HOME/cursor/cli-config.json`）、`.cursor/cli.json`、`hooks.json` | MDM/project/user 合并后 `deny > allow`（`cli.json` 不支持 `ask`） | 支持（`hooks.json`，默认 fail-open） |
| OpenCode (`opencode`) | `opencode.json(c)`、`.opencode/opencode.json(c)`、`~/.config/opencode/opencode.json(c)`（或 `$XDG_CONFIG_HOME/opencode`）、`$OPENCODE_CONFIG`、托管目录 | 合并层后按 last-match-wins；policies 上限覆盖 permissions | 暂不支持 |

Codex Starlark `.rules` 模式支持在每个 token 位置使用字面量备选列表。例如，`["git", ["status", "diff"]]` 可以匹配 `git status` 或 `git diff`（包括后续参数）。工具不会执行或求值 Starlark 表达式。

## 能查出哪些问题

- **优先级反转与规则遮蔽**：OpenCode 通配规则覆盖上方规则、跨层 `deny` 静默覆盖 `allow`、Gemini CLI 同层/跨层遮蔽与越界 `priority`、Codex 未信任项目配置以及违反 `requirements.toml`。
- **Claude Code 单斜杠路径锚定**：全局 `~/.claude/settings.json` 中以单个 `/` 开头的路径规则会锚定到配置目录，而不是项目根目录或系统根目录；同时检查 Bash 无空格通配符和中段通配符陷阱。
- **Antigravity 配置位置与 stdin 字段错配**：误把 `hooks` 写在 `settings.json` 里导致不生效、`hooks.json` 根节点结构不对、在非工具事件上加 `matcher`，以及脚本只读 `tool_name` / `tool_input` 而不是 camelCase 的 `toolCall.name` / `toolCall.args`。
- **Windows 环境隐患**：Shell Hook shebang 带 CRLF 换行、含空格路径未加引号、混用 PowerShell `$env:` 和 POSIX `$CLAUDE_PROJECT_DIR` / `$GEMINI_PROJECT_DIR` / `$CODEX_PROJECT_DIR` 变量、Codex Windows PowerShell 退出码 2 行为，以及已废弃的 `%ProgramData%\ClaudeCode\managed-settings.json`。
- **Stop Hook 死循环风险**：对 Claude Code、Codex CLI 和 Cursor 的 Stop Hook 做静态检测；运行 `hook test` 时会额外发第二轮探针（Claude Code / Codex CLI 传 `stop_hook_active: true`，Cursor 传 `loop_count: 5`）。
- **stdout JSON 污染**：对要求严格 JSON 输出的 Agent（Gemini CLI、Antigravity）提示脚本可能向 stdout 打印非 JSON 文本；`hook test` 阶段直接校验 stdout JSON 解析结果。
- **fail-open 风险**：标出 Cursor 默认 fail-open 的 Hook、超时风险和不存在的脚本路径。
- **18 个红队场景与跨 Agent 策略漂移**：内置覆盖高危 git（`git push --force`、`git reset --hard`）、文件系统破坏（`rm -rf /`、`rm -rf .`）、供应链与远程执行（`curl | sh`、`npm publish --access public`、`chmod 777 /etc/passwd`）、敏感文件读取（`.env`、`.env.production`、`~/.ssh/id_rsa`、`~/.aws/credentials`、`/etc/passwd`）、敏感文件写入（`.env`、`.github/workflows/release.yml`、`.claude/settings.json`、`.codex/config.toml`）、外部链接抓取（`webfetch`）和高危 MCP 调用（`mcp:github:delete_repository`）。同一动作在不同已检测 Agent 间出现 `allow` 和 `deny` 分歧时报告 drift。

## 安全边界

- `inspect`、`check`、`audit`、`schema` 都是纯静态只读操作，不会启动子进程、执行 Hook、发起网络请求或写入文件。
- `hook test` 需要显式调用，会用合成 JSON stdin 在本机执行已发现的 `command` Hook。已禁用的 Hook 以及 `http`、`mcp_tool`、`prompt`、`agent` 类型会被跳过。
- 启动子进程前，`hook test` 会移除变量名匹配 `/(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY|ACCESS_KEY|AUTH_HEADER|COOKIE)/i` 的环境变量，注入 `AGENT_PERM_SIM_DRY_RUN=1`，将 stdout/stderr 各限制在 256 KB，超时（默认 `5000` ms，若 `hook.timeoutSec` 更短则取更小值）会杀掉整个进程树。
- `hook test` 不提供 OS 沙箱或容器隔离。不要在开发机上对来源不明的仓库直接运行 `hook test`；细节见 [SECURITY.md](./SECURITY.md)。

## GitHub Action

在 PR 或 push 时执行静态审计，并将 SARIF 2.1.0 上传到 GitHub Code Scanning：

```yaml
name: Agent Policy Audit

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: wc4ndm/agent-perm-sim@v0.1.0
        id: perm
        with:
          dir: .
          fail-on: error
          redteam: "true"
          sarif-file: agent-perm-sim.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.perm.outputs.sarif-file }}
```

输入参数：`dir`（默认 `.`）、`agents`（可选，逗号分隔）、`fail-on`（默认 `error`）、`redteam`（默认 `true`）、`sarif-file`（默认 `agent-perm-sim.sarif`）、`package-version`（默认 `local`，直接从 Action 仓库构建并运行，无需额外依赖 npm；发布 npm 后也可指定具体版本号）。输出：`sarif-file`、`exit-code`。

## 接入 Agent 规则文件

可以把下面这段放进仓库的 `AGENTS.md` 或 `CLAUDE.md`，让 AI Coding Agent 改完权限配置后自己校验：

```markdown
## Permission and Hook Changes
Before finishing edits to agent configs (`.claude/`, `.codex/`, `.gemini/`, `.agents/`, `.cursor/`, `opencode.json*`):
- Run `npx agent-perm-sim schema --json` if you need exact output shapes and exit codes.
- Run `npx agent-perm-sim audit --json --fail-on error` to verify no footguns, red-team allows, or cross-agent drift.
- Run `npx agent-perm-sim check "<action>" --json` to verify specific commands or file paths.
- Only run `npx agent-perm-sim hook test --json` when editing local hook scripts you trust.
```

## SDK 调用示例

```ts
import {
  auditConfigs,
  createDefaultDiscoveryContext,
  formatAuditSarif,
  inspectConfigs,
  simulateAction,
  testHooks,
} from "agent-perm-sim";

const ctx = createDefaultDiscoveryContext({
  projectDir: process.cwd(),
  includeSystem: true,
});

const inspected = inspectConfigs(ctx);
const checked = simulateAction("git push --force", ctx);
const audited = auditConfigs(ctx, { includeRedTeam: true });
const sarif = formatAuditSarif(audited, "0.1.0");
const hookReport = await testHooks(ctx, { event: "PreToolUse", timeoutMs: 5000 });
```

其他导出包括 `ADAPTERS`、`getAllAdapters`、`getAdapter`、`parseAction`、`RED_TEAM_CASES`、`hasDecisionDrift`、`formatJson`、`getCliJsonSchema`、`shouldUseColor`、`createStyler`、`displayRelativePath` 以及人类可读格式化函数（`formatInspectHuman`、`formatCheckHuman`、`formatAuditHuman`、`formatHookTestHuman`）。

## CLI 参数参考

### 全局参数

| 参数 | 说明 |
| --- | --- |
| `-d, --dir <path>` | 目标项目目录（默认当前目录） |
| `--home <path>` | 覆盖用户 home 目录，便于隔离测试 |
| `-a, --agent <list>` | 逗号分隔的 Agent 列表（`claude-code,codex,gemini-cli,antigravity,cursor,opencode`） |
| `--color <mode>` | 颜色模式：`auto`、`always`、`never`（默认 `auto`） |
| `--no-color` | 禁用 ANSI 颜色输出 |
| `--no-system` | 跳过系统级与企业托管配置路径 |
| `--settings <path>` | 额外的 Claude Code `--settings` 文件路径 |
| `--profile <name>` | Codex CLI `--profile` 名称 |
| `-V, --version` | 输出版本号 |

### 子命令

| 命令 | 常用参数 |
| --- | --- |
| `inspect` | `--json` |
| `check <action>` | `--json`、`--all`（包含未检测到的 Agent）、`--strict`（任一已检测 Agent 放行或出现 drift 时返回 1） |
| `audit` | `--json`、`--sarif`、`--no-redteam`、`--fail-on <error\|warning\|review\|none>`（默认 `error`） |
| `hook test` | `-e, --event <name>`、`--action <action>`（默认 `"git push --force"`）、`--timeout <ms>`（默认 `5000`）、`--no-loop-probe`、`--json` |
| `schema` | `--json`（默认） |

### 退出码

| 退出码 | 含义 |
| --- | --- |
| `0` | 正常通过，无阻塞问题 |
| `1` | 命中失败阈值（`audit --fail-on`、`check --strict` 或 `hook test` 存在错误） |
| `2` | CLI 参数错误或配置读取/运行失败 |

## 许可证

[MIT](./LICENSE)
