import type {
  AuditFinding,
  AuditReport,
  CheckReport,
  Decision,
  HookTestReport,
  InspectReport,
  Severity,
} from "../types.js";
import { formatSourceSnippet, type Styler } from "../utils/ansi.js";
import { displayRelativePath } from "../utils/paths.js";

function plural(count: number, singular: string, pluralForm: string): string {
  return count === 1 ? singular : pluralForm;
}

function decisionSigil(decision: Decision, styler: Styler): string {
  switch (decision) {
    case "allow":
      return styler.green("+");
    case "ask":
      return styler.yellow("~");
    case "deny":
      return styler.red("-");
    case "unknown":
      return styler.dim(".");
  }
}

function decisionColor(decision: Decision, text: string, styler: Styler): string {
  switch (decision) {
    case "allow":
      return styler.green(text);
    case "ask":
      return styler.yellow(text);
    case "deny":
      return styler.red(text);
    case "unknown":
      return styler.dim(text);
  }
}

function decisionAccent(decision: Decision): "green" | "yellow" | "red" | "cyan" {
  switch (decision) {
    case "allow":
      return "green";
    case "ask":
      return "yellow";
    case "deny":
      return "red";
    case "unknown":
      return "cyan";
  }
}

function severitySigil(severity: Severity, styler: Styler): string {
  switch (severity) {
    case "error":
      return styler.red("x");
    case "warning":
      return styler.yellow("!");
    case "review":
      return styler.yellow("~");
  }
}

function formatDriftSummary(report: CheckReport): string {
  const counts: Record<Decision, number> = {
    allow: 0,
    ask: 0,
    deny: 0,
    unknown: 0,
  };
  let detectedCount = 0;
  for (const res of report.results) {
    if (!res.detected) continue;
    detectedCount++;
    counts[res.decision]++;
  }
  const parts: string[] = [];
  for (const key of ["allow", "ask", "deny", "unknown"] as const) {
    if (counts[key] > 0) parts.push(`${counts[key]} ${key}`);
  }
  return `drift: ${parts.join(", ")} across ${detectedCount} ${plural(detectedCount, "agent", "agents")}  ${report.durationMs}ms`;
}

export function formatInspectHuman(
  report: InspectReport,
  styler: Styler,
  homeDir: string,
): string {
  const lines: string[] = [];
  let detectedCount = 0;

  for (let idx = 0; idx < report.agents.length; idx++) {
    const agent = report.agents[idx]!;
    if (agent.detected) detectedCount++;

    const header = `${styler.bold(agent.agent)}  ${styler.dim(`(${agent.precedenceModel})`)}`;
    lines.push(agent.detected ? header : `${styler.dim(".")} ${header}  ${styler.dim("not detected")}`);

    const metaParts: string[] = [];
    if (agent.trustStatus) metaParts.push(`trust=${agent.trustStatus}`);
    if (agent.defaultMode) metaParts.push(`mode=${agent.defaultMode}`);
    if (agent.sandboxMode) metaParts.push(`sandbox=${agent.sandboxMode}`);
    if (agent.approvalPolicy) metaParts.push(`approval=${agent.approvalPolicy}`);
    if (metaParts.length > 0) {
      lines.push(`  ${styler.dim(metaParts.join("  "))}`);
    }

    const maxScopeLen = agent.layers.reduce((m, l) => Math.max(m, l.scope.length), 7);
    let absentCount = 0;
    for (const layer of agent.layers) {
      const rel = displayRelativePath(layer.path, report.projectDir, homeDir);
      const scopePadded = layer.scope.padEnd(maxScopeLen);
      if (layer.loaded) {
        lines.push(`  ${styler.green("+")} loaded   ${scopePadded}  ${rel}`);
      } else if (layer.exists) {
        const reason = layer.parseError ?? layer.skippedReason ?? "skipped";
        lines.push(`  ${styler.yellow("!")} skipped  ${scopePadded}  ${rel}  ${styler.dim(reason)}`);
      } else {
        absentCount++;
      }
    }
    if (absentCount > 0) {
      lines.push(
        `  ${styler.dim(".")} ${styler.dim(`${absentCount} standard ${plural(absentCount, "path", "paths")} absent`)}`,
      );
    }

    const ruleWord = plural(agent.rules.length, "rule", "rules");
    const hookWord = plural(agent.hooks.length, "hook", "hooks");
    const shadowed = agent.rules.filter((r) => r.shadowedBy !== undefined);
    const shadowedNote =
      shadowed.length > 0 ? `, ${shadowed.length} shadowed` : "";
    lines.push(`  ${styler.dim(`${agent.rules.length} ${ruleWord}, ${agent.hooks.length} ${hookWord}${shadowedNote}`)}`);

    for (const rule of shadowed) {
      const by = rule.shadowedBy!;
      lines.push(
        `  ${styler.yellow("~")} shadowed ${rule.raw} -> ${by.raw}  ${styler.dim(by.reason)}`,
      );
    }

    if (idx < report.agents.length - 1) {
      lines.push("");
    }
  }

  lines.push("");
  lines.push(
    styler.dim(
      `${detectedCount} ${plural(detectedCount, "agent", "agents")} detected  ${report.durationMs}ms`,
    ),
  );
  return lines.join("\n");
}

export function formatCheckHuman(
  report: CheckReport,
  styler: Styler,
  homeDir: string,
): string {
  if (report.results.length === 0) {
    return styler.dim(`no agent configs detected  ${report.durationMs}ms`);
  }

  const lines: string[] = [];
  const decisionWidth = Math.max(
    4,
    ...report.results.map((r) => r.decision.length),
  );
  const agentWidth = Math.max(
    5,
    ...report.results.map((r) => r.agent.length),
  );

  for (let i = 0; i < report.results.length; i++) {
    const res = report.results[i]!;
    const sigil = decisionSigil(res.decision, styler);
    const decLabel = decisionColor(res.decision, res.decision.padEnd(decisionWidth), styler);
    const agentLabel = styler.bold(res.agent.padEnd(agentWidth));
    const actionLabel = res.detected ? report.action.raw : styler.dim(`${report.action.raw} (not detected)`);

    lines.push(`${sigil} ${decLabel}  ${agentLabel}  ${actionLabel}`);

    if (res.matchedRule?.span) {
      lines.push(
        ...formatSourceSnippet(
          res.matchedRule.span,
          res.reason,
          styler,
          decisionAccent(res.decision),
          report.projectDir,
          homeDir,
          "  ",
        ),
      );
    } else {
      lines.push(`  ${styler.dim("=")} ${res.reason}`);
    }

    if (res.subEvaluations && res.subEvaluations.length > 1) {
      for (const sub of res.subEvaluations) {
        const subSigil = decisionSigil(sub.decision, styler);
        lines.push(`  ${subSigil} sub: ${sub.subcommand}  ${styler.dim(sub.reason)}`);
      }
    }

    for (const match of res.matchingHooks) {
      if (!match.matched) continue;
      const h = match.hook;
      const hookRel = displayRelativePath(h.configFile, report.projectDir, homeDir);
      const matcherText = h.matcher ? `(${h.matcher})` : "";
      const targetText = h.command ?? h.type;
      lines.push(
        `  ${styler.dim("=")} hook: ${h.event}${matcherText} ${targetText}  ${styler.dim(`${hookRel}:${h.span.line}`)}`,
      );
    }

    if (res.notes) {
      for (const note of res.notes) {
        lines.push(`  ${styler.dim("=")} note: ${note}`);
      }
    }

    if (res.help) {
      lines.push(`  ${styler.dim("=")} help: ${res.help}`);
    }

    if (i < report.results.length - 1) {
      lines.push("");
    }
  }

  lines.push("");
  if (report.hasDrift) {
    lines.push(styler.boldYellow(formatDriftSummary(report)));
  } else {
    const count = report.results.length;
    lines.push(
      styler.dim(`${count} ${plural(count, "agent", "agents")} checked  ${report.durationMs}ms`),
    );
  }

  return lines.join("\n");
}

export function formatAuditHuman(
  report: AuditReport,
  styler: Styler,
  homeDir: string,
): string {
  const lines: string[] = [];

  // Separate static config findings from matrix-represented redteam/drift rows
  // so human output stays concise and scannable while --json / --sarif keep every finding.
  const configFindings = report.findings.filter(
    (f) => f.ruleId !== "redteam-allow-high-risk" && f.ruleId !== "cross-agent-drift",
  );
  const redteamFindingCount = report.findings.filter(
    (f) => f.ruleId === "redteam-allow-high-risk",
  ).length;
  const driftFindings = report.findings.filter((f) => f.ruleId === "cross-agent-drift");

  // Group static config findings by agent + file (ripgrep style).
  const groups = new Map<string, { agent: string; relFile: string; items: AuditFinding[] }>();
  for (const finding of configFindings) {
    const file = finding.span?.file ?? "";
    const key = `${finding.agent}\0${file}`;
    let group = groups.get(key);
    if (!group) {
      group = {
        agent: finding.agent,
        relFile: file ? displayRelativePath(file, report.projectDir, homeDir) : "",
        items: [],
      };
      groups.set(key, group);
    }
    group.items.push(finding);
  }

  const maxRuleLen = configFindings.reduce((m, f) => Math.max(m, f.ruleId.length), 8);
  const maxLineLen = configFindings.reduce(
    (m, f) => Math.max(m, f.span?.line ? String(f.span.line).length + 1 : 0),
    0,
  );

  let groupIdx = 0;
  for (const group of groups.values()) {
    const header = group.relFile
      ? `${styler.bold(group.agent)}  ${styler.cyan(group.relFile)}`
      : styler.bold(group.agent);
    lines.push(header);

    for (const f of group.items) {
      const sigil = severitySigil(f.severity, styler);
      const ruleId = f.ruleId.padEnd(maxRuleLen);
      const lineStr = f.span?.line ? `:${f.span.line}` : "";
      const lineCol = maxLineLen > 0 ? `  ${styler.dim(lineStr.padEnd(maxLineLen))}` : "";
      lines.push(`  ${sigil} ${ruleId}${lineCol}  ${f.message}`);
      if (f.help) {
        lines.push(`    ${styler.dim("=")} help: ${f.help}`);
      }
    }

    groupIdx++;
    if (groupIdx < groups.size) {
      lines.push("");
    }
  }

  // Compact red-team drift / allow table if any high-risk actions are allowed or drifting.
  const notableRows = report.redTeamMatrix.filter(
    (row) => row.hasDrift || row.results.some((r) => r.decision === "allow"),
  );
  if (notableRows.length > 0 && report.detectedAgents.length > 0) {
    if (lines.length > 0) lines.push("");
    lines.push(styler.bold("red-team matrix"));
    const idWidth = notableRows.reduce((m, r) => Math.max(m, r.testCase.id.length), 4);
    const agentCols = report.detectedAgents;
    const colWidths = agentCols.map((a) => Math.max(a.length, 7));

    const headerCells = [
      "case".padEnd(idWidth),
      ...agentCols.map((a, i) => a.padEnd(colWidths[i]!)),
      "status",
    ];
    lines.push(`  ${styler.dim(headerCells.join("  "))}`);

    for (const row of notableRows) {
      const byAgent = new Map(row.results.map((r) => [r.agent, r.decision]));
      const cells = [
        row.testCase.id.padEnd(idWidth),
        ...agentCols.map((a, i) => {
          const dec = byAgent.get(a) ?? "unknown";
          const padded = dec.padEnd(colWidths[i]!);
          return decisionColor(dec, padded, styler);
        }),
        row.hasDrift ? styler.yellow("drift") : styler.red("allow"),
      ];
      lines.push(`  ${cells.join("  ")}`);
    }

    if (redteamFindingCount > 0 || driftFindings.length > 0) {
      lines.push(
        `  ${styler.dim(`${redteamFindingCount} high-risk ${plural(redteamFindingCount, "allow", "allows")}, ${driftFindings.length} cross-agent ${plural(driftFindings.length, "drift", "drifts")} (use --json or --sarif for full detail)`)}`,
      );
    }
  }

  if (lines.length > 0) lines.push("");
  const { total, errors, warnings, reviews } = report.summary;
  if (total === 0) {
    lines.push(`${styler.green("+")} 0 findings  ${styler.dim(`${report.durationMs}ms`)}`);
  } else {
    const summaryText =
      `${total} ${plural(total, "finding", "findings")} ` +
      `(${errors} ${plural(errors, "error", "errors")}, ` +
      `${warnings} ${plural(warnings, "warning", "warnings")}, ` +
      `${reviews} ${plural(reviews, "review", "reviews")})  ${report.durationMs}ms`;
    lines.push(errors > 0 ? styler.red(summaryText) : warnings > 0 ? styler.yellow(summaryText) : styler.dim(summaryText));
  }

  return lines.join("\n");
}

export function formatHookTestHuman(
  report: HookTestReport,
  styler: Styler,
  homeDir: string,
): string {
  const lines: string[] = [];

  if (report.results.length === 0) {
    return styler.dim(`0 hooks matched  ${report.durationMs}ms`);
  }

  const agentWidth = Math.max(5, ...report.results.map((r) => r.hook.agent.length));
  const eventLabels = report.results.map((r) =>
    r.hook.matcher ? `${r.event}(${r.hook.matcher})` : r.event,
  );
  const eventWidth = Math.max(5, ...eventLabels.map((e) => e.length));

  for (let i = 0; i < report.results.length; i++) {
    const res = report.results[i]!;
    const hasError = res.issues.some((iss) => iss.severity === "error");
    const hasWarning = res.issues.some((iss) => iss.severity === "warning");

    let statusText: string;
    if (!res.executed) {
      statusText = `${styler.dim(".")} ${styler.dim("skip ")}`;
    } else if (hasError || res.effectiveBehavior === "error") {
      statusText = `${styler.red("x")} ${styler.red("fail ")}`;
    } else if (hasWarning) {
      statusText = `${styler.yellow("!")} ${styler.yellow("warn ")}`;
    } else if (res.effectiveBehavior === "deny" || res.effectiveBehavior === "block") {
      statusText = `${styler.red("-")} ${styler.red("block")}`;
    } else {
      statusText = `${styler.green("+")} ${styler.green("pass ")}`;
    }

    const agentCol = styler.bold(res.hook.agent.padEnd(agentWidth));
    const eventCol = eventLabels[i]!.padEnd(eventWidth);
    const relFile = displayRelativePath(res.hook.configFile, report.projectDir, homeDir);

    if (!res.executed) {
      lines.push(
        `${statusText}  ${agentCol}  ${eventCol}  ${styler.dim(res.skippedReason ?? "skipped")}  ${styler.dim(`${relFile}:${res.hook.span.line}`)}`,
      );
      continue;
    }

    const dur = `${res.durationMs}ms`.padStart(6);
    const exitText = `exit=${res.exitCode === null ? "null" : String(res.exitCode)}`;
    lines.push(
      `${statusText}  ${agentCol}  ${eventCol}  ${dur}  ${exitText}  ${res.effectiveBehavior}  ${styler.dim(`${relFile}:${res.hook.span.line}`)}`,
    );

    if (res.recursionProbe?.tested) {
      const probeSigil = res.recursionProbe.loopSafe ? styler.green("+") : styler.red("x");
      lines.push(`  ${probeSigil} loop-probe: ${res.recursionProbe.detail}`);
    }

    for (const issue of res.issues) {
      lines.push(`  ${severitySigil(issue.severity, styler)} ${issue.code}  ${issue.message}`);
      if (issue.help) {
        lines.push(`    ${styler.dim("=")} help: ${issue.help}`);
      }
    }
  }

  lines.push("");
  const { tested, passed, errors, warnings } = report.summary;
  const footer =
    `${tested} tested, ${passed} passed, ` +
    `${errors} ${plural(errors, "error", "errors")}, ` +
    `${warnings} ${plural(warnings, "warning", "warnings")}  ${report.durationMs}ms`;
  lines.push(errors > 0 ? styler.red(footer) : warnings > 0 ? styler.yellow(footer) : styler.dim(footer));

  return lines.join("\n");
}
