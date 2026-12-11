/*
<MODULE_CONTRACT>
<purpose>
astro.modernize.scan (RFC-0059 Slice C) — explicit-scope modernization scan over
the pinned provider's legacy-scan. Authored-source-only scope enforcement;
honest coverage accounting (scanned/skipped/active-rule counts, partial
coverage surfaced). Output is an advisory candidate register — review items
keyed by stable hash, never automatic fixes, never a quality pass.
</purpose>
<CHANGE_SUMMARY><item>RFC-0059: initial.</item></CHANGE_SUMMARY>
*/
import type { CommandModule, PluginContext } from "@warpgogol/forge/sdk";
import { resolveProvider, spawnProvider, parseScanOutput, buildReceipt } from "../mwg/provider.ts";
import { persistReceipt, persistOutputEvidence } from "../mwg/receipt.ts";
import { classifyScope, expandScopeEntries, normalizeCandidates } from "../mwg/scan.ts";
import { MWG_POLICY } from "../mwg/types.ts";

export const command: CommandModule = {
  id: "astro.modernize.scan",
  scope: "workspace",
  description: "Modernization scan over pinned legacy-scan: advisory candidate register",
  flags: {
    scope: { kind: "string", required: true, description: "comma-separated workspace-relative authored-source paths" },
  },
  /* reads: the pinned provider package plus caller-supplied scan scope paths
     (dynamic, workspace-relative, enforced authored-source-only by classifyScope). */
  reads: ["node_modules/modern-web-guidance", ".mwgrc", "<workspace>/<scope-flag>"],
  writes: ["docs/guidance/receipts", "docs/guidance/evidence", ".forge/tmp/mwg"],
  envInputs: [
    { name: "PATH", required: true },
    { name: "LANG", required: false },
    { name: "LC_ALL", required: false },
    { name: "LC_CTYPE", required: false },
  ],
  async run(ctx: PluginContext, args: Record<string, unknown>) {
    const rawScope = args["scope"];
    const scopeList = Array.isArray(rawScope) ? rawScope.filter((x): x is string => typeof x === "string") : typeof rawScope === "string" ? rawScope.split(",").map((s) => s.trim()).filter(Boolean) : [];
    if (scopeList.length === 0) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-SCOPE-01", message: "explicit scan scope required — pass --scope <path,…>; blanket repository scans are refused", severity: "blocking" as const }] };
    }
    const decision = classifyScope(scopeList);
    if (decision.accepted.length === 0) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-SCOPE-02", message: `scope empty after enforcement: ${decision.refused.map((r) => `${r.path} (${r.reason})`).join("; ")}`, severity: "blocking" as const }] };
    }
    /* OBS-B-1: directories never reach the provider — expand to validated
       files with per-descendant exclusion enforcement and symlink refusal. */
    const expansion = await expandScopeEntries(decision.accepted, {
      readdir: (d) => ctx.workspace.readdir(d),
      lstat: (p) => ctx.workspace.lstat(p),
    });
    if (expansion.files.length === 0) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-SCOPE-03", message: `scope expands to zero authored-source files: ${[...decision.refused, ...expansion.refused].map((r) => `${r.path} (${r.reason})`).join("; ") || "empty directories"}`, severity: "blocking" as const }] };
    }
    if (expansion.truncated) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-SCOPE-04", message: "scope exceeds the expansion cap — narrow it to explicit directories; blanket scans are refused by design", severity: "blocking" as const }] };
    }
    const resolution = resolveProvider();
    if (!resolution.ok || !resolution.binPath) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-PROVIDER-01", message: resolution.error ?? "provider unresolvable", severity: "blocking" as const }] };
    }
    const scopeRef = decision.accepted.join(",");
    /* OBS-D-6: episode binding captured before AND after — a concurrent
       commit mid-operation straddles two episodes and cannot produce
       SUCCESS evidence for either. */
    let revisionBefore: string | null = null;
    try {
      revisionBefore = (await ctx.git.exec(["rev-parse", "HEAD"])).trim() || null;
    } catch {
      revisionBefore = null;
    }
    const spawned = await spawnProvider(ctx, resolution.binPath, ["legacy-scan", ...expansion.files, "--json"], MWG_POLICY.timeoutMs["legacy-scan"]);
    const report = spawned.overlimit ? null : parseScanOutput(spawned.stdout);
    const status = spawned.refused ? "POLICY_DENIED" : spawned.timedOut ? "TIMEOUT" : spawned.overlimit ? "INVALID_OUTPUT" : report === null ? "INVALID_OUTPUT" : "SUCCESS";
    /* Revision binding for candidate keys: the workspace revision is evidence
       context; fall back to content-only keys when unresolvable. */
    let revision = "unknown";
    try {
      revision = (await ctx.git.exec(["rev-parse", "HEAD"])).trim() || "unknown";
    } catch {
      revision = "unknown";
    }
    const candidates = report ? normalizeCandidates(report.findings, revision) : [];
    /* OBS-D-6: race assessment — the operation straddled a commit when HEAD
       moved mid-scan; unverifiable before/after states are equally unusable
       for episode binding. */
    const episodeRaced = revisionBefore === null || revision === "unknown" || revision !== revisionBefore;
    const receiptRevision = episodeRaced ? null : revision;
    const finalStatus = episodeRaced && status === "SUCCESS" ? ("EXECUTION_ERROR" as const) : status;
    const receipt = buildReceipt({
      operation: "legacy-scan",
      scopeRef,
      inputs: { scope: [...decision.accepted].sort() },
      revision: receiptRevision,
      status: finalStatus,
      exitCode: spawned.exitCode,
      durationMs: spawned.durationMs,
      stdout: spawned.stdout,
      guideIds: [...new Set(candidates.flatMap((c) => c.guideIds))].sort(),
      errorCode: finalStatus === "SUCCESS" ? null : finalStatus,
      resolution,
    });
    if (spawned.stdout.length > 0) await persistOutputEvidence(ctx, spawned.stdout);
    const receiptPath = await persistReceipt(ctx, receipt);
    if (finalStatus !== "SUCCESS" || !report) {
      return {
        status: "fail" as const,
        violations: [{ ruleId: "MWG-SCAN-01", message: `scan did not produce valid output (${finalStatus}) — unavailability never masquerades as zero findings`, severity: "blocking" as const }],
        data: { receiptPath, receiptStatus: finalStatus },
      };
    }
    return {
      status: "pass" as const,
      data: {
        receiptPath,
        candidates,
        coverage: {
          scannedFileCount: report.scannedFileCount,
          skippedFileCount: report.skippedFileCount,
          activeRuleCount: report.activeRuleCount,
          partialCoverage: report.partialCoverage,
          refusedScope: decision.refused,
        },
        note: "Candidates are advisory review items — zero candidates is not a quality pass; scanner catalog coverage is partial by design.",
      },
    };
  },
};
export default command;
