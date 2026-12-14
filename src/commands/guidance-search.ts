/*
<MODULE_CONTRACT>
<purpose>
astro.guidance.search (RFC-0059) — deterministic offline guidance search against
the pinned MWG catalog. Query hygiene enforced before spawn; the receipt is
persisted immutably regardless of outcome (including NO_MATCH and failures —
evidence, not verdicts).
</purpose>
<CHANGE_SUMMARY><item>RFC-0059: initial.</item></CHANGE_SUMMARY>
*/
import type { CommandModule, PluginContext } from "@warpgogol/forge/sdk";
import { resolveProvider, bindProviderIntegrity, spawnProvider, parseSearchOutput, buildReceipt } from "../mwg/provider.ts";
import { checkQueryHygiene, checkScopeRef } from "../mwg/privacy.ts";
import { persistReceipt, persistOutputEvidence } from "../mwg/receipt.ts";
import { MWG_POLICY } from "../mwg/types.ts";

export const command: CommandModule = {
  id: "astro.guidance.search",
  scope: "workspace",
  description: "Search pinned Modern Web Guidance offline; persist a logical receipt",
  topology: { controlPlane: "require-product", productTargeting: "context", reason: "product-shaped Astro/MWG command: pass --product <id> at the business control plane" },
  flags: {
    query: { kind: "string", required: true, description: "generic 2-5 word capability phrase" },
    scope: { kind: "string", required: false, description: "scopeRef the receipt answers for" },
  },
  reads: ["node_modules/modern-web-guidance/**", "node_modules/.pnpm/**", ".mwgrc"],
  writes: ["docs/guidance/receipts", "docs/guidance/evidence", ".forge/tmp/mwg"],
  /* OBS-C-23 final-round-4: writing commands must declare mutation so the
     CLI bridge carries it into generated agent tools (destructiveHint). */
  mutatesState: true,
  envInputs: [
    { name: "PATH", required: true },
    { name: "LANG", required: false },
    { name: "LC_ALL", required: false },
    { name: "LC_CTYPE", required: false },
  ],
  async run(ctx: PluginContext, args: Record<string, unknown>) {
    const rawQuery = typeof args["query"] === "string" ? args["query"] : "";
    const scopeRef = typeof args["scope"] === "string" && args["scope"].length > 0 ? args["scope"] : "workspace";
    const scopeCheck = checkScopeRef(scopeRef);
    if (!scopeCheck.ok) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-PRIVACY-02", message: `scope refused: ${scopeCheck.reason}`, severity: "blocking" as const }] };
    }
    const hygiene = checkQueryHygiene(rawQuery);
    if (!hygiene.ok) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-PRIVACY-01", message: `query refused: ${hygiene.reason}`, severity: "blocking" as const }] };
    }
    const resolution = resolveProvider();
    if (!resolution.ok || !resolution.binPath) {
      /* OBS-A-24: an unresolvable provider can never produce gate-valid
         evidence — integrity is unbindable by construction, and buildReceipt
         refuses unbound resolutions. The honest record of the attempt is the
         structured failure itself; persisting a receipt-shaped artifact that
         the gate must reject would only pollute the evidence store. */
      return { status: "fail" as const, violations: [{ ruleId: "MWG-PROVIDER-01", message: `provider unresolvable — no evidence created: ${resolution.error ?? "unknown"}`, severity: "blocking" as const }] };
    }
    /* OBS-B-10: integrity must bind the executable bytes — unbindable
       installs fail closed as UNAVAILABLE. */
    if (!(await bindProviderIntegrity(ctx, resolution))) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-PROVIDER-02", message: "provider executable bytes unreadable through the workspace port — integrity unbindable, fail-closed", severity: "blocking" as const }] };
    }
    /* OBS-D-6: episode binding captured before AND after — a concurrent
       commit mid-operation straddles two episodes and cannot produce
       SUCCESS evidence for either. */
    let revisionBefore: string | null = null;
    try {
      revisionBefore = (await ctx.git.exec(["rev-parse", "HEAD"])).trim() || null;
    } catch {
      revisionBefore = null;
    }
    const spawned = await spawnProvider(ctx, resolution.binPath, ["search", hygiene.query], MWG_POLICY.timeoutMs.search);
    const hits = spawned.overlimit ? null : parseSearchOutput(spawned.stdout);
    const status = spawned.refused ? "POLICY_DENIED" : spawned.timedOut ? "TIMEOUT" : spawned.overlimit || spawned.lossyDecode ? "INVALID_OUTPUT" : hits === null ? "INVALID_OUTPUT" : hits.length === 0 ? "NO_MATCH" : "SUCCESS";
    let revision: string | null = null;
    try {
      revision = (await ctx.git.exec(["rev-parse", "HEAD"])).trim() || null;
    } catch {
      revision = null;
    }
    /* Unresolvable pre-operation HEAD is never "no race" — episode binding
       was impossible when the operation started (aligned with retrieve). */
    /* OBS-D-6 round-7: NO_MATCH is evidence-eligible exactly like SUCCESS
       (bounded-search evidence) — a raced NO_MATCH must downgrade identically,
       otherwise two raced null-revision NO_MATCH receipts could still bound a
       search they do not belong to. */
    const evidenceEligible = status === "SUCCESS" || status === "NO_MATCH";
    const episodeRaced = revisionBefore === null || revision !== revisionBefore;
    if (episodeRaced && evidenceEligible) {
      revision = null;
    }
    const finalStatus = episodeRaced && evidenceEligible ? ("EXECUTION_ERROR" as const) : status;
    const receipt = buildReceipt({
      operation: "search",
      scopeRef,
      inputs: { query: hygiene.query },
      status: finalStatus,
      exitCode: spawned.exitCode,
      durationMs: spawned.durationMs,
      stdout: spawned.stdout,
      guideIds: hits?.map((h) => h.id) ?? [],
      errorCode: finalStatus === "SUCCESS" || finalStatus === "NO_MATCH" ? null : finalStatus,
      revision,
      resolution,
    });
    if (spawned.stdout.length > 0) await persistOutputEvidence(ctx, spawned.stdout);
    const receiptPath = await persistReceipt(ctx, receipt);
    return {
      status: finalStatus === "INVALID_OUTPUT" || finalStatus === "TIMEOUT" || finalStatus === "POLICY_DENIED" || finalStatus === "EXECUTION_ERROR" ? ("fail" as const) : ("pass" as const),
      data: {
        hits: hits ?? [],
        receiptPath,
        receiptStatus: finalStatus,
      },
    };
  },
};
export default command;
