/*
<MODULE_CONTRACT>
<purpose>
astro.guidance.retrieve (RFC-0059) — retrieve full guidance for catalog ids from
the pinned MWG provider, offline. Handles the pin's temp-file redirection under
the validated contract. The receipt binds exact output digests.
</purpose>
<CHANGE_SUMMARY><item>RFC-0059: initial.</item></CHANGE_SUMMARY>
*/
import type { CommandModule, PluginContext } from "@warpgogol/forge/sdk";
import { resolveProvider, bindProviderIntegrity, spawnProvider, buildReceipt, readGuideTempFile, validateRetrieveOutput } from "../mwg/provider.ts";
import { persistReceipt, persistOutputEvidence } from "../mwg/receipt.ts";
import { checkScopeRef } from "../mwg/privacy.ts";
import { MWG_POLICY } from "../mwg/types.ts";

const ID_SHAPE = /^[a-z0-9][a-z0-9._-]{0,120}$/i;

export const command: CommandModule = {
  id: "astro.guidance.retrieve",
  scope: "workspace",
  description: "Retrieve pinned Modern Web Guidance guides offline; persist a logical receipt",
  topology: { controlPlane: "require-product", productTargeting: "context", reason: "product-shaped Astro/MWG command: pass --product <id> at the business control plane" },
  flags: {
    ids: { kind: "string", required: true, description: "comma-separated guide ids from a prior search receipt" },
    scope: { kind: "string", required: false, description: "scopeRef the receipt answers for" },
  },
  reads: ["node_modules/modern-web-guidance/**", "node_modules/.pnpm/**", ".mwgrc", ".forge/tmp/mwg"],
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
    const idsRaw = args["ids"];
    const ids = Array.isArray(idsRaw) ? idsRaw.filter((x): x is string => typeof x === "string") : typeof idsRaw === "string" ? idsRaw.split(",").map((s) => s.trim()).filter(Boolean) : [];
    const scopeRef = typeof args["scope"] === "string" && args["scope"].length > 0 ? args["scope"] : "workspace";
    const scopeCheck = checkScopeRef(scopeRef);
    if (!scopeCheck.ok) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-PRIVACY-02", message: `scope refused: ${scopeCheck.reason}`, severity: "blocking" as const }] };
    }
    if (ids.length === 0) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-ARGS-01", message: "no guide ids passed — use --ids <id,…> from a prior search receipt", severity: "blocking" as const }] };
    }
    const bad = ids.filter((id) => !ID_SHAPE.test(id));
    if (bad.length > 0) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-ARGS-02", message: `malformed guide ids refused: ${bad.join(", ")}`, severity: "blocking" as const }] };
    }
    const resolution = resolveProvider();
    if (!resolution.ok || !resolution.binPath) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-PROVIDER-01", message: resolution.error ?? "provider unresolvable", severity: "blocking" as const }] };
    }
    /* OBS-B-10: integrity must bind the executable bytes — unbindable
       installs fail closed as UNAVAILABLE. */
    if (!(await bindProviderIntegrity(ctx, resolution))) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-PROVIDER-02", message: "provider executable bytes unreadable through the workspace port — integrity unbindable, fail-closed", severity: "blocking" as const }] };
    }
    /* OBS-D-6: episode binding is captured BEFORE the operation and re-read
       after — a concurrent commit mid-operation means the work straddles two
       episodes and the receipt can never be episode-current for either. */
    let revisionBefore: string | null = null;
    try {
      revisionBefore = (await ctx.git.exec(["rev-parse", "HEAD"])).trim() || null;
    } catch {
      revisionBefore = null;
    }
    const spawned = await spawnProvider(ctx, resolution.binPath, ["retrieve", ...ids], MWG_POLICY.timeoutMs.retrieve);
    /* The pin prints either the guide text or a temp-file redirection notice
       (large output). Validate the temp-file contract before trusting it. */
    let outputDigestSource = spawned.stdout;
    let guideContent: string | null = null;
    /* OBS-A-35 final-round: the capture runs to END OF LINE, never \S+ —
       workspace paths containing spaces otherwise truncate to a fragment and
       retrieval fails closed for a legitimate large guide. Over-capture is
       safe: readGuideTempFile validates basename shape, containment, symlink
       freedom, and size, so trailing junk fails closed rather than misreading. */
    /* The pin's redirection line carries trailing prose ("... to prevent CLI
       stdout truncation.") — capture ends at the guide FILENAME boundary, which
       is spaceless by contract, while directory portions may carry spaces.
       Under-capture fails closed through readGuideTempFile validation. */
    const tmpMatch = spawned.stdout.match(/(?:written to|saved to|file:)\s*(\S(?:.*?)mwg-guide-[\w-]+\.[a-z0-9]+)/i)
      ?? spawned.stdout.trim().match(/^(.+mwg-guide-[\w-]+\.[a-z0-9]+)\s*$/);
    if (tmpMatch) {
      const tmp = await readGuideTempFile(ctx, tmpMatch[1]!);
      if (tmp) {
        guideContent = tmp.content;
        outputDigestSource = tmp.content;
      }
    } else if (!spawned.overlimit && spawned.stdout.trim().length > 0) {
      guideContent = spawned.stdout;
    }
    /* OBS-A-2: feature-gate failures map to POLICY_DENIED, and every requested
       id must be evidenced in the retrieved content — a batch with a gated or
       missing guide is never recorded as full SUCCESS. */
    const gateLike = /origin[- ]trial|volatile|not enabled|requires.*(enable|opt)/i.test(spawned.stdout.slice(0, 1200)) || /origin[- ]trial|volatile/i.test(spawned.stderr.slice(0, 400));
    /* OBS-A-11: strict guide-content contract — the extracted validator is
       the single production implementation, directly tested (OBS-E-7). */
    /* OBS-A-26: temp-file guide content is decoded through the workspace port
       too — U+FFFD means the exact output bytes are unbindable, fail closed. */
    const guideLossy = typeof guideContent === "string" && guideContent.includes("\ufffd");
    /* OBS-A-63 round-12: no substring error-heuristic in the SUCCESS
       determination — legitimate pinned guides carry error/success wording
       inside real content, so the strict-shape contract (Guide-for markers
       + heading structure per validateRetrieveOutput) is the sole test;
       genuine provider errors fail it naturally for lack of markers. */
    const validated = validateRetrieveOutput(guideContent, ids);
    const guideShaped = validated.guideShaped && !guideLossy;
    const missingIds = validated.missingIds;
    const status = spawned.refused ? "POLICY_DENIED" : spawned.timedOut
      ? "TIMEOUT"
      : spawned.overlimit || spawned.lossyDecode
        ? "INVALID_OUTPUT"
        : gateLike
          ? "POLICY_DENIED"
          : guideContent === null || !guideShaped || missingIds.length > 0
            ? "INVALID_OUTPUT"
            : "SUCCESS";
    let revision: string | null = null;
    try {
      revision = (await ctx.git.exec(["rev-parse", "HEAD"])).trim() || null;
    } catch {
      revision = null;
    }
    /* OBS-D-6 round-6: an unresolvable pre-operation HEAD is never "no race"
       — verifiability was missing when the operation started, so the evidence
       is episode-unbound regardless of what the post-operation read says. */
    const episodeRaced = revisionBefore === null || revision !== revisionBefore;
    if (episodeRaced && status === "SUCCESS") {
      /* HEAD moved during the operation — evidence belongs to neither episode. */
      revision = null;
    }
    const finalStatus = episodeRaced && status === "SUCCESS" ? ("EXECUTION_ERROR" as const) : status;
    const receipt = buildReceipt({
      operation: "retrieve",
      scopeRef,
      inputs: { ids: [...ids].sort() },
      status: finalStatus,
      exitCode: spawned.exitCode,
      durationMs: spawned.durationMs,
      stdout: outputDigestSource,
      guideIds: finalStatus === "SUCCESS" ? [...ids].sort() : [],
      errorCode: finalStatus === "SUCCESS" ? null : finalStatus,
      revision,
      resolution,
    });
    if (outputDigestSource.length > 0) await persistOutputEvidence(ctx, outputDigestSource);
    const receiptPath = await persistReceipt(ctx, receipt);
    return {
      status: finalStatus === "SUCCESS" ? ("pass" as const) : ("fail" as const),
      data: {
        guideIds: receipt.guideIds,
        receiptPath,
        receiptStatus: finalStatus,
        missingIds,
        guidePreview: guideContent !== null ? guideContent.slice(0, 2000) : null,
      },
    };
  },
};
export default command;
