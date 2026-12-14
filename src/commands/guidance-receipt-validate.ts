/*
<MODULE_CONTRACT>
<purpose>
astro.guidance.receipt.validate (RFC-0059 Slice B) — the guidance receipt gate.
Verifies that applicable web-capability scopes carry a current passing receipt:
structurally valid, scope-bound, SUCCESS-with-guides or bounded NO_MATCH.
Fails closed on missing, malformed, stale-by-digest or non-passing evidence.
Enforcement path: wire this command into consumer validate bindings/CI — the
proven validation-command pattern; no fabricated hook.
</purpose>
<CHANGE_SUMMARY><item>RFC-0059: initial.</item></CHANGE_SUMMARY>
*/
import type { CommandModule, PluginContext } from "@warpgogol/forge/sdk";
import { validateScopeReceipts } from "../mwg/receipt.ts";
import { checkScopeRef } from "../mwg/privacy.ts";

export const command: CommandModule = {
  id: "astro.guidance.receipt.validate",
  scope: "workspace",
  description: "MWG receipt gate: scope must carry a passing guidance receipt",
  topology: { controlPlane: "require-product", productTargeting: "context", reason: "product-shaped Astro/MWG command: pass --product <id> at the business control plane" },
  flags: {
    scope: { kind: "string", required: false, description: "scopeRef to validate (default: workspace)" },
  },
  /* OBS-C-17: the gate re-binds provider integrity — it reads the installed
     pin's executable bytes (including the pnpm .pnpm layout the resolution
     follows), not only the receipt store. The exported registry must carry
     every input that can change the verdict. */
  /* OBS-C-65 round-13: validateScopeReceipts also reads every legacy-scan
     receipt's fileDigests authored-source files (MWG-GATE-10 verdict input) —
     the whole-workspace ceiling follows the modernize-scan OBS-C-7 precedent. */
  reads: ["docs/guidance/receipts", "docs/guidance/evidence", "node_modules/modern-web-guidance/**", "node_modules/.pnpm/**", "**/*"],
  writes: [],
  async run(ctx: PluginContext, args: Record<string, unknown>) {
    const scopeRef = typeof args["scope"] === "string" && args["scope"].length > 0 ? args["scope"] : "workspace";
    /* OBS-B-12: unchecked scope values must never reach receipt matching or
       error-message interpolation — validate before any use. */
    const scopeCheck = checkScopeRef(scopeRef);
    if (!scopeCheck.ok) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-PRIVACY-02", message: `scope refused: ${scopeCheck.reason}`, severity: "blocking" as const }] };
    }
    const result = await validateScopeReceipts(ctx, scopeRef);
    return result.status === "pass"
      ? { status: "pass" as const, data: { scopeRef } }
      : { status: "fail" as const, violations: result.violations, data: { scopeRef } };
  },
};
export default command;
