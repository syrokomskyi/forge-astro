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

export const command: CommandModule = {
  id: "astro.guidance.receipt.validate",
  scope: "workspace",
  description: "MWG receipt gate: scope must carry a passing guidance receipt",
  flags: {
    scope: { kind: "string", required: false, description: "scopeRef to validate (default: workspace)" },
  },
  reads: ["docs/guidance/receipts", "docs/guidance/evidence"],
  writes: [],
  async run(ctx: PluginContext, args: Record<string, unknown>) {
    const scopeRef = typeof args["scope"] === "string" && args["scope"].length > 0 ? args["scope"] : "workspace";
    const result = await validateScopeReceipts(ctx, scopeRef);
    return result.status === "pass"
      ? { status: "pass" as const, data: { scopeRef } }
      : { status: "fail" as const, violations: result.violations, data: { scopeRef } };
  },
};
export default command;
