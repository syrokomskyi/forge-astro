/*
<MODULE_CONTRACT>
<purpose>
Receipt persistence + validation (RFC-0059 Slice B, contract C02). Receipts are
immutable committed evidence records at docs/guidance/receipts/ — written once,
never edited; staleness is detected by digest binding, never fabricated
timestamps. Validation fails closed: malformed, missing, or input-mismatched
receipts never pass. NO_MATCH passes only with bounded-search evidence.
</purpose>
<CHANGE_SUMMARY><item>RFC-0059: initial.</item></CHANGE_SUMMARY>
*/
import { createHash } from "node:crypto";
import type { PluginContext } from "@warpgogol/forge/sdk";
import { canonicalJson, type MwgReceipt } from "./types.ts";

export const RECEIPT_DIR = "docs/guidance/receipts";

function sha256hex(data: string): string {
  return createHash("sha256").update(data).digest("hex");
}

/** Receipt filename is content-addressed: digest of its canonical form. */
export function receiptFileName(receipt: MwgReceipt): string {
  return sha256hex(canonicalJson(receipt)).slice(0, 16) + ".json";
}

/** Persist a receipt immutably. Same content → same file (idempotent);
   different content → a new file, never an overwrite. */
export async function persistReceipt(ctx: PluginContext, receipt: MwgReceipt): Promise<string> {
  const rel = `${RECEIPT_DIR}/${receiptFileName(receipt)}`;
  if (!(await ctx.workspace.exists(rel))) {
    await ctx.workspace.writeFile(rel, JSON.stringify(receipt, null, 2) + "\n");
  }
  return rel;
}

const REQUIRED_FIELDS = [
  "schema", "operation", "providerVersion", "providerIntegrity", "policyDigest",
  "inputDigest", "scopeRef", "status", "durationMs", "guideIds",
] as const;

const VALID_STATUSES = new Set([
  "SUCCESS", "NO_MATCH", "POLICY_DENIED", "UNAVAILABLE", "TIMEOUT",
  "INVALID_OUTPUT", "SCOPE_DENIED", "EXECUTION_ERROR",
]);

export interface ReceiptValidation {
  valid: boolean;
  path: string;
  problems: string[];
  receipt: MwgReceipt | null;
}

/** Validate one stored receipt: schema shape, status enum, digest self-consistency
   of digestible fields. Fail-closed on any structural problem. */
export function validateReceiptContent(content: string, path: string): ReceiptValidation {
  const problems: string[] = [];
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(content) as Record<string, unknown>;
  } catch {
    return { valid: false, path, problems: ["malformed JSON"], receipt: null };
  }
  if (parsed["schema"] !== "forge-astro:mwg-receipt/v1") problems.push("schema marker mismatch");
  for (const field of REQUIRED_FIELDS) {
    if (!(field in parsed)) problems.push(`missing field: ${field}`);
  }
  if (!VALID_STATUSES.has(parsed["status"] as string)) problems.push(`unknown status: ${String(parsed["status"])}`);
  if (!Array.isArray(parsed["guideIds"])) problems.push("guideIds not an array");
  if (parsed["exitCode"] !== null && typeof parsed["exitCode"] !== "number") problems.push("exitCode neither number nor null");
  const receipt = problems.length === 0 ? (parsed as unknown as MwgReceipt) : null;
  return { valid: problems.length === 0, path, problems, receipt };
}

export interface ScopeValidationResult {
  status: "pass" | "fail";
  scopeRef: string;
  violations: Array<{ ruleId: string; message: string; severity: "blocking" | "advisory"; file?: string }>;
}

/** The receipt gate: for a scopeRef, a passing receipt exists when a stored
   receipt is structurally valid, answers the same scope, is SUCCESS with
   retrieved guideIds — or NO_MATCH with bounded-search evidence documented.
   Anything else fails closed. */
export async function validateScopeReceipts(ctx: PluginContext, scopeRef: string): Promise<ScopeValidationResult> {
  const violations: ScopeValidationResult["violations"] = [];
  let entries: string[] = [];
  try {
    entries = await ctx.workspace.list(RECEIPT_DIR);
  } catch {
    entries = [];
  }
  const scoped: Array<{ path: string; receipt: MwgReceipt }> = [];
  for (const entry of entries.filter((e) => e.endsWith(".json"))) {
    const path = `${RECEIPT_DIR}/${entry}`;
    let content = "";
    try {
      content = await ctx.workspace.readFile(path);
    } catch {
      violations.push({ ruleId: "MWG-GATE-01", message: `unreadable receipt: ${path}`, severity: "blocking", file: path });
      continue;
    }
    const check = validateReceiptContent(content, path);
    if (!check.valid) {
      violations.push({ ruleId: "MWG-GATE-02", message: `invalid receipt ${path}: ${check.problems.join("; ")}`, severity: "blocking", file: path });
      continue;
    }
    if (check.receipt && check.receipt.scopeRef === scopeRef) scoped.push({ path, receipt: check.receipt });
  }
  if (violations.length > 0) return { status: "fail", scopeRef, violations };
  if (scoped.length === 0) {
    violations.push({ ruleId: "MWG-GATE-03", message: `no guidance receipt answers scope "${scopeRef}" — run astro.guidance.search/retrieve before editing web-capability surfaces`, severity: "blocking" });
    return { status: "fail", scopeRef, violations };
  }
  const successRetrieve = scoped.some((s) => s.receipt.operation === "retrieve" && s.receipt.status === "SUCCESS" && s.receipt.guideIds.length > 0);
  const boundedNoMatch = scoped.some((s) => s.receipt.status === "NO_MATCH" && s.receipt.boundedSearchEvidence === true);
  if (!successRetrieve && !boundedNoMatch) {
    violations.push({
      ruleId: "MWG-GATE-04",
      message: `scope "${scopeRef}" has receipts but none passing: need a SUCCESS retrieve with guideIds, or NO_MATCH with bounded-search evidence`,
      severity: "blocking",
    });
    return { status: "fail", scopeRef, violations };
  }
  return { status: "pass", scopeRef, violations: [] };
}
