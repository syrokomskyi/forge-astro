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
import { canonicalJson, MWG_POLICY, MWG_PIN_VERSION, type MwgReceipt } from "./types.ts";
import { resolveProvider } from "./provider.ts";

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
  /* OBS-D-1: identity + digest consistency — the gate re-derives every digest
     it relies on. Wrong pin, wrong policy, foreign integrity shape, or an
     inputDigest that does not recompute from the verbatim inputs is stale or
     fabricated evidence and never passes. */
  if (parsed["providerVersion"] !== MWG_PIN_VERSION) problems.push(`provider pin mismatch: ${String(parsed["providerVersion"])} !== ${MWG_PIN_VERSION}`);
  if (typeof parsed["providerIntegrity"] !== "string" || !/^[0-9a-f]{64}$/.test(parsed["providerIntegrity"] as string)) problems.push("providerIntegrity not a sha256 hex digest");
  const expectedPolicyDigest = sha256hex(canonicalJson(MWG_POLICY));
  if (parsed["policyDigest"] !== expectedPolicyDigest) problems.push("policyDigest does not match the current policy — receipt is stale");
  if (typeof parsed["inputs"] !== "object" || parsed["inputs"] === null) {
    problems.push("verbatim inputs missing — inputDigest not recomputable");
  } else {
    const recomputed = sha256hex(canonicalJson({ operation: parsed["operation"], scopeRef: parsed["scopeRef"], inputs: parsed["inputs"] }));
    if (parsed["inputDigest"] !== recomputed) problems.push("inputDigest does not recompute from verbatim inputs — evidence mismatch");
  }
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
  /* OBS-A-3: bounded-search evidence is DERIVED, never caller-declared — at
     least two distinct same-scope NO_MATCH search receipts (distinct input
     digests = distinct queries). */
  const noMatchDigests = new Set(
    scoped.filter((s) => s.receipt.operation === "search" && s.receipt.status === "NO_MATCH").map((s) => s.receipt.inputDigest),
  );
  const boundedNoMatch = noMatchDigests.size >= 2;
  /* Revision freshness: revision-bound receipts (scan) must answer the
     current workspace revision — a stale revision is stale evidence (DNA-5). */
  let currentRevision: string | null = null;
  try {
    currentRevision = (await ctx.git.exec(["rev-parse", "HEAD"])).trim() || null;
  } catch {
    currentRevision = null;
  }
  if (currentRevision) {
    for (const s of scoped) {
      /* OBS-D-1: every gate-eligible receipt must be revision-bound and
         current — a null revision is unverifiable evidence, never a pass. */
      if (s.receipt.revision === null || s.receipt.revision !== currentRevision) {
        violations.push({
          ruleId: "MWG-GATE-05",
          message: `receipt ${s.path} answers revision ${s.receipt.revision === null ? "none" : s.receipt.revision.slice(0, 12)} but workspace is at ${currentRevision.slice(0, 12)} — stale or unverifiable evidence, re-run the operation`,
          severity: "blocking",
          file: s.path,
        });
      }
    }
    if (violations.length > 0) return { status: "fail", scopeRef, violations };
  }
  /* Pin identity: the receipt's provider integrity must match the CURRENTLY
     resolved pin — evidence from a different or since-changed provider
     install never passes. */
  const resolution = resolveProvider();
  if (resolution.ok && resolution.integrity) {
    for (const s of scoped) {
      if (s.receipt.providerIntegrity !== resolution.integrity) {
        violations.push({
          ruleId: "MWG-GATE-06",
          message: `receipt ${s.path} carries provider integrity ${s.receipt.providerIntegrity.slice(0, 12)}… but the installed pin digests ${resolution.integrity.slice(0, 12)}… — provider changed since evidence`,
          severity: "blocking",
          file: s.path,
        });
      }
    }
    if (violations.length > 0) return { status: "fail", scopeRef, violations };
  }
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
