/*
<MODULE_CONTRACT>
<purpose>
Receipt persistence + validation (RFC-0059 Slice B, contract C02). Receipts are
immutable committed evidence records at docs/guidance/receipts/ — written once,
never edited. The live gate is a working-episode control: current evidence
answers HEAD exactly; superseded receipts are history, never blockers.
Validation fails closed: malformed, missing, unverifiable, or input-mismatched
receipts never pass. NO_MATCH passes only with bounded-search evidence.
</purpose>
<CHANGE_SUMMARY><item>RFC-0059: initial.</item></CHANGE_SUMMARY>
*/
import { createHash } from "node:crypto";
import type { PluginContext } from "@warpgogol/forge/sdk";
import { canonicalJson, MWG_POLICY, MWG_PIN_VERSION, type MwgReceipt } from "./types.ts";
import { resolveProvider, bindProviderIntegrity } from "./provider.ts";
import { classifyScope, SCANNABLE_EXTENSIONS, extOf } from "./scan.js";

export const RECEIPT_DIR = "docs/guidance/receipts";

function sha256hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

/** Receipt filename is content-addressed: digest of its canonical form. */
export function receiptFileName(receipt: MwgReceipt): string {
  return sha256hex(canonicalJson(receipt)).slice(0, 16) + ".json";
}

export const EVIDENCE_DIR = "docs/guidance/evidence";

/** Persist exact operation output bytes content-addressed (OBS-A-13): the
   filename IS the sha256 digest the receipt carries as outputDigest, so the
   gate can recompute and compare — verifiable exact-output evidence under
   DNA-5, never a creation-time claim. Immutable and deduplicating. */
/* OBS-B-28: evidence and receipt paths are predictable and written through
   symlink-following port writes — a symlinked ancestor (docs, docs/guidance,
   the evidence dir itself) redirects the write outside the workspace, and a
   same-path readback would verify coherently through the same redirect. The
   write discipline is therefore: validate every ancestor symlink-free BEFORE
   the write, write, then re-validate the ancestors AND require the destination
   itself to be a regular file by lstat — plus the byte readback. A swap inside
   the window surfaces as a post-write ancestor/link anomaly and fails loud.
   Residual: a sub-microsecond swap race inherent to pure-userland writes —
   exclusive no-follow creation would close it but the port exposes no such
   primitive; documented, narrowest feasible. */
async function ancestorsSymlinkFree(ctx: PluginContext, ancestors: string[]): Promise<boolean> {
  for (const rel of ancestors) {
    try {
      const st = await ctx.workspace.lstat(rel);
      if (st.isSymbolicLink) return false;
      if (!st.isDirectory) return false;
    } catch {
      /* missing — will be created as a real directory by the port write */
    }
  }
  return true;
}

async function hardenedEvidenceWrite(ctx: PluginContext, rel: string, content: string, verify: (readback: string) => boolean): Promise<void> {
  const dir = rel.split("/").slice(0, -1).join("/");
  const ancestors: string[] = [];
  const segs = dir.split("/");
  for (let i = 1; i <= segs.length; i++) ancestors.push(segs.slice(0, i).join("/"));
  if (!(await ancestorsSymlinkFree(ctx, ancestors))) {
    throw new Error(`evidence write refused: symlinked ancestor in ${dir} — write would redirect outside the workspace`);
  }
  /* OBS-B-32: persistence goes through the exclusive no-follow create —
     writeFile follows symlinks, so an ancestor swap could redirect the write
     and truncate an external file, and an exists-to-write race could overwrite
     immutable evidence. Pre-existing correct files return early before this
     point, so a fresh create is the only legitimate shape; hosts without the
     primitive fail closed. */
  if (typeof ctx.workspace.writeFileBytesExclusive !== "function") {
    throw new Error(`evidence ${rel} persistence requires writeFileBytesExclusive — hosts without it cannot create evidence honestly, fail-closed`);
  }
  await ctx.workspace.writeFileBytesExclusive(rel, new Uint8Array(Buffer.from(content, "utf8")));
  if (!(await ancestorsSymlinkFree(ctx, ancestors))) {
    throw new Error(`evidence write anomaly: ancestor chain of ${rel} became symlinked during write — concurrent swap suspected`);
  }
  let st: { isSymbolicLink: boolean; isFile: boolean } | null = null;
  try {
    st = await ctx.workspace.lstat(rel);
  } catch {
    st = null;
  }
  if (!st || st.isSymbolicLink || !st.isFile) {
    throw new Error(`evidence ${rel} is not a regular file after write — write-through-symlink or port incoherence, refusing`);
  }
  let written: string | null = null;
  try {
    if (typeof ctx.workspace.readFileBytesNoFollow !== "function") {
      throw new Error("nofollow readback unavailable");
    }
    written = Buffer.from(await ctx.workspace.readFileBytesNoFollow(rel)).toString("utf8");
  } catch {
    written = null;
  }
  if (written === null || !verify(written)) {
    throw new Error(`evidence ${rel} did not persist verifiably — write-through-symlink or port incoherence, refusing`);
  }
}

export async function persistOutputEvidence(ctx: PluginContext, output: string): Promise<string> {
  const digest = sha256hex(output);
  const rel = `${EVIDENCE_DIR}/${digest}.out`;
  /* OBS-A-27: a content-addressed path already present is NOT proof of valid
     content — corrupted or pre-planted bytes under the right name would let
     the operation report success while the gate later rejects the evidence.
     Existing bytes must re-digest to the path's own address, else fail loud. */
  if (await ctx.workspace.exists(rel)) {
    /* OBS-B-28 round-18: the early-return path is evidence acceptance too —
       exists/readFile follow symlinked ancestors, so matching EXTERNAL bytes
       behind a redirected docs chain would be accepted as repo-relative
       evidence without ever touching hardenedEvidenceWrite. The ancestors are
       validated first and the existing bytes read through the no-follow
       primitive — acceptance then binds the workspace file, not a redirect. */
    const dir = rel.split("/").slice(0, -1).join("/");
    const ancestors: string[] = [];
    const segs = dir.split("/");
    for (let i = 1; i <= segs.length; i++) ancestors.push(segs.slice(0, i).join("/"));
    if (!(await ancestorsSymlinkFree(ctx, ancestors))) {
      throw new Error(`evidence ${rel} ancestor chain carries a symlink — acceptance would bind redirected bytes, refusing`);
    }
    if (typeof ctx.workspace.readFileBytesNoFollow !== "function") {
      throw new Error(`evidence ${rel} acceptance requires readFileBytesNoFollow — hosts without it cannot bind acceptance to the workspace file, fail-closed`);
    }
    let existing: string | null = null;
    try {
      existing = Buffer.from(await ctx.workspace.readFileBytesNoFollow(rel)).toString("utf8");
    } catch {
      existing = null;
    }
    if (existing === null || sha256hex(existing) !== digest) {
      throw new Error(`evidence ${rel} exists but does not re-digest to its content address — corrupted or pre-planted evidence, refusing to persist`);
    }
    return rel;
  }
  await hardenedEvidenceWrite(ctx, rel, output, (written) => sha256hex(written) === digest);
  return rel;
}

/** Persist a receipt immutably. Same content → same file (idempotent);
   different content → a new file, never an overwrite. */
export async function persistReceipt(ctx: PluginContext, receipt: MwgReceipt): Promise<string> {
  const rel = `${RECEIPT_DIR}/${receiptFileName(receipt)}`;
  /* OBS-A-27: identical verification discipline for receipts — an existing
     file must carry exactly the bytes this receipt serializes to. */
  const expected = JSON.stringify(receipt, null, 2) + "\n";
  if (await ctx.workspace.exists(rel)) {
    const dir = rel.split("/").slice(0, -1).join("/");
    const ancestors: string[] = [];
    const segs = dir.split("/");
    for (let i = 1; i <= segs.length; i++) ancestors.push(segs.slice(0, i).join("/"));
    if (!(await ancestorsSymlinkFree(ctx, ancestors))) {
      throw new Error(`receipt ${rel} ancestor chain carries a symlink — acceptance would bind redirected bytes, refusing`);
    }
    if (typeof ctx.workspace.readFileBytesNoFollow !== "function") {
      throw new Error(`receipt ${rel} acceptance requires readFileBytesNoFollow — hosts without it cannot bind acceptance to the workspace file, fail-closed`);
    }
    let existing: string | null = null;
    try {
      existing = Buffer.from(await ctx.workspace.readFileBytesNoFollow(rel)).toString("utf8");
    } catch {
      existing = null;
    }
    if (existing !== expected) {
      throw new Error(`receipt ${rel} exists with differing bytes — immutable evidence collision, refusing to persist`);
    }
    return rel;
  }
  await hardenedEvidenceWrite(ctx, rel, expected, (written) => written === expected);
  return rel;
}

const REQUIRED_FIELDS = [
  "schema", "operation", "providerVersion", "providerIntegrity", "policyDigest",
  "inputDigest", "scopeRef", "status", "durationMs", "guideIds", "outputDigest",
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
  /* OBS-A-8: null, primitive, and array roots are structurally invalid —
     never reach property access unguarded. */
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { valid: false, path, problems: ["receipt root is not an object"], receipt: null };
  }
  if (parsed["schema"] !== "forge-astro:mwg-receipt/v1") problems.push("schema marker mismatch");
  for (const field of REQUIRED_FIELDS) {
    if (!(field in parsed)) problems.push(`missing field: ${field}`);
  }
  if (!VALID_STATUSES.has(parsed["status"] as string)) problems.push(`unknown status: ${String(parsed["status"])}`);
  /* OBS-C-13: the operation is a closed enum — an unknown operation's input
     shape and gate semantics are undefined, so the receipt never validates. */
  if (!["search", "retrieve", "legacy-scan"].includes(parsed["operation"] as string)) problems.push(`unknown operation: ${String(parsed["operation"])}`);
  if (!Array.isArray(parsed["guideIds"])) {
    problems.push("guideIds not an array");
  } else if ((parsed["guideIds"] as unknown[]).some((g) => typeof g !== "string" || g.length === 0)) {
    /* OBS-C-9: [null] or empty-string entries are not guide evidence. */
    problems.push("guideIds entries must be non-empty strings");
  }
  /* OBS-C-9: errorCode semantics — success-family statuses carry null,
     failure statuses carry their machine-readable code; a mismatch means the
     receipt does not encode its own outcome coherently. */
  const errorCode = parsed["errorCode"];
  if (errorCode !== null && typeof errorCode !== "string") {
    problems.push("errorCode neither null nor a string");
  } else if ((parsed["status"] === "SUCCESS" || parsed["status"] === "NO_MATCH") && errorCode !== null) {
    problems.push("success-family receipt carrying an errorCode — incoherent outcome encoding");
  } else if (parsed["status"] !== undefined && parsed["status"] !== "SUCCESS" && parsed["status"] !== "NO_MATCH" && VALID_STATUSES.has(parsed["status"] as string) && typeof errorCode !== "string") {
    problems.push("failure-status receipt without an errorCode — incoherent outcome encoding");
  }
  /* OBS-A-9: outputDigest is contractually required evidence. For SUCCESS it
     must be a sha256 hex digest of the exact output bytes — null only for
     non-success statuses where no output exists. */
  if (parsed["status"] === "SUCCESS") {
    if (typeof parsed["outputDigest"] !== "string" || !/^[0-9a-f]{64}$/.test(parsed["outputDigest"] as string)) {
      problems.push("SUCCESS receipt without a sha256 outputDigest — output evidence missing");
    }
  } else if (parsed["outputDigest"] !== null && (typeof parsed["outputDigest"] !== "string" || !/^[0-9a-f]{64}$/.test(parsed["outputDigest"] as string))) {
    problems.push("outputDigest neither null nor a sha256 hex digest");
  }
  if (parsed["exitCode"] !== null && typeof parsed["exitCode"] !== "number") problems.push("exitCode neither number nor null");
  /* OBS-C-11: durationMs is a numeric contract — finite, non-negative. */
  if (typeof parsed["durationMs"] !== "number" || !Number.isFinite(parsed["durationMs"] as number) || (parsed["durationMs"] as number) < 0) problems.push("durationMs not a finite non-negative number");
  /* OBS-A-19: operation-specific input shapes — unrestricted extra fields
     must never mint distinct inputDigests for identical operations. */
  if (typeof parsed["inputs"] === "object" && parsed["inputs"] !== null) {
    const inp = parsed["inputs"] as Record<string, unknown>;
    const keys = Object.keys(inp).sort();
    if (parsed["operation"] === "search") {
      if (keys.length !== 1 || keys[0] !== "query" || typeof inp["query"] !== "string") problems.push("search inputs must be exactly {query: string}");
    } else if (parsed["operation"] === "retrieve") {
      if (keys.length !== 1 || keys[0] !== "ids" || !Array.isArray(inp["ids"]) || (inp["ids"] as unknown[]).some((x) => typeof x !== "string")) problems.push("retrieve inputs must be exactly {ids: string[]}");
    } else if (parsed["operation"] === "legacy-scan") {
      const scopeOk = Array.isArray(inp["scope"]) && (inp["scope"] as unknown[]).every((x) => typeof x === "string");
      const fd = inp["fileDigests"];
      const fdOk = typeof fd === "object" && fd !== null && !Array.isArray(fd) && Object.entries(fd as Record<string, unknown>).every(([k, v]) => typeof k === "string" && typeof v === "string" && /^[0-9a-f]{64}$/.test(v as string));
      if (!(keys.length === 2 && scopeOk && fdOk)) problems.push("scan inputs must be exactly {scope: string[], fileDigests: Record<path, sha256>}");
    }
  }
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
  /* OBS-C-9: a SUCCESS retrieve must evidence exactly the requested ids —
     a receipt whose guideIds do not correspond to inputs.ids does not
     document the retrieval it claims. */
  if (parsed["operation"] === "retrieve" && parsed["status"] === "SUCCESS" && typeof parsed["inputs"] === "object" && parsed["inputs"] !== null) {
    const inputIds = (parsed["inputs"] as Record<string, unknown>)["ids"];
    if (!Array.isArray(inputIds) || inputIds.some((x) => typeof x !== "string")) {
      problems.push("retrieve receipt inputs.ids missing or malformed — correspondence unverifiable");
    } else {
      const sortedInputs = [...(inputIds as string[])].sort();
      const sortedGuides = Array.isArray(parsed["guideIds"]) ? [...(parsed["guideIds"] as unknown[])].sort() : [];
      if (JSON.stringify(sortedInputs) !== JSON.stringify(sortedGuides)) {
        problems.push("retrieve guideIds do not correspond to the requested inputs.ids");
      }
    }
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
/* OBS-B-31: the live gate's verification direction must be as honest as the
   persistence direction — a symlinked receipt or evidence path feeding
   external bytes through symlink-following reads would validate as current
   workspace evidence. Every gate read therefore validates the path's
   ancestors symlink-free and reads through the no-follow primitive; hosts
   lacking it cannot verify honestly and the gate fails closed. Returns null
   when the file is simply absent/unreadable — callers classify. Throws only
   on honesty violations (symlinked ancestors, missing primitive). */
async function readGateHonest(ctx: PluginContext, rel: string): Promise<string | null> {
  if (typeof ctx.workspace.readFileBytesNoFollow !== "function") {
    throw new Error("gate verification requires readFileBytesNoFollow — hosts without it cannot bind evidence reads to workspace files, fail-closed");
  }
  const dir = rel.split("/").slice(0, -1).join("/");
  const ancestors: string[] = [];
  const segs = dir.split("/");
  for (let i = 1; i <= segs.length; i++) ancestors.push(segs.slice(0, i).join("/"));
  if (!(await ancestorsSymlinkFree(ctx, ancestors))) {
    throw new Error(`gate read refused: ${rel} ancestor chain carries a symlink — verification would bind redirected bytes`);
  }
  try {
    return Buffer.from(await ctx.workspace.readFileBytesNoFollow(rel)).toString("utf8");
  } catch {
    return null;
  }
}

/* Byte-exact variant for digest reverification of scan inputs (OBS-D-7/D-8). */
async function readGateHonestBytes(ctx: PluginContext, rel: string): Promise<Uint8Array | null> {
  if (typeof ctx.workspace.readFileBytesNoFollow !== "function") {
    throw new Error("gate verification requires readFileBytesNoFollow — hosts without it cannot bind evidence reads to workspace files, fail-closed");
  }
  try {
    return await ctx.workspace.readFileBytesNoFollow(rel);
  } catch {
    return null;
  }
}

export async function validateScopeReceipts(ctx: PluginContext, scopeRef: string): Promise<ScopeValidationResult> {
  const violations: ScopeValidationResult["violations"] = [];
  /* OBS-A-14/D-1: revision resolution comes FIRST — an unverifiable workspace
     fails closed regardless of what evidence exists (MWG-GATE-07). */
  let currentRevision: string | null = null;
  try {
    currentRevision = (await ctx.git.exec(["rev-parse", "HEAD"])).trim() || null;
  } catch {
    currentRevision = null;
  }
  if (!currentRevision) {
    violations.push({
      ruleId: "MWG-GATE-07",
      message: "workspace revision unresolvable — the gate cannot verify episode binding and fails closed; guidance workflows require a git workspace",
      severity: "blocking",
    });
    return { status: "fail", scopeRef, violations };
  }
  /* OBS-A-12: an unresolvable provider means pin-identity can never be
     verified — evidence is unverifiable by construction. */
  const resolution = resolveProvider();
  if (!resolution.ok || !resolution.integrity) {
    violations.push({
      ruleId: "MWG-GATE-09",
      message: `pinned provider unresolvable (${resolution.error ?? "unknown"}) — evidence pin-identity is unverifiable, gate fails closed`,
      severity: "blocking",
    });
    return { status: "fail", scopeRef, violations };
  }
  /* OBS-B-10: the gate verifies against the SAME executable-byte binding the
     operations use — unbindable installs make every receipt unverifiable. */
  if (!(await bindProviderIntegrity(ctx, resolution))) {
    violations.push({
      ruleId: "MWG-GATE-09",
      message: "provider executable bytes unreadable through the workspace port — pin-identity unverifiable, gate fails closed",
      severity: "blocking",
    });
    return { status: "fail", scopeRef, violations };
  }
  /* OBS-B-46: the receipt store's ancestors are validated BEFORE enumeration —
     workspace.list follows symlinked parents, so validating only at read time
     would already have exposed outside directory names. A symlinked or
     unverifiable store fails the gate closed before any listing happens. */
  {
    const storeAncestors = [RECEIPT_DIR.split("/")[0]!, RECEIPT_DIR.split("/").slice(0, 2).join("/"), RECEIPT_DIR];
    for (const ancestor of storeAncestors) {
      try {
        const st = await ctx.workspace.lstat(ancestor);
        if (st.isSymbolicLink || !st.isDirectory) {
          violations.push({
            ruleId: "MWG-GATE-01",
            message: `receipt store ancestor ${ancestor} is not a stable real directory — enumeration would follow redirects, gate fails closed`,
            severity: "blocking",
          });
          return { status: "fail", scopeRef, violations };
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          /* absent store == no receipts — handled as empty below */
          break;
        }
        violations.push({
          ruleId: "MWG-GATE-01",
          message: `receipt store ancestor ${ancestor} unverifiable — gate cannot establish store shape, fails closed`,
          severity: "blocking",
        });
        return { status: "fail", scopeRef, violations };
      }
    }
  }
  let entries: string[] = [];
  try {
    entries = await ctx.workspace.list(RECEIPT_DIR);
  } catch {
    entries = [];
  }
  /* OBS-D-4: revision classification precedes validation. A parseable receipt
     whose revision is not HEAD is superseded history — excluded from the live
     gate entirely, NEVER a blocker. Only current-episode evidence is fully
     validated; malformed JSON anywhere in the store is a tamper signal and
     still blocks. */
  const scopedCurrent: Array<{ path: string; receipt: MwgReceipt }> = [];
  let anyScoped = false;
  for (const entry of entries.filter((e) => e.endsWith(".json"))) {
    const path = `${RECEIPT_DIR}/${entry}`;
    let content: string | null = null;
    try {
      content = await readGateHonest(ctx, path);
    } catch (err) {
      violations.push({ ruleId: "MWG-GATE-01", message: `receipt read honesty failure: ${(err as Error).message}`, severity: "blocking", file: path });
      continue;
    }
    if (content === null) {
      violations.push({ ruleId: "MWG-GATE-01", message: `unreadable receipt: ${path}`, severity: "blocking", file: path });
      continue;
    }
    let raw: Record<string, unknown> | null = null;
    try {
      const parsed = JSON.parse(content) as unknown;
      if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) raw = parsed as Record<string, unknown>;
    } catch {
      raw = null;
    }
    if (raw === null) {
      violations.push({ ruleId: "MWG-GATE-02", message: `malformed receipt ${path} — unparseable evidence is a tamper signal`, severity: "blocking", file: path });
      continue;
    }
    if (raw["scopeRef"] !== scopeRef) continue;
    anyScoped = true;
    if (raw["revision"] !== currentRevision) continue; // superseded — history, not evidence
    /* Current-episode candidate: full structural validation. */
    const check = validateReceiptContent(content, path);
    if (!check.valid) {
      violations.push({ ruleId: "MWG-GATE-02", message: `invalid current receipt ${path}: ${check.problems.join("; ")}`, severity: "blocking", file: path });
      continue;
    }
    if (check.receipt) scopedCurrent.push({ path, receipt: check.receipt });
  }
  if (violations.length > 0) return { status: "fail", scopeRef, violations };
  if (!anyScoped) {
    violations.push({ ruleId: "MWG-GATE-03", message: `no guidance receipt answers scope "${scopeRef}" — run astro.guidance.search/retrieve before editing web-capability surfaces`, severity: "blocking" });
    return { status: "fail", scopeRef, violations };
  }
  if (scopedCurrent.length === 0) {
    violations.push({
      ruleId: "MWG-GATE-05",
      message: `scope "${scopeRef}" has receipts but none answers the current episode (HEAD ${currentRevision.slice(0, 12)}) — superseded evidence is history, not a pass; re-run guidance operations in this episode`,
      severity: "blocking",
    });
    return { status: "fail", scopeRef, violations };
  }
  /* OBS-A-13: exact-output evidence verification — every current SUCCESS
     receipt's outputDigest must have its content-addressed output persisted
     and re-digest to the same value. Missing or mismatched evidence means the
     exact-output claim is unverifiable — fail closed. */
  for (const s of scopedCurrent) {
    /* OBS-A-18: every current receipt carrying an output digest is verified —
       NO_MATCH search evidence is no exception; two unverifiable null-digest
       NO_MATCH receipts can never bound anything (they fail validation
       upstream since non-SUCCESS may legitimately carry null only when no
       output existed — but a NO_MATCH search DID produce output, so its
       digest must be present and verified). */
    /* OBS-D-7 round-11: scan evidence staleness is CONTENT-bound, not only
       episode-bound — HEAD can be unchanged while an uncommitted edit mutates
       a scanned file. Recompute every recorded scan-file digest against the
       current workspace bytes; any mismatch (or unreadability) means the scan
       no longer describes the workspace it claims to evidence. */
    if (s.receipt.operation === "legacy-scan") {
      const fd = s.receipt.inputs["fileDigests"];
      if (typeof fd === "object" && fd !== null && !Array.isArray(fd)) {
        for (const [f, expected] of Object.entries(fd as Record<string, unknown>)) {
          if (typeof expected !== "string") continue;
          /* OBS-B-37: a receipt's fileDigests must never steer the gate into
             reading excluded workspace files (.env and friends). Validate the
             path against the scan scope rules BEFORE any read — a receipt
             carrying excludable paths is tamper-shaped evidence and blocks. */
          const scopeCheck = classifyScope([f]);
          if (scopeCheck.accepted.length === 0) {
            violations.push({
              ruleId: "MWG-GATE-10",
              message: `scan receipt ${s.path}: fileDigests path ${f} violates scan scope rules — a valid scan could never have staged it; receipt rejected before any file read`,
              severity: "blocking",
              file: s.path,
            });
            continue;
          }
          /* OBS-B-55 final-round-2: fileDigest entries are hashed FILES, never
             directory candidates — after OBS-A-34 moved extension validation
             into filesystem expansion, lexical classification alone no longer
             refuses unsupported extensions. The gate re-validates exactly what
             expansion would accept for a regular file: the scannable-extension
             allowlist. A receipt digesting src/package.json is tamper-shaped
             evidence — expansion could never have scanned it. */
          if (!SCANNABLE_EXTENSIONS.has(extOf(f))) {
            violations.push({
              ruleId: "MWG-GATE-10",
              message: `scan receipt ${s.path}: fileDigests path ${f} carries unsupported extension — expansion would refuse this file, so a valid scan never digested it; receipt rejected before any file read`,
              severity: "blocking",
              file: s.path,
            });
            continue;
          }
          /* OBS-B-37 round-23: the path must also descend from the receipt's
             DECLARED scope entries — otherwise a current receipt scoped to
             src/components can direct the gate to hash unrelated authored
             files anywhere in the workspace. Boundary-aware descent: the path
             equals a scope entry or starts with it at a '/' boundary. */
          const rawScopeInput = s.receipt.inputs["scope"];
          /* scan receipts persist scope as the accepted-entries ARRAY; tolerate
             the legacy comma-string form rather than misreading either shape */
          const scopeEntries = Array.isArray(rawScopeInput)
            ? (rawScopeInput as unknown[]).filter((x): x is string => typeof x === "string")
            : (typeof rawScopeInput === "string" ? rawScopeInput.split(",").map((x) => x.trim()) : []);
          const declaredScope = scopeEntries.join(", ");
          const withinScope = scopeEntries.some((e) => f === e || f.startsWith(e.replace(/\/+$/, "") + "/"));
          if (!withinScope) {
            violations.push({
              ruleId: "MWG-GATE-10",
              message: `scan receipt ${s.path}: fileDigests path ${f} does not descend from the receipt's declared scope (${declaredScope}) — evidence binds files the operation never scoped; receipt rejected before any file read`,
              severity: "blocking",
              file: s.path,
            });
            continue;
          }
          /* OBS-D-8: byte-exact reverification — decoded-string digests
             would miss byte-level changes that decode identically. */
          let current: string | null = null;
          try {
            const bytes = await readGateHonestBytes(ctx, f);
            current = bytes === null ? null : sha256hex(bytes);
          } catch {
            current = null;
          }
          if (current !== expected) {
            violations.push({
              ruleId: "MWG-GATE-10",
              message: `scan receipt ${s.path}: scanned file ${f} content differs from the evidence (or is unreadable) — scan evidence is stale even with an unchanged HEAD; re-run astro.modernize.scan`,
              severity: "blocking",
              file: s.path,
            });
          }
        }
      }
    }
    if (typeof s.receipt.outputDigest !== "string") {
      if (s.receipt.status === "NO_MATCH" || s.receipt.status === "SUCCESS") {
        violations.push({
          ruleId: "MWG-GATE-08",
          message: `receipt ${s.path} has status ${s.receipt.status} but no output digest — output evidence missing for an output-producing operation`,
          severity: "blocking",
          file: s.path,
        });
      }
      continue;
    }
    const evPath = `${EVIDENCE_DIR}/${s.receipt.outputDigest}.out`;
    let evContent: string | null = null;
    try {
      evContent = await readGateHonest(ctx, evPath);
    } catch (err) {
      violations.push({
        ruleId: "MWG-GATE-08",
        message: `evidence read honesty failure at ${evPath}: ${(err as Error).message}`,
        severity: "blocking",
        file: s.path,
      });
      continue;
    }
    if (evContent === null || sha256hex(evContent) !== s.receipt.outputDigest) {
      violations.push({
        ruleId: "MWG-GATE-08",
        message: `receipt ${s.path} claims output digest ${s.receipt.outputDigest.slice(0, 12)}… but the exact output bytes are missing or mismatched at ${evPath} — unverifiable evidence`,
        severity: "blocking",
        file: s.path,
      });
    }
  }
  if (violations.length > 0) return { status: "fail", scopeRef, violations };
  const successRetrieve = scopedCurrent.some((s) => s.receipt.operation === "retrieve" && s.receipt.status === "SUCCESS" && s.receipt.guideIds.length > 0);
  /* OBS-A-3: bounded-search evidence is DERIVED, never caller-declared — at
     least two distinct same-scope NO_MATCH search receipts (distinct input
     digests = distinct queries). */
  /* OBS-A-19: boundedness derives from distinct normalized QUERY VALUES,
     never raw input digests — identical queries with different smuggled
     extra fields can no longer mint fake distinctness (input shapes are
     validated strictly above, but the query value is the honest semantic
     unit of a bounded search regardless). */
  const noMatchQueries = new Set(
    scopedCurrent
      .filter((s) => s.receipt.operation === "search" && s.receipt.status === "NO_MATCH")
      .map((s) => (s.receipt.inputs as Record<string, unknown>)["query"])
      .filter((q): q is string => typeof q === "string")
      /* OBS-A-19 round-9: dedupe NORMALIZED values — the same canonicalization
         checkQueryHygiene applies before spawn — so whitespace-equivalent
         queries can never mint fake distinctness. */
      .map((q) => q.trim().replace(/\s+/g, " ")),
  );
  const boundedNoMatch = noMatchQueries.size >= 2;
  /* Pin identity: the receipt's provider integrity must match the CURRENTLY
     resolved pin — evidence from a different or since-changed provider
     install never passes. */
  for (const s of scopedCurrent) {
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
