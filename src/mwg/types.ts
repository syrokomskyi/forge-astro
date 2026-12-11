/*
<MODULE_CONTRACT>
<purpose>
MWG receipt + status types (RFC-0059 Slice A). Logical receipts bind operation,
provider pin, policy/input digests, scope and outcome for offline verification —
never the upstream machine_id, never a wall-clock in digest inputs.
</purpose>
<CHANGE_SUMMARY><item>RFC-0059: initial.</item></CHANGE_SUMMARY>
*/
export const MWG_PIN_VERSION = "1.0.4";

export type MwgOperation = "search" | "retrieve" | "legacy-scan";

export type MwgReceiptStatus =
  | "SUCCESS"
  | "NO_MATCH"
  | "POLICY_DENIED"
  | "UNAVAILABLE"
  | "TIMEOUT"
  | "INVALID_OUTPUT"
  | "SCOPE_DENIED"
  | "EXECUTION_ERROR";

export interface MwgReceipt {
  schema: "forge-astro:mwg-receipt/v1";
  operation: MwgOperation;
  providerVersion: string;
  /** Composite pin evidence (OBS-C-15, extended OBS-A-28 round-18): sha256 over
     canonical JSON of {pkg: sha256-of-canonical-package.json, executables:
     {name: sha256-of-bytes}, assets: {path: sha256-of-bytes-or-symlink-target}}
     — bound at receipt-creation time through the workspace port by
     bindProviderIntegrity, covering the COMPLETE installed package tree:
     package.json, every executable, every runtime asset (guides/indices/skill
     content), and symlink targets. Enumeration must be complete and bounded —
     an unbounded host primitive, truncation, or an unclassifiable entry
     (socket/fifo/device) fails the binding closed; a partial digest is never
     valid evidence. The gate re-derives the same composite. */
  providerIntegrity: string;
  /** sha256 of canonical JSON of the policy inputs (pin, timeouts, caps). */
  policyDigest: string;
  /** sha256 of canonical JSON of the operation inputs (query/ids/scope). */
  inputDigest: string;
  /** Verbatim operation inputs — transparency makes inputDigest recomputable
     and stale/mismatched evidence detectable at the gate (OBS-D-1). */
  inputs: Record<string, unknown>;
  /** Episode binding (OBS-F-2): EVERY operation captures workspace HEAD —
     search, retrieve, AND scan are episode-bound, and the gate admits only
     receipts whose revision equals the current HEAD. null is valid ONLY for
     operations where episode capture was impossible or a mid-operation race
     downgraded evidence eligibility (EXECUTION_ERROR / failure-family
     receipts, which never pass the gate anyway) — never for SUCCESS/NO_MATCH
     evidence. */
  revision: string | null;
  /** repo-relative scope reference the receipt answers for (paths or task slug). */
  scopeRef: string;
  status: MwgReceiptStatus;
  exitCode: number | null;
  durationMs: number;
  /** sha256 of exact stdout bytes when output exists; null otherwise. */
  outputDigest: string | null;
  guideIds: string[];
  errorCode: string | null;
  /** DEPRECATED round-8 (OBS-C-12): boundedness is derived at the gate
     from distinct query values, never stored — field retained for backward
     compatibility of committed receipts only, never written nor read. */
  boundedSearchEvidence?: boolean;
}

export interface MwgPolicy {
  pinVersion: string;
  timeoutMs: Record<MwgOperation, number>;
  maxStdoutBytes: number;
  maxStderrBytes: number;
  maxGuideFileBytes: number;
}

export const MWG_POLICY: MwgPolicy = {
  pinVersion: MWG_PIN_VERSION,
  timeoutMs: { search: 30_000, retrieve: 30_000, "legacy-scan": 180_000 },
  maxStdoutBytes: 8 * 1024 * 1024,
  maxStderrBytes: 256 * 1024,
  maxGuideFileBytes: 2 * 1024 * 1024,
};

/** Canonical JSON: recursively sorted keys, no insignificant whitespace — the
   single digest input form for receipts and policy. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(obj[k])).join(",") + "}";
}
