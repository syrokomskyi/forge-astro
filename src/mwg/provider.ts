/*
<MODULE_CONTRACT>
<purpose>
Pinned Modern Web Guidance provider (RFC-0059 Slice A, contract C01). Resolves
the installed exact-pin package through createRequire anchored in this plugin,
invokes the bin via process.execPath argv through the SDK ProcessPort — never a
shell — with strict per-operation output parsing. The pin exits 0 on operational
errors, so the exit code is never trusted: only strict output shape decides
success. Overlimit output is an error, never partial success. Guide temp-file
redirection is validated: realpath inside the system temp dir, mwg-guide-*
pattern, regular file, no symlink, size cap, full read + sha256.
</purpose>
<non-goals><item>No caching (v1). No install/update/uninstall subcommands ever. No volatile or origin-trial guides.</item></non-goals>
<CHANGE_SUMMARY><item>RFC-0059: initial.</item></CHANGE_SUMMARY>
*/
import { createRequire } from "node:module";
import { createHash } from "node:crypto";
import { realpathSync, statSync, readFileSync, lstatSync } from "node:fs";
import { tmpdir } from "node:os";
import { resolve as pathResolve } from "node:path";
import type { PluginContext } from "@warpgogol/forge/sdk";
import { MWG_POLICY, canonicalJson, type MwgOperation, type MwgReceipt, type MwgReceiptStatus } from "./types.ts";

export interface ProviderResolution {
  ok: boolean;
  binPath: string | null;
  version: string | null;
  integrity: string | null;
  error: string | null;
}

function sha256hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

/** Resolve the installed pin: package.json location, exact version match,
   declared bin realpath. Any mismatch is UNAVAILABLE, never a silent fallback. */
export function resolveProvider(requireAnchor?: string): ProviderResolution {
  try {
    const req = createRequire(requireAnchor ?? import.meta.url);
    const pkgJsonPath = req.resolve("modern-web-guidance/package.json");
    const pkgBytes = readFileSync(pkgJsonPath);
    const pkg = JSON.parse(pkgBytes.toString("utf8")) as { version?: string; bin?: Record<string, string> | string };
    if (pkg.version !== MWG_POLICY.pinVersion) {
      return { ok: false, binPath: null, version: pkg.version ?? null, integrity: null, error: `pin mismatch: installed ${pkg.version ?? "unknown"}, required exact ${MWG_POLICY.pinVersion}` };
    }
    const binField = pkg.bin;
    const binRel = typeof binField === "string" ? binField : binField?.["modern-web-guidance"];
    if (!binRel) return { ok: false, binPath: null, version: pkg.version, integrity: null, error: "provider package declares no modern-web-guidance bin" };
    const binPath = realpathSync(pathResolve(pkgJsonPath, "..", binRel));
    return { ok: true, binPath, version: pkg.version ?? null, integrity: sha256hex(pkgBytes), error: null };
  } catch (err) {
    return { ok: false, binPath: null, version: null, integrity: null, error: `provider unresolvable: ${(err as Error).message}` };
  }
}

export interface SpawnResult {
  stdout: string;
  stderr: string;
  exitCode: number | null;
  durationMs: number;
  timedOut: boolean;
  overlimit: boolean;
}

/** Bounded spawn through the SDK port. The port enforces its own mandatory
   timeout (child SIGTERM); byte caps are enforced post-hoc — overlimit output
   is surfaced, never truncated-and-passed. */
export async function spawnProvider(
  ctx: PluginContext,
  binPath: string,
  argv: string[],
  timeoutMs: number,
): Promise<SpawnResult> {
  const started = Date.now();
  const result = await ctx.process.spawn(process.execPath, [binPath, ...argv, "--telemetry=false"], { timeoutMs });
  const durationMs = Date.now() - started;
  const overlimit =
    Buffer.byteLength(result.stdout, "utf8") > MWG_POLICY.maxStdoutBytes ||
    Buffer.byteLength(result.stderr, "utf8") > MWG_POLICY.maxStderrBytes;
  return {
    stdout: result.stdout,
    stderr: result.stderr,
    exitCode: result.exitCode,
    durationMs,
    timedOut: durationMs >= timeoutMs,
    overlimit,
  };
}

export interface SearchHit { id: string; description: string }
export interface ScanFinding {
  ruleId: string;
  path: string;
  line: number | null;
  column: number | null;
  excerpt: string | null;
  message: string;
  guideIds: string[];
}
export interface ScanReport {
  findings: ScanFinding[];
  scannedFileCount: number;
  skippedFileCount: number;
  activeRuleCount: number;
  partialCoverage: boolean;
}

/** Strictly parse `search` stdout: JSON array of {id, description}. Anything
   else — including human-readable error text the pin prints with exit 0 —
   is INVALID_OUTPUT. */
export function parseSearchOutput(stdout: string): SearchHit[] | null {
  try {
    const parsed = JSON.parse(stdout) as unknown;
    if (!Array.isArray(parsed)) return null;
    const hits: SearchHit[] = [];
    for (const item of parsed) {
      if (typeof item !== "object" || item === null) return null;
      const rec = item as Record<string, unknown>;
      if (typeof rec["id"] !== "string" || typeof rec["description"] !== "string") return null;
      hits.push({ id: rec["id"] as string, description: rec["description"] as string });
    }
    return hits;
  } catch {
    return null;
  }
}

/** Strictly parse `legacy-scan --json` stdout against the pinned shape
   (characterized against 1.0.4): top-level targets/totalFindings/guides/
   activeRuleCount/activeGuideCount/scannedFileCount; findings nest as
   guides[].rules[].findings[] with file/line/message/lineContent. Zero-finding
   output (empty guides array) is a valid scan, never an error — and never a
   quality pass either. Unknown shapes are INVALID_OUTPUT, never partial. */
export function parseScanOutput(stdout: string): ScanReport | null {
  try {
    const parsed = JSON.parse(stdout) as Record<string, unknown>;
    if (typeof parsed !== "object" || parsed === null) return null;
    if (!Array.isArray(parsed["targets"])) return null;
    if (typeof parsed["totalFindings"] !== "number") return null;
    if (!Array.isArray(parsed["guides"])) return null;
    if (typeof parsed["activeRuleCount"] !== "number" || typeof parsed["scannedFileCount"] !== "number") return null;
    const findings: ScanFinding[] = [];
    for (const guide of parsed["guides"] as unknown[]) {
      if (typeof guide !== "object" || guide === null) return null;
      const g = guide as Record<string, unknown>;
      if (typeof g["guideId"] !== "string") return null;
      if (!Array.isArray(g["rules"])) return null;
      for (const rule of g["rules"] as unknown[]) {
        if (typeof rule !== "object" || rule === null) return null;
        const r = rule as Record<string, unknown>;
        if (typeof r["ruleId"] !== "string") return null;
        if (!Array.isArray(r["findings"])) return null;
        for (const f of r["findings"] as unknown[]) {
          if (typeof f !== "object" || f === null) return null;
          const rec = f as Record<string, unknown>;
          if (typeof rec["file"] !== "string" || typeof rec["line"] !== "number") return null;
          findings.push({
            ruleId: r["ruleId"] as string,
            path: rec["file"] as string,
            line: rec["line"] as number,
            column: typeof rec["column"] === "number" ? rec["column"] : null,
            excerpt: typeof rec["lineContent"] === "string" ? rec["lineContent"] : null,
            message: typeof rec["message"] === "string" ? rec["message"] : "",
            guideIds: [g["guideId"] as string],
          });
        }
      }
    }
    /* Upstream declares deterministic rules over ~20% of the guidance corpus —
       coverage is partial BY DESIGN on every scan, so partialCoverage is
       honestly constant true; the counts let reviewers judge depth. */
    return {
      findings,
      scannedFileCount: parsed["scannedFileCount"] as number,
      skippedFileCount: typeof parsed["skippedFileCount"] === "number" ? parsed["skippedFileCount"] : 0,
      activeRuleCount: parsed["activeRuleCount"] as number,
      partialCoverage: true,
    };
  } catch {
    return null;
  }
}

/** The pin redirects large retrieve output into a temp file and prints its path.
   Validate the contract before trusting it: realpath inside the system temp dir,
   mwg-guide-* name, regular file, no symlink, size cap. */
export function readGuideTempFile(printedPath: string): { content: string; digest: string } | null {
  try {
    const tmpRoot = realpathSync(tmpdir());
    const resolved = realpathSync(printedPath);
    if (!resolved.startsWith(tmpRoot + "/")) return null;
    if (!/mwg-guide-[^/]*$/.test(resolved)) return null;
    const lst = lstatSync(resolved);
    if (lst.isSymbolicLink()) return null;
    const st = statSync(resolved);
    if (!st.isFile()) return null;
    if (st.size > MWG_POLICY.maxGuideFileBytes) return null;
    const bytes = readFileSync(resolved);
    return { content: bytes.toString("utf8"), digest: sha256hex(bytes) };
  } catch {
    return null;
  }
}

export interface ReceiptInput {
  operation: MwgOperation;
  scopeRef: string;
  inputs: Record<string, unknown>;
  status: MwgReceiptStatus;
  exitCode: number | null;
  durationMs: number;
  stdout: string | null;
  guideIds: string[];
  errorCode: string | null;
  resolution: ProviderResolution;
  boundedSearchEvidence?: boolean;
}

/** Build a logical receipt: digests over canonical inputs and exact output
   bytes; no wall-clock, no machine identity. */
export function buildReceipt(input: ReceiptInput): MwgReceipt {
  return {
    schema: "forge-astro:mwg-receipt/v1",
    operation: input.operation,
    providerVersion: input.resolution.version ?? "unknown",
    providerIntegrity: input.resolution.integrity ?? "unknown",
    policyDigest: sha256hex(canonicalJson(MWG_POLICY)),
    inputDigest: sha256hex(canonicalJson({ operation: input.operation, scopeRef: input.scopeRef, inputs: input.inputs })),
    scopeRef: input.scopeRef,
    status: input.status,
    exitCode: input.exitCode,
    durationMs: input.durationMs,
    outputDigest: input.stdout !== null && input.stdout.length > 0 ? sha256hex(input.stdout) : null,
    guideIds: [...input.guideIds].sort(),
    errorCode: input.errorCode,
    ...(input.boundedSearchEvidence !== undefined ? { boundedSearchEvidence: input.boundedSearchEvidence } : {}),
  };
}
