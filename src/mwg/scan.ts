/*
<MODULE_CONTRACT>
<purpose>
Scan scope enforcement + candidate register normalization (RFC-0059 Slice C,
contract C04). Scope is explicit and authored-source-only: dependency,
generated, vendor, build-output and secrets-shaped paths are refused, never
silently skipped. Candidates are keyed by hash(rule, path, range, excerpt,
revision) — advisory review items, never automatic fixes.
</purpose>
<CHANGE_SUMMARY><item>RFC-0059: initial.</item></CHANGE_SUMMARY>
*/
import { createHash } from "node:crypto";
import type { ScanFinding } from "./provider.ts";

const REFUSED_SEGMENTS = new Set(["node_modules", "dist", "build", ".astro", ".git", "vendor", ".output", "coverage", ".cache", "generated"]);
/* Exact directory names count too: `secrets` itself, `foo/secrets`, and any
   `.env*` file are refused — descendants included by the trailing slash. */
const SECRET_SHAPED_PATH = /(?:^|\/)(?:\.env(?:\.|$)|secrets?(?:\/|\.|$))/i;
const SCANNABLE_EXTENSIONS = new Set([".astro", ".html", ".css", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"]);

export interface ScopeDecision {
  accepted: string[];
  refused: Array<{ path: string; reason: string }>;
}

function extOf(p: string): string {
  const m = p.match(/\.[^./\\]+$/);
  return m ? m[0].toLowerCase() : "";
}

/** Classify scan scope entries: accept authored-source files only; refuse
   dependency/generated/secrets paths with named reasons. Scope is strictly
   workspace-relative: absolute paths and `..` traversal are refused before
   any filesystem interpretation (OBS-B-1). */
export function classifyScope(paths: string[]): ScopeDecision {
  const accepted: string[] = [];
  const refused: Array<{ path: string; reason: string }> = [];
  for (const raw of paths) {
    /* Normalize separators FIRST — a backslash absolute path must not become
       a slash absolute path after the check (OBS-B-1). */
    const p = raw.replace(/\\/g, "/").replace(/^\.\//, "");
    if (raw.replace(/\\/g, "/").startsWith("/") || p.startsWith("/") || /^[A-Za-z]:(\/|\\)/.test(raw)) {
      refused.push({ path: raw, reason: "absolute path — scope must be workspace-relative" });
      continue;
    }
    /* OBS-B-1: a blanket root scope can never be authored-source-only — its
       descendants include dependency/generated/secrets trees by construction. */
    if (p === "." || p === "") {
      refused.push({ path: raw, reason: "blanket root scope — descendants cannot be enforced authored-source-only; pass explicit directories or files" });
      continue;
    }
    const segments = p.split("/");
    if (segments.includes("..")) {
      refused.push({ path: raw, reason: "`..` traversal — scope must stay inside the workspace" });
      continue;
    }
    const blocked = segments.find((s) => REFUSED_SEGMENTS.has(s));
    if (blocked) {
      refused.push({ path: raw, reason: `excluded segment: ${blocked}` });
      continue;
    }
    if (SECRET_SHAPED_PATH.test(p)) {
      refused.push({ path: raw, reason: "secrets-shaped path" });
      continue;
    }
    const isDirish = !extOf(p);
    if (!isDirish && !SCANNABLE_EXTENSIONS.has(extOf(p))) {
      refused.push({ path: raw, reason: `unsupported extension: ${extOf(p) || "none"}` });
      continue;
    }
    accepted.push(p);
  }
  return { accepted, refused };
}

export interface Candidate {
  key: string;
  ruleId: string;
  path: string;
  line: number | null;
  column: number | null;
  excerpt: string | null;
  message: string;
  guideIds: string[];
}

/** Stable candidate key: hash(rule, path, range, excerpt, revision). */
export function candidateKey(finding: ScanFinding, revision: string): string {
  const input = [finding.ruleId, finding.path, String(finding.line ?? 0), String(finding.column ?? 0), finding.excerpt ?? "", revision].join("\0");
  return createHash("sha256").update(input).digest("hex").slice(0, 20);
}

export function normalizeCandidates(findings: ScanFinding[], revision: string): Candidate[] {
  return findings.map((f) => ({
    key: candidateKey(f, revision),
    ruleId: f.ruleId,
    path: f.path,
    line: f.line,
    column: f.column,
    excerpt: f.excerpt,
    message: f.message,
    guideIds: f.guideIds,
  }));
}
