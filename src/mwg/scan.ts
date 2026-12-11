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

const REFUSED_SEGMENTS = new Set(["node_modules", "dist", "build", ".astro", ".git", "vendor", ".output", "coverage", ".cache", "generated", ".forge", "forge-tmp"]);
/* Exact directory names count too: `secrets` itself, `foo/secrets`, and any
   `.env*` file are refused — descendants included by the trailing slash. */
const SECRET_SHAPED_PATH = /(?:^|\/)(?:\.env(?:\/|\.|$)|secrets?(?:\/|\.|$))/i;
export const SCANNABLE_EXTENSIONS = new Set([".astro", ".html", ".css", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"]);

export interface ScopeDecision {
  accepted: string[];
  refused: Array<{ path: string; reason: string }>;
}

export function extOf(p: string): string {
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
    /* OBS-B-42: `.forge` scratch (provider TMPDIR, evidence tmp) and the
       non-hidden `forge-tmp` scan-staging tree are generated, never authored
       source — scanning either would feed the provider its own staged
       copies; the reserved set carries both. */
    /* OBS-B-20: case-insensitive filesystems alias casing variants onto the
       same excluded directories — NODE_MODULES IS node_modules there, so the
       reserved set applies case-insensitively everywhere (harmless extra
       conservatism on case-sensitive filesystems). */
    /* OBS-B-22: Windows path normalization strips trailing dots and spaces —
       "node_modules." IS node_modules there. Compare the Windows-canonical
       form (lowercase, trailing dots/spaces stripped) so aliases never reach
       the filesystem. Legitimate authored-source directories never end in a
       dot or space, so the stripping is pure conservatism elsewhere. */
    const blocked = segments.find((s) => REFUSED_SEGMENTS.has(s.toLowerCase().replace(/[. ]+$/, "")));
    if (blocked) {
      refused.push({ path: raw, reason: `excluded segment: ${blocked}` });
      continue;
    }
    /* OBS-B-24: Windows-canonical form for the secrets test — trailing
       dots/spaces stripped per segment, so "secrets /file.ts" never aliases
       onto secret descendants on Windows. */
    const canonicalPath = p.split("/").map((seg) => seg.replace(/[. ]+$/, "")).join("/");
    if (SECRET_SHAPED_PATH.test(canonicalPath)) {
      refused.push({ path: raw, reason: "secrets-shaped path" });
      continue;
    }
    /* OBS-A-34 final-round: extension judgment is DEFERRED to filesystem
       inspection in expandScopeEntries — lexically a dotted name may be a
       valid directory (src/components.v2), and refusing here would make
       directory expansion impossible for any suffixed directory. Expansion
       lstats every entry: directories are walked regardless of suffix;
       regular files must still carry a scannable extension (OBS-B-11). */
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

export interface ExpandedScope {
  files: string[];
  refused: Array<{ path: string; reason: string }>;
  truncated: boolean;
}

export const SCAN_EXPANSION_CAP = 2000;

/* Total visited-entry budget across the whole expansion (OBS-H-2): the file
   cap counts ACCEPTED files only, so without a visited budget a broad tree of
   excluded files or empty directories could trigger unbounded readdir/lstat
   work before the provider timeout even starts. Hitting the budget is
   truncation — the scan fails closed, never silently partial. */
export const SCAN_VISITED_CAP = 20000;

/** OBS-B-1: intermediate components of an explicitly passed scope entry are
   never walked by the recursive descent, so each prefix must be lstat-verified
   itself — `src/linkdir/file.html` with `linkdir` a symlink escapes the
   workspace even though the final file lstat is clean. Missing components end
   the check (existence is enforced separately); any symlink refuses. */
export async function scopeComponentsClean(
  entry: string,
  io: { lstat: (p: string) => Promise<{ isSymbolicLink: boolean }> },
): Promise<boolean> {
  const parts = entry.split("/");
  let cur = "";
  for (const part of parts) {
    cur = cur ? `${cur}/${part}` : part;
    try {
      const st = await io.lstat(cur);
      if (st.isSymbolicLink) return false;
    } catch {
      return true; // missing component — existence is enforced by the caller
    }
  }
  return true;
}

/** Expand validated scope entries to concrete files BEFORE the provider sees
   them (OBS-B-1): directory inputs are walked recursively through the
   workspace port; every descendant re-passes classifyScope exclusion rules;
   symlinks are never descended nor passed (lstat-verified). The pin receives
   only authored-source FILES — never a directory it could walk unchecked. */
export async function expandScopeEntries(
  entries: string[],
  io: {
    readdir: (dir: string) => Promise<{ name: string; isFile: boolean; isDirectory: boolean }[]>;
    lstat: (p: string) => Promise<{ isSymbolicLink: boolean; isFile: boolean; isDirectory: boolean }>;
    /** OBS-H-2 round-11: bounded streaming enumeration is REQUIRED — the
       unbounded-readdir fallback materialized gigantic directories before the
       budget applied. Hosts without the port fail closed at the command. */
    readdirBounded: (dir: string, maxEntries: number) => Promise<{ entries: { name: string; isFile: boolean; isDirectory: boolean }[]; truncated: boolean }>;
  },
  cap: number = SCAN_EXPANSION_CAP,
): Promise<ExpandedScope> {
  const files: string[] = [];
  const refused: Array<{ path: string; reason: string }> = [];
  let truncated = false;
  let visited = 0;
  const walk = async (dir: string, depth: number): Promise<void> => {
    if (files.length >= cap || depth > 12) {
      truncated = true;
      return;
    }
    /* OBS-H-2 round-10: compute the budget BEFORE enumerating; on hosts with
       streaming enumeration the directory read itself is bounded. */
    const preBudgetLeft = Math.min(cap - files.length, SCAN_VISITED_CAP - visited);
    if (preBudgetLeft <= 0) {
      truncated = true;
      return;
    }
    let items: { name: string; isFile: boolean; isDirectory: boolean }[] = [];
    try {
      const page = await io.readdirBounded(dir, preBudgetLeft);
      items = page.entries;
      if (page.truncated) truncated = true;
    } catch {
      refused.push({ path: dir, reason: "unreadable directory" });
      return;
    }
    /* OBS-H-2 round-9: bound per-directory processing BEFORE iterating —
       the port materializes the entry array, but plugin-side work (lstat,
       recursion) never exceeds the remaining budget even for one huge flat
       directory. Residual documented honestly: port-internal enumeration
       memory for a single gigantic directory is the SDK port's contract. */
    const budgetLeft = Math.min(cap - files.length, SCAN_VISITED_CAP - visited);
    if (budgetLeft <= 0) {
      truncated = true;
      return;
    }
    if (items.length > budgetLeft) {
      truncated = true;
      items = items.slice(0, budgetLeft);
    }
    for (const item of items) {
      visited += 1;
      if (files.length >= cap || visited >= SCAN_VISITED_CAP) {
        truncated = true;
        return;
      }
      const rel = `${dir}/${item.name}`;
      /* Exclusion rules apply to every descendant segment — a generated or
         secrets subtree inside an accepted directory is still refused. */
      const check = classifyScope([rel]);
      if (check.accepted.length === 0) {
        if (check.refused.length > 0 && !item.isDirectory) refused.push({ path: rel, reason: check.refused[0]!.reason });
        continue;
      }
      let st: { isSymbolicLink: boolean; isFile: boolean; isDirectory: boolean } | null = null;
      try {
        st = await io.lstat(rel);
      } catch {
        st = null;
      }
      /* OBS-A-31: an unclassifiable enumerated descendant is REFUSED coverage,
         never silently omitted — silent omission lets a vanished or unreadable
         entry disappear from the scan while coverage still reports success. */
      if (st === null) {
        refused.push({ path: rel, reason: "unclassifiable entry — lstat failed during expansion" });
        continue;
      }
      if (st.isSymbolicLink) {
        refused.push({ path: rel, reason: "symlink — scan scope follows no links" });
        continue;
      }
      if (st.isDirectory) {
        await walk(rel, depth + 1);
      } else if (st.isFile) {
        /* OBS-B-11: regular files re-pass the extension allowlist — an
           extensionless or unsupported file inside an accepted directory is
           refused, never scanned. */
        if (!SCANNABLE_EXTENSIONS.has(extOf(rel))) {
          refused.push({ path: rel, reason: `unsupported extension in expansion: ${extOf(rel) || "none"}` });
          continue;
        }
        files.push(rel);
      } else {
        /* OBS-A-67 round-15: special files (FIFO/socket/device — neither
           regular file nor directory) are REFUSED coverage, never silently
           omitted — silent omission disappears them from honest coverage. */
        refused.push({ path: rel, reason: "special file — scan scope admits regular files and directories only" });
      }
    }
  };
  for (const entry of entries) {
    /* OBS-B-1: every intermediate component of an explicit entry must be
       symlink-free before any descent or acceptance. */
    if (!(await scopeComponentsClean(entry, io))) {
      refused.push({ path: entry, reason: "symlinked path component — scan scope follows no links" });
      continue;
    }
    visited += 1;
    if (visited >= SCAN_VISITED_CAP) {
      truncated = true;
      break;
    }
    let st: { isSymbolicLink: boolean; isFile: boolean; isDirectory: boolean } | null = null;
    try {
      st = await io.lstat(entry);
    } catch {
      st = null;
    }
    if (st === null) {
      refused.push({ path: entry, reason: "scope entry does not exist" });
      continue;
    }
    if (st.isSymbolicLink) {
      refused.push({ path: entry, reason: "symlink — scan scope follows no links" });
      continue;
    }
    if (st.isDirectory) {
      await walk(entry, 0);
    } else if (st.isFile) {
      if (!SCANNABLE_EXTENSIONS.has(extOf(entry))) {
        refused.push({ path: entry, reason: `unsupported extension: ${extOf(entry) || "none"}` });
        continue;
      }
      /* OBS-A-32: explicit files count against the SAME cap as expanded ones —
         an over-cap explicit scope must truncate, never silently stage an
         oversized input set. */
      if (files.length >= cap) {
        truncated = true;
        break;
      }
      files.push(entry);
    } else {
      /* OBS-A-67 round-15: special files are refused, never silently omitted —
         same honest-coverage doctrine as the descendant branch above. */
      refused.push({ path: entry, reason: "special file — scan scope admits regular files and directories only" });
    }
  }
  return { files: [...new Set(files)].sort(), refused, truncated };
}
