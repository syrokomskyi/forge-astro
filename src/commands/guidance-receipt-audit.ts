/*
<MODULE_CONTRACT>
<purpose>
astro.guidance.receipt.audit (RFC-0059 amendment, OBS-D-5) — the historical
receipt verifier. The live gate certifies the working episode; this command
verifies the COMMITTED evidence chain: a receipt introduced in commit C is
well-formed historical evidence iff its revision equals rev-parse(C^). The
check is non-self-referential and verifiable at any later time. Uncommitted
receipts are live-episode artifacts — reported, never violations.
</purpose>
<CHANGE_SUMMARY><item>RFC-0059 round-5: initial implementation.</item></CHANGE_SUMMARY>
*/
import type { CommandModule, PluginContext } from "@warpgogol/forge/sdk";
import { RECEIPT_DIR } from "../mwg/receipt.ts";

interface AuditEntry {
  path: string;
  introducingCommit: string | null;
  parentOfIntroducing: string | null;
  receiptRevision: string | null;
  consistent: boolean;
  note: string;
}

export const command: CommandModule = {
  id: "astro.guidance.receipt.audit",
  scope: "workspace",
  description: "Verify committed guidance receipts against their introducing commit's parent (historical invariant)",
  topology: { controlPlane: "require-product", productTargeting: "context", reason: "product-shaped Astro/MWG command: pass --product <id> at the business control plane" },
  flags: {},
  reads: ["docs/guidance/receipts"],
  writes: [],
  async run(ctx: PluginContext, _args: Record<string, unknown>) {
    /* OBS-B-45: ancestor validation precedes ANY enumeration — list follows
       symlinks and eagerly materializes, so a symlinked store would expose an
       outside directory listing before a later check could refuse. */
    for (const ancestor of [RECEIPT_DIR.split("/")[0]!, RECEIPT_DIR.split("/").slice(0, 2).join("/"), RECEIPT_DIR]) {
      try {
        const st = await ctx.workspace.lstat(ancestor);
        if (st.isSymbolicLink || !st.isDirectory) {
          return {
            status: "fail" as const,
            violations: [{ ruleId: "MWG-AUDIT-04", message: `receipt store ancestor ${ancestor} is not a stable real directory — audit reads would follow redirects, fail-closed`, severity: "blocking" as const }],
          };
        }
      } catch (err) {
        /* OBS-B-45: only a confirmed ENOENT-shaped absence continues — any
           other lstat failure means the store shape is UNVERIFIABLE, and
           enumerating it would expose unvalidated paths. Fail closed. */
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
          return {
            status: "fail" as const,
            violations: [{ ruleId: "MWG-AUDIT-04", message: `receipt store ancestor ${ancestor} unverifiable (non-ENOENT lstat failure) — audit cannot validate the store shape, fail-closed`, severity: "blocking" as const }],
          };
        }
      }
    }
    let entries: string[] = [];
    let listFailed = false;
    try {
      entries = await ctx.workspace.list(RECEIPT_DIR);
    } catch {
      listFailed = true;
    }
    /* OBS-A-15: unreadable evidence store is never an empty success — the
       audit cannot verify what it cannot enumerate. */
    if (listFailed) {
      return {
        status: "fail" as const,
        violations: [{ ruleId: "MWG-AUDIT-04", message: "receipt store unreadable — audit cannot verify history, failing closed", severity: "blocking" as const }],
      };
    }
    const jsonEntries = entries.filter((e) => e.endsWith(".json"));
    const results: AuditEntry[] = [];
    const violations: Array<{ ruleId: string; message: string; severity: "blocking" | "advisory"; file?: string }> = [];
    /* OBS-B-40: the audit's verification direction must be as honest as the
       gate's — symlink-following reads let a symlinked receipt directory or
       receipt file substitute outside bytes for committed evidence. Validate
       the ancestor chain and read through the no-follow port; hosts without
       it cannot audit honestly and fail closed. */
    if (typeof ctx.workspace.readFileBytesNoFollow !== "function") {
      return {
        status: "fail" as const,
        violations: [{ ruleId: "MWG-AUDIT-04", message: "workspace port lacks readFileBytesNoFollow — audit cannot bind receipt bytes to validated paths, fail-closed", severity: "blocking" as const }],
      };
    }

    for (const entry of jsonEntries) {
      const path = `${RECEIPT_DIR}/${entry}`;
      let receiptRevision: string | null = null;
      /* OBS-B-40: the bytes read here are the ONLY bytes the audit ever
         consults for this receipt — a symlink-following re-read afterwards
         could be swapped into outside content between the two reads. */
      let currentBytes: string | null = null;
      try {
        const bytes = await ctx.workspace.readFileBytesNoFollow(path);
        currentBytes = Buffer.from(bytes).toString("utf8");
        const parsed = JSON.parse(currentBytes) as Record<string, unknown>;
        receiptRevision = typeof parsed["revision"] === "string" ? parsed["revision"] : null;
      } catch {
        violations.push({ ruleId: "MWG-AUDIT-03", message: `unparseable committed receipt ${path}`, severity: "blocking", file: path });
        continue;
      }
      /* OBS-A-22: the immutability check compares the no-follow-read CURRENT
         bytes against the blob at the introducing commit — no second read. */
      /* The commit that introduced this exact file path. */
      let introducing: string | null = null;
      let gitFailed = false;
      try {
        introducing = (await ctx.git.exec(["log", "--diff-filter=A", "--format=%H", "-n", "1", "--", path])).trim() || null;
      } catch {
        gitFailed = true;
      }
      /* OBS-A-15: a failed git lookup is unverifiable history, never silently
         "uncommitted" — fail closed with a named violation. */
      if (gitFailed) {
        violations.push({ ruleId: "MWG-AUDIT-02", message: `git history lookup failed for ${path} — historical evidence unverifiable`, severity: "blocking", file: path });
        continue;
      }
      if (!introducing) {
        results.push({ path, introducingCommit: null, parentOfIntroducing: null, receiptRevision, consistent: true, note: "uncommitted or untracked — live-episode artifact, outside historical audit scope" });
        continue;
      }
      /* OBS-A-20: rev-list --parents distinguishes a CONFIRMED root commit
         (output carries the commit alone) from a failed lookup (nonzero exit)
         in a single invocation — rev-parse <c>^ cannot. */
      let parent: string | null = null;
      let parentFailed = false;
      let isRoot = false;
      try {
        const line = (await ctx.git.exec(["rev-list", "--parents", "-n", "1", introducing])).trim();
        const parts = line.split(/\s+/).filter(Boolean);
        if (parts.length === 0 || parts[0] !== introducing) {
          parentFailed = true;
        } else if (parts.length === 1) {
          isRoot = true;
        } else {
          parent = parts[1] ?? null;
        }
      } catch {
        parentFailed = true;
      }
      if (parentFailed) {
        violations.push({ ruleId: "MWG-AUDIT-02", message: `parent resolution failed for ${path} introducing commit — historical evidence unverifiable`, severity: "blocking", file: path });
        continue;
      }
      if (isRoot) parent = null;
      /* Root-commit edge: a receipt committed in the very first commit carries
         the pre-history null revision expectation — treated as inconsistent
         unless revision is null. */
      /* OBS-A-22: immutability verification — the receipt bytes at the
         introducing commit must equal the current worktree bytes exactly.
         Receipts are write-once evidence: any post-introduction edit is
         tampering, whether or not the revision binding still holds. */
      /* OBS-A-22 round-10: unreadable current content is never a skipped
         comparison — the audit fails closed. */
      if (currentBytes === null) {
        violations.push({ ruleId: "MWG-AUDIT-02", message: `current receipt bytes unreadable for ${path} — immutability unverifiable`, severity: "blocking", file: path });
        continue;
      }
      {
        /* OBS-A-22 round-11: UTF-8-decoded STRING comparison is not byte
           equality — distinct byte sequences can decode to the same string
           (invalid UTF-8 collapses to U+FFFD). Byte identity is established
           through git's own object model instead: rev-parse yields the
           introducing blob id, hash-object digests the current worktree bytes
           with the same conversion semantics git applies at commit time.
           Identical object ids == byte-identical evidence as git tracks it. */
        let blobSha: string | null = null;
        let workSha: string | null = null;
        try {
          blobSha = (await ctx.git.exec(["rev-parse", `${introducing}:${path}`])).trim() || null;
        } catch {
          blobSha = null;
        }
        /* OBS-A-23: hash the worktree file with the SAME path-aware clean-filter
           semantics git applied when committing it — plain hash-object can
           disagree with the stored blob in autocrlf/filtered checkouts even
           for an untouched file (false positive), while --path reproduces the
           exact conversion pipeline of the introducing commit. */
        try {
          workSha = (await ctx.git.exec(["hash-object", `--path=${path}`, "--", path])).trim() || null;
        } catch {
          workSha = null;
        }
        if (blobSha === null || workSha === null) {
          violations.push({ ruleId: "MWG-AUDIT-02", message: `object identity unresolvable for ${path} — immutability unverifiable, fail-closed`, severity: "blocking", file: path });
          continue;
        }
        if (blobSha !== workSha) {
          violations.push({
            ruleId: "MWG-AUDIT-05",
            message: `receipt ${path} bytes differ from the blob at its introducing commit — immutable evidence was modified after introduction`,
            severity: "blocking",
            file: path,
          });
          continue;
        }
      }
      const consistent = parent !== null ? receiptRevision === parent : receiptRevision === null;
      results.push({ path, introducingCommit: introducing, parentOfIntroducing: parent, receiptRevision, consistent, note: consistent ? "historical invariant holds" : "revision does not match the introducing commit's parent" });
      if (!consistent) {
        violations.push({
          ruleId: "MWG-AUDIT-01",
          message: `receipt ${path} records revision ${receiptRevision?.slice(0, 12) ?? "null"} but was introduced in ${introducing.slice(0, 12)} whose parent is ${parent?.slice(0, 12) ?? "none"} — fabricated or transplanted historical evidence`,
          severity: "blocking",
          file: path,
        });
      }
    }
    const committed = results.filter((r) => r.introducingCommit !== null);
    return {
      status: violations.length > 0 ? ("fail" as const) : ("pass" as const),
      violations,
      data: {
        audited: committed.length,
        uncommitted: results.length - committed.length,
        inconsistent: violations.length,
        entries: results,
      },
    };
  },
};
export default command;
