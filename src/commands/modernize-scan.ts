/*
<MODULE_CONTRACT>
<purpose>
astro.modernize.scan (RFC-0059 Slice C) — explicit-scope modernization scan over
the pinned provider's legacy-scan. Authored-source-only scope enforcement;
honest coverage accounting (scanned/skipped/active-rule counts, partial
coverage surfaced). Output is an advisory candidate register — review items
keyed by stable hash, never automatic fixes, never a quality pass.
</purpose>
<CHANGE_SUMMARY><item>RFC-0059: initial.</item></CHANGE_SUMMARY>
*/
import { createHash, randomBytes } from "node:crypto";
import type { CommandModule, PluginContext } from "@warpgogol/forge/sdk";
import { resolveProvider, bindProviderIntegrity, spawnProvider, parseScanOutput, buildReceipt } from "../mwg/provider.ts";
import { checkScopeRef } from "../mwg/privacy.ts";
import { persistReceipt, persistOutputEvidence } from "../mwg/receipt.ts";
import { classifyScope, expandScopeEntries, normalizeCandidates } from "../mwg/scan.ts";
import { MWG_POLICY } from "../mwg/types.ts";

export const command: CommandModule = {
  id: "astro.modernize.scan",
  scope: "workspace",
  description: "Modernization scan over pinned legacy-scan: advisory candidate register",
  topology: { controlPlane: "require-product", productTargeting: "context", reason: "product-shaped Astro/MWG command: pass --product <id> at the business control plane" },
  flags: {
    scope: { kind: "string", required: true, description: "comma-separated workspace-relative authored-source paths" },
  },
  /* reads: the pinned provider package plus the caller-supplied scan scope.
     OBS-C-7: the metadata contract has no dynamic-glob form, so the honest
     conservative declaration is the whole-workspace ceiling — exact scope
     enforcement happens at runtime through classifyScope/expansion, which
     never let the provider see anything but validated authored-source files. */
  reads: ["node_modules/modern-web-guidance/**", "node_modules/.pnpm/**", ".mwgrc", "**/*"],
  writes: ["docs/guidance/receipts", "docs/guidance/evidence", ".forge/tmp/mwg", "forge-tmp"],
  /* OBS-C-23 final-round-4: writing commands must declare mutation so the
     CLI bridge carries it into generated agent tools (destructiveHint). */
  mutatesState: true,
  envInputs: [
    { name: "PATH", required: true },
    { name: "LANG", required: false },
    { name: "LC_ALL", required: false },
    { name: "LC_CTYPE", required: false },
  ],
  async run(ctx: PluginContext, args: Record<string, unknown>) {
    const rawScope = args["scope"];
    const scopeList = Array.isArray(rawScope) ? rawScope.filter((x): x is string => typeof x === "string") : typeof rawScope === "string" ? rawScope.split(",").map((s) => s.trim()).filter(Boolean) : [];
    if (scopeList.length === 0) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-SCOPE-01", message: "explicit scan scope required — pass --scope <path,…>; blanket repository scans are refused", severity: "blocking" as const }] };
    }
    /* OBS-B-12 round-8: scope hygiene runs BEFORE any classification,
       expansion, or filesystem access — an invalid scope never reaches the
       filesystem nor error interpolation. */
    for (const entry of scopeList) {
      const pre = checkScopeRef(entry);
      if (!pre.ok) {
        return { status: "fail" as const, violations: [{ ruleId: "MWG-PRIVACY-02", message: `scan scope entry refused: ${pre.reason}`, severity: "blocking" as const }] };
      }
    }
    const decision = classifyScope(scopeList);
    if (decision.accepted.length === 0) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-SCOPE-02", message: `scope empty after enforcement: ${decision.refused.map((r) => `${r.path} (${r.reason})`).join("; ")}`, severity: "blocking" as const }] };
    }
    /* OBS-H-2 round-11: fail closed on hosts without streaming bounded
       enumeration — the unbounded fallback materialized gigantic directories
       in memory before any budget applied. */
    if (typeof ctx.workspace.readdirBounded !== "function") {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-SCOPE-06", message: "host workspace port lacks readdirBounded — bounded scan expansion impossible, fail-closed (requires forge >=11.3.0)", severity: "blocking" as const }] };
    }
    /* OBS-B-1: directories never reach the provider — expand to validated
       files with per-descendant exclusion enforcement and symlink refusal. */
    const expansion = await expandScopeEntries(decision.accepted, {
      readdir: (d) => ctx.workspace.readdir(d),
      lstat: (p) => ctx.workspace.lstat(p),
      readdirBounded: (d: string, maxEntries: number) => ctx.workspace.readdirBounded!(d, maxEntries),
    });
    if (expansion.files.length === 0) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-SCOPE-03", message: `scope expands to zero authored-source files: ${[...decision.refused, ...expansion.refused].map((r) => `${r.path} (${r.reason})`).join("; ") || "empty directories"}`, severity: "blocking" as const }] };
    }
    if (expansion.truncated) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-SCOPE-04", message: "scope exceeds the expansion cap — narrow it to explicit directories; blanket scans are refused by design", severity: "blocking" as const }] };
    }
    const resolution = resolveProvider();
    if (!resolution.ok || !resolution.binPath) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-PROVIDER-01", message: resolution.error ?? "provider unresolvable", severity: "blocking" as const }] };
    }
    if (!(await bindProviderIntegrity(ctx, resolution))) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-PROVIDER-02", message: "provider executable bytes unreadable through the workspace port — integrity unbindable, fail-closed", severity: "blocking" as const }] };
    }
    const scopeRef = decision.accepted.join(",");
    /* OBS-B-12: the scan scopeRef is persisted verbatim into receipts and
       reaches provider argv-derived artifacts — it passes the same hygiene
       classes as every other scopeRef before any use. */
    const scopeRefCheck = checkScopeRef(scopeRef);
    if (!scopeRefCheck.ok) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-PRIVACY-02", message: `scan scope refused: ${scopeRefCheck.reason}`, severity: "blocking" as const }] };
    }
    /* OBS-D-7: the receipt must bind WHAT was scanned, not only which paths
       were requested — digest every expanded file's bytes before the scan and
       re-verify after: content digests enter the receipt inputs (hence the
       inputDigest), and a mid-scan content change is an input race. */
    /* OBS-D-8: digest raw BYTES, never decoded strings — lossy UTF-8 decode
       equality must never mask a byte-level content change. */
    const digestOf = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
    const fileDigestsBefore: Record<string, string> = {};
    /* OBS-B-25 round-16: bytes must be bound to the validated path — the
       read itself goes through the symlink-proof nofollow primitive. A host
       lacking it cannot stage scan inputs safely; the scan fails closed. */
    if (typeof ctx.workspace.readFileBytesNoFollow !== "function") {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-SCOPE-09", message: "workspace port lacks readFileBytesNoFollow — scan inputs cannot be bound to validated paths, fail-closed", severity: "blocking" as const }] };
    }
    const fileBytes = new Map<string, Uint8Array>();
    let contentReadable = true;
    /* OBS-A-37 final-round-4: byte caps BEFORE retention — the read loop
       runs before the provider timeout starts, so unbounded buffers can
       exhaust memory ahead of any timeout. Per-file and aggregate caps
       fail closed; authored sources are small by nature. */
    const SCAN_FILE_BYTES_CAP = 1024 * 1024;
    const SCAN_AGGREGATE_BYTES_CAP = 20 * 1024 * 1024;
    let aggregateBytes = 0;
    let bytesCapped: string | null = null;
    for (const f of expansion.files) {
      try {
        const bytes = await ctx.workspace.readFileBytesNoFollow(f);
        if (bytes.length > SCAN_FILE_BYTES_CAP) {
          bytesCapped = `${f} exceeds per-file cap (${bytes.length} > ${SCAN_FILE_BYTES_CAP})`;
          break;
        }
        aggregateBytes += bytes.length;
        if (aggregateBytes > SCAN_AGGREGATE_BYTES_CAP) {
          bytesCapped = `aggregate scan bytes exceed cap (${aggregateBytes} > ${SCAN_AGGREGATE_BYTES_CAP})`;
          break;
        }
        fileBytes.set(f, bytes);
        fileDigestsBefore[f] = digestOf(bytes);
      } catch {
        contentReadable = false;
        break;
      }
    }
    if (bytesCapped !== null) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-SCOPE-13", message: `scan input byte cap exceeded: ${bytesCapped} — unbounded buffers never accumulate ahead of the provider timeout, fail-closed`, severity: "blocking" as const }] };
    }
    if (!contentReadable) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-SCOPE-05", message: "expanded scan files unreadable as stable regular files through the nofollow port — content binding impossible, fail-closed", severity: "blocking" as const }] };
    }
    /* OBS-B-25: TOCTOU elimination — the provider never reads the original
       paths. The byte-verified inputs are staged verbatim as workspace-owned
       regular files under forge-tmp/mwg/scan-stage and ONLY those copies
       reach argv. Replacing an original with a symlink mid-operation cannot
       redirect what the provider scans: the bytes it sees are exactly the
       bytes the receipt digests, by construction. */
    /* OBS-B-26: the staging directory is unique per operation — a pre-planted
       symlink cannot predict the path — and every ancestor component is
       verified symlink-free before any write. writeFileBytes follows symlinks,
       so unpredictability plus ancestor validation is the control; a symlinked
       destination inside a fresh directory cannot pre-exist. */
    const stageId = `${Date.now().toString(36)}-${randomBytes(12).toString("hex")}`;
    /* T07 consumer certification (2026-12-12): the pinned provider silently
       skips scan targets under ANY dot-prefixed path component inside a
       project tree — staging under .forge/tmp/ made every scan report
       scannedFileCount 0 in real consumers, which coverage honesty then
       correctly refused as INVALID_OUTPUT. Staging therefore lives in the
       non-hidden reserved forge-tmp/ tree: the path shape is a hard
       invariant (no dot-prefixed segment, ever), pinned by regression test.
       The provider's own TMPDIR stays confined under .forge/tmp/mwg — only
       scan-target paths are filtered by the pin, not its scratch writes. */
    const STAGE_DIR = `forge-tmp/mwg/scan-stage/${stageId}`;
    const extOf = (p: string) => {
      const m = p.match(/\.[^./\\]+$/);
      return m ? m[0] : "";
    };
    let stageChainClean = true;
    for (const rel of ["forge-tmp", "forge-tmp/mwg", "forge-tmp/mwg/scan-stage"]) {
      try {
        const st = await ctx.workspace.lstat(rel);
        if (st.isSymbolicLink) {
          stageChainClean = false;
          break;
        }
      } catch {
        /* missing — created as a real directory by writeFileBytes parents */
      }
    }
    if (!stageChainClean) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-SCOPE-08", message: "staging ancestor chain carries a symlinked component — snapshot isolation unverifiable, refused fail-closed", severity: "blocking" as const }] };
    }
    const stagedToOriginal = new Map<string, string>();
    const stagedFiles: string[] = [];
    let stagingFailed = false;
    /* OBS-B-27 round-18: the ancestor chain is re-validated immediately before
       EVERY write, narrowing the swap-and-escape window to the microseconds of
       one port write. Pure userland cannot close it entirely — writeFileBytes
       follows symlinks and Node exposes no dirfd-pinned exclusive create; the
       post-write no-follow digest verification below additionally guarantees
       redirected bytes are never SCANNED. Documented residual, narrowest
       feasible without a native primitive. */
    const stageAncestors = ["forge-tmp", "forge-tmp/mwg", "forge-tmp/mwg/scan-stage", STAGE_DIR];
    const stageChainStillClean = async (): Promise<boolean> => {
      for (const rel of stageAncestors) {
        try {
          const st = await ctx.workspace.lstat(rel);
          if (st.isSymbolicLink) return false;
          if (!st.isDirectory && rel !== STAGE_DIR) return false;
        } catch {
          /* missing — created as a real directory by the write itself */
        }
      }
      return true;
    };
    /* OBS-B-56 final-round-4: every scan removes ONLY its own invocation
       staging directory in a finally path — success and failure alike.
       Removal is refused when any chain component is symlinked or missing:
       recursing through a swapped symlink could delete outside bytes, so
       leaving artifacts is the safer failure mode. Best-effort hygiene —
       cleanup failure never masks the scan outcome. */
    const cleanupStage = async (): Promise<void> => {
      try {
        for (const rel of ["forge-tmp", "forge-tmp/mwg", "forge-tmp/mwg/scan-stage", STAGE_DIR]) {
          const st = await ctx.workspace.lstat(rel);
          if (st.isSymbolicLink || !st.isDirectory) return;
        }
        if (typeof ctx.workspace.rm === "function") await ctx.workspace.rm(STAGE_DIR, { recursive: true });
        /* OBS-X-1 round-1 review note: empty scan-stage/mwg parent shells
           are ACCEPTED cosmetic residue — the port exposes no rmdir primitive
           (fs.rm non-recursive refuses even empty directories), and recursive
           removal of parents could delete a concurrent scan's live staging.
           The shells are git-invisible through the self-ignoring .gitignore
           and formatter-invisible through the host prettierignore fixed
           entry, so the residue is filesystem-only and documented. A future
           rmdir port primitive can revisit exact pruning deliberately. */
      } catch {
        /* absent chain or port refusal — nothing safe to remove */
      }
    };
    /* OBS-X-1 remediation round-1: seed forge-tmp/.gitignore with `*` once per
       scan so the tree is git-invisible in every consumer without mutating
       consumer-authored ignore files. gitignore wildcards match dotfiles too,
       so the shell hides even itself; crash residue never noise-pollutes git
       status. Non-fatal by design — hygiene must never decide the scan. */
    try {
      const giChainClean = await stageChainStillClean();
      if (giChainClean && typeof ctx.workspace.writeFileBytesExclusive === "function") {
        await ctx.workspace.writeFileBytesExclusive("forge-tmp/.gitignore", new TextEncoder().encode("*\n"));
      }
    } catch {
      /* already seeded by an earlier scan or unwritable — either is fine */
    }
    let spawned: Awaited<ReturnType<typeof spawnProvider>> | null = null;
    let revisionBefore: string | null = null;
    try {
    for (let i = 0; i < expansion.files.length; i++) {
      const original = expansion.files[i]!;
      const staged = `${STAGE_DIR}/${i}${extOf(original)}`;
      try {
        if (!(await stageChainStillClean())) {
          stagingFailed = true;
          break;
        }
        /* OBS-B-27 round-19: exclusive no-follow creation — the staged file
           cannot pre-exist and a symlinked final component refuses. Combined
           with the unique unpredictable directory, per-write ancestor
           revalidation, and post-write digest verification, the remaining
           escape surface is the documented ancestor-swap microsecond window. */
        /* OBS-B-35: the exclusive write is REQUIRED — a writeFileBytes
           fallback follows symlinks and can overwrite an external target,
           silently degrading the whole staging discipline. */
        if (typeof ctx.workspace.writeFileBytesExclusive !== "function") {
          throw new Error("exclusive write primitive unavailable");
        }
        await ctx.workspace.writeFileBytesExclusive(staged, fileBytes.get(original)!);
      } catch {
        stagingFailed = true;
        break;
      }
      stagedToOriginal.set(staged, original);
      stagedFiles.push(staged);
    }
    if (stagingFailed) {
      return { status: "fail" as const, violations: [{ ruleId: "MWG-SCOPE-07", message: "scan staging failed — byte-verified input snapshot unwritable through the workspace port, fail-closed", severity: "blocking" as const }] };
    }
    /* OBS-B-27: writeFileBytes follows symlinks — a concurrent ancestor swap
       after the one-time chain check could redirect staged bytes outside the
       workspace. Every staged copy is therefore re-read through the
       symlink-proof nofollow primitive and digest-compared against the source
       bytes BEFORE the provider ever sees the path. A redirected or incoherent
       write surfaces as a digest mismatch or a nofollow refusal — the scan
       fails closed and never scans outside bytes. The ancestor chain is also
       re-validated after staging, narrowing the swap window further. */
    for (const rel of ["forge-tmp", "forge-tmp/mwg", "forge-tmp/mwg/scan-stage", STAGE_DIR]) {
      try {
        const st = await ctx.workspace.lstat(rel);
        if (st.isSymbolicLink || !st.isDirectory) {
          return { status: "fail" as const, violations: [{ ruleId: "MWG-SCOPE-10", message: `staging ancestor ${rel} is not a stable directory after writes — concurrent swap suspected, fail-closed`, severity: "blocking" as const }] };
        }
      } catch {
        return { status: "fail" as const, violations: [{ ruleId: "MWG-SCOPE-10", message: `staging ancestor ${rel} unverifiable after writes — fail-closed`, severity: "blocking" as const }] };
      }
    }
    for (const staged of stagedFiles) {
      const original = stagedToOriginal.get(staged)!;
      try {
        const stagedBytes = await ctx.workspace.readFileBytesNoFollow(staged);
        const st = await ctx.workspace.lstat(staged);
        if (st.isSymbolicLink || !st.isFile || digestOf(stagedBytes) !== digestOf(fileBytes.get(original)!)) {
          return { status: "fail" as const, violations: [{ ruleId: "MWG-SCOPE-11", message: `staged copy ${staged} failed byte-verification — write redirection or incoherent port, fail-closed`, severity: "blocking" as const }] };
        }
      } catch {
        return { status: "fail" as const, violations: [{ ruleId: "MWG-SCOPE-11", message: `staged copy ${staged} unreadable as a stable regular file — fail-closed`, severity: "blocking" as const }] };
      }
    }
    /* OBS-D-6: episode binding captured before AND after — a concurrent
       commit mid-operation straddles two episodes and cannot produce
       SUCCESS evidence for either. */
    try {
      revisionBefore = (await ctx.git.exec(["rev-parse", "HEAD"])).trim() || null;
    } catch {
      revisionBefore = null;
    }
    spawned = await spawnProvider(ctx, resolution.binPath, ["legacy-scan", ...stagedFiles, "--json"], MWG_POLICY.timeoutMs["legacy-scan"]);
    /* OBS-B-57 final-round-4: staged bytes re-verified AFTER the provider
       run — a concurrent writer mutating staged copies mid-scan means the
       provider scanned bytes other than the receipt-bound digests record.
       Any mismatch or unreadability is MWG-SCOPE-12, fail-closed. */
    for (const staged of stagedFiles) {
      const original = stagedToOriginal.get(staged)!;
      try {
        const afterBytes = await ctx.workspace.readFileBytesNoFollow(staged);
        if (digestOf(afterBytes) !== fileDigestsBefore[original]) {
          return { status: "fail" as const, violations: [{ ruleId: "MWG-SCOPE-12", message: `staged input mutated during provider execution — scanned bytes diverge from receipt-bound digests, fail-closed`, severity: "blocking" as const }] };
        }
      } catch {
        return { status: "fail" as const, violations: [{ ruleId: "MWG-SCOPE-12", message: `staged input unverifiable after provider execution — fail-closed`, severity: "blocking" as const }] };
      }
    }
    } finally {
      await cleanupStage();
    }
    const report = spawned.overlimit ? null : parseScanOutput(spawned.stdout);
    const status = spawned.refused ? "POLICY_DENIED" : spawned.timedOut ? "TIMEOUT" : spawned.overlimit || spawned.lossyDecode ? "INVALID_OUTPUT" : report === null ? "INVALID_OUTPUT" : "SUCCESS";
    /* Revision binding for candidate keys: the workspace revision is evidence
       context; fall back to content-only keys when unresolvable. */
    let revision = "unknown";
    try {
      revision = (await ctx.git.exec(["rev-parse", "HEAD"])).trim() || "unknown";
    } catch {
      revision = "unknown";
    }
    /* OBS-C-16 round-15: every finding path must name a STAGED file the
       provider was actually given — anything else is fabrication-shaped. */
    const stagedSet = new Set(stagedFiles);
    const rawFindings = report ? report.findings : [];
    const outOfScopeFindings = rawFindings.filter((f) => !stagedSet.has(f.path));
    const outputScopeSafe = outOfScopeFindings.length === 0;
    /* OBS-A-60 round-10: candidate keys derive from the ORIGINAL workspace
       path — remap before normalizeCandidates so keys are stable across
       invocations and coherent with returned paths. Keys from random
       per-invocation stage paths are unstable and irreproducible. */
    const remappedFindings = outputScopeSafe
      ? rawFindings.map((f) => ({ ...f, path: stagedToOriginal.get(f.path) ?? f.path }))
      : [];
    const trustedCandidates = outputScopeSafe ? normalizeCandidates(remappedFindings, revision) : [];
    /* OBS-A-25: coverage claims must reconcile with the inputs the provider
       was given — targets entries must be strings naming staged files and
       scannedFileCount can never exceed the input count. Inconsistent
       coverage accounting is fabrication-shaped, never a successful scan. */
    let coverageConsistent = true;
    if (report) {
      /* OBS-A-25 round-17: exact reconciliation. Empirically characterized
         against the pinned 1.0.4 binary: `targets` echoes every input path
         and `scannedFileCount` counts files actually scanned; every extension
         the expansion accepts (.astro/.html/.css/.js/.jsx/.ts/.tsx/.mjs/.cjs/
         .vue/.svelte) IS scanned — verified 11/11 against the pin — so a
         legitimate scan always satisfies exact equality. A target set that
         omits a staged input, carries extras or duplicates, or a count below
         the staged size means coverage the evidence claims never happened. */
      if (report.targets.length !== stagedFiles.length) {
        coverageConsistent = false;
      } else if (new Set(report.targets).size !== report.targets.length) {
        coverageConsistent = false;
      } else if (!report.targets.every((t) => stagedSet.has(t))) {
        coverageConsistent = false;
      } else if (report.scannedFileCount !== stagedFiles.length) {
        coverageConsistent = false;
      }
    }
    /* OBS-D-6: race assessment — the operation straddled a commit when HEAD
       moved mid-scan; unverifiable before/after states are equally unusable
       for episode binding. */
    /* OBS-D-7: post-scan content verification — any file whose bytes changed
       mid-scan means the evidence does not bind its inputs. */
    let contentRaced = false;
    for (const f of expansion.files) {
      try {
        if (digestOf(await ctx.workspace.readFileBytesNoFollow(f)) !== fileDigestsBefore[f]) {
          contentRaced = true;
          break;
        }
      } catch {
        contentRaced = true;
        break;
      }
    }
    const episodeRaced = revisionBefore === null || revision === "unknown" || revision !== revisionBefore || contentRaced;
    const receiptRevision = episodeRaced ? null : revision;
    /* OBS-C-16: out-of-scope finding paths downgrade SUCCESS-shaped output to
       INVALID_OUTPUT — coverage data is only ever reported for trustworthy
       output. */
    const scopedStatus = (!outputScopeSafe || !coverageConsistent) && status === "SUCCESS" ? ("INVALID_OUTPUT" as const) : status;
    const finalStatus = episodeRaced && scopedStatus === "SUCCESS" ? ("EXECUTION_ERROR" as const) : scopedStatus;
    const receipt = buildReceipt({
      operation: "legacy-scan",
      scopeRef,
      inputs: { scope: [...decision.accepted].sort(), fileDigests: fileDigestsBefore },
      revision: receiptRevision,
      status: finalStatus,
      exitCode: spawned.exitCode,
      durationMs: spawned.durationMs,
      stdout: spawned.stdout,
      guideIds: [...new Set(trustedCandidates.flatMap((c) => c.guideIds))].sort(),
      errorCode: finalStatus === "SUCCESS" ? null : finalStatus,
      resolution,
    });
    if (spawned.stdout.length > 0) await persistOutputEvidence(ctx, spawned.stdout);
    const receiptPath = await persistReceipt(ctx, receipt);
    if (finalStatus !== "SUCCESS" || !report) {
      return {
        status: "fail" as const,
        violations: [{ ruleId: "MWG-SCAN-01", message: `scan did not produce valid output (${finalStatus}) — unavailability never masquerades as zero findings`, severity: "blocking" as const }],
        data: { receiptPath, receiptStatus: finalStatus },
      };
    }
    return {
      status: "pass" as const,
      data: {
        receiptPath,
        candidates: trustedCandidates,
        coverage: {
          scannedFileCount: report.scannedFileCount,
          skippedFileCount: report.skippedFileCount,
          activeRuleCount: report.activeRuleCount,
          partialCoverage: report.partialCoverage,
          refusedScope: decision.refused,
          /* OBS-C-14: refused expansion descendants are coverage data too —
             "refused, never silently skipped" applies to the command output,
             not only to enforcement. */
          refusedExpansion: expansion.refused,
        },
        note: "Candidates are advisory review items — zero candidates is not a quality pass; scanner catalog coverage is partial by design.",
      },
    };
  },
};
export default command;
