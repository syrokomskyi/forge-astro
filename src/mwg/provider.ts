/*
<MODULE_CONTRACT>
<purpose>
Pinned Modern Web Guidance provider (RFC-0059 Slice A, contract C01). Resolves
the installed exact-pin package through createRequire anchored in this plugin,
invokes the bin via process.execPath argv through the SDK ProcessPort — never a
shell — with strict per-operation output parsing. The pin exits 0 on operational
errors, so the exit code is never trusted: only strict output shape decides
success. Overlimit output is an error, never partial success. Guide temp-file
redirection is validated (OBS-F-1): confined to the workspace-scoped temp dir
boundary — lexical containment, mwg-guide-* basename pattern, component-wise
symlink freedom verified by lstat, regular file, bytes read nofollow through the
workspace port, size cap, full read + sha256. No realpath claim: the boundary is
the workspace temp path, not the system temp dir.
</purpose>
<non-goals><item>No caching (v1). No install/update/uninstall subcommands ever. No volatile or origin-trial guides.</item></non-goals>
<CHANGE_SUMMARY><item>RFC-0059: initial.</item></CHANGE_SUMMARY>
*/
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { dirname, resolve as pathResolve } from "node:path";
import type { PluginContext } from "@warpgogol/forge/sdk";
import { MWG_POLICY, canonicalJson, type MwgOperation, type MwgReceipt, type MwgReceiptStatus } from "./types.ts";
import { parseMwgrc } from "./privacy.ts";

export interface ProviderResolution {
  ok: boolean;
  binPath: string | null;
  version: string | null;
  integrity: string | null;
  /** Set by bindProviderIntegrity once the composite executable-byte digest
     replaces the package.json-only digest — buildReceipt requires it. */
  integrityBound?: boolean;
  error: string | null;
  /** sha256 of canonical package.json — the base input to full integrity binding. */
  pkgDigest?: string;
}

function sha256hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

/** Resolve the installed pin: package.json location, exact version match,
   declared bin realpath. Any mismatch is UNAVAILABLE, never a silent fallback. */
/* Resolution uses the module system only — never raw filesystem imports
   (CAP-SCAN-02 honesty): createRequire resolution and package.json require
   are ambient module machinery every plugin has by virtue of being code.
   The integrity digest is sha256 over the canonical JSON of the installed
   package.json — recomputable, pin-bound evidence. */
export function resolveProvider(requireAnchor?: string): ProviderResolution {
  try {
    const req = createRequire(requireAnchor ?? import.meta.url);
    const pkgJsonPath = req.resolve("modern-web-guidance/package.json");
    const pkg = req("modern-web-guidance/package.json") as { version?: string; bin?: Record<string, string> | string };
    if (pkg.version !== MWG_POLICY.pinVersion) {
      return { ok: false, binPath: null, version: pkg.version ?? null, integrity: null, error: `pin mismatch: installed ${pkg.version ?? "unknown"}, required exact ${MWG_POLICY.pinVersion}` };
    }
    const binField = pkg.bin;
    const binRel = typeof binField === "string" ? binField : binField?.["modern-web-guidance"];
    if (!binRel) return { ok: false, binPath: null, version: pkg.version, integrity: null, error: "provider package declares no modern-web-guidance bin" };
    const binPath = pathResolve(dirname(pkgJsonPath), binRel);
    /* OBS-B-10: the bin must lexically resolve INSIDE the resolved package
       root — a traversal-shaped bin field never escapes into an arbitrary
       script the node allowlist would happily spawn. The package.json content
       is itself integrity-digested, so a tampered bin field already fails the
       gate; this check is the defense-in-depth containment layer. */
    const pkgRoot = dirname(pkgJsonPath);
    /* OBS-A-30: containment comparison runs on separator-normalized paths —
       pathResolve yields platform-native separators and a hardcoded slash
       boundary would refuse every legitimate in-package bin on win32. */
    const pkgRootNorm = pkgRoot.replace(/\\/g, "/").replace(/\/+$/, "");
    const binPathNorm = binPath.replace(/\\/g, "/");
    if (!(binPathNorm === pkgRootNorm || binPathNorm.startsWith(pkgRootNorm + "/"))) {
      return { ok: false, binPath: null, version: pkg.version, integrity: null, error: "provider bin escapes the package root — refused" };
    }
    return { ok: true, binPath, version: pkg.version ?? null, integrity: sha256hex(canonicalJson(pkg)), error: null, pkgDigest: sha256hex(canonicalJson(pkg)) };
  } catch (err) {
    return { ok: false, binPath: null, version: null, integrity: null, error: `provider unresolvable: ${(err as Error).message}` };
  }
}

/** Executable companions the bin spawns as child processes (pin-shaped:
   modern-web.mjs delegates search/legacy-scan to sibling modules). Integrity
   binding covers the whole executable surface, not just the entrypoint. */
const PIN_EXECUTABLES = ["modern-web.mjs", "search.mjs", "legacy-scan.mjs"];

/** OBS-B-10: bind providerIntegrity to the resolved executable BYTES, read
   through the SDK workspace port — never raw fs. require.resolve returns
   realpaths, so binPath is the physical module location; when it sits inside
   the workspace root (consumer installs: node_modules/.pnpm lives inside the
   consumer) the bytes are port-readable. Installs whose physical store lives
   outside the workspace cannot be integrity-bound through the port and fail
   closed as UNAVAILABLE — never silently unbound. The digest covers every
   executable sibling the pin spawns plus the canonical package.json, so
   swapping any executable byte invalidates every receipt at the gate. */
export async function bindProviderIntegrity(ctx: PluginContext, resolution: ProviderResolution): Promise<boolean> {
  if (!resolution.ok || !resolution.binPath || !resolution.pkgDigest) return false;
  const normalizeRoot = (value: string): string => {
    let root = pathResolve(value).replace(/\\/g, "/");
    if (root.length > 1) root = root.replace(/\/+$/, "");
    return root;
  };
  const binAbs = resolution.binPath.replace(/\\/g, "/");
  const spaces: Array<{ root: string; io: PluginContext["workspace"] }> = [
    { root: normalizeRoot(ctx.paths.root()), io: ctx.workspace },
  ];
  /* Managed-product topology: receipts stay in the product workspace while
     exact-pinned provider bytes live in the authority root's runtime closure.
     Follow that closure only through its read-only SDK port — never raw fs. */
  const closureRoot = typeof ctx.paths.runtimeClosureRoot === "function" ? normalizeRoot(ctx.paths.runtimeClosureRoot()) : null;
  if (closureRoot !== null && closureRoot !== spaces[0]!.root && ctx.runtimeClosure) {
    spaces.push({ root: closureRoot, io: ctx.runtimeClosure });
  }
  const space = spaces.find((candidate) => {
    const prefix = candidate.root === "/" ? "/" : candidate.root + "/";
    return binAbs === candidate.root || binAbs.startsWith(prefix);
  });
  if (!space) return false;
  const prefix = space.root === "/" ? "/" : space.root + "/";
  const binRel = binAbs === space.root ? "" : binAbs.slice(prefix.length);
  const binDir = binRel.split("/").slice(0, -1).join("/");
  const io = space.io;
  const executables: Record<string, string> = {};
  for (const exe of PIN_EXECUTABLES) {
    const rel = `${binDir}/${exe}`;
    /* OBS-B-30: a symlinked executable inside the package can point anywhere —
       lexical resolution alone proves nothing about what node would execute.
       The pinned 1.0.4 layout ships regular files only (verified against the
       real install), so any symlinked executable is not the pin — refuse
       fail-closed rather than resolve-and-hope. */
    try {
      const st = await io.lstat(rel);
      /* OBS-B-64 round-13: require a regular file, not merely non-symlink —
         a FIFO named like the executable would hang the byte read in open. */
      if (st.isSymbolicLink) return false;
      if (!st.isFile) return false;
    } catch {
      return false;
    }
    /* OBS-B-19: hash the raw file BYTES, never the UTF-8-decoded string —
       distinct byte sequences can decode to the same string, and the digest
       must bind what the loader actually executes. */
    let bytes: Uint8Array;
    try {
      bytes = await io.readFileBytes(rel);
    } catch {
      return false;
    }
    executables[exe] = sha256hex(bytes);
  }
  /* OBS-A-28: executable bytes alone do not bind the evidence inputs — the
     pinned CLI loads guide Markdown and generated index assets at runtime,
     and swapping those changes guidance while every receipt digest stays
     valid. The integrity binding therefore covers the COMPLETE installed
     pin package: every regular file's bytes and every symlink's target,
     enumerated recursively through the workspace port with hard caps — a
     pin layout that cannot be enumerated or exceeds the caps fails closed.
     The gate recomputes through this same function, so both sides of the
     evidence contract always agree on what the provider IS. */
  const pkgRoot = binDir.split("/").slice(0, -2).join("/");
  const assetEntries: Record<string, string> = {};
  const MAX_ENTRIES = 4000;
  const MAX_DEPTH = 8;
  let enumCount = 0;
  let enumFailed = false;
  const walk = async (dir: string, depth: number): Promise<void> => {
    if (enumFailed) return;
    if (depth > MAX_DEPTH) {
      enumFailed = true;
      return;
    }
    /* OBS-H-4: enumeration must be bounded at the PORT — plain readdir
       materializes an oversized listing before the entry cap can refuse,
       exhausting memory first. Hosts without the bounded primitive cannot
       enumerate honestly and the binding fails closed; truncation likewise. */
    if (typeof io.readdirBounded !== "function") {
      enumFailed = true;
      return;
    }
    let listing: { name: string; isFile: boolean; isDirectory: boolean }[];
    try {
      const boundedResult = await io.readdirBounded(dir, MAX_ENTRIES);
      if (boundedResult.truncated) {
        enumFailed = true;
        return;
      }
      listing = boundedResult.entries;
    } catch {
      enumFailed = true;
      return;
    }
    for (const entry of listing) {
      if (enumFailed) return;
      if (++enumCount > MAX_ENTRIES) {
        enumFailed = true;
        return;
      }
      const rel = `${dir}/${entry.name}`;
      /* Dirent type bits lie for the integrity use-case: a symlink is neither
         isFile nor isDirectory, and a symlink-to-directory reports neither.
         lstat is the only honest discriminator — every entry is classified
         through it, so no pin content is silently skipped from the binding. */
      let st: { isSymbolicLink: boolean; isFile: boolean; isDirectory: boolean };
      try {
        st = await io.lstat(rel);
      } catch {
        enumFailed = true;
        return;
      }
      if (st.isSymbolicLink) {
        try {
          const target = await io.readlink(rel);
          assetEntries[rel] = sha256hex("symlink\0" + target);
        } catch {
          enumFailed = true;
          return;
        }
        continue;
      }
      if (st.isDirectory) {
        if (!entry.isDirectory) {
          /* unreachable in a coherent port, but never recurse through lies */
          enumFailed = true;
          return;
        }
        await walk(rel, depth + 1);
        continue;
      }
      if (st.isFile) {
        try {
          assetEntries[rel] = sha256hex(await io.readFileBytes(rel));
        } catch {
          enumFailed = true;
          return;
        }
        continue;
      }
      /* OBS-A-29: an entry that is neither symlink, directory, nor regular
         file (socket/fifo/device) must NOT be silently omitted — silence
         would let pin content shape-shift outside the digest. Unsupported
         types fail the binding closed. */
      enumFailed = true;
      return;
    }
  };
  await walk(pkgRoot, 0);
  if (enumFailed || enumCount === 0) return false;
  resolution.integrity = sha256hex(canonicalJson({ pkg: resolution.pkgDigest, executables, assets: assetEntries }));
  /* OBS-C-15: mark the binding explicitly — buildReceipt refuses unbound
     resolutions, so the exported receipt-creation path can never mint a
     package.json-only digest the gate would reject. */
  resolution.integrityBound = true;
  return true;
}

/** OBS-B-3: the workspace tmp chain `.forge/tmp/mwg` must be component-wise
   symlink-free before the provider writes there or the plugin reads from
   there — a symlinked `.forge` or `.forge/tmp` would redirect writes and
   reads outside the workspace even when the final file is a regular file.
   Missing components are acceptable (they are created as real directories);
   any symlinked component refuses. */
export async function tmpComponentsClean(ctx: PluginContext): Promise<boolean> {
  for (const rel of [".forge", ".forge/tmp", MWG_WORKSPACE_TMP]) {
    try {
      const st = await ctx.workspace.lstat(rel);
      /* OBS-B-54 final-round: a non-directory component (e.g. .forge/tmp/mwg
         as a regular file) means the provider's tmp redirection falls back
         outside the workspace boundary — existing components must be REAL
         directories, and only confirmed ENOENT is absence; every other lstat
         failure leaves the chain unverifiable and refuses the spawn. */
      if (st.isSymbolicLink || !st.isDirectory) return false;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") return false;
    }
  }
  return true;
}

/** Privacy-hardened child environment (RFC-0059 C01): PATH/locale/tmp only,
   plus DISABLE_TELEMETRY=1 as the third independent telemetry-off mechanism.
   Nothing else inherits — no tokens, no user env, no machine identity. */
export function mwgChildEnv(workspaceTmp: string | undefined, getEnv: (key: string) => string | undefined): Record<string, string> {
  const env: Record<string, string> = { DISABLE_TELEMETRY: "1" };
  /* OBS-C-5: environment reads go through the SDK EnvPort — every key is
     manifest-declared (envKeys) and auditable; no ambient process.env reads. */
  for (const key of ["PATH", "LANG", "LC_ALL", "LC_CTYPE"]) {
    const v = getEnv(key);
    if (typeof v === "string" && v.length > 0) env[key] = v;
  }
  /* Guide temp-file redirection is confined to a workspace-scoped tmp dir so
     retrieval artifacts are readable through the workspace port — no raw
     filesystem access anywhere in the plugin (CAP-SCAN honesty, OBS-C-1). */
  if (workspaceTmp) {
    env["TMPDIR"] = workspaceTmp;
    env["TEMP"] = workspaceTmp;
    env["TMP"] = workspaceTmp;
  }
  return env;
}

export interface SpawnResult {
  stdout: string;
  stderr: string;
  exitCode: number | null;
  durationMs: number;
  timedOut: boolean;
  overlimit: boolean;
  /** Set when stdout carries U+FFFD — exact-byte output binding impossible
     (OBS-A-26); commands treat it as INVALID_OUTPUT. */
  lossyDecode?: boolean;
  /** Set when the invocation was refused pre-spawn (e.g. .mwgrc merge refusal). */
  refused?: string;
}

/** Bounded spawn through the SDK port. The port enforces its own mandatory
   timeout (child SIGTERM); byte caps are enforced post-hoc — overlimit output
   is surfaced, never truncated-and-passed. */
export const MWG_WORKSPACE_TMP = ".forge/tmp/mwg";

/** Absolute path of the child wrapper shipped inside this plugin. */
export function childWrapperPath(): string {
  /* fileURLToPath decodes percent-encoding — URL.pathname would pass an
     encoded, nonexistent path to spawn on installations under spaced or
     unicode paths (OBS-A-16). */
  return fileURLToPath(new URL("./child-wrapper.js", import.meta.url));
}

export async function spawnProvider(
  ctx: PluginContext,
  binPath: string,
  argv: string[],
  timeoutMs: number,
): Promise<SpawnResult> {
  const started = Date.now();
  /* OBS-B-7: the workspace root comes from the SDK PathResolverPort, never
     ambient process.cwd() — host cwd and plugin workspace are the same root
     by contract, and this is the port that guarantees it. */
  const workspaceTmp = pathResolve(ctx.paths.root(), MWG_WORKSPACE_TMP);
  /* OBS-B-4: .mwgrc merge-refusal enforced before every spawn — malformed or
     telemetry-conflicting project configuration is refused fail-closed, never
     merged, never repaired silently. */
  let mwgrcContent: string | null = null;
  try {
    if (await ctx.workspace.exists(".mwgrc")) mwgrcContent = await ctx.workspace.readFile(".mwgrc");
  } catch {
    return { stdout: "", stderr: ".mwgrc unreadable", exitCode: null, durationMs: 0, timedOut: false, overlimit: false, refused: ".mwgrc exists but is unreadable — fail-closed" };
  }
  if (mwgrcContent !== null) {
    const state = parseMwgrc(mwgrcContent);
    if (state.malformed) {
      return { stdout: "", stderr: "malformed .mwgrc", exitCode: null, durationMs: 0, timedOut: false, overlimit: false, refused: ".mwgrc is malformed JSON — fail-closed merge refusal, fix or remove it" };
    }
    if (!state.telemetryOff) {
      return { stdout: "", stderr: ".mwgrc telemetry conflict", exitCode: null, durationMs: 0, timedOut: false, overlimit: false, refused: ".mwgrc does not disable telemetry (telemetry must be exactly false) — conflicting configuration refused" };
    }
  }
  /* OBS-B-3: component-wise symlink verification before the child writes
     into the tmp chain — a symlinked ancestor redirects provider writes
     outside the workspace. */
  if (!(await tmpComponentsClean(ctx))) {
    return { stdout: "", stderr: "tmp components symlinked", exitCode: null, durationMs: 0, timedOut: false, overlimit: false, refused: ".forge/tmp/mwg chain carries a symlinked component — scratch isolation unverifiable, refused fail-closed" };
  }
  /* The tmp dir must exist — the pin silently falls back to the system tmp
     when its configured temp dir is absent (OBS-A-6). writeFile creates
     parents through the workspace port. */
  /* OBS-B-36: the marker write must never follow a pre-planted symlink —
     writeFile would truncate whatever outside file the link points at.
     Exclusive creation refuses to write through anything pre-existing; when
     the primitive is missing the write is skipped entirely (the marker is
     inert — directory materialization is best-effort), and a pre-existing
     symlinked .keep fails closed since its shape is unsafe by construction. */
  if (typeof ctx.workspace.writeFileBytesExclusive === "function") {
    try {
      await ctx.workspace.writeFileBytesExclusive(`${MWG_WORKSPACE_TMP}/.keep`, new Uint8Array(0));
    } catch {
      /* EEXIST-shaped failure: acceptable ONLY when the existing marker is a
         plain regular file — a symlinked or exotic pre-plant fails closed. */
      try {
        const stKeep = await ctx.workspace.lstat(`${MWG_WORKSPACE_TMP}/.keep`);
        if (stKeep.isSymbolicLink || !stKeep.isFile) {
          return { stdout: "", stderr: "tmp marker unsafe", exitCode: null, durationMs: 0, timedOut: false, overlimit: false, refused: ".forge/tmp/mwg/.keep is a symlink or non-regular file — pre-planted redirection suspected, refused fail-closed" };
        }
      } catch {
        /* unverifiable marker — best effort, downstream INVALID_OUTPUT surfaces */
      }
    }
  }
  /* Invocation goes through the child wrapper: env isolation is enforced
     INSIDE the child before the provider bin loads — host-independent, so
     consumers on any forge version get the privacy contract (the SDK env
     contract remains as defense-in-depth on hosts that honor it). */
  const result = await ctx.process.spawn(process.execPath, [childWrapperPath(), binPath, workspaceTmp, ...argv], { timeoutMs, env: mwgChildEnv(workspaceTmp, (key) => ctx.env.get(key)) });
  const durationMs = Date.now() - started;
  const overlimit =
    Buffer.byteLength(result.stdout, "utf8") > MWG_POLICY.maxStdoutBytes ||
    Buffer.byteLength(result.stderr, "utf8") > MWG_POLICY.maxStderrBytes;
  /* OBS-A-26: the ProcessPort exposes decoded strings, not raw child bytes.
     Node's decoder emits U+FFFD exactly when input bytes were not valid
     UTF-8 — so the ABSENCE of U+FFFD proves the bytes round-trip exactly
     (valid UTF-8 decodes losslessly), while its presence means distinct
     original byte sequences could collapse to this same string and any
     output digest would fail RFC-0059's exact-output-byte binding. Fail
     closed: lossy output is invalid output. Documented false-positive
     surface: a guide genuinely containing U+FFFD would be refused — no such
     content exists in the pin, and the failure is loud, never silent. */
  const lossyDecode = result.stdout.includes("\ufffd");
  return {
    stdout: result.stdout,
    stderr: result.stderr,
    exitCode: result.exitCode,
    durationMs,
    timedOut: durationMs >= timeoutMs,
    overlimit,
    lossyDecode,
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
  targets: string[];
  findings: ScanFinding[];
  scannedFileCount: number;
  /** -1 when the pin omits the field — unknown, never fabricated zero. */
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
      /* OBS-A-38: empty-string ids pass type checks but mint receipts the gate
         itself rejects ("guideIds entries must be non-empty strings") — producer
         and gate must be coherent, so empty ids are INVALID_OUTPUT here. */
      if (typeof rec["id"] !== "string" || (rec["id"] as string).length === 0) return null;
      if (typeof rec["description"] !== "string") return null;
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
    /* OBS-A-25: target entries are paths the pin claims to have scanned —
       anything but strings is fabricated shape. */
    if ((parsed["targets"] as unknown[]).some((t) => typeof t !== "string")) return null;
    if (typeof parsed["totalFindings"] !== "number") return null;
    if (!Array.isArray(parsed["guides"])) return null;
    /* OBS-A-21: count fields are non-negative integers — fractional or
       negative coverage counts are fabrication-shaped, never valid output. */
    for (const countKey of ["activeRuleCount", "scannedFileCount", "activeGuideCount"] as const) {
      const v = parsed[countKey];
      if (typeof v !== "number" || !Number.isInteger(v) || v < 0) return null;
    }
    /* Every documented accounting field is required — missing coverage fields
       mean fabricated coverage, not zero (OBS-A-4). */
    if (typeof parsed["activeGuideCount"] !== "number") return null;
    /* skippedFileCount is not emitted by the pin in the zero-finding shape —
       optional, but validated when present. */
    if ("skippedFileCount" in parsed && (typeof parsed["skippedFileCount"] !== "number" || !Number.isInteger(parsed["skippedFileCount"] as number) || (parsed["skippedFileCount"] as number) < 0)) return null;
    const findings: ScanFinding[] = [];
    for (const guide of parsed["guides"] as unknown[]) {
      if (typeof guide !== "object" || guide === null) return null;
      const g = guide as Record<string, unknown>;
      /* OBS-A-38: empty-string guideIds mint receipts the gate itself
         rejects — non-empty required for producer/gate coherence. */
      if (typeof g["guideId"] !== "string" || (g["guideId"] as string).length === 0) return null;
      if (!Array.isArray(g["rules"])) return null;
      for (const rule of g["rules"] as unknown[]) {
        if (typeof rule !== "object" || rule === null) return null;
        const r = rule as Record<string, unknown>;
        /* OBS-A-61: empty-string ruleIds collapse rule identity in candidate
           keys — non-empty required, same doctrine as A-38. */
        if (typeof r["ruleId"] !== "string" || (r["ruleId"] as string).length === 0) return null;
        if (!Array.isArray(r["findings"])) return null;
        for (const f of r["findings"] as unknown[]) {
          if (typeof f !== "object" || f === null) return null;
          const rec = f as Record<string, unknown>;
          if (typeof rec["file"] !== "string" || typeof rec["line"] !== "number") return null;
          /* OBS-A-33: source locations are positive integers by the pinned
             output contract — fractional or negative lines/columns are
             malformed provider output, never valid candidates. */
          if (!Number.isInteger(rec["line"]) || (rec["line"] as number) < 1) return null;
          if ("column" in rec && (typeof rec["column"] !== "number" || !Number.isInteger(rec["column"]) || (rec["column"] as number) < 0)) return null;
          /* OBS-A-36 final-round-2: the finding message is REQUIRED as a
             string — substituting "" would let malformed provider output
             become a SUCCESS scan carrying contextless candidates instead of
             INVALID_OUTPUT. */
          if (typeof rec["message"] !== "string") return null;
          findings.push({
            ruleId: r["ruleId"] as string,
            path: rec["file"] as string,
            line: rec["line"] as number,
            column: typeof rec["column"] === "number" ? rec["column"] : null,
            excerpt: typeof rec["lineContent"] === "string" ? rec["lineContent"] : null,
            message: rec["message"],
            guideIds: [g["guideId"] as string],
          });
        }
      }
    }
    /* Count consistency: totalFindings must equal the normalized finding count —
       inconsistency means a shape we do not understand, hence INVALID_OUTPUT. */
    if ((parsed["totalFindings"] as number) !== findings.length) return null;
    /* Upstream declares deterministic rules over ~20% of the guidance corpus —
       coverage is partial BY DESIGN on every scan, so partialCoverage is
       honestly constant true; the counts let reviewers judge depth. */
    return {
      findings,
      targets: parsed["targets"] as string[],
      scannedFileCount: parsed["scannedFileCount"] as number,
      skippedFileCount: typeof parsed["skippedFileCount"] === "number" ? parsed["skippedFileCount"] : -1,
      activeRuleCount: parsed["activeRuleCount"] as number,
      partialCoverage: true,
    };
  } catch {
    return null;
  }
}

/** The pin redirects large retrieve output into a temp file and prints its path.
   TMPDIR is confined to the workspace-scoped `.forge/tmp/mwg`, so the only
   trustworthy read is by BASENAME through the workspace port: the name must
   match `mwg-guide-*`, the port confines resolution inside the workspace
   (anything else fails closed), and the size cap is enforced post-read.
   Residual honestly documented: a symlink planted inside the confined tmp by
   the child still resolves within the port's lexical scope — worst case reads
   a workspace file into a digest/preview, never exfiltrates beyond the
   already-local agent output. */
export async function readGuideTempFile(
  ctx: PluginContext,
  printedPath: string,
): Promise<{ content: string; digest: string } | null> {
  try {
    /* The printed path must point inside the designated workspace tmp root —
       the pin prints absolute paths there because TMPDIR is confined. */
    const normalized = printedPath.replace(/\\/g, "/");
    const expectedRoot = pathResolve(ctx.paths.root(), MWG_WORKSPACE_TMP).replace(/\\/g, "/") + "/";
    if (!normalized.startsWith(expectedRoot)) return null;
    const base = normalized.slice(expectedRoot.length);
    if (!/^mwg-guide-[^/]*$/.test(base) || base.includes("/")) return null;
    const rel = `${MWG_WORKSPACE_TMP}/${base}`;
    /* OBS-B-3 round-7: symlinked ANCESTORS (.forge, .forge/tmp, tmp/mwg)
       redirect even a clean final-file read outside the workspace. */
    if (!(await tmpComponentsClean(ctx))) return null;
    /* OBS-B-3: reject symlinks at the original path BEFORE reading — the
       workspace port's readFile follows links, so a planted link must never
       reach it. readlink succeeds only on a link; anything else throws. */
    try {
      await ctx.workspace.readlink(rel);
      return null;
    } catch {
      /* not a symlink — the only acceptable shape */
    }
    /* OBS-B-3: lstat — the non-following observation. Anything but a regular
       file (symlink, directory, device) is refused before any read, and the
       size cap is enforced pre-read so an oversized file is never allocated.
       Residual TOCTOU between lstat and read is documented honestly: the child
       writing its own temp dir could swap the file mid-read; the worst case
       remains a workspace-confined read into a digest/preview, and the content
       cap is re-verified post-read. */
    try {
      const st = await ctx.workspace.lstat(rel);
      if (!st.isFile || st.isSymbolicLink || st.isDirectory) return null;
      if (st.size > MWG_POLICY.maxGuideFileBytes) return null;
    } catch {
      return null;
    }
    /* OBS-B-33: the read itself must be no-follow — lstat/readlink checks
       close the pre-read shape, but a swap between those checks and a
       symlink-following read still reads an outside file whose bytes would
       persist as output evidence. Hosts without the primitive cannot read
       honestly and fail closed. */
    if (typeof ctx.workspace.readFileBytesNoFollow !== "function") return null;
    let bytes: Uint8Array;
    try {
      bytes = await ctx.workspace.readFileBytesNoFollow(rel);
    } catch {
      return null;
    }
    if (bytes.byteLength > MWG_POLICY.maxGuideFileBytes) return null;
    const content = Buffer.from(bytes).toString("utf8");
    return { content, digest: sha256hex(bytes) };
  } catch {
    return null;
  }
}

export interface ReceiptInput {
  operation: MwgOperation;
  scopeRef: string;
  inputs: Record<string, unknown>;
  revision?: string | null;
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
  /* OBS-C-15: the public receipt-creation path must produce receipts the gate
     accepts — the composite executable-byte integrity binding is mandatory,
     never the package.json-only fallback digest. */
  if (input.resolution.integrityBound !== true || typeof input.resolution.integrity !== "string") {
    throw new Error("buildReceipt requires a bindProviderIntegrity-bound resolution — unbound integrity would mint evidence the gate rejects");
  }
  return {
    schema: "forge-astro:mwg-receipt/v1",
    operation: input.operation,
    providerVersion: input.resolution.version ?? "unknown",
    providerIntegrity: input.resolution.integrity ?? "unknown",
    policyDigest: sha256hex(canonicalJson(MWG_POLICY)),
    inputDigest: sha256hex(canonicalJson({ operation: input.operation, scopeRef: input.scopeRef, inputs: input.inputs })),
    inputs: input.inputs,
    revision: input.revision ?? null,
    scopeRef: input.scopeRef,
    status: input.status,
    exitCode: input.exitCode,
    durationMs: input.durationMs,
    outputDigest: input.stdout !== null && input.stdout.length > 0 ? sha256hex(input.stdout) : null,
    guideIds: [...input.guideIds].sort(),
    errorCode: input.errorCode,
  };
}

/** Strict retrieve-output validation (OBS-A-11/E-7) — extracted for direct
   testing. Real pin output carries per-guide markers `--- Guide for <id> ---`
   followed by markdown sections; the marker is the authoritative per-id
   evidence. Returns the missing ids and shape verdict — never substring luck. */
export function validateRetrieveOutput(content: string | null, ids: string[]): { guideShaped: boolean; missingIds: string[] } {
  if (content === null) return { guideShaped: false, missingIds: [...ids] };
  const guideShaped = content.length >= 400 && /\n##? [A-Z]/.test(content);
  if (!guideShaped) return { guideShaped: false, missingIds: [...ids] };
  const missing = ids.filter((id) => {
    const marker = new RegExp(`^--- Guide for ${id.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")} ---\\s*$`, "m");
    return !marker.test(content);
  });
  return { guideShaped: true, missingIds: missing };
}
