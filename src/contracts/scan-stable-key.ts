/*
<MODULE_CONTRACT>
<purpose>Trusted W01 oracle forge-astro.scan.stable-key — executes the candidate
public scan command from the materialized subject tree in bounded child
processes, twice with fresh staging paths, and compares the emitted finding key
with the verifier-owned recomputation.</purpose>
<non-goals><item>No verifier-store, registry, network, shell, or workspace write capability is given to candidate code.</item></non-goals>
</MODULE_CONTRACT>
<CHANGE_SUMMARY><item>W01: execute the real candidate scan command in a bounded harness.</item></CHANGE_SUMMARY>
*/

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

const NODE_ID = "forge-astro.scan.stable-key";
const ORACLE_VERSION = "astro-stable-key-oracle@2";

const FIXTURE = {
  ruleId: "fixture-rule",
  path: "src/a.astro",
  line: 1,
  column: null,
  excerpt: "<div>x</div>",
  revision: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
} as const;

function sha256(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export function expectedStableKey(): string {
  const input = [FIXTURE.ruleId, FIXTURE.path, String(FIXTURE.line ?? 0), String(FIXTURE.column ?? 0), FIXTURE.excerpt ?? "", FIXTURE.revision].join("\0");
  return sha256(input).slice(0, 20);
}

export const fixtureDigest = sha256(JSON.stringify(FIXTURE));

export const node = {
  id: NODE_ID,
  kind: "oracle" as const,
  owner: "forge-astro",
  inputs: [
    { kind: "git-ref" as const, ref: "candidate" },
    { kind: "file-content" as const, path: "packages/forge-astro/src/commands/modernize-scan.ts" },
    { kind: "file-content" as const, path: "packages/forge-astro/src/mwg/scan.ts" },
    { kind: "environment" as const, keys: ["FORGE_WORK_SUBJECT"] },
  ],
  substrate: "execution" as const,
  severity: "blocking" as const,
  executorRef: "scan-stable-key",
  executorVersion: "2.0.0",
  dependsOn: [],
  cachePolicy: "content-addressed" as const,
  description: "The public scan must emit the same verifier-recomputable key across two independent staging paths.",
};

function providerPackageRoot(): string | null {
  try {
    const req = createRequire(import.meta.url);
    return dirname(req.resolve("modern-web-guidance/package.json"));
  } catch {
    return null;
  }
}

/* The runner is fixed verifier code. Its workspace port is memory-first and
   read-only-real-fs second: candidate command code can exercise its public
   behavior, but writes never leave the invocation-local memory map. */
function runnerSource(treeRoot: string): string {
  return `import { pathToFileURL } from "node:url";
import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { join, isAbsolute } from "node:path";
const treeRoot = ${JSON.stringify(treeRoot)};
const revision = ${JSON.stringify(FIXTURE.revision)};
const contents = { "src/a.astro": "<div>x</div>" };
const abs = (p) => isAbsolute(p) ? p : join(treeRoot, p);
const hasDescendant = (p) => Object.keys(contents).some((k) => k.startsWith(p + "/"));
const statShape = (p) => {
  if (p in contents) return { isSymbolicLink: false, isFile: true, isDirectory: false };
  if (hasDescendant(p) || p === "src" || p === "forge-tmp" || p === "forge-tmp/mwg" || p === "forge-tmp/mwg/scan-stage" || p === ".forge" || p === ".forge/tmp" || p === ".forge/tmp/mwg" || p === "docs" || p === "docs/guidance" || p === "docs/guidance/receipts" || p === "docs/guidance/evidence") return { isSymbolicLink: false, isFile: false, isDirectory: true };
  const st = lstatSync(abs(p));
  return { isSymbolicLink: st.isSymbolicLink(), isFile: st.isFile(), isDirectory: st.isDirectory() };
};
const stagedOf = (argv) => {
  const i = argv.indexOf("legacy-scan");
  const j = argv.indexOf("--json");
  return i >= 0 && j > i ? argv.slice(i + 1, j) : [];
};
const scanJsonFor = (staged) => JSON.stringify({
  targets: staged,
  totalFindings: 1,
  guides: [{ guideId: "fixture-guide", rules: [{ ruleId: "fixture-rule", findings: [{ file: staged[0], line: 1, message: "fixture message", lineContent: "<div>x</div>" }] }] }],
  activeRuleCount: 1,
  scannedFileCount: staged.length,
  activeGuideCount: 1,
});
let captured = [];
const ctx = {
  paths: { root: () => treeRoot },
  workspace: {
    readdir: async (d) => {
      if (d === "src") return [{ name: "a.astro", isFile: true, isDirectory: false }];
      return readdirSync(abs(d), { withFileTypes: true }).map((x) => ({ name: x.name, isFile: x.isFile(), isDirectory: x.isDirectory() }));
    },
    readdirBounded: async (d, maxEntries) => {
      const entries = d === "src" ? [{ name: "a.astro", isFile: true, isDirectory: false }] : readdirSync(abs(d), { withFileTypes: true }).map((x) => ({ name: x.name, isFile: x.isFile(), isDirectory: x.isDirectory() }));
      return { entries: entries.slice(0, maxEntries), truncated: entries.length > maxEntries };
    },
    lstat: async (p) => statShape(p),
    readlink: async (p) => { throw new Error("readlink unavailable in oracle harness"); },
    readFile: async (p) => p in contents ? contents[p] : readFileSync(abs(p), "utf8"),
    readFileBytes: async (p) => new Uint8Array(p in contents ? Buffer.from(contents[p], "utf8") : readFileSync(abs(p))),
    readFileBytesNoFollow: async (p) => new Uint8Array(p in contents ? Buffer.from(contents[p], "utf8") : readFileSync(abs(p))),
    writeFile: async (p, c) => { contents[p] = String(c); },
    writeFileBytes: async (p, b) => { contents[p] = Buffer.from(b).toString("utf8"); },
    writeFileBytesExclusive: async (p, b) => { if (p in contents) throw new Error("EEXIST"); contents[p] = Buffer.from(b).toString("utf8"); },
    rm: async (p) => { for (const k of Object.keys(contents)) if (k === p || k.startsWith(p + "/")) delete contents[k]; },
    exists: async (p) => p in contents || existsSync(abs(p)),
    list: async () => [],
  },
  git: { exec: async (args) => args[0] === "rev-parse" ? revision + "\\n" : "" },
  env: { get: () => undefined },
  process: {
    spawn: async (_bin, argv) => {
      const staged = stagedOf(argv);
      captured.push(staged[0] ?? "");
      return { stdout: scanJsonFor(staged), stderr: "", exitCode: 0, timedOut: false };
    },
  },
};
const mod = await import(pathToFileURL(join(treeRoot, "packages/forge-astro/src/commands/modernize-scan.ts")).href);
const command = mod.default ?? mod.command;
const result = await command.run(ctx, { scope: "src" });
console.log(JSON.stringify({ status: result.status, data: result.data ?? null, violations: result.violations ?? [], staged: captured }));
`;
}

interface ScanObservation {
  ok: boolean;
  keys?: string[];
  paths?: string[];
  staged?: string[];
  error?: string;
}

function observeScan(treeRoot: string): ScanObservation {
  const providerRoot = providerPackageRoot();
  if (!providerRoot) return { ok: false, error: "trusted modern-web-guidance pin is unresolvable on the verifier side" };
  const nm = join(treeRoot, "node_modules", "modern-web-guidance");
  try {
    if (!existsSync(nm)) {
      mkdirSync(dirname(nm), { recursive: true });
      cpSync(providerRoot, nm, { recursive: true, verbatimSymlinks: true });
    }
  } catch (error) {
    return { ok: false, error: `cannot provision the fixed offline provider fixture: ${error instanceof Error ? error.message : String(error)}` };
  }
  const scratch = mkdtempSync(join(tmpdir(), "forge-astro-oracle-"));
  try {
    const runner = join(scratch, "runner.mjs");
    writeFileSync(runner, runnerSource(treeRoot), "utf8");
    const loader = join(scratch, "ts-resolve-loader.mjs");
    writeFileSync(loader, `import { existsSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
export async function resolve(specifier, context, nextResolve) {
  try { return await nextResolve(specifier, context); } catch (error) {
    if ((specifier.startsWith("./") || specifier.startsWith("../")) && specifier.endsWith(".js") && context.parentURL) {
      const ts = fileURLToPath(new URL(specifier, context.parentURL)).replace(/\.js$/, ".ts");
      if (existsSync(ts)) return { url: pathToFileURL(ts).href, shortCircuit: true };
    }
    throw error;
  }
}
`, "utf8");
    const runOnce = () => spawnSync(process.execPath, ["--experimental-strip-types", "--experimental-loader", loader, runner], {
      cwd: scratch,
      encoding: "utf8",
      timeout: 10000,
      env: { PATH: process.env["PATH"] ?? "", LANG: "C", LC_ALL: "C" },
      maxBuffer: 1024 * 1024,
    });
    const parse = (child: ReturnType<typeof runOnce>): { key?: string; path?: string; staged?: string; error?: string } => {
      if (child.error) return { error: child.error.message };
      if (child.status !== 0) return { error: (child.stderr || child.stdout || `exit ${child.status}`).trim().slice(0, 700) };
      try {
        const payload = JSON.parse(child.stdout.trim()) as { status?: string; data?: { candidates?: Array<{ key?: string; path?: string }> }; violations?: unknown; staged?: string[] };
        if (payload.status !== "pass") return { error: `scan did not pass: ${JSON.stringify(payload.violations ?? payload.data).slice(0, 700)}` };
        const candidates = payload.data?.candidates ?? [];
        if (candidates.length !== 1) return { error: `expected exactly one finding, got ${candidates.length}` };
        return { key: candidates[0]?.key, path: candidates[0]?.path, staged: payload.staged?.[0] };
      } catch (error) {
        return { error: error instanceof Error ? error.message : String(error) };
      }
    };
    const first = parse(runOnce());
    const second = parse(runOnce());
    const errors = [first.error, second.error].filter(Boolean);
    if (errors.length > 0) return { ok: false, error: errors.join("; ") };
    return {
      ok: true,
      keys: [first.key ?? "", second.key ?? ""],
      paths: [first.path ?? "", second.path ?? ""],
      staged: [first.staged ?? "", second.staged ?? ""],
    };
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

export async function execute({ treeRoot, changeUnit }: { treeRoot: string; changeUnit: { id: string; treeDigest: string; frozenRefs: Record<string, string>; metadata: Record<string, string> } }) {
  const candidate = changeUnit.frozenRefs["candidate"] ?? changeUnit.id;
  const observed = observeScan(treeRoot);
  const expected = expectedStableKey();
  const artifact = {
    schema: "forge/work-witness@1",
    nodeId: NODE_ID,
    oracleVersion: ORACLE_VERSION,
    fixtureDigest,
    candidate,
    rfc: changeUnit.metadata["program"] ?? null,
    packet: changeUnit.metadata["packet"] ?? null,
    tree: changeUnit.treeDigest,
    seal: changeUnit.metadata["seal"] ?? null,
    expected,
    actual: observed.keys?.[0] ?? null,
    repeated: observed.keys?.[1] ?? null,
    returnedPath: observed.paths?.[0] ?? null,
    stagingPaths: observed.staged ?? [],
    outcome: "fail",
  };
  if (!observed.ok) {
    // Infrastructure/isolation failures are not product evidence. Throwing
    // lets the evaluator record an error verdict without publishing reusable
    // pass/fail evidence; the verifier command persists the diagnostic beside
    // the subject for restore-verifier projection.
    throw new Error(`candidate scan runner failed: ${observed.error ?? "unknown"}`);
  }
  const keys = observed.keys ?? [];
  const paths = observed.paths ?? [];
  const staged = observed.staged ?? [];
  const mismatches: string[] = [];
  if (keys.some((k) => typeof k !== "string" || k.length === 0)) mismatches.push("missing or empty scan finding key");
  if (paths.some((p) => p !== FIXTURE.path)) mismatches.push(`returned path ${paths[0] ?? "<missing>"} is not ${FIXTURE.path}`);
  if (keys[0] !== keys[1]) mismatches.push(`key changed across fresh scans: ${keys[0] ?? "<missing>"} != ${keys[1] ?? "<missing>"}`);
  if (keys[0] !== expected) mismatches.push(`key ${keys[0] ?? "<missing>"} does not match trusted public recomputation ${expected}`);
  if (staged.length === 2 && staged[0] === staged[1]) mismatches.push("runner failed to produce independent staging paths");
  artifact.outcome = mismatches.length === 0 ? "pass" : "fail";
  return mismatches.length === 0
    ? { status: "pass" as const, observed: artifact }
    : {
        status: "fail" as const,
        violations: mismatches.map((message) => ({ ruleId: "ASTRO-STABLE-KEY-01", message, severity: "blocking" as const })),
        observed: artifact,
      };
}

export default { node, execute };
