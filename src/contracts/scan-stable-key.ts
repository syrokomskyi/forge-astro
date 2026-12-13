/*
<MODULE_CONTRACT>
<purpose>Trusted W01 oracle forge-astro.scan.stable-key — executes the candidate
stable-key implementation in a bounded child process and compares two fresh-scan
observations with the independently recomputed public stable key.</purpose>
<non-goals><item>No verifier-store or registry capability is given to candidate code.</item></non-goals>
</MODULE_CONTRACT>
<CHANGE_SUMMARY><item>W01: initial stable-key oracle contract module.</item></CHANGE_SUMMARY>
*/

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const NODE_ID = "forge-astro.scan.stable-key";
const ORACLE_VERSION = "astro-stable-key-oracle@1";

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
    { kind: "file-content" as const, path: "packages/forge-astro/src/mwg/scan.ts" },
  ],
  substrate: "execution" as const,
  severity: "blocking" as const,
  executorRef: "scan-stable-key",
  executorVersion: "1.0.0",
  dependsOn: [],
  cachePolicy: "content-addressed" as const,
  description: "A scan finding key must recompute to the trusted public-key algorithm and repeat across fresh staging paths.",
};

interface Observation {
  ok: boolean;
  keys?: string[];
  error?: string;
}

function observeCandidate(treeRoot: string): Observation {
  const scratch = mkdtempSync(join(tmpdir(), "forge-astro-oracle-"));
  try {
    const runner = join(scratch, "runner.mjs");
    writeFileSync(runner, `import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(${JSON.stringify(join(treeRoot, "packages/forge-astro/src/mwg/scan.ts"))}).href);
if (typeof mod.candidateKey !== "function") throw new Error("candidateKey export missing");
const fixture = ${JSON.stringify(FIXTURE)};
const first = mod.candidateKey({ ...fixture, path: "src/a.astro", message: "fixture", guideIds: [] }, fixture.revision);
const second = mod.candidateKey({ ...fixture, path: "src/a.astro", message: "fixture", guideIds: [] }, fixture.revision);
console.log(JSON.stringify({ keys: [first, second] }));
`, "utf8");
    const child = spawnSync(process.execPath, ["--experimental-strip-types", runner], {
      cwd: treeRoot,
      encoding: "utf8",
      timeout: 5000,
      env: { PATH: process.env["PATH"] ?? "", LANG: process.env["LANG"] ?? "C" },
      maxBuffer: 1024 * 1024,
    });
    if (child.error) return { ok: false, error: child.error.message };
    if (child.status !== 0) return { ok: false, error: (child.stderr || child.stdout || `exit ${child.status}`).trim().slice(0, 500) };
    try {
      const parsed = JSON.parse(child.stdout.trim()) as { keys?: unknown };
      return Array.isArray(parsed.keys) && parsed.keys.every((k) => typeof k === "string")
        ? { ok: true, keys: parsed.keys as string[] }
        : { ok: false, error: "candidate emitted malformed observation" };
    } catch (error) {
      return { ok: false, error: error instanceof Error ? error.message : String(error) };
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

export async function execute({ treeRoot, changeUnit }: { treeRoot: string; changeUnit: { id: string; treeDigest: string; frozenRefs: Record<string, string>; metadata: Record<string, string> } }) {
  const candidate = changeUnit.frozenRefs["candidate"] ?? changeUnit.id;
  const observed = observeCandidate(treeRoot);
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
    outcome: "fail",
  };
  if (!observed.ok) {
    return {
      status: "fail" as const,
      violations: [{ ruleId: "ASTRO-STABLE-KEY-RUNNER", message: `candidate oracle runner failed: ${observed.error ?? "unknown"}`, severity: "blocking" as const }],
      observed: { ...artifact, outcome: "runner-error" },
    };
  }
  const keys = observed.keys ?? [];
  const mismatches: string[] = [];
  if (keys.length !== 2 || keys.some((k) => typeof k !== "string" || k.length === 0)) mismatches.push("missing or empty scan finding key");
  if (keys[0] !== keys[1]) mismatches.push("key changed across fresh scans");
  if (keys[0] !== expected) mismatches.push(`key ${keys[0] ?? "<missing>"} does not match trusted public recomputation ${expected}`);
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
