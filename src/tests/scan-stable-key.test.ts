/* W01 acceptance-vector proof for the trusted Astro stable-key oracle. */
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { candidateKey } from "../mwg/scan.ts";
import { execute, expectedStableKey, fixtureDigest, node } from "../contracts/scan-stable-key.ts";

const changeUnit = { id: "c".repeat(40), treeDigest: "tree", frozenRefs: { candidate: "c".repeat(40) }, metadata: {} };

describe("forge-astro.scan.stable-key", () => {
  it("matches the W01 acceptance key vector byte-for-byte", () => {
    const vector = { input: { ruleId: "fixture-rule", path: "src/a.astro", line: 1, column: null, excerpt: "<div>x</div>", revision: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }, expected: "41e4f918e3e9a4ff10ea" };
    expect(candidateKey(vector.input as never, String(vector.input["revision"]))).toBe(vector.expected);
    expect(vector.expected).toBe("41e4f918e3e9a4ff10ea");
    expect(expectedStableKey()).toBe(vector.expected);
  });

  it("declares a blocking content-addressed namespaced oracle bound to the exact subject", () => {
    expect(node.id).toBe("forge-astro.scan.stable-key");
    expect(node.severity).toBe("blocking");
    expect(node.cachePolicy).toBe("content-addressed");
    expect(node.inputs.some((input) => input.kind === "git-ref" && input.ref === "candidate")).toBe(true);
    expect(node.inputs.some((input) => input.kind === "environment" && input.keys.includes("FORGE_WORK_SUBJECT"))).toBe(true);
    expect(fixtureDigest).toMatch(/^[0-9a-f]{64}$/);
  });

  /* The oracle resolves the candidate scan module at <treeRoot>/packages/forge-astro/...
     — the monorepo development layout where forge-astro work verification lives.
     In the standalone extracted artifact that layout does not exist and the test
     cannot meaningfully run; skip there rather than fail the mirror CI. */
  const monorepoLayout = existsSync(join(process.cwd(), "..", "..", "packages", "forge-astro", "src", "commands", "modernize-scan.ts"));
  it.skipIf(!monorepoLayout)("passes the current public scan twice with independent staging paths", async () => {
    const result = await execute({ treeRoot: join(process.cwd(), "..", ".."), changeUnit });
    expect(result.status).toBe("pass");
    const observed = result.observed as { expected: string; actual: string; repeated: string; stagingPaths: string[] };
    expect(observed.expected).toBe("41e4f918e3e9a4ff10ea");
    expect(observed.actual).toBe(observed.expected);
    expect(observed.repeated).toBe(observed.expected);
    expect(observed.stagingPaths).toHaveLength(2);
    expect(observed.stagingPaths[0]).not.toBe(observed.stagingPaths[1]);
  }, 30000);

  it("fails candidate A when keys remain derived from random staging paths", async () => {
    const root = mkdtempSync(join(tmpdir(), "forge-astro-candidate-a-"));
    try {
      const target = join(root, "packages", "forge-astro");
      mkdirSync(target, { recursive: true });
      cpSync(join(process.cwd(), "src"), join(target, "src"), { recursive: true });
      const file = join(target, "src", "commands", "modernize-scan.ts");
      const before = readFileSync(file, "utf8");
      const after = before.replace("stagedToOriginal.get(f.path) ?? f.path", "f.path");
      expect(after).not.toBe(before);
      writeFileSync(file, after, "utf8");
      const result = await execute({ treeRoot: root, changeUnit });
      expect(result.status).toBe("fail");
      const observed = result.observed as { expected: string; actual: string; repeated: string; returnedPath: string };
      expect(observed.returnedPath).not.toBe("src/a.astro");
      expect(observed.actual).not.toBe(observed.expected);
      expect(observed.repeated).not.toBe(observed.expected);
      expect((result.violations ?? []).some((v) => v.ruleId === "ASTRO-STABLE-KEY-01" && v.message.includes(observed.expected))).toBe(true);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 30000);
});
