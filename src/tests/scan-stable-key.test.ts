/* W01 acceptance-vector proof for the trusted Astro stable-key oracle. */
import { describe, expect, it } from "vitest";
import { candidateKey } from "../mwg/scan.ts";
import { expectedStableKey, fixtureDigest, node } from "../contracts/scan-stable-key.ts";

describe("forge-astro.scan.stable-key", () => {
  it("matches the W01 acceptance key vector byte-for-byte", () => {
    const vector = { input: { ruleId: "fixture-rule", path: "src/a.astro", line: 1, column: null, excerpt: "<div>x</div>", revision: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }, expected: "41e4f918e3e9a4ff10ea" };
    expect(candidateKey(vector.input as never, String(vector.input["revision"]))).toBe(vector.expected);
    expect(vector.expected).toBe("41e4f918e3e9a4ff10ea");
    expect(expectedStableKey()).toBe(vector.expected);
  });

  it("declares a blocking content-addressed namespaced oracle", () => {
    expect(node.id).toBe("forge-astro.scan.stable-key");
    expect(node.severity).toBe("blocking");
    expect(node.cachePolicy).toBe("content-addressed");
    expect(node.inputs.some((input) => input.kind === "git-ref" && input.ref === "candidate")).toBe(true);
    expect(fixtureDigest).toMatch(/^[0-9a-f]{64}$/);
  });
});
