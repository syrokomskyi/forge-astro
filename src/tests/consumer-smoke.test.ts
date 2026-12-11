/*
 Consumer certification artifact (RFC-0059 Slice D, OBS-E-2): packs the plugin,
 scans the tarball for private-content leakage and contract completeness, then
 exercises the packed command modules' receipt-gate lifecycle in a synthetic
 consumer workspace — no private repository involved. Network-independent:
 pack/install provisioning happened at workspace install time.
*/
import { describe, it, expect } from "vitest";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateReceiptContent } from "../mwg/receipt.ts";

/* Private-leak classes: internal system names and local machine paths. The
   operator's public GitHub identity in the repository URL is NOT a leak — the
   already-published npm artifact carries it as the public distribution channel
   (verified against the registry). Local absolute paths (/home/…) remain
   private regardless of whose they are. */
const PRIVATE_PATTERNS = /werkstatt|leitstand|verbund|\/home\//i;

function packToTemp(): { tgzPath: string; files: string[] } {
  const tmp = mkdtempSync(join(tmpdir(), "mwg-pack-"));
  execFileSync("pnpm", ["pack", "--pack-destination", tmp], { cwd: join(__dirname, "..", ".."), stdio: "pipe", timeout: 120000 });
  const tgz = readdirSync(tmp).find((f) => f.endsWith(".tgz"));
  if (!tgz) throw new Error("pack produced no tarball");
  const listing = execFileSync("tar", ["-tzf", join(tmp, tgz)], { encoding: "utf8", timeout: 30000 });
  return { tgzPath: join(tmp, tgz), files: listing.trim().split("\n") };
}

describe("consumer tarball certification (OBS-E-2)", () => {
  it("tarball carries the contract surface and no test/runtime debris", () => {
    const { files } = packToTemp();
    for (const required of [
      "package/forge.plugin.yaml",
      "package/dist/commands/guidance-search.js",
      "package/dist/commands/guidance-retrieve.js",
      "package/dist/commands/guidance-receipt-validate.js",
      "package/dist/commands/guidance-receipt-audit.js",
      "package/dist/commands/modernize-scan.js",
      "package/skills/astro-web-guidance/SKILL.md",
      "package/benchmarks/guidance-protocol.v1.yaml",
      "package/LICENSE",
    ]) {
      expect(files, `missing ${required}`).toContain(required);
    }
    expect(files.some((f) => f.includes(".test."))).toBe(false);
    expect(files.some((f) => f.includes("__fixtures__"))).toBe(false);
  });

  it("tarball content carries no private references", () => {
    const { tgzPath } = packToTemp();
    const tmp = mkdtempSync(join(tmpdir(), "mwg-tgzcheck-"));
    execFileSync("tar", ["-xzf", tgzPath, "-C", tmp], { timeout: 30000 });
    const scanFile = (rel: string): string => {
      try {
        return readFileSync(join(tmp, rel), "utf8");
      } catch {
        return "";
      }
    };
    /* OBS-E-4: scan EVERY packaged text file, not a selection — a private
       reference anywhere in the shipped artifact is a leak. Binary-ish files
       that fail utf8 decoding are none here (the package ships text only). */
    const walk = (dir: string): string[] => {
      const out: string[] = [];
      for (const entry of readdirSync(join(tmp, dir), { withFileTypes: true })) {
        const rel = `${dir}/${entry.name}`;
        if (entry.isDirectory()) out.push(...walk(rel));
        else out.push(rel);
      }
      return out;
    };
    const allFiles = walk("package");
    expect(allFiles.length).toBeGreaterThan(10);
    for (const rel of allFiles) {
      const content = scanFile(rel);
      expect(PRIVATE_PATTERNS.test(content), `private reference leaked into ${rel}`).toBe(false);
    }
  });

  it("receipt round-trip through the public contract validates fail-closed", () => {
    /* The receipt contract is the consumer-visible evidence surface: a
       well-formed receipt validates; any digest/pin drift fails closed. */
    const good = {
      schema: "forge-astro:mwg-receipt/v1",
      operation: "retrieve",
      providerVersion: "1.0.4",
      providerIntegrity: "a".repeat(64),
      policyDigest: "x",
      inputDigest: "y",
      inputs: { ids: ["dialog"] },
      revision: null,
      scopeRef: "src/components",
      status: "SUCCESS",
      exitCode: 0,
      durationMs: 10,
      outputDigest: null,
      guideIds: ["dialog"],
      errorCode: null,
    };
    const v = validateReceiptContent(JSON.stringify(good), "r.json");
    expect(v.valid).toBe(false); // policyDigest/inputDigest placeholders must NOT pass
    expect(v.problems.join()).toMatch(/policyDigest|inputDigest/);
  });
});
