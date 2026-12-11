/*
 Offline integration against the real installed pin (RFC-0059 T02 evidence):
 no network — retrieval/search/list are offline operations in the pin; the test
 spawns the provider exactly as the commands do and asserts the strict shapes.
*/
import { describe, it, expect } from "vitest";
import { execFileSync } from "node:child_process";
import { resolveProvider, parseSearchOutput, parseScanOutput } from "../mwg/provider.ts";
import { MWG_POLICY } from "../mwg/types.ts";

function runBin(binPath: string, argv: string[], timeoutMs: number): { stdout: string; exitCode: number } {
  try {
    const stdout = execFileSync(process.execPath, [binPath, ...argv, "--telemetry=false"], { timeout: timeoutMs, encoding: "utf8", maxBuffer: MWG_POLICY.maxStdoutBytes });
    return { stdout, exitCode: 0 };
  } catch (err) {
    const e = err as { stdout?: string; status?: number };
    return { stdout: e.stdout ?? "", exitCode: typeof e.status === "number" ? e.status : 1 };
  }
}

describe("pinned provider resolution (offline)", () => {
  it("resolves the exact 1.0.4 pin with integrity digest", () => {
    const r = resolveProvider();
    expect(r.ok).toBe(true);
    expect(r.version).toBe("1.0.4");
    expect(r.integrity).toMatch(/^[0-9a-f]{64}$/);
    expect(r.binPath).toMatch(/modern-web\.mjs$/);
  });
});

describe("real CLI output shapes (offline, no network)", () => {
  it("search returns the strict [{id, description}] shape with CAL-01 dialog-family ids (OBS-E-9)", () => {
    const r = resolveProvider();
    if (!r.ok || !r.binPath) return;
    const out = runBin(r.binPath, ["search", "modal dialog"], MWG_POLICY.timeoutMs.search);
    const hits = parseSearchOutput(out.stdout);
    expect(hits).not.toBeNull();
    expect(Array.isArray(hits)).toBe(true);
    /* CAL-01 of the frozen benchmark protocol: the calibration query MUST
       surface dialog-family guidance — an empty or dialog-less array is a
       calibration failure, never a pass. */
    expect(hits!.length).toBeGreaterThan(0);
    expect(hits!.some((h) => /dialog/.test(h.id))).toBe(true);
  });

  it("legacy-scan --json parses against the pinned shape on a synthetic fixture", () => {
    const r = resolveProvider();
    if (!r.ok || !r.binPath) return;
    const out = runBin(r.binPath, ["legacy-scan", "src/tests/__fixtures__/legacy-fixture.html", "--json"], MWG_POLICY.timeoutMs["legacy-scan"]);
    /* Strict contract: zero exit, parseable report — anything else is a
       honest failure, never a skipped assertion (OBS-E-1). */
    expect(out.exitCode).toBe(0);
    const report = parseScanOutput(out.stdout);
    expect(report).not.toBeNull();
    expect(report!.scannedFileCount).toBeGreaterThanOrEqual(1);
    expect(report!.activeRuleCount).toBeGreaterThan(0);
  });

  it("scan of a nonexistent path is never a silent zero-finding success", () => {
    const r = resolveProvider();
    if (!r.ok || !r.binPath) return;
    const out = runBin(r.binPath, ["legacy-scan", "src/tests/__fixtures__/does-not-exist-xyz.html", "--json"], MWG_POLICY.timeoutMs["legacy-scan"]);
    /* The pin's error shape (error field / nonzero exit / unparseable) must
       surface as invalid output in every case — never as a clean scan. */
    const report = parseScanOutput(out.stdout);
    const isErrorShape = out.exitCode !== 0 || report === null || out.stdout.includes('"error"');
    expect(isErrorShape).toBe(true);
  });

  it("retrieve of a real guide id produces content evidencing the id", () => {
    const r = resolveProvider();
    if (!r.ok || !r.binPath) return;
    const out = runBin(r.binPath, ["retrieve", "dialog"], MWG_POLICY.timeoutMs.retrieve);
    expect(out.exitCode).toBe(0);
    expect(out.stdout.length).toBeGreaterThan(100);
    const inline = out.stdout.includes("dialog");
    const redirected = /saved to\s+\S*mwg-guide-[^\s]*\.md/.test(out.stdout);
    expect(inline || redirected).toBe(true);
    expect(/error|not found|unknown id/i.test(out.stdout.slice(0, 200))).toBe(false);
  });
});
