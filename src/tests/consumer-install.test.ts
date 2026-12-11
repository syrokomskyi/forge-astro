/*
 Consumer install certification (RFC-0059 Slice D, OBS-E-2 round-2): extract
 the packed tarball into a clean synthetic consumer, install its runtime
 dependency, and execute the PACKED command modules through a harness context —
 proving the published artifact (not the workspace source) is loadable and the
 guidance/receipt lifecycle works in a consumer layout.
*/
import { describe, it, expect } from "vitest";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, readdirSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

function installConsumer(): string | null {
  const packTmp = mkdtempSync(join(tmpdir(), "mwg-pack-"));
  try {
    execFileSync("pnpm", ["pack", "--pack-destination", packTmp], { cwd: join(__dirname, "..", ".."), stdio: "pipe", timeout: 120000 });
    const tgz = readdirSync(packTmp).find((f) => f.endsWith(".tgz"));
    if (!tgz) return null;
    const consumer = mkdtempSync(join(tmpdir(), "mwg-consumer-install-"));
    mkdirSync(join(consumer, "node_modules", "@warpgogol", "forge-astro"), { recursive: true });
    execFileSync("tar", ["-xzf", join(packTmp, tgz), "-C", join(consumer, "node_modules", "@warpgogol", "forge-astro"), "--strip-components=1"], { timeout: 30000 });
    writeFileSync(join(consumer, "package.json"), JSON.stringify({ name: "consumer", type: "module", dependencies: { "modern-web-guidance": "1.0.4" } }, null, 2));
    execFileSync("pnpm", ["install", "--ignore-workspace"], { cwd: consumer, stdio: "pipe", timeout: 240000 });
    return consumer;
  } catch {
    return null;
  }
}

describe("packed artifact executes in a clean consumer install", () => {
  it("packed dist commands load and the gate fails closed on an empty workspace", async () => {
    const consumer = installConsumer();
    expect(consumer, "consumer install failed").not.toBeNull();
    if (!consumer) return;
    expect(existsSync(join(consumer, "node_modules", "@warpgogol", "forge-astro", "dist", "commands", "guidance-receipt-validate.js"))).toBe(true);
    expect(existsSync(join(consumer, "node_modules", "modern-web-guidance", "skills", "modern-web-guidance", "modern-web.mjs"))).toBe(true);
    /* Drive the PACKED gate command with a minimal workspace-port harness over
       the consumer dir: no receipts exist — the gate must fail closed. */
    const gate = (await import(join(consumer, "node_modules", "@warpgogol", "forge-astro", "dist", "commands", "guidance-receipt-validate.js"))).default;
    const { readFileSync: rf, readdirSync: rd } = await import("node:fs");
    const harnessCtx = {
      workspace: {
        readFile: async (p: string) => rf(join(consumer, p), "utf8"),
        writeFile: async () => {},
        exists: async (p: string) => existsSync(join(consumer, p)),
        list: async (d: string) => rd(join(consumer, d)),
      },
      git: { exec: async () => { throw new Error("no git in consumer smoke"); } },
    };
    const result = await gate.run(harnessCtx, { scope: "src/components" });
    expect(result.status).toBe("fail");
    expect(JSON.stringify(result.violations)).toContain("MWG-GATE-03");
  }, 300000);
});
