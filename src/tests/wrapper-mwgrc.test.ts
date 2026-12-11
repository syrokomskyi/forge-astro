/*
 Privacy enforcement evidence (OBS-E-5): the child wrapper's env scrubbing is
 pinned by a subprocess test with sentinel inherited variables, and .mwgrc
 merge-refusal is proven to prevent the spawn entirely.
*/
import { describe, it, expect } from "vitest";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnProvider } from "../mwg/provider.ts";

describe("child wrapper env scrubbing (OBS-E-5)", () => {
  it("inherited secrets never reach the provider process", () => {
    /* A probe bin reports the env keys it actually sees. */
    const tmp = mkdtempSync(join(tmpdir(), "mwg-wraptest-"));
    const probe = join(tmp, "probe.mjs");
    writeFileSync(probe, 'process.stdout.write(JSON.stringify(Object.keys(process.env).sort()));\n');
    const wrapper = join(__dirname, "..", "..", "dist", "mwg", "child-wrapper.js");
    const out = execFileSync(process.execPath, [wrapper, probe, tmp, "arg1"], {
      encoding: "utf8",
      timeout: 30000,
      env: { PATH: process.env["PATH"] ?? "", AWS_SECRET_ACCESS_KEY: "sentinel-secret", GH_TOKEN: "sentinel-token", HOME: "/home/sentinel" },
    });
    const keys = JSON.parse(out) as string[];
    expect(keys).not.toContain("AWS_SECRET_ACCESS_KEY");
    expect(keys).not.toContain("GH_TOKEN");
    expect(keys).not.toContain("HOME");
    expect(keys).toContain("DISABLE_TELEMETRY");
    expect(keys).toContain("TMPDIR");
  });
});

describe(".mwgrc merge refusal prevents spawn (OBS-B-4/E-5)", () => {
  function harness(files: Record<string, string>) {
    let spawned = false;
    return {
      harnessCtx: {
        paths: { root: () => "/x", resolve: (...p: string[]) => p.join("/") },
        env: { get: () => undefined, declared: () => true },
        workspace: {
          exists: async (p: string) => p in files,
          readFile: async (p: string) => files[p] ?? "",
          readFileBytes: async (p: string) => new Uint8Array(Buffer.from(files[p] ?? "", "utf8")),
          writeFile: async () => {},
          /* honest lstat double (OBS-B-54): absent paths throw ENOENT-shaped
             errors exactly as the real filesystem does — a plain Error would
             be an unverifiable chain and refuse the spawn. */
          lstat: async (p: string) => {
            if (p in files) return { isSymbolicLink: false, isFile: true, isDirectory: false, size: files[p]!.length, mtimeMs: 0 };
            const err = new Error(`ENOENT: no such file or directory, lstat '${p}'`) as NodeJS.ErrnoException;
            err.code = "ENOENT";
            throw err;
          },
          readlink: async () => { const err = new Error("EINVAL") as NodeJS.ErrnoException; err.code = "EINVAL"; throw err; },
        },
        process: { spawn: async () => { spawned = true; return { stdout: "", stderr: "", exitCode: 0 }; } },
      },
      wasSpawned: () => spawned,
    };
  }
  it("malformed .mwgrc refuses without spawning", async () => {
    const { harnessCtx, wasSpawned } = harness({ ".mwgrc": "{not json" });
    const r = await spawnProvider(harnessCtx as never, "/bin/x", ["search", "q"], 1000);
    expect(r.refused).toBeTruthy();
    expect(wasSpawned()).toBe(false);
  });
  it("telemetry-enabled .mwgrc refuses without spawning", async () => {
    const { harnessCtx, wasSpawned } = harness({ ".mwgrc": '{"telemetry": true}' });
    const r = await spawnProvider(harnessCtx as never, "/bin/x", ["search", "q"], 1000);
    expect(r.refused).toBeTruthy();
    expect(wasSpawned()).toBe(false);
  });
  it("absent .mwgrc spawns normally", async () => {
    const { harnessCtx, wasSpawned } = harness({});
    const r = await spawnProvider(harnessCtx as never, "/bin/x", ["search", "q"], 1000);
    expect(r.refused).toBeUndefined();
    expect(wasSpawned()).toBe(true);
  });
});
