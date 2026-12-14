/*
 Consumer install certification (RFC-0059 Slice D, OBS-E-2 round-2): extract
 the packed tarball into a clean synthetic consumer, install its runtime
 dependency, and execute the PACKED command modules through a harness context —
 proving the published artifact (not the workspace source) is loadable and the
 guidance/receipt lifecycle works in a consumer layout.
*/
import { describe, it, expect } from "vitest";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, existsSync } from "node:fs";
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
    execFileSync("pnpm", ["install", "--ignore-workspace", "--offline", "--ignore-scripts"], { cwd: consumer, stdio: "pipe", timeout: 240000 });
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
      paths: { root: () => consumer },
      workspace: {
        readFile: async (p: string) => rf(join(consumer, p), "utf8"),
        readFileBytes: async (p: string) => new Uint8Array(rf(join(consumer, p))),
        readFileBytesNoFollow: async (p: string) => new Uint8Array(rf(join(consumer, p))),
        writeFileBytesExclusive: async (p: string, content: Uint8Array) => {
          const { writeFileSync, mkdirSync } = await import("node:fs");
          const { dirname } = await import("node:path");
          mkdirSync(dirname(join(consumer, p)), { recursive: true });
          writeFileSync(join(consumer, p), content, { flag: "wx" });
        },
        writeFile: async () => {},
        exists: async (p: string) => existsSync(join(consumer, p)),
        list: async (d: string) => rd(join(consumer, d)),
        readdir: async (d: string) => {
          const { readdirSync } = await import("node:fs");
          return readdirSync(join(consumer, d), { withFileTypes: true }).map((x) => ({ name: x.name, isFile: x.isFile(), isDirectory: x.isDirectory() }));
        },
        readdirBounded: async (d: string, maxEntries: number) => {
          const { readdirSync } = await import("node:fs");
          const all = readdirSync(join(consumer, d), { withFileTypes: true }).map((x) => ({ name: x.name, isFile: x.isFile(), isDirectory: x.isDirectory() }));
          return { entries: all.slice(0, maxEntries), truncated: all.length > maxEntries };
        },
        lstat: async (p: string) => {
          const { lstatSync } = await import("node:fs");
          const st = lstatSync(join(consumer, p));
          return { isSymbolicLink: st.isSymbolicLink(), isFile: st.isFile(), isDirectory: st.isDirectory(), size: st.size, mtimeMs: st.mtimeMs };
        },
        readlink: async (p: string) => {
          const { readlinkSync } = await import("node:fs");
          return readlinkSync(join(consumer, p), "utf8") as string;
        },
      },
      git: { exec: async () => { throw new Error("no git in consumer smoke"); } },
    };
    const result = await gate.run(harnessCtx, { scope: "src/components" });
    expect(result.status).toBe("fail");
    /* OBS-A-14: without a git-resolvable revision the gate fails closed as
       unverifiable (MWG-GATE-07) — before even enumerating receipts. */
    expect(JSON.stringify(result.violations)).toContain("MWG-GATE-07");
  }, 300000);

  it("packed gate PASSES on current-episode evidence and fails closed after the episode closes (OBS-E-2/D-2)", async () => {
    const consumer = installConsumer();
    expect(consumer, "consumer install failed").not.toBeNull();
    if (!consumer) return;
    /* Real git workspace — episode binding is verifiable. */
    execFileSync("git", ["init", "-q"], { cwd: consumer, timeout: 30000 });
    writeFileSync(join(consumer, "seed.txt"), "seed\n");
    execFileSync("git", ["add", "-A"], { cwd: consumer, timeout: 30000 });
    execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "seed"], { cwd: consumer, timeout: 30000 });
    const head = execFileSync("git", ["rev-parse", "HEAD"], { cwd: consumer, encoding: "utf8", timeout: 30000 }).trim();
    /* Forge a structurally valid current-episode retrieve receipt through the
       PUBLIC contract surface: correct revision, correct digests, pin-true
       provider integrity recomputed exactly as the provider derives it. */
    const { createHash } = await import("node:crypto");
    const { canonicalJson, MWG_POLICY } = await import("../mwg/types.ts");
    /* OBS-B-10: the receipt must carry the EXECUTABLE-BOUND integrity exactly
       as the production binder derives it — pkg digest plus the digests of
       every executable the pin spawns. */
    /* OBS-E-18: the receipt integrity must derive through the PRODUCTION
       binding logic of the packed artifact itself — including the complete
       asset enumeration — never a handcrafted copy that drifts stale. The
       packed provider module resolves the consumer's own pin through
       createRequire anchoring, exactly as it does in a real activation. */
    const providerMod = await import(join(consumer, "node_modules", "@warpgogol", "forge-astro", "dist", "mwg", "provider.js")) as {
      resolveProvider: () => { ok: boolean; integrity: string | null; error: string | null };
      bindProviderIntegrity: (ctx: unknown, res: { ok: boolean; integrity: string | null }) => Promise<boolean>;
    };
    const bindHarness = {
      paths: { root: () => consumer },
      workspace: {
        readFileBytes: async (p: string) => new Uint8Array(readFileSync(join(consumer, p))),
        readdir: async (d: string) => {
          const { readdirSync } = await import("node:fs");
          return readdirSync(join(consumer, d), { withFileTypes: true }).map((x) => ({ name: x.name, isFile: x.isFile(), isDirectory: x.isDirectory() }));
        },
        readdirBounded: async (d: string, maxEntries: number) => {
          const { readdirSync } = await import("node:fs");
          const all = readdirSync(join(consumer, d), { withFileTypes: true }).map((x) => ({ name: x.name, isFile: x.isFile(), isDirectory: x.isDirectory() }));
          return { entries: all.slice(0, maxEntries), truncated: all.length > maxEntries };
        },
        lstat: async (p: string) => {
          const { lstatSync } = await import("node:fs");
          const st = lstatSync(join(consumer, p));
          return { isSymbolicLink: st.isSymbolicLink(), isFile: st.isFile(), isDirectory: st.isDirectory(), size: st.size, mtimeMs: st.mtimeMs };
        },
        readlink: async (p: string) => {
          const { readlinkSync } = await import("node:fs");
          return readlinkSync(join(consumer, p), "utf8") as string;
        },
      },
    };
    const resolution = providerMod.resolveProvider();
    expect(resolution.ok, `packed provider unresolvable: ${resolution.error}`).toBe(true);
    expect(await providerMod.bindProviderIntegrity(bindHarness, resolution as never)).toBe(true);
    const integrity = resolution.integrity as string;
    expect(typeof integrity).toBe("string");
    const receipt: Record<string, unknown> = {
      schema: "forge-astro:mwg-receipt/v1",
      operation: "retrieve",
      providerVersion: "1.0.4",
      providerIntegrity: integrity,
      inputDigest: "",
      inputs: { ids: ["dialog"] },
      revision: head,
      scopeRef: "src/components",
      status: "SUCCESS",
      exitCode: 0,
      durationMs: 10,
      outputDigest: createHash("sha256").update("exact retrieve output bytes").digest("hex"),
      guideIds: ["dialog"],
      errorCode: null,
    };
    receipt["inputDigest"] = createHash("sha256").update(canonicalJson({ operation: "retrieve", scopeRef: "src/components", inputs: receipt["inputs"] })).digest("hex");
    receipt["policyDigest"] = createHash("sha256").update(canonicalJson(MWG_POLICY)).digest("hex");
    mkdirSync(join(consumer, "docs", "guidance", "receipts"), { recursive: true });
    writeFileSync(join(consumer, "docs", "guidance", "receipts", "current.json"), JSON.stringify(receipt, null, 2) + "\n");
    /* OBS-A-13: the exact-output evidence file — content-addressed by the
       very digest the receipt claims. */
    mkdirSync(join(consumer, "docs", "guidance", "evidence"), { recursive: true });
    writeFileSync(join(consumer, "docs", "guidance", "evidence", `${receipt["outputDigest"]}.out`), "exact retrieve output bytes");
    const gate = (await import(join(consumer, "node_modules", "@warpgogol", "forge-astro", "dist", "commands", "guidance-receipt-validate.js"))).default;
    const { readFileSync: rf, readdirSync: rd } = await import("node:fs");
    const harnessCtx = {
      paths: { root: () => consumer },
      workspace: {
        readFile: async (p: string) => rf(join(consumer, p), "utf8"),
        readFileBytes: async (p: string) => new Uint8Array(rf(join(consumer, p))),
        readFileBytesNoFollow: async (p: string) => new Uint8Array(rf(join(consumer, p))),
        writeFileBytesExclusive: async (p: string, content: Uint8Array) => {
          const { writeFileSync, mkdirSync } = await import("node:fs");
          const { dirname } = await import("node:path");
          mkdirSync(dirname(join(consumer, p)), { recursive: true });
          writeFileSync(join(consumer, p), content, { flag: "wx" });
        },
        writeFile: async () => {},
        exists: async (p: string) => existsSync(join(consumer, p)),
        list: async (d: string) => rd(join(consumer, d)),
        readdir: async (d: string) => {
          const { readdirSync } = await import("node:fs");
          return readdirSync(join(consumer, d), { withFileTypes: true }).map((x) => ({ name: x.name, isFile: x.isFile(), isDirectory: x.isDirectory() }));
        },
        readdirBounded: async (d: string, maxEntries: number) => {
          const { readdirSync } = await import("node:fs");
          const all = readdirSync(join(consumer, d), { withFileTypes: true }).map((x) => ({ name: x.name, isFile: x.isFile(), isDirectory: x.isDirectory() }));
          return { entries: all.slice(0, maxEntries), truncated: all.length > maxEntries };
        },
        lstat: async (p: string) => {
          const { lstatSync } = await import("node:fs");
          const st = lstatSync(join(consumer, p));
          return { isSymbolicLink: st.isSymbolicLink(), isFile: st.isFile(), isDirectory: st.isDirectory(), size: st.size, mtimeMs: st.mtimeMs };
        },
        readlink: async (p: string) => {
          const { readlinkSync } = await import("node:fs");
          return readlinkSync(join(consumer, p), "utf8") as string;
        },
      },
      git: {
        exec: async (args: string[]) => execFileSync("git", args, { cwd: consumer, encoding: "utf8", timeout: 30000 }),
      },
    };
    const passing = await gate.run(harnessCtx, { scope: "src/components" });
    expect(JSON.stringify(passing.violations ?? [])).toBe("[]");
    expect(passing.status).toBe("pass");
    /* Close the episode: a new commit supersedes the evidence — the gate must
       fail with exactly the superseded-evidence violation, not a cascade. */
    execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "close-episode", "--allow-empty"], { cwd: consumer, timeout: 30000 });
    const stale = await gate.run(harnessCtx, { scope: "src/components" });
    expect(stale.status).toBe("fail");
    expect((stale.violations ?? []).map((v: { ruleId: string }) => v.ruleId)).toEqual(["MWG-GATE-05"]);
  }, 300000);

  /* OBS-E-13 certifies the plugin against the in-flight forge core built from the
     monorepo sibling checkout — packages/forge does not exist in the standalone
     extracted artifact, so the certification is monorepo-only by design and skips
     in the mirror rather than failing its CI. */
  it.skipIf(!existsSync(join(__dirname, "..", "..", "..", "forge", "package.json")))("plugin activates through the REAL forge host loader and the host-driven lifecycle passes (OBS-E-13)", async () => {
    const consumer = installConsumer();
    expect(consumer, "consumer install failed").not.toBeNull();
    if (!consumer) return;
    execFileSync("git", ["init", "-q"], { cwd: consumer, timeout: 30000 });
    writeFileSync(join(consumer, "seed.txt"), "seed\n");
    /* Activate the plugin exactly as a consumer does: forge.yaml declaration,
       host loader, SDK-created ports, manifest grants — nothing hand-built. */
    writeFileSync(join(consumer, "forge.yaml"), 'schema: forge:workspace/v1\nplugins:\n  - "@warpgogol/forge-astro"\n');
    execFileSync("git", ["add", "-A"], { cwd: consumer, timeout: 30000 });
    execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "seed"], { cwd: consumer, timeout: 30000 });
    /* The plugin honestly requires forge >=11.5.0: the read-only
       runtimeClosure SDK port is part of the managed-product execution
       contract. The certification host is a version-stamped COPY of the
       integrated dist: real loader, real SDK ports, real manifest grants —
       only the release-train version stamp is applied explicitly. The copy
       lives inside the monorepo node_modules scratch space so upward module
       resolution finds the CLI's real dependencies. */
    /* OBS-E-19 final-round: the scratch path is unique per run — the fixed
       path with a blanket rmSync could erase pre-existing workspace data
       that this test did not create. A unique directory never pre-exists,
       so nothing is ever deleted here. */
    const { randomBytes } = await import("node:crypto");
    const hostScratch = join(__dirname, "..", "..", "..", "..", "node_modules", `.tmp-e13-host-${process.pid}-${randomBytes(4).toString("hex")}`);
    const { cpSync, rmSync, symlinkSync } = await import("node:fs");
    mkdirSync(hostScratch, { recursive: true });
    const forgePkgDir = join(__dirname, "..", "..", "..", "forge");
    /* OBS-E-14: certification must not stamp a STALE core dist — build forge
       core from the reviewed checkout first, then prove the copied dist
       carries the current SDK surface before running the consumer lifecycle. */
    execFileSync("pnpm", ["run", "build"], { cwd: forgePkgDir, timeout: 240000, stdio: "pipe" });
    const stampedCtx = readFileSync(join(forgePkgDir, "dist", "src", "sdk", "context.js"), "utf8");
    expect(stampedCtx.includes("readdirBounded"), "freshly built forge core dist lacks readdirBounded — certification would not exercise the reviewed SDK").toBe(true);
    expect(stampedCtx.includes("runtimeClosure"), "freshly built forge core dist lacks runtimeClosure — certification would not exercise the reviewed managed-product SDK").toBe(true);
    /* The forge package reads runtime resources (skills, scaffold templates)
       relative to its package root — the stamped host copies every top-level
       entry except node_modules (symlinked — upward resolution must find the
       CLI's real dependencies exactly as installed) and package.json (the
       version stamp itself). */
    for (const entry of readdirSync(forgePkgDir)) {
      if (entry === "node_modules" || entry === "package.json") continue;
      cpSync(join(forgePkgDir, entry), join(hostScratch, entry), { recursive: true });
    }
    symlinkSync(join(forgePkgDir, "node_modules"), join(hostScratch, "node_modules"));
    const pkgJson = JSON.parse(readFileSync(join(forgePkgDir, "package.json"), "utf8")) as Record<string, unknown>;
    pkgJson["version"] = "11.5.0";
    writeFileSync(join(hostScratch, "package.json"), JSON.stringify(pkgJson, null, 2));
    const forgeCli = join(hostScratch, "dist", "bin", "cli.js");
    expect(existsSync(forgeCli), "integrated forge CLI not built").toBe(true);
    const stampedHostCtx = readFileSync(join(hostScratch, "dist", "src", "sdk", "context.js"), "utf8");
    expect(stampedHostCtx.includes("readdirBounded"), "stamped host copy lacks the current SDK implementation").toBe(true);
    expect(stampedHostCtx.includes("runtimeClosure"), "stamped host copy lacks the managed-product runtimeClosure implementation").toBe(true);
    const runForge = (args: string[]): { stdout: string; exitCode: number } => {
      try {
        const stdout = execFileSync(process.execPath, [forgeCli, ...args], { cwd: consumer, encoding: "utf8", timeout: 120000 });
        return { stdout, exitCode: 0 };
      } catch (err) {
        const e = err as { stdout?: string; stderr?: string; status?: number };
        return { stdout: (e.stdout ?? "") + (e.stderr ?? ""), exitCode: typeof e.status === "number" ? e.status : 1 };
      }
    };
    const retrieved = runForge(["astro.guidance.retrieve", "--ids", "dialog", "--scope", "src/components"]);
    expect(retrieved.exitCode, `retrieve failed: ${retrieved.stdout.slice(-600)}`).toBe(0);
    const gated = runForge(["astro.guidance.receipt.validate", "--scope", "src/components"]);
    expect(gated.exitCode, `gate failed: ${gated.stdout.slice(-600)}`).toBe(0);
    /* And the audit command through the same host — receipts are uncommitted
       here, so audit reports them as live-episode artifacts, never violations. */
    const audited = runForge(["astro.guidance.receipt.audit"]);
    expect(audited.exitCode, `audit failed: ${audited.stdout.slice(-600)}`).toBe(0);
    /* cleanup removes ONLY this run's unique self-created scratch — never
       a fixed path that could carry pre-existing data (OBS-E-19). */
    rmSync(hostScratch, { recursive: true, force: true });
  }, 300000);

  it("RETRIEVE command invoked end-to-end persists a receipt the gate accepts (OBS-E-11 round-9)", async () => {
    const consumer = installConsumer();
    expect(consumer, "consumer install failed").not.toBeNull();
    if (!consumer) return;
    execFileSync("git", ["init", "-q"], { cwd: consumer, timeout: 30000 });
    writeFileSync(join(consumer, "seed.txt"), "seed\n");
    execFileSync("git", ["add", "-A"], { cwd: consumer, timeout: 30000 });
    execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "seed"], { cwd: consumer, timeout: 30000 });
    /* Full real-port harness: command-time creation and gate-time verification
       run over the same real workspace — nothing handcrafted. */
    const { lstatSync, readlinkSync } = await import("node:fs");
    const realSpawn = async (cmd: string, argv: string[], opts: { timeoutMs?: number; env?: Record<string, string> }) => {
      const { spawnSync } = await import("node:child_process");
      const r = spawnSync(cmd, argv, { timeout: opts?.timeoutMs ?? 30000, env: opts?.env, encoding: "utf8", maxBuffer: 16 * 1024 * 1024, cwd: consumer });
      return { stdout: r.stdout ?? "", stderr: r.stderr ?? "", exitCode: typeof r.status === "number" ? r.status : null };
    };
    const harnessCtx = {
      paths: { root: () => consumer },
      workspace: {
        readFile: async (p: string) => readFileSync(join(consumer, p), "utf8"),
        readFileBytes: async (p: string) => new Uint8Array(readFileSync(join(consumer, p))),
        readFileBytesNoFollow: async (p: string) => new Uint8Array(readFileSync(join(consumer, p))),
        writeFileBytesExclusive: async (p: string, content: Uint8Array) => {
          const { writeFileSync, mkdirSync } = await import("node:fs");
          const { dirname } = await import("node:path");
          mkdirSync(dirname(join(consumer, p)), { recursive: true });
          writeFileSync(join(consumer, p), content, { flag: "wx" });
        },
        writeFile: async (p: string, c: string) => {
          const { mkdirSync: md } = await import("node:fs");
          md(join(consumer, p, ".."), { recursive: true });
          writeFileSync(join(consumer, p), c);
        },
        exists: async (p: string) => existsSync(join(consumer, p)),
        list: async (d: string) => readdirSync(join(consumer, d)),
        readdir: async (d: string) => readdirSync(join(consumer, d), { withFileTypes: true }).map((e) => ({ name: e.name, isFile: e.isFile(), isDirectory: e.isDirectory() })),
        readdirBounded: async (d: string, maxEntries: number) => {
          const all = readdirSync(join(consumer, d), { withFileTypes: true }).map((e) => ({ name: e.name, isFile: e.isFile(), isDirectory: e.isDirectory() }));
          return { entries: all.slice(0, maxEntries), truncated: all.length > maxEntries };
        },
        lstat: async (p: string) => {
          const st = lstatSync(join(consumer, p));
          return { size: st.size, mtimeMs: st.mtimeMs, isDirectory: st.isDirectory(), isSymbolicLink: st.isSymbolicLink(), isFile: st.isFile() };
        },
        readlink: async (p: string) => readlinkSync(join(consumer, p)),
      },
      git: { exec: async (args: string[]) => execFileSync("git", args, { cwd: consumer, encoding: "utf8", timeout: 30000 }) },
      process: { spawn: realSpawn },
      env: { get: (k: string) => process.env[k] },
    };
    /* Invoke the PACKED retrieve command exactly as a consumer would. */
    const retrieve = (await import(join(consumer, "node_modules", "@warpgogol", "forge-astro", "dist", "commands", "guidance-retrieve.js"))).default;
    const result = await retrieve.run(harnessCtx, { ids: "dialog", scope: "src/components" });
    expect(result.status).toBe("pass");
    const receiptPath = (result.data as { receiptPath?: string }).receiptPath;
    expect(typeof receiptPath).toBe("string");
    /* The persisted receipt must exist verbatim in the consumer workspace. */
    expect(existsSync(join(consumer, receiptPath as string))).toBe(true);
    /* Now the gate over the same workspace — the integrity the command bound
       at creation must be the integrity the gate verifies at validation. */
    const gate = (await import(join(consumer, "node_modules", "@warpgogol", "forge-astro", "dist", "commands", "guidance-receipt-validate.js"))).default;
    const passing = await gate.run(harnessCtx, { scope: "src/components" });
    expect(JSON.stringify(passing.violations ?? [])).toBe("[]");
    expect(passing.status).toBe("pass");
  }, 300000);
});
