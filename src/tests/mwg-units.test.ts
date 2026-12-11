import { describe, it, expect, beforeAll } from "vitest";
import { checkQueryHygiene, parseMwgrc } from "../mwg/privacy.ts";
import { parseSearchOutput, parseScanOutput, buildReceipt, type ProviderResolution } from "../mwg/provider.ts";
import { validateReceiptContent } from "../mwg/receipt.ts";
import { classifyScope, candidateKey, normalizeCandidates } from "../mwg/scan.ts";
import { createHash } from "node:crypto";
import { canonicalJson, MWG_POLICY } from "../mwg/types.ts";

describe("query hygiene (C01 privacy)", () => {
  it("accepts generic capability phrases", () => {
    expect(checkQueryHygiene("modal dialog").ok).toBe(true);
    expect(checkQueryHygiene("responsive image loading").ok).toBe(true);
  });
  it("rejects path-like content", () => {
    expect(checkQueryHygiene("src/components/Modal.astro").ok).toBe(false);
    expect(checkQueryHygiene("./pages/index").ok).toBe(false);
  });
  it("rejects URL-like content", () => {
    expect(checkQueryHygiene("https://example.com/x").ok).toBe(false);
  });
  it("rejects secret-shaped content", () => {
    expect(checkQueryHygiene("token: sk-abcdefghijklmnopqrstuvwxyz").ok).toBe(false);
    expect(checkQueryHygiene("api_key=abc123").ok).toBe(false);
  });
  it("rejects overlong and empty queries", () => {
    expect(checkQueryHygiene("").ok).toBe(false);
    expect(checkQueryHygiene("a".repeat(200)).ok).toBe(false);
    expect(checkQueryHygiene("one two three four five six seven eight nine").ok).toBe(false);
  });
});

describe(".mwgrc fail-closed parsing", () => {
  it("telemetry:false parses as off", () => {
    expect(parseMwgrc('{"telemetry": false}').telemetryOff).toBe(true);
  });
  it("malformed JSON is fail-closed, never repaired", () => {
    const r = parseMwgrc("{not json");
    expect(r.malformed).toBe(true);
    expect(r.telemetryOff).toBe(false);
  });
  it("absent or true telemetry is not off", () => {
    expect(parseMwgrc("{}").telemetryOff).toBe(false);
    expect(parseMwgrc('{"telemetry": true}').telemetryOff).toBe(false);
  });
});

describe("strict output parsing (pin exits 0 on errors)", () => {
  it("parses valid search hits", () => {
    const hits = parseSearchOutput('[{"id":"a","description":"b"}]');
    expect(hits).toEqual([{ id: "a", description: "b" }]);
  });
  it("empty array is valid zero-hit output, not an error", () => {
    expect(parseSearchOutput("[]")).toEqual([]);
  });
  it("human-readable error text is INVALID_OUTPUT, never silent success", () => {
    expect(parseSearchOutput("Error: unknown command")).toBeNull();
    expect(parseSearchOutput("usage: modern-web-guidance search <query>")).toBeNull();
  });
  it("malformed hit entries invalidate the whole output", () => {
    expect(parseSearchOutput('[{"id":"a"}]')).toBeNull();
    expect(parseSearchOutput('[{"id":1,"description":"b"}]')).toBeNull();
  });
  it("scan output parses the pinned zero-finding shape as a valid empty scan", () => {
    const report = parseScanOutput(JSON.stringify({
      targets: ["src"], totalFindings: 0, guides: [], activeRuleCount: 52, activeGuideCount: 38, scannedFileCount: 1, skippedFileCount: 0,
      note: "No legacy patterns found",
    }));
    expect(report).not.toBeNull();
    expect(report!.findings).toEqual([]);
    expect(report!.scannedFileCount).toBe(1);
    expect(report!.activeRuleCount).toBe(52);
    expect(report!.partialCoverage).toBe(true);
  });
  it("scan output normalizes nested findings from guides[].rules[].findings[]", () => {
    const report = parseScanOutput(JSON.stringify({
      targets: ["src"], totalFindings: 1, activeRuleCount: 52, activeGuideCount: 38, scannedFileCount: 3, skippedFileCount: 0,
      guides: [{ guideId: "logical-properties", count: 1, rules: [{ ruleId: "physical-margin", count: 1, findings: [{ file: "src/a.css", line: 3, message: "use margin-inline-start", lineContent: "margin-left: 2rem;" }] }] }],
    }));
    expect(report).not.toBeNull();
    expect(report!.findings).toHaveLength(1);
    expect(report!.findings[0]!.ruleId).toBe("physical-margin");
    expect(report!.findings[0]!.path).toBe("src/a.css");
    expect(report!.findings[0]!.guideIds).toEqual(["logical-properties"]);
    expect(report!.findings[0]!.excerpt).toBe("margin-left: 2rem;");
  });
  it("scan output with malformed nested structure is invalid", () => {
    expect(parseScanOutput('{"targets":[],"totalFindings":0,"guides":[{}],"activeRuleCount":1,"scannedFileCount":1}')).toBeNull();
    expect(parseScanOutput('{"targets":[],"totalFindings":0,"guides":[],"activeRuleCount":1,"scannedFileCount":1}')).toBeNull();
    expect(parseScanOutput('{"findings": {}}')).toBeNull();
    expect(parseScanOutput("scan complete")).toBeNull();
  });
});

describe("receipt construction", () => {
  const resolution: ProviderResolution = { ok: true, binPath: "/x", version: "1.0.4", integrity: "a".repeat(64), error: null };
  it("digests are stable for identical inputs regardless of key order", () => {
    const a = buildReceipt({ operation: "search", scopeRef: "s", inputs: { query: "q" }, status: "SUCCESS", exitCode: 0, durationMs: 5, stdout: "out", guideIds: ["g"], errorCode: null, resolution });
    const b = buildReceipt({ operation: "search", scopeRef: "s", inputs: { query: "q" }, status: "SUCCESS", exitCode: 0, durationMs: 5, stdout: "out", guideIds: ["g"], errorCode: null, resolution });
    expect(a.inputDigest).toBe(b.inputDigest);
    expect(a.outputDigest).toBe(b.outputDigest);
    expect(a.policyDigest).toBe(b.policyDigest);
  });
  it("input digest changes when the query changes", () => {
    const mk = (q: string) => buildReceipt({ operation: "search", scopeRef: "s", inputs: { query: q }, status: "SUCCESS", exitCode: 0, durationMs: 1, stdout: "", guideIds: [], errorCode: null, resolution });
    expect(mk("q1").inputDigest).not.toBe(mk("q2").inputDigest);
  });
  it("empty stdout yields null outputDigest", () => {
    const r = buildReceipt({ operation: "search", scopeRef: "s", inputs: {}, status: "SUCCESS", exitCode: 0, durationMs: 1, stdout: "", guideIds: [], errorCode: null, resolution });
    expect(r.outputDigest).toBeNull();
  });
});

describe("receipt content validation (fail-closed)", () => {
  const good = buildReceipt({
    operation: "retrieve", scopeRef: "src/pages", inputs: { ids: ["x"] }, status: "SUCCESS",
    exitCode: 0, durationMs: 3, stdout: "body", guideIds: ["x"], errorCode: null,
    resolution: { ok: true, binPath: "/x", version: "1.0.4", integrity: "a".repeat(64), error: null },
  });
  it("a well-formed receipt validates", () => {
    const v = validateReceiptContent(JSON.stringify(good), "r.json");
    expect(v.valid).toBe(true);
  });
  it("malformed JSON never passes", () => {
    expect(validateReceiptContent("{bad", "r.json").valid).toBe(false);
  });
  it("missing required fields never pass", () => {
    const broken = { ...good } as Record<string, unknown>;
    delete broken["inputDigest"];
    expect(validateReceiptContent(JSON.stringify(broken), "r.json").valid).toBe(false);
  });
  it("unknown status never passes", () => {
    const broken = { ...good, status: "PASSED" };
    expect(validateReceiptContent(JSON.stringify(broken), "r.json").valid).toBe(false);
  });
});

describe("scan scope enforcement (C04)", () => {
  it("accepts authored source files and directories", () => {
    const d = classifyScope(["src/pages/index.astro", "src"]);
    expect(d.accepted).toContain("src/pages/index.astro");
    expect(d.accepted).toContain("src");
  });
  it("refuses dependency and build-output paths with reasons", () => {
    const d = classifyScope(["node_modules/x/index.js", "dist/out.html", "src/.astro/types.d.ts"]);
    expect(d.accepted).toHaveLength(0);
    expect(d.refused.map((r) => r.reason).join()).toMatch(/node_modules/);
  });
  it("refuses secrets-shaped paths", () => {
    const d = classifyScope(["src/.env.local", "secrets/keys.ts"]);
    expect(d.accepted).toHaveLength(0);
  });
  it("refuses unsupported extensions", () => {
    const d = classifyScope(["assets/logo.png"]);
    expect(d.accepted).toHaveLength(0);
  });
});

describe("candidate keys", () => {
  it("stable for same finding+revision, distinct across revisions", () => {
    const f = { ruleId: "r", path: "p", line: 1, column: 2, excerpt: "e", message: "m", guideIds: [] };
    expect(candidateKey(f, "rev1")).toBe(candidateKey(f, "rev1"));
    expect(candidateKey(f, "rev1")).not.toBe(candidateKey(f, "rev2"));
    const c = normalizeCandidates([f], "rev1");
    expect(c[0]!.key).toHaveLength(20);
  });
});

describe("canonical json", () => {
  it("sorts keys recursively", () => {
    expect(canonicalJson({ b: 1, a: { d: 2, c: 3 } })).toBe('{"a":{"c":3,"d":2},"b":1}');
  });
  it("policy digest input is well-defined", () => {
    expect(canonicalJson(MWG_POLICY)).toContain('"pinVersion":"1.0.4"');
  });
});


describe("query hygiene — extended URL-like forms (OBS-B-5)", () => {
  it("rejects bare domains", () => {
    expect(checkQueryHygiene("example.com dialog").ok).toBe(false);
    expect(checkQueryHygiene("react.dev hooks").ok).toBe(false);
  });
  it("rejects email-shaped values", () => {
    expect(checkQueryHygiene("user@example.com help").ok).toBe(false);
  });
  it("rejects non-http uri schemes", () => {
    expect(checkQueryHygiene("ftp://host dialog").ok).toBe(false);
  });
  it("still accepts generic capability phrases", () => {
    expect(checkQueryHygiene("modal dialog focus").ok).toBe(true);
    expect(checkQueryHygiene("responsive images").ok).toBe(true);
  });
});

describe("scan scope — generated and secrets enforcement (OBS-B-1)", () => {
  it("refuses generated paths", () => {
    const d = classifyScope(["generated/file.html"]);
    expect(d.accepted).toEqual([]);
    expect(d.refused[0]?.reason).toContain("generated");
  });
  it("refuses the exact secrets directory and descendants", () => {
    for (const p of ["secrets", "secrets/key.txt", "config/secrets"]) {
      const d = classifyScope([p]);
      expect(d.accepted, p).toEqual([]);
    }
  });
  it("still accepts authored source paths", () => {
    const d = classifyScope(["src/components/Modal.astro"]);
    expect(d.accepted).toEqual(["src/components/Modal.astro"]);
  });
});

describe("receipt shape guards (OBS-A-8/A-9)", () => {
  it("null, primitive, and array roots are structurally invalid", () => {
    for (const bad of ["null", "[]", '"string"', "42"]) {
      expect(validateReceiptContent(bad, "x.json").valid).toBe(false);
    }
  });
  it("SUCCESS without a sha256 outputDigest never validates", () => {
    const base = {
      schema: "forge-astro:mwg-receipt/v1",
      operation: "retrieve",
      providerVersion: "1.0.4",
      providerIntegrity: "a".repeat(64),
      policyDigest: "",
      inputDigest: "b".repeat(64),
      inputs: { ids: ["x"] },
      scopeRef: "src",
      status: "SUCCESS",
      durationMs: 1,
      guideIds: ["x"],
      outputDigest: null,
      revision: "c".repeat(40),
      exitCode: 0,
    };
    const r = validateReceiptContent(JSON.stringify(base), "x.json");
    expect(r.valid).toBe(false);
    expect(r.problems.join(" ")).toContain("outputDigest");
  });
});

describe("query hygiene punctuation-adjacent domains (OBS-B-13)", () => {
  it("refuses domains after opening punctuation", () => {
    expect(checkQueryHygiene("modal dialog (example.com)").ok).toBe(false);
    expect(checkQueryHygiene("see [example.com] widget").ok).toBe(false);
  });
  it("still refuses whitespace and punctuation-terminated domains (OBS-B-5)", () => {
    expect(checkQueryHygiene("modal dialog at example.com, please").ok).toBe(false);
  });
  it("refuses colon-adjacent and backtick-adjacent domains (OBS-B-15/B-13 round-9)", () => {
    expect(checkQueryHygiene("modal dialog :example.com").ok).toBe(false);
    expect(checkQueryHygiene("modal dialog `example.com`").ok).toBe(false);
  });
  it("still accepts generic capability phrases", () => {
    expect(checkQueryHygiene("modal dialog").ok).toBe(true);
    expect(checkQueryHygiene("responsive image loading").ok).toBe(true);
  });
});

describe("command-to-gate integrity coherence (OBS-E-11)", () => {
  it("a receipt persisted by the search command carries the integrity the gate verifies", async () => {
    const { resolveProvider, bindProviderIntegrity, buildReceipt } = await import("../mwg/provider.ts");
    const { validateScopeReceipts, persistReceipt, persistOutputEvidence } = await import("../mwg/receipt.ts");
    const HEAD = "2".repeat(40);
    /* self-contained harness: in-memory files plus real-fs fallback for the
       pin's executable bytes, mirroring the episode-suite harness shape. */
    const harness = (files: Record<string, string>, head: string | null) => ({
      paths: { root: () => "/" },
      workspace: {
        list: async (dir: string) => Object.keys(files).filter((f) => f.startsWith(dir + "/")).map((f) => f.slice(dir.length + 1)),
        readFile: async (p: string) => {
          if (p in files) return files[p]!;
          const { readFileSync } = await import("node:fs");
          try {
            return readFileSync("/" + p, "utf8");
          } catch {
            throw new Error("missing");
          }
        },
        exists: async (p: string) => p in files,
        writeFile: async () => {},
      },
      git: {
        exec: async () => {
          if (head === null) throw new Error("no git");
          return head + "\n";
        },
      },
    });
    const ctx = harness({}, HEAD);
    /* Drive the exact production pipeline the command uses: resolve, bind,
       build, persist — then run the gate over the persisted evidence. This
       proves command-time creation and gate-time verification compute the
       same integrity rather than hoping two handcrafts agree. */
    const resolution = resolveProvider();
    expect(resolution.ok).toBe(true);
    expect(await bindProviderIntegrity(ctx as never, resolution)).toBe(true);
    const inputs = { query: "modal dialog" };
    const receipt = buildReceipt({
      operation: "search",
      scopeRef: "src",
      inputs,
      status: "NO_MATCH",
      exitCode: 0,
      durationMs: 5,
      stdout: "[]",
      guideIds: [],
      errorCode: null,
      revision: HEAD,
      resolution,
    });
    /* a real git-backed workspace harness is needed for persistence — reuse
       the in-memory one with write capture */
    const written: Record<string, string> = {};
    const persistCtx = harness({}, HEAD);
    persistCtx.workspace.writeFile = async (p: string, c: string) => { written[p] = c; };
    persistCtx.workspace.exists = async (p: string) => p in written;
    await persistOutputEvidence(persistCtx as never, "[]");
    await persistReceipt(persistCtx as never, receipt);
    /* second distinct NO_MATCH query — bounded search evidence */
    const receipt2 = buildReceipt({
      operation: "search",
      scopeRef: "src",
      inputs: { query: "responsive image" },
      status: "NO_MATCH",
      exitCode: 0,
      durationMs: 5,
      stdout: "[]",
      guideIds: [],
      errorCode: null,
      revision: HEAD,
      resolution,
    });
    await persistReceipt(persistCtx as never, receipt2);
    /* rewire the gate harness over the persisted files */
    const gateCtx = harness(written, HEAD);
    const res = await validateScopeReceipts(gateCtx as never, "src");
    expect(res.violations.filter((v) => v.ruleId === "MWG-GATE-06")).toHaveLength(0);
    expect(res.status).toBe("pass");
  });
});

describe("episode gate semantics (OBS-D-1/D-2/D-4)", () => {
  const HEAD = "1".repeat(40);
  /* OBS-B-10: gate fixtures must carry the REAL executable-bound integrity —
     computed exactly as the production binder computes it against the
     installed pin. */
  let INTEGRITY = "a".repeat(64);
  beforeAll(async () => {
    const { resolveProvider, bindProviderIntegrity } = await import("../mwg/provider.ts");
    const res = resolveProvider();
    const ctx = harness({}, HEAD);
    if (await bindProviderIntegrity(ctx as never, res)) INTEGRITY = res.integrity ?? INTEGRITY;
  });
  function harness(files: Record<string, string>, head: string | null) {
    return {
      paths: { root: () => "/" },
      workspace: {
        list: async (dir: string) => Object.keys(files).filter((f) => f.startsWith(dir + "/")).map((f) => f.slice(dir.length + 1)),
        readFile: async (p: string) => {
          if (p in files) return files[p]!;
          /* OBS-B-10: integrity binding reads the REAL installed pin bytes —
             the harness serves them from the host filesystem (read-only test
             access to the dependency closure, never workspace content). */
          const { readFileSync } = await import("node:fs");
          try {
            return readFileSync("/" + p, "utf8");
          } catch {
            throw new Error("missing");
          }
        },
        exists: async (p: string) => p in files,
        writeFile: async () => {},
      },
      git: {
        exec: async () => {
          if (head === null) throw new Error("no git");
          return head + "\n";
        },
      },
    };
  }
  function validReceipt(over: Record<string, unknown>): string {
    const r = {
      schema: "forge-astro:mwg-receipt/v1",
      operation: "retrieve",
      providerVersion: "1.0.4",
      providerIntegrity: INTEGRITY,
      inputDigest: "",
      inputs: { ids: ["dialog"] },
      scopeRef: "src",
      status: "SUCCESS",
      durationMs: 5,
      guideIds: ["dialog"],
      outputDigest: createHash("sha256").update("exact output").digest("hex"),
      revision: HEAD,
      exitCode: 0,
      ...over,
    };
    /* recompute the digests the validator re-derives */
    (r as Record<string, unknown>)["inputDigest"] = createHash("sha256").update(canonicalJson({ operation: r.operation, scopeRef: r.scopeRef, inputs: r.inputs })).digest("hex");
    (r as Record<string, unknown>)["policyDigest"] = createHash("sha256").update(canonicalJson(MWG_POLICY)).digest("hex");
    return JSON.stringify(r, null, 2);
  }
  it("fails closed when HEAD is unresolvable (MWG-GATE-07)", async () => {
    const { validateScopeReceipts } = await import("../mwg/receipt.ts");
    const files = { "docs/guidance/receipts/a.json": validReceipt({}) };
    const res = await validateScopeReceipts(harness(files, null) as never, "src");
    expect(res.status).toBe("fail");
    expect(res.violations.map((v) => v.ruleId)).toContain("MWG-GATE-07");
  });
  it("superseded receipts are ignored, never permanent blockers (OBS-D-4)", async () => {
    const { validateScopeReceipts } = await import("../mwg/receipt.ts");
    const stale = validReceipt({ revision: "0".repeat(40) });
    const files = { "docs/guidance/receipts/stale.json": stale };
    const res = await validateScopeReceipts(harness(files, HEAD) as never, "src");
    expect(res.status).toBe("fail");
    /* exactly one blocking violation — absence of current evidence (GATE-05),
       not a per-stale-receipt cascade */
    expect(res.violations).toHaveLength(1);
    expect(res.violations[0]?.ruleId).toBe("MWG-GATE-05");
  });
});


describe("scope expansion (OBS-B-1)", () => {
  function fsHarness(tree: Record<string, "file" | "dir" | "link">) {
    return {
      readdir: async (dir: string) => {
        const prefix = dir + "/";
        const seen = new Set<string>();
        const out: { name: string; isFile: boolean; isDirectory: boolean }[] = [];
        for (const p of Object.keys(tree)) {
          if (!p.startsWith(prefix)) continue;
          const rest = p.slice(prefix.length);
          const seg = rest.split("/")[0]!;
          if (seen.has(seg)) continue;
          seen.add(seg);
          const childPath = prefix + seg;
          const kind = tree[childPath] ?? "dir";
          out.push({ name: seg, isFile: kind === "file", isDirectory: kind === "dir" });
        }
        return out;
      },
      lstat: async (p: string) => {
        const kind = tree[p];
        if (!kind) throw new Error("missing");
        return { isSymbolicLink: kind === "link", isFile: kind === "file", isDirectory: kind === "dir" };
      },
    };
  }
  it("expands directories to validated files and refuses symlinked descendants", async () => {
    const { expandScopeEntries } = await import("../mwg/scan.ts");
    const tree = {
      "src": "dir",
      "src/a.html": "file",
      "src/b.css": "file",
      "src/evil.html": "link",
      "src/secrets": "dir",
      "src/secrets/key.txt": "file",
    } as Record<string, "file" | "dir" | "link">;
    const r = await expandScopeEntries(["src"], fsHarness(tree));
    expect(r.files).toEqual(["src/a.html", "src/b.css"]);
    expect(r.refused.some((x) => x.path === "src/evil.html" && x.reason.includes("symlink"))).toBe(true);
    expect(r.files.some((f) => f.includes("secrets"))).toBe(false);
  });
  it("refuses nonexistent and symlinked scope entries", async () => {
    const { expandScopeEntries } = await import("../mwg/scan.ts");
    const tree = { "src": "dir", "linkdir": "link" } as Record<string, "file" | "dir" | "link">;
    const r = await expandScopeEntries(["linkdir", "missing"], fsHarness(tree));
    expect(r.files).toEqual([]);
    expect(r.refused).toHaveLength(2);
  });
});

describe("historical receipt audit (OBS-D-5)", () => {
  it("consistent committed receipts pass; transplanted ones fail", async () => {
    const audit = (await import("../commands/guidance-receipt-audit.ts")).default;
    const COMMIT = "a".repeat(40);
    const PARENT = "b".repeat(40);
    const goodReceipt = JSON.stringify({ revision: PARENT });
    const badReceipt = JSON.stringify({ revision: "c".repeat(40) });
    const files: Record<string, string> = {
      "docs/guidance/receipts/good.json": goodReceipt,
      "docs/guidance/receipts/bad.json": badReceipt,
    };
    const harnessCtx = {
      workspace: {
        list: async () => ["good.json", "bad.json"],
        readFile: async (p: string) => files[p] ?? "",
      },
      git: {
        exec: async (args: string[]) => {
          const joined = args.join(" ");
          if (joined.includes("log") && joined.includes("good.json")) return COMMIT + "\n";
          if (joined.includes("log") && joined.includes("bad.json")) return COMMIT + "\n";
          if (joined.includes("rev-list")) return COMMIT + " " + PARENT + "\n";
          if (joined.includes("show") && joined.includes("good.json")) return files["docs/guidance/receipts/good.json"] ?? "";
          if (joined.includes("show") && joined.includes("bad.json")) return files["docs/guidance/receipts/bad.json"] ?? "";
          throw new Error("unexpected");
        },
      },
    };
    const res = await audit.run(harnessCtx as never, {});
    expect(res.status).toBe("fail");
    expect((res.violations ?? []).filter((v) => v.file?.includes("bad.json"))).toHaveLength(1);
    expect((res.violations ?? []).some((v) => v.file?.includes("good.json"))).toBe(false);
    const data = res.data as { audited: number };
    expect(data.audited).toBe(2);
  });
});

describe("strict retrieve guide contract through the production validator (OBS-A-11/E-7)", () => {
  it("bare-id echo, undersized, and malformed outputs can never be SUCCESS", async () => {
    const { validateRetrieveOutput } = await import("../mwg/provider.ts");
    expect(validateRetrieveOutput("dialog", ["dialog"]).guideShaped).toBe(false);
    expect(validateRetrieveOutput("some error containing dialog and enough padding ".repeat(20), ["dialog"]).guideShaped).toBe(false);
    expect(validateRetrieveOutput(null, ["dialog"]).guideShaped).toBe(false);
  });
  it("valid multi-guide output passes with correct per-id evidence", async () => {
    const { validateRetrieveOutput } = await import("../mwg/provider.ts");
    const valid = "--- Guide for dialog ---\n# Dialog\n## Overview\n" + "content ".repeat(60) + "\n--- Guide for popover ---\n# Popover\n## Details\n" + "more ".repeat(40);
    const r = validateRetrieveOutput(valid, ["dialog", "popover"]);
    expect(r.guideShaped).toBe(true);
    expect(r.missingIds).toEqual([]);
    const partial = validateRetrieveOutput(valid, ["dialog", "missingone"]);
    expect(partial.missingIds).toEqual(["missingone"]);
  });
});
