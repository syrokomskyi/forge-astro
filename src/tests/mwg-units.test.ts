import { describe, it, expect, beforeAll } from "vitest";
import { checkQueryHygiene, checkScopeRef, parseMwgrc } from "../mwg/privacy.ts";
import { parseSearchOutput, parseScanOutput, buildReceipt, type ProviderResolution } from "../mwg/provider.ts";
import { validateReceiptContent } from "../mwg/receipt.ts";
import { classifyScope, candidateKey, normalizeCandidates } from "../mwg/scan.ts";

/* OBS-A-28: integrity binding now enumerates the whole pin package through
   readdir/lstat/readlink — harnesses answer in-memory paths first and fall
   back to the real filesystem for pin paths, exactly like the read fallback. */
const realFsFallback = {
  readdir: async (dir: string) => {
    const { readdirSync } = await import("node:fs");
    return readdirSync("/" + dir, { withFileTypes: true }).map((d) => ({
      name: d.name, isFile: d.isFile(), isDirectory: d.isDirectory(),
    }));
  },
  lstat: async (p: string) => {
    const { lstatSync } = await import("node:fs");
    const st = lstatSync("/" + p);
    return { isSymbolicLink: st.isSymbolicLink(), isFile: st.isFile(), isDirectory: st.isDirectory(), size: st.size, mtimeMs: st.mtimeMs };
  },
  readlink: async (p: string) => {
    const { readlinkSync } = await import("node:fs");
    return readlinkSync("/" + p, "utf8") as string;
  },
  readdirBounded: async (dir: string, maxEntries: number) => {
    /* OBS-E-21 round-23: genuinely STREAMING enumeration via fs.opendir —
       entries are counted as yielded and iteration STOPS at the cap, so the
       double can never materialize more than maxEntries+1 entries regardless
       of directory size. lastConsumedCount records real consumption. */
    const { opendir } = await import("node:fs/promises");
    const entries: { name: string; isFile: boolean; isDirectory: boolean }[] = [];
    let consumed = 0;
    let truncated = false;
    const dh = await opendir("/" + dir);
    try {
      for await (const d of dh) {
        consumed += 1;
        if (entries.length < maxEntries) {
          entries.push({ name: d.name, isFile: d.isFile(), isDirectory: d.isDirectory() });
        } else {
          truncated = true;
          break;
        }
      }
    } finally {
      await dh.close().catch(() => undefined);
    }
    realFsFallback.lastConsumedCount = consumed;
    return { entries, truncated };
  },
  lastConsumedCount: 0,
};
import { createHash } from "node:crypto";
import { canonicalJson, MWG_POLICY } from "../mwg/types.ts";

describe("query hygiene (C01 privacy)", () => {
  it("accepts generic capability phrases", () => {
    expect(checkQueryHygiene("modal dialog").ok).toBe(true);
    expect(checkQueryHygiene("responsive image loading").ok).toBe(true);
  });
  it("pins the privacy boundary: natural-language label queries accepted, credential shapes rejected (OBS-B-38/B-39/B-41)", () => {
    /* accepted: labels in ordinary prose, long lowercase words included */
    expect(checkQueryHygiene("token interoperability patterns").ok).toBe(true);
    expect(checkQueryHygiene("rotate api keys safely").ok).toBe(true);
    /* rejected: AWS-style labeled secret, lowercase-hex labeled key, unlabeled
       high-entropy mixed-class token */
    expect(checkQueryHygiene("AWS secret access key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").ok).toBe(false);
    expect(checkQueryHygiene("api key abcdef1234567890abcdef").ok).toBe(false);
    expect(checkQueryHygiene("AbCdEfGhIjKlMnOpQrStUvWxYz012345 modal dialog").ok).toBe(false);
    /* OBS-B-43: legitimate technical identifiers with digits stay accepted —
       camelCase word bodies carry lowercase runs, credential shapes do not */
    expect(checkQueryHygiene("WebAssemblyMemory64Spec guide").ok).toBe(true);
    expect(checkQueryHygiene("ContentSecurityPolicy2025 guidance").ok).toBe(true);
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
  });
  it("refuses IP literals after punctuation boundaries as well as whitespace (OBS-B-17 round-11)", () => {
    expect(checkQueryHygiene("modal dialog (192.168.1.1)").ok).toBe(false);
    expect(checkQueryHygiene("modal dialog,[::1]").ok).toBe(false);
    expect(checkQueryHygiene("modal dialog 192.168.1.1").ok).toBe(false);
    expect(checkQueryHygiene("routing (::1) loopback").ok).toBe(false);
    /* benign lookalikes: two/three-part version numbers are not IP literals */
    expect(checkQueryHygiene("astro 4.16 migration").ok).toBe(true);
  });
  it("refuses URI schemes after punctuation boundaries (OBS-B-18)", () => {
    expect(checkQueryHygiene("modal dialog (javascript:alert(1))").ok).toBe(false);
    expect(checkQueryHygiene("modal dialog,javascript:x").ok).toBe(false);
    expect(checkQueryHygiene("modal dialog javascript:x").ok).toBe(false);
    expect(checkQueryHygiene("modal dialog!javascript:x").ok).toBe(false);
    expect(checkQueryHygiene("modal dialog a:bc").ok).toBe(false);
    expect(checkQueryHygiene("modal dialog web+demo:opaque").ok).toBe(false);
    expect(checkQueryHygiene("modal dialog foo-bar:baz").ok).toBe(false);
  });
  it("accepts legitimate CSS pseudo-class and custom-property queries (OBS-B-21)", () => {
    expect(checkQueryHygiene("CSS pseudo-class:focus-visible").ok).toBe(true);
    expect(checkQueryHygiene("container query layout").ok).toBe(true);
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
  it("OBS-A-38: empty-string hit id is INVALID_OUTPUT, never a SUCCESS receipt source", () => {
    expect(parseSearchOutput('[{"id":"","description":"b"}]')).toBeNull();
  });
  it("OBS-A-38: empty-string scan guideId is INVALID_OUTPUT — producer/gate coherence", () => {
    const scan = JSON.stringify({
      targets: ["src"], totalFindings: 0, activeRuleCount: 1, scannedFileCount: 1, activeGuideCount: 1,
      guides: [{ guideId: "", rules: [] }],
    });
    expect(parseScanOutput(scan)).toBeNull();
  });
  it("OBS-A-61: empty-string ruleId is INVALID_OUTPUT; non-empty passes", () => {
    const mk = (ruleId: string) => JSON.stringify({
      targets: ["src"], totalFindings: 1, activeRuleCount: 1, scannedFileCount: 1, activeGuideCount: 1,
      guides: [{ guideId: "g", rules: [{ ruleId, findings: [{ file: "src/a.ts", line: 1, message: "m", lineContent: "x" }] }] }],
    });
    expect(parseScanOutput(mk(""))).toBeNull();
    expect(parseScanOutput(mk("rule-1"))).not.toBeNull();
  });
  it("OBS-A-38: non-empty scan guideId still parses — positive control", () => {
    const scan = JSON.stringify({
      targets: ["src"], totalFindings: 0, activeRuleCount: 1, scannedFileCount: 1, activeGuideCount: 1,
      guides: [{ guideId: "modern-web-best-practices", rules: [] }],
    });
    expect(parseScanOutput(scan)).not.toBeNull();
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
  const resolution: ProviderResolution = { ok: true, binPath: "/x", version: "1.0.4", integrity: "a".repeat(64), error: null, integrityBound: true };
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
    resolution: { ok: true, binPath: "/x", version: "1.0.4", integrity: "a".repeat(64), error: null, integrityBound: true },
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
  it("OBS-B-59: descendants of .env directories are refused exactly like .env itself", () => {
    const d = classifyScope([".env/x.html", "src/.env/x.html"]);
    expect(d.accepted).toEqual([]);
    expect(d.refused.length).toBe(2);
  });
  it("OBS-B-59: checkScopeRef refuses .env descendants — same slash coherence", () => {
    for (const ref of [".env/x.html", "src/.env/secret/x.css"]) {
      expect(checkScopeRef(ref).ok).toBe(false);
    }
    expect(checkScopeRef("src/env/x.ts").ok).toBe(true);
  });
  it("defers extension validation to expansion — dotted directories stay candidates (OBS-A-34)", async () => {
    /* lexical classification no longer refuses unsupported extensions:
       a dotted name may be a directory; expansion enforces the extension
       allowlist on regular files after lstat. */
    const d = classifyScope(["assets/logo.png", "src/components.v2"]);
    expect(d.accepted).toHaveLength(2);
    const { expandScopeEntries } = await import("../mwg/scan.ts");
    const io = {
      lstat: async (p: string) => {
        if (p === "assets/logo.png") return { isSymbolicLink: false, isFile: true, isDirectory: false };
        if (p === "src/components.v2" || p === "src") return { isSymbolicLink: false, isFile: false, isDirectory: true };
        if (p === "src/components.v2" ) return { isSymbolicLink: false, isFile: false, isDirectory: true };
        throw Object.assign(new Error("missing"), { code: "ENOENT" });
      },
      readdir: async () => [],
      readdirBounded: async () => ({ entries: [], truncated: false }),
    };
    const out = await expandScopeEntries(["assets/logo.png"], io as never);
    expect(out.files).toHaveLength(0);
    expect(out.refused.some((r) => r.reason.includes("unsupported extension"))).toBe(true);
    const out2 = await expandScopeEntries(["src/components.v2"], io as never);
    expect(out2.refused.filter((r) => r.path === "src/components.v2" && r.reason.includes("unsupported extension"))).toHaveLength(0);
  });
  it("OBS-A-67: special files are refused, never silently omitted — explicit and descendant branches", async () => {
    const { expandScopeEntries } = await import("../mwg/scan.ts");
    const special = { isSymbolicLink: false, isFile: false, isDirectory: false };
    const io = {
      lstat: async (p: string) => {
        if (p === "src") return { isSymbolicLink: false, isFile: false, isDirectory: true };
        if (p === "src/fifo" || p === "fifo-in-root") return special;
        if (p === "src/ok.ts") return { isSymbolicLink: false, isFile: true, isDirectory: false };
        throw Object.assign(new Error("missing"), { code: "ENOENT" });
      },
      readdir: async (d: string) => d === "src" ? [{ name: "fifo", isFile: false, isDirectory: false }, { name: "ok.ts", isFile: true, isDirectory: false }] : [],
      readdirBounded: async (d: string) => ({ entries: d === "src" ? [{ name: "fifo", isFile: false, isDirectory: false }, { name: "ok.ts", isFile: true, isDirectory: false }] : [], truncated: false }),
    };
    /* explicit branch: a FIFO scope entry is refused, not dropped */
    const out = await expandScopeEntries(["fifo-in-root"], io as never);
    expect(out.files).toHaveLength(0);
    expect(out.refused.some((r) => r.path === "fifo-in-root" && r.reason.includes("special file"))).toBe(true);
    /* descendant branch: a FIFO inside an accepted directory is refused too */
    const out2 = await expandScopeEntries(["src"], io as never);
    expect(out2.files).toEqual(["src/ok.ts"]);
    expect(out2.refused.some((r) => r.path === "src/fifo" && r.reason.includes("special file"))).toBe(true);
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
        readFileBytes: async (p: string) => {
          if (p in files) return new Uint8Array(Buffer.from(files[p]!, "utf8"));
          const { readFileSync } = await import("node:fs");
          try {
            return new Uint8Array(readFileSync("/" + p));
          } catch {
            throw new Error("missing");
          }
        },
        readFileBytesNoFollow: async (p: string) => {
          /* OBS-E-19: honest no-follow double — consults the harness's own lstat
             so symlink-marked fixture paths refuse exactly like the real port;
             a gate regression to following reads becomes detectable. */
          const self = this as never;
          void self;
          if (p in files) return new Uint8Array(Buffer.from(files[p]!, "utf8"));
          const { readFileSync, lstatSync, realpathSync } = await import("node:fs");
          try {
            const st = lstatSync("/" + p);
            if (st.isSymbolicLink() || !st.isFile()) throw new Error("nofollow read refused: not a stable regular file");
            if (realpathSync("/" + p) !== "/" + p) throw new Error("nofollow read refused: path redirects through a symlinked ancestor");
            return new Uint8Array(readFileSync("/" + p));
          } catch (err) {
            if ((err as NodeJS.ErrnoException).code === "ENOENT") throw new Error("missing");
            throw err;
          }
        },
        exists: async (p: string) => p in files,
        writeFile: async (p: string, c: string) => { files[p] = c; },
        writeFileBytesExclusive: async (p: string, content: Uint8Array) => {
          if (p in files) throw new Error("EEXIST — exclusive create refuses pre-existing destinations");
          files[p] = Buffer.from(content).toString("utf8");
        },
        readdir: async (dir: string) => realFsFallback.readdir(dir),
        readdirBounded: async (dir: string, maxEntries: number) => realFsFallback.readdirBounded(dir, maxEntries),
        lstat: async (p: string) => {
          if (p in files) return { isSymbolicLink: false, isFile: true, isDirectory: false, size: files[p]!.length, mtimeMs: 0 };
          const prefix = p + "/";
          if (Object.keys(files).some((k) => k.startsWith(prefix))) {
            return { isSymbolicLink: false, isFile: false, isDirectory: true, size: 0, mtimeMs: 0 };
          }
          try {
            return await realFsFallback.lstat(p);
          } catch {
            if (p === "docs" || p === "docs/guidance" || p.startsWith("docs/guidance/")) {
              return { isSymbolicLink: false, isFile: false, isDirectory: true, size: 0, mtimeMs: 0 };
            }
            throw new Error("missing");
          }
        },
        readlink: async (p: string) => realFsFallback.readlink(p),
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
    /* persistence now flows through the exclusive byte write — the capture
       override must intercept THAT channel or receipts never reach `written` */
    persistCtx.workspace.writeFileBytesExclusive = async (p: string, b: Uint8Array) => {
      if (p in written) throw new Error("EEXIST — exclusive create refuses pre-existing destinations");
      written[p] = Buffer.from(b).toString("utf8");
    };
    persistCtx.workspace.exists = async (p: string) => p in written;
    const baseRead = persistCtx.workspace.readFile.bind(persistCtx.workspace);
    persistCtx.workspace.readFile = async (p: string) => (p in written ? written[p]! : baseRead(p));
    const baseNoFollow = persistCtx.workspace.readFileBytesNoFollow.bind(persistCtx.workspace);
    persistCtx.workspace.readFileBytesNoFollow = async (p: string) =>
      (p in written ? new Uint8Array(Buffer.from(written[p]!, "utf8")) : baseNoFollow(p));
    const baseLstat = persistCtx.workspace.lstat.bind(persistCtx.workspace);
    persistCtx.workspace.lstat = async (p: string) => {
      if (p in written) return { isSymbolicLink: false, isFile: true, isDirectory: false, size: written[p]!.length, mtimeMs: 0 };
      const prefix = p + "/";
      if (Object.keys(written).some((k) => k.startsWith(prefix))) {
        return { isSymbolicLink: false, isFile: false, isDirectory: true, size: 0, mtimeMs: 0 };
      }
      return baseLstat(p);
    };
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
        readFileBytes: async (p: string) => {
          if (p in files) return new Uint8Array(Buffer.from(files[p]!, "utf8"));
          const { readFileSync } = await import("node:fs");
          try {
            return new Uint8Array(readFileSync("/" + p));
          } catch {
            throw new Error("missing");
          }
        },
        readFileBytesNoFollow: async (p: string) => {
          /* OBS-E-19: honest no-follow double — consults the harness's own lstat
             so symlink-marked fixture paths refuse exactly like the real port;
             a gate regression to following reads becomes detectable. */
          const self = this as never;
          void self;
          if (p in files) return new Uint8Array(Buffer.from(files[p]!, "utf8"));
          const { readFileSync, lstatSync, realpathSync } = await import("node:fs");
          try {
            const st = lstatSync("/" + p);
            if (st.isSymbolicLink() || !st.isFile()) throw new Error("nofollow read refused: not a stable regular file");
            if (realpathSync("/" + p) !== "/" + p) throw new Error("nofollow read refused: path redirects through a symlinked ancestor");
            return new Uint8Array(readFileSync("/" + p));
          } catch (err) {
            if ((err as NodeJS.ErrnoException).code === "ENOENT") throw new Error("missing");
            throw err;
          }
        },
        exists: async (p: string) => p in files,
        writeFile: async (p: string, c: string) => { files[p] = c; },
        writeFileBytesExclusive: async (p: string, content: Uint8Array) => {
          if (p in files) throw new Error("EEXIST — exclusive create refuses pre-existing destinations");
          files[p] = Buffer.from(content).toString("utf8");
        },
        readdir: async (dir: string) => realFsFallback.readdir(dir),
        readdirBounded: async (dir: string, maxEntries: number) => realFsFallback.readdirBounded(dir, maxEntries),
        lstat: async (p: string) => {
          if (p in files) return { isSymbolicLink: false, isFile: true, isDirectory: false, size: files[p]!.length, mtimeMs: 0 };
          const prefix = p + "/";
          if (Object.keys(files).some((k) => k.startsWith(prefix))) {
            return { isSymbolicLink: false, isFile: false, isDirectory: true, size: 0, mtimeMs: 0 };
          }
          try {
            return await realFsFallback.lstat(p);
          } catch {
            if (p === "docs" || p === "docs/guidance" || p.startsWith("docs/guidance/")) {
              return { isSymbolicLink: false, isFile: false, isDirectory: true, size: 0, mtimeMs: 0 };
            }
            throw new Error("missing");
          }
        },
        readlink: async (p: string) => realFsFallback.readlink(p),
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
      errorCode: null,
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

  it("rejects scan evidence when a scanned file changed without a HEAD move (OBS-D-7 round-11)", async () => {
    const { validateScopeReceipts } = await import("../mwg/receipt.ts");
    const scanInputs = { scope: ["src"], fileDigests: { "src/x.ts": createHash("sha256").update("original content").digest("hex") } };
    const scanReceipt = validReceipt({
      operation: "legacy-scan",
      inputs: scanInputs,
      guideIds: [],
      status: "SUCCESS",
    });
    /* uncommitted edit: HEAD unchanged, bytes differ */
    const files = {
      "docs/guidance/receipts/scan.json": scanReceipt,
      "src/x.ts": "edited content",
    };
    const res = await validateScopeReceipts(harness(files, HEAD) as never, "src");
    expect(res.status).toBe("fail");
    expect(res.violations.map((v) => v.ruleId)).toContain("MWG-GATE-10");
  });

  it("rejects scan receipts digesting files expansion would refuse (OBS-B-55)", async () => {
    const { validateScopeReceipts } = await import("../mwg/receipt.ts");
    /* src/package.json is inside the declared scope and passes lexical
       classification — but expansion would NEVER scan it (unsupported
       extension), so a receipt digesting it is tamper-shaped evidence that
       must be rejected before any file read. */
    const scanInputs = { scope: ["src"], fileDigests: { "src/package.json": createHash("sha256").update("{}").digest("hex") } };
    const scanReceipt = validReceipt({
      operation: "legacy-scan",
      inputs: scanInputs,
      guideIds: [],
      status: "SUCCESS",
    });
    const files = {
      "docs/guidance/receipts/scan.json": scanReceipt,
      "src/package.json": "{}",
    };
    const res = await validateScopeReceipts(harness(files, HEAD) as never, "src");
    expect(res.status).toBe("fail");
    expect(res.violations.map((v) => v.ruleId)).toContain("MWG-GATE-10");
    expect(res.violations.some((v) => v.message.includes("unsupported extension"))).toBe(true);
  });

  it("detects byte-level scan input changes even when decoded strings are identical (OBS-D-8)", async () => {
    const { validateScopeReceipts } = await import("../mwg/receipt.ts");
    /* recorded digest is over the ORIGINAL raw bytes; the harness serves a
       file whose decoded string matches the original decode but whose BYTES
       differ — readFileBytes revalidation must catch it. */
    const originalBytes = new Uint8Array([0x61, 0xef, 0xbf, 0xbd]);
    const originalDigest = createHash("sha256").update(originalBytes).digest("hex");
    const scanInputs = { scope: ["src"], fileDigests: { "src/x.ts": originalDigest } };
    const scanReceipt = validReceipt({
      operation: "legacy-scan",
      inputs: scanInputs,
      guideIds: [],
      status: "SUCCESS",
    });
    const files = {
      "docs/guidance/receipts/scan.json": scanReceipt,
      "src/x.ts": "a�",
    };
    const h = harness(files, HEAD);
    /* decoded string is the same "a�" but the bytes differ (invalid sequence) */
    h.workspace.readFileBytesNoFollow = async (p: string) => {
      if (p === "src/x.ts") return new Uint8Array([0x61, 0xff]);
      if (p in files) return new Uint8Array(Buffer.from(files[p]!, "utf8"));
      const { readFileSync } = await import("node:fs");
      try {
        return new Uint8Array(readFileSync("/" + p));
      } catch {
        throw new Error("missing");
      }
    };
    const res = await validateScopeReceipts(h as never, "src");
    expect(res.status).toBe("fail");
    expect(res.violations.map((v) => v.ruleId)).toContain("MWG-GATE-10");
  });

  it("accepts scan evidence whose file bytes still match the recorded digests", async () => {
    const { validateScopeReceipts } = await import("../mwg/receipt.ts");
    const scanInputs = { scope: ["src"], fileDigests: { "src/x.ts": createHash("sha256").update("original content").digest("hex") } };
    const scanReceipt = validReceipt({
      operation: "legacy-scan",
      inputs: scanInputs,
      guideIds: [],
      status: "SUCCESS",
    });
    const files = {
      "docs/guidance/receipts/scan.json": scanReceipt,
      "src/x.ts": "original content",
    };
    const res = await validateScopeReceipts(harness(files, HEAD) as never, "src");
    expect(res.violations.map((v) => v.ruleId)).not.toContain("MWG-GATE-10");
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
      readdirBounded: async (dir: string, maxEntries: number) => {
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
        return { entries: out.slice(0, maxEntries), truncated: out.length > maxEntries };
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
    /* OBS-B-40 round-27: the audit must NEVER use the symlink-following
       readFile for receipt contents — instrument it and assert zero calls. */
    const readFileCalls: string[] = [];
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
        readFile: async (p: string) => { readFileCalls.push(p); return files[p] ?? ""; },
        readFileBytes: async (p: string) => new Uint8Array(Buffer.from(files[p] ?? "", "utf8")),
        readFileBytesNoFollow: async (p: string) => new Uint8Array(Buffer.from(files[p] ?? "", "utf8")),
        lstat: async (p: string) => {
          if (p in files) return { isSymbolicLink: false, isFile: true, isDirectory: false, size: files[p]!.length, mtimeMs: 0 };
          /* receipt-store ancestors are real in-memory directories */
          if (p === "docs" || p === "docs/guidance" || p === "docs/guidance/receipts") {
            return { isSymbolicLink: false, isFile: false, isDirectory: true, size: 0, mtimeMs: 0 };
          }
          try {
            return await realFsFallback.lstat(p);
          } catch {
            return { isSymbolicLink: false, isFile: false, isDirectory: true, size: 0, mtimeMs: 0 };
          }
        },
        readlink: async (p: string) => realFsFallback.readlink(p),
      },
      git: {
        exec: async (args: string[]) => {
          const joined = args.join(" ");
          if (joined.includes("log") && joined.includes("good.json")) return COMMIT + "\n";
          if (joined.includes("log") && joined.includes("bad.json")) return COMMIT + "\n";
          if (joined.includes("rev-list")) return COMMIT + " " + PARENT + "\n";
          /* OBS-A-22 round-11: object-identity model — blob digests are
             content digests of the introducing bytes, worktree digests of the
             current bytes; equal content yields equal ids exactly as git. */
          if (args[0] === "rev-parse") {
            const p = args[1]?.split(":")[1] ?? "";
            return createHash("sha256").update(files[p] ?? "").digest("hex") + "\n";
          }
          if (args[0] === "hash-object") {
            const p = args[args.length - 1] ?? "";
            return createHash("sha256").update(files[p] ?? "").digest("hex") + "\n";
          }
          throw new Error("unexpected");
        },
      },
    };
    const res = await audit.run(harnessCtx as never, {});
    expect(res.status).toBe("fail");
    expect((res.violations ?? []).filter((v) => v.file?.includes("bad.json"))).toHaveLength(1);
    expect((res.violations ?? []).some((v) => v.file?.includes("good.json"))).toBe(false);
    /* OBS-B-40 round-27: zero symlink-following reads of receipt contents. */
    expect(readFileCalls).toEqual([]);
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

describe("scan command coverage honesty (OBS-C-14) and bounded-enumeration enforcement (OBS-H-2)", () => {
  const HEAD = "3".repeat(40);
  /* OBS-A-36: fixtures mirror the real pin output shape — every finding
     carries a string message; tests probing malformed messages must pass
     their own shape explicitly (see the missing/non-string message pins). */
  const scanJsonFor = (staged: string[], findings: Array<{ file: string; line: number; message?: unknown }> = []) => JSON.stringify({
    targets: staged, totalFindings: findings.length,
    guides: findings.length > 0 ? [{ guideId: "g1", rules: [{ ruleId: "r1", findings: findings.map((f) => ({ message: "fixture-message", ...f })) }] }] : [],
    activeRuleCount: findings.length > 0 ? 1 : 0, scannedFileCount: staged.length, activeGuideCount: findings.length > 0 ? 1 : 0,
  });
  const stagedOf = (argv: string[]): string[] => {
    const i = argv.indexOf("legacy-scan");
    const j = argv.indexOf("--json");
    return i >= 0 && j > i ? argv.slice(i + 1, j) : [];
  };

  function scanHarness(tree: Record<string, "file" | "dir" | "link">, contents: Record<string, string>, opts: { withBounded: boolean }) {
    const childrenOf = (dir: string) => {
      const prefix = dir + "/";
      const seen = new Set<string>();
      const out: { name: string; isFile: boolean; isDirectory: boolean }[] = [];
      for (const p of Object.keys(tree)) {
        if (!p.startsWith(prefix)) continue;
        const rest = p.slice(prefix.length);
        if (rest.includes("/")) continue;
        if (seen.has(rest)) continue;
        seen.add(rest);
        const kind = tree[prefix + rest] ?? "dir";
        out.push({ name: rest, isFile: kind === "file", isDirectory: kind === "dir" });
      }
      return out;
    };
    /* OBS-B-26: staging paths are unique per scan — the fake spawn derives
       honest output from the actual argv it receives, exactly like the pin. */
    const ctx: Record<string, unknown> = {
      paths: { root: () => "/" },
      workspace: {
        readdir: async (d: string) => {
          const inMem = childrenOf(d);
          if (inMem.length > 0) return inMem;
          return realFsFallback.readdir(d);
        },
        readdirBounded: opts.withBounded ? async (d: string, max: number) => {
          const all = childrenOf(d);
          if (all.length > 0) return { entries: all.slice(0, max), truncated: all.length > max };
          return realFsFallback.readdirBounded(d, max);
        } : undefined,
        lstat: async (p: string) => {
          if (p in contents) return { isSymbolicLink: false, isFile: true, isDirectory: false };
          const kind = tree[p];
          if (kind) return { isSymbolicLink: kind === "link", isFile: kind === "file", isDirectory: kind === "dir" };
          /* a path with in-memory descendants is a real directory — writeFileBytes
             materializes its parents exactly like the port does */
          const prefix = p + "/";
          if (Object.keys(contents).some((k) => k.startsWith(prefix)) || Object.keys(tree).some((k) => k.startsWith(prefix))) {
            return { isSymbolicLink: false, isFile: false, isDirectory: true };
          }
          return realFsFallback.lstat(p);
        },
        readlink: async (p: string) => realFsFallback.readlink(p),
        readFile: async (p: string) => {
          if (p in contents) return contents[p]!;
          const { readFileSync } = await import("node:fs");
          try {
            return readFileSync("/" + p, "utf8");
          } catch {
            throw new Error("missing");
          }
        },
        readFileBytes: async (p: string) => {
          if (p in contents) return new Uint8Array(Buffer.from(contents[p]!, "utf8"));
          const { readFileSync } = await import("node:fs");
          try {
            return new Uint8Array(readFileSync("/" + p));
          } catch {
            throw new Error("missing");
          }
        },
        readFileBytesNoFollow: async (p: string) => {
          if (p in contents) return new Uint8Array(Buffer.from(contents[p]!, "utf8"));
          const { readFileSync } = await import("node:fs");
          try {
            return new Uint8Array(readFileSync("/" + p));
          } catch {
            throw new Error("missing");
          }
        },
        writeFile: async (p: string, c: string) => { contents[p] = c; },
        writeFileBytes: async (p: string, b: Uint8Array) => { contents[p] = Buffer.from(b).toString("utf8"); },
        writeFileBytesExclusive: async (p: string, b: Uint8Array) => {
          if (p in contents) throw new Error("EEXIST — exclusive create refuses pre-existing destinations");
          contents[p] = Buffer.from(b).toString("utf8");
        },
        list: async () => [],
        exists: async () => false,
      },
      git: { exec: async () => HEAD + "\n" },
      env: { get: () => undefined },
      process: {
        spawn: async (_bin: string, argv: string[]) => ({ stdout: scanJsonFor(stagedOf(argv)), stderr: "", exitCode: 0, timedOut: false }),
      },
    };
    return ctx;
  }
  const tree = { src: "dir" as const, "src/a.astro": "file" as const, "src/evil": "link" as const };
  const contents = { "src/a.astro": "---\n---\n<html />" };

  it("refuses oversized scan inputs before retention (OBS-A-37)", async () => {
    const scan = (await import("../commands/modernize-scan.ts")).default;
    /* per-file cap: one file over 1 MiB fails closed with MWG-SCOPE-13 */
    const bigTree = { src: "dir" as const, "src/big.astro": "file" as const };
    const bigContents = { "src/big.astro": "x".repeat(1024 * 1024 + 1) };
    const res = await scan.run(scanHarness(bigTree, bigContents, { withBounded: true }) as never, { scope: "src" });
    expect(res.status).toBe("fail");
    expect((res.violations ?? []).map((v) => v.ruleId)).toContain("MWG-SCOPE-13");
  });

  it("refuses oversized aggregate scan scope before retention (OBS-A-37)", async () => {
    const scan = (await import("../commands/modernize-scan.ts")).default;
    /* aggregate cap: 21 files of exactly 1 MiB — individually under the
       per-file cap, together over the 20 MiB aggregate */
    const aggTree: Record<string, "file" | "dir"> = { src: "dir" };
    const aggContents: Record<string, string> = {};
    for (let i = 0; i < 21; i++) {
      aggTree[`src/f${i}.astro`] = "file";
      aggContents[`src/f${i}.astro`] = "x".repeat(1024 * 1024);
    }
    const res = await scan.run(scanHarness(aggTree, aggContents, { withBounded: true }) as never, { scope: "src" });
    expect(res.status).toBe("fail");
    expect((res.violations ?? []).map((v) => v.ruleId)).toContain("MWG-SCOPE-13");
  });

  it("fails closed when staged bytes mutate during provider execution (OBS-B-57)", async () => {
    const scan = (await import("../commands/modernize-scan.ts")).default;
    const ctx = scanHarness(tree, contents, { withBounded: true });
    (ctx.process as { spawn: unknown }).spawn = async (_bin: string, argv: string[]) => {
      const staged = stagedOf(argv);
      /* concurrent writer: mutate the first staged file mid-scan */
      if (staged.length > 0) contents[staged[0]!] = "mutated-during-spawn";
      return { stdout: scanJsonFor(staged, []), stderr: "", exitCode: 0, timedOut: false };
    };
    const res = await scan.run(ctx as never, { scope: "src" });
    expect(res.status).toBe("fail");
    expect((res.violations ?? []).map((v) => v.ruleId)).toContain("MWG-SCOPE-12");
    delete contents["src/evil"];
  });

  it("removes its own staging directory after success and failure (OBS-B-56)", async () => {
    const scan = (await import("../commands/modernize-scan.ts")).default;
    const mkRm = (c: Record<string, unknown>) => {
      (c.workspace as Record<string, unknown>)["rm"] = async (p: string) => {
        const prefix = p + "/";
        for (const k of Object.keys(contents)) if (k === p || k.startsWith(prefix)) delete contents[k];
      };
    };
    /* success path */
    const okContents = { "src/a.astro": "---\n---\n<html />" };
    const okTree = { src: "dir" as const, "src/a.astro": "file" as const };
    const ctxOk = scanHarness(okTree, okContents, { withBounded: true });
    mkRm(ctxOk);
    /* the harness rm must delete from okContents, not the shared contents —
       close over it honestly */
    (ctxOk.workspace as Record<string, unknown>)["rm"] = async (p: string) => {
      const prefix = p + "/";
      for (const k of Object.keys(okContents)) if (k === p || k.startsWith(prefix)) delete okContents[k];
    };
    const resOk = await scan.run(ctxOk as never, { scope: "src" });
    expect(resOk.status).toBe("pass");
    expect(Object.keys(okContents).filter((k) => k.includes("scan-stage"))).toHaveLength(0);
    /* failure path: mutation during spawn fails the scan, staging still cleaned */
    const failContents = { "src/a.astro": "---\n---\n<html />" };
    const ctxFail = scanHarness(okTree, failContents, { withBounded: true });
    (ctxFail.workspace as Record<string, unknown>)["rm"] = async (p: string) => {
      const prefix = p + "/";
      for (const k of Object.keys(failContents)) if (k === p || k.startsWith(prefix)) delete failContents[k];
    };
    (ctxFail.process as { spawn: unknown }).spawn = async (_bin: string, argv: string[]) => {
      const staged = stagedOf(argv);
      if (staged.length > 0) failContents[staged[0]!] = "mutated";
      return { stdout: scanJsonFor(staged, []), stderr: "", exitCode: 0, timedOut: false };
    };
    const resFail = await scan.run(ctxFail as never, { scope: "src" });
    expect(resFail.status).toBe("fail");
    expect(Object.keys(failContents).filter((k) => k.includes("scan-stage"))).toHaveLength(0);
  });

  it("staged provider argv paths never carry a dot-prefixed segment (T07 certification finding)", async () => {
    const scan = (await import("../commands/modernize-scan.ts")).default;
    /* T07 consumer certification 2026-12-12: the pinned provider silently
       skips scan targets under any dot-prefixed path component in a project
       tree — staging under .forge/tmp made every real scan inoperative
       (scannedFileCount 0, correctly refused as INVALID_OUTPUT). Every
       harness scan test stubs the spawn, so the pin's filtering was never
       exercised — this structural invariant is the regression net: whatever
       reaches provider argv as a scan target must be dot-segment-free. */
    const pinContents = { "src/a.astro": "---\n---\n<html />" };
    const pinTree = { src: "dir" as const, "src/a.astro": "file" as const };
    const ctx = scanHarness(pinTree, pinContents, { withBounded: true });
    let captured: string[] = [];
    (ctx.process as { spawn: unknown }).spawn = async (_bin: string, argv: string[]) => {
      captured = stagedOf(argv);
      return { stdout: scanJsonFor(captured, []), stderr: "", exitCode: 0, timedOut: false };
    };
    const res = await scan.run(ctx as never, { scope: "src" });
    expect(res.status).toBe("pass");
    expect(captured.length).toBeGreaterThan(0);
    for (const staged of captured) {
      for (const segment of staged.split("/")) {
        expect(segment.startsWith("."), `dot-prefixed segment "${segment}" in provider scan target "${staged}" — the pin silently skips such targets`).toBe(false);
      }
      /* staging must additionally stay inside the reserved non-hidden tree so
         authored-source scope classification can never feed it back */
      expect(staged.startsWith("forge-tmp/")).toBe(true);
    }
  });

  it("refuses forge-tmp as a scan scope (reserved generated tree)", async () => {
    const scan = (await import("../commands/modernize-scan.ts")).default;
    const res = await scan.run(scanHarness(tree, contents, { withBounded: true }) as never, { scope: "forge-tmp" });
    expect(res.status).toBe("fail");
    expect(JSON.stringify(res.violations ?? [])).toContain("excluded segment");
  });

  it("seeds the self-ignoring forge-tmp/.gitignore shell during scan (OBS-X-3)", async () => {
    const scan = (await import("../commands/modernize-scan.ts")).default;
    /* OBS-X-3 round-2: the git-invisibility hygiene is behavior, not comment
       — deleting the seeding block must turn this pin red. */
    const seedContents = { "src/a.astro": "---\n---\n<html />" };
    const seedTree = { src: "dir" as const, "src/a.astro": "file" as const };
    const ctx = scanHarness(seedTree, seedContents, { withBounded: true });
    (ctx.workspace as Record<string, unknown>)["rm"] = async () => {};
    const res = await scan.run(ctx as never, { scope: "src" });
    expect(res.status).toBe("pass");
    expect(seedContents["forge-tmp/.gitignore"]).toBe("*\n");
  });

  it("declares forge-tmp in writes so the seeded shell is inside the honest contract (OBS-X-3)", async () => {
    const scan = (await import("../commands/modernize-scan.ts")).default;
    expect((scan as { writes?: string[] }).writes).toContain("forge-tmp");
  });

  it("refuses forge-tmp descendants, casing, and Windows trailing-dot/space aliases (OBS-X-2)", async () => {
    const scan = (await import("../commands/modernize-scan.ts")).default;
    /* OBS-X-2 round-1: the security-relevant vectors are descendants,
       case-insensitive filesystem aliases, and Windows-canonical trailing
       dot/space aliases — the shared canonicalizer handles them exactly as
       for node_modules/.forge (OBS-B-20/OBS-B-22), and this pin locks that
       in for the reserved staging tree specifically. */
    for (const scope of [
      "forge-tmp/mwg/scan-stage",
      "forge-tmp/mwg/scan-stage/whatever/0.astro",
      "FORGE-TMP",
      "Forge-Tmp/mwg",
      "forge-tmp.",
      "forge-tmp ",
      "forge-tmp./mwg",
    ]) {
      const res = await scan.run(scanHarness(tree, contents, { withBounded: true }) as never, { scope });
      expect(res.status, `scope ${JSON.stringify(scope)} must be refused`).toBe("fail");
      expect(JSON.stringify(res.violations ?? [])).toContain("excluded segment");
    }
  });

  it("fails closed with MWG-SCOPE-06 when the host lacks readdirBounded (OBS-H-2 round-11)", async () => {
    const scan = (await import("../commands/modernize-scan.ts")).default;
    const ctx = scanHarness(tree, contents, { withBounded: false });
    (ctx.workspace as Record<string, unknown>)["readdirBounded"] = undefined;
    const res = await scan.run(ctx as never, { scope: "src" });
    expect(res.status).toBe("fail");
    expect((res.violations ?? []).map((v) => v.ruleId)).toContain("MWG-SCOPE-06");
  });

  it("successful scan coverage reports refused expansion descendants (OBS-C-14)", async () => {
    const scan = (await import("../commands/modernize-scan.ts")).default;
    const ctx = scanHarness(tree, contents, { withBounded: true });
    const res = await scan.run(ctx as never, { scope: "src" });
    expect(res.status).toBe("pass");
    const data = res.data as { coverage: { refusedExpansion: Array<{ path: string; reason: string }> } };
    expect(Array.isArray(data.coverage.refusedExpansion)).toBe(true);
    expect(data.coverage.refusedExpansion.some((r) => r.path === "src/evil" && r.reason.includes("symlink"))).toBe(true);
  });

  it("out-of-scope finding paths downgrade the scan to INVALID_OUTPUT, never reported as in-scope candidates (OBS-C-16)", async () => {
    const scan = (await import("../commands/modernize-scan.ts")).default;
    const ctx = scanHarness(tree, contents, { withBounded: true });
    (ctx.process as { spawn: unknown }).spawn = async (_bin: string, argv: string[]) => {
      const staged = stagedOf(argv);
      return { stdout: scanJsonFor(staged, [{ file: "../../.env", line: 1 }]), stderr: "", exitCode: 0, timedOut: false };
    };
    const res = await scan.run(ctx as never, { scope: "src" });
    expect(res.status).toBe("fail");
    const data = res.data as { receiptStatus?: string } | undefined;
    expect(data?.receiptStatus).toBe("INVALID_OUTPUT");
  });

  it("targets omitting a staged input or undercounted coverage downgrade SUCCESS (OBS-A-25 round-17)", async () => {
    const scan = (await import("../commands/modernize-scan.ts")).default;
    const tree2 = { src: "dir" as const, "src/a.astro": "file" as const, "src/b.astro": "file" as const };
    const contents2 = { "src/a.astro": "<html></html>", "src/b.astro": "<div></div>" };
    /* case 1: provider echoes only one of two staged files at full count */
    const ctx1 = scanHarness(tree2, contents2, { withBounded: true });
    (ctx1.process as { spawn: unknown }).spawn = async (_bin: string, argv: string[]) => {
      const staged = stagedOf(argv);
      return {
        stdout: JSON.stringify({
          targets: [staged[0]], totalFindings: 0, guides: [],
          activeRuleCount: 0, scannedFileCount: staged.length, activeGuideCount: 0,
        }),
        stderr: "", exitCode: 0, timedOut: false,
      };
    };
    expect((await scan.run(ctx1 as never, { scope: "src" })).status).not.toBe("pass");
    /* case 2: full targets but scannedFileCount below the staged size */
    const ctx2 = scanHarness(tree2, contents2, { withBounded: true });
    (ctx2.process as { spawn: unknown }).spawn = async (_bin: string, argv: string[]) => {
      const staged = stagedOf(argv);
      return {
        stdout: JSON.stringify({
          targets: staged, totalFindings: 0, guides: [],
          activeRuleCount: 0, scannedFileCount: staged.length - 1, activeGuideCount: 0,
        }),
        stderr: "", exitCode: 0, timedOut: false,
      };
    };
    expect((await scan.run(ctx2 as never, { scope: "src" })).status).not.toBe("pass");
    /* control: exact echo passes reconciliation — legitimate scans stay green */
    const ctx3 = scanHarness(tree2, contents2, { withBounded: true });
    expect((await scan.run(ctx3 as never, { scope: "src" })).status).toBe("pass");
  });

  it("the provider receives only staged workspace-owned copies, never original paths (OBS-B-25)", async () => {
    const scan = (await import("../commands/modernize-scan.ts")).default;
    const ctx = scanHarness(tree, contents, { withBounded: true });
    let capturedArgv: string[] = [];
    (ctx.process as { spawn: unknown }).spawn = async (_bin: string, argv: string[]) => {
      capturedArgv = argv;
      return { stdout: scanJsonFor(stagedOf(argv)), stderr: "", exitCode: 0, timedOut: false };
    };
    const res = await scan.run(ctx as never, { scope: "src" });
    expect(res.status).toBe("pass");
    const scanArgs = capturedArgv.slice(3); // wrapper/bin/tmp prefix
    expect(scanArgs.some((a) => a.includes("scan-stage"))).toBe(true);
    expect(scanArgs).not.toContain("src/a.astro");
  });

  it("inconsistent coverage accounting downgrades SUCCESS-shaped output (OBS-A-25)", async () => {
    const scan = (await import("../commands/modernize-scan.ts")).default;
    const ctx = scanHarness(tree, contents, { withBounded: true });
    (ctx.process as { spawn: unknown }).spawn = async (_bin: string, argv: string[]) => {
      const staged = stagedOf(argv);
      const inflated = JSON.stringify({
        targets: staged, totalFindings: 0, guides: [],
        activeRuleCount: 0, scannedFileCount: 999, activeGuideCount: 0,
      });
      return { stdout: inflated, stderr: "", exitCode: 0, timedOut: false };
    };
    const res = await scan.run(ctx as never, { scope: "src" });
    expect(res.status).toBe("fail");
    const data = res.data as { receiptStatus?: string } | undefined;
    expect(data?.receiptStatus).toBe("INVALID_OUTPUT");
  });

  it("in-scope finding paths pass through as candidates", async () => {
    const scan = (await import("../commands/modernize-scan.ts")).default;
    const ctx = scanHarness(tree, contents, { withBounded: true });
    (ctx.process as { spawn: unknown }).spawn = async (_bin: string, argv: string[]) => {
      const staged = stagedOf(argv);
      return { stdout: scanJsonFor(staged, staged.map((f) => ({ file: f, line: 1 }))), stderr: "", exitCode: 0, timedOut: false };
    };
    const res = await scan.run(ctx as never, { scope: "src" });
    expect(res.status).toBe("pass");
    const data = res.data as { candidates: Array<{ path: string; key: string; ruleId: string; line: number | null; excerpt: string | null; guideIds: string[]; column: number | null; message: string }> };
    expect(data.candidates).toHaveLength(1);
    expect(data.candidates[0]?.path).toBe("src/a.astro");
    /* OBS-A-60 round-10: the key must be reproducible by a consumer from the
       RETURNED candidate (original workspace path) — keys computed from
       random stage paths never reproduce. */
    const c = data.candidates[0]!;
    const revision = HEAD;
    const recomputed = candidateKey({ ruleId: c.ruleId, path: c.path, line: c.line, column: c.column, excerpt: c.excerpt, message: c.message, guideIds: c.guideIds }, revision);
    expect(c.key).toBe(recomputed);
    /* and stable across invocations: a second scan yields the identical key */
    const res2 = await scan.run(ctx as never, { scope: "src" });
    const data2 = res2.data as { candidates: Array<{ key: string }> };
    expect(data2.candidates[0]?.key).toBe(c.key);
  });

  it("OBS-A-63: valid marked guide content carrying error wording still mints SUCCESS", async () => {
    const retrieve = (await import("../commands/guidance-retrieve.ts")).default;
    /* guide content with Guide-for markers + heading structure but carrying
       error/success wording inside the first 400 bytes — the real 1.0.4
       color/browser-ui-theming/highlight-text-ranges guides look exactly so */
    const guide = [
      "# error handling and not-found states",
      "",
      "When an error occurs, the not found state is unknown — usage: errors",
      "and success/error wording pervades the opening bytes of real pinned",
      "guides honestly, exactly as the 1.0.4 color and browser-ui-theming",
      "guides carry error markers inside their first 400 characters today.",
      "",
      "--- Guide for dialog ---",
      "",
      "## Dialog patterns",
      "",
      "error error error — legitimate guide content, never a failure line.",
    ].join("\n");
    const tree: Record<string, "file" | "dir" | "link"> = { "src": "dir", "src/a.astro": "file" };
    const contents: Record<string, string> = { "src/a.astro": "<div>x</div>" };
    const ctx = scanHarness(tree, contents, { withBounded: true });
    (ctx.process as { spawn: unknown }).spawn = async (_bin: string, argv: string[]) => {
      void argv;
      return { stdout: guide, stderr: "", exitCode: 0, timedOut: false };
    };
    const res = await retrieve.run(ctx as never, { ids: "dialog", scope: "src" });
    expect(res.status).toBe("pass");
    const data = res.data as { receiptStatus?: string } | undefined;
    expect(data?.receiptStatus).toBe("SUCCESS");
  });
});

describe("audit byte-identity through git objects (OBS-A-22 round-11)", () => {
  it("distinct bytes decoding to the same string are caught by object identity, never missed by lossy string equality", async () => {
    const audit = (await import("../commands/guidance-receipt-audit.ts")).default;
    const COMMIT = "a".repeat(40);
    const PARENT = "b".repeat(40);
    /* valid U+FFFD bytes (EF BF BD) at introduction vs an invalid UTF-8
       sequence in the worktree — BOTH decode to the same JS string, so a
       decoded-string comparison passes while the bytes differ. */
    const head = Buffer.from(`{"revision":"${PARENT}","pad":"`, "utf8");
    const tail = Buffer.from(`"}`, "utf8");
    const introBytes = Buffer.concat([head, Buffer.from([0xef, 0xbf, 0xbd, 0xef, 0xbf, 0xbd]), tail]);
    const workBytes = Buffer.concat([head, Buffer.from([0xff, 0xfe]), tail]);
    expect(workBytes.toString("utf8")).toBe(introBytes.toString("utf8")); // the lossy-equality precondition
    const digest = (b: Buffer) => createHash("sha256").update(b).digest("hex");
    const workDecoded = workBytes.toString("utf8");
    const hashInvocations: string[][] = [];
    const harnessCtx = {
      workspace: {
        list: async () => ["r.json"],
        readFile: async () => workDecoded,
        readFileBytes: async () => new Uint8Array(workBytes),
        readFileBytesNoFollow: async () => new Uint8Array(workBytes),
        lstat: async (p: string) => {
          if (p === "docs" || p === "docs/guidance" || p === "docs/guidance/receipts") {
            return { isSymbolicLink: false, isFile: false, isDirectory: true, size: 0, mtimeMs: 0 };
          }
          return { isSymbolicLink: false, isFile: true, isDirectory: false, size: 1, mtimeMs: 0 };
        },
        readlink: async (p: string) => realFsFallback.readlink(p),
      },
      git: {
        exec: async (args: string[]) => {
          const joined = args.join(" ");
          if (args[0] === "log") return COMMIT + "\n";
          if (joined.includes("rev-list")) return COMMIT + " " + PARENT + "\n";
          if (args[0] === "rev-parse") return digest(introBytes) + "\n";
          if (args[0] === "hash-object") {
            hashInvocations.push(args);
            return digest(workBytes) + "\n";
          }
          throw new Error("unexpected: " + joined);
        },
      },
    };
    const res = await audit.run(harnessCtx as never, {});
    expect(res.status).toBe("fail");
    expect((res.violations ?? []).map((v) => v.ruleId)).toContain("MWG-AUDIT-05");
    /* OBS-E-15: pin the path-aware invocation — dropping --path would
       reintroduce the clean-filter false positive even though the digest
       mismatch outcome above is unchanged in this harness. */
    expect(hashInvocations.length).toBeGreaterThan(0);
    expect(hashInvocations.every((a) => a.some((x) => x.startsWith("--path=")))).toBe(true);
  });
});

describe("reserved scan segments are case-insensitive (OBS-B-20)", () => {
  it("NODE_MODULES and casing variants are refused exactly like node_modules", async () => {
    const { classifyScope } = await import("../mwg/scan.ts");
    for (const variant of ["NODE_MODULES", "Node_Modules", "nOdE_mOdUlEs"]) {
      const d = classifyScope([variant]);
      expect(d.accepted).toHaveLength(0);
      expect(d.refused[0]?.reason).toContain("excluded segment");
    }
    expect(classifyScope(["node_modules"]).accepted).toHaveLength(0);
    /* OBS-B-22: Windows trailing-dot/space aliases never reach the FS */
    for (const alias of ["node_modules.", "node_modules ", "node_modules..", "DIST."]) {
      const d = classifyScope([alias]);
      expect(d.accepted).toHaveLength(0);
    }
    /* OBS-B-24: trailing-space/dot aliases of SECRET segments never scan either */
    for (const secretAlias of ["secrets /x.ts", "src/secrets /file.ts", ".env.production ", "src/.env.local "]) {
      const d = classifyScope([secretAlias]);
      expect(d.accepted).toHaveLength(0);
    }
    /* benign lookalikes are NOT refused — the match is a full segment, exact-name */
    const ok = classifyScope(["src/node_modules-docs"]);
    expect(ok.refused.filter((r) => r.reason.includes("excluded segment"))).toHaveLength(0);
  });
});

describe("byte-level provider binding (OBS-E-16)", () => {
  it("distinct executable bytes decoding to the same string yield different integrity digests", async () => {
    const { resolveProvider, bindProviderIntegrity } = await import("../mwg/provider.ts");
    /* Two harness instances: the SAME decoded text for every file, but the
       served raw bytes differ — byte-exact binding must distinguish them. */
    /* OBS-E-16: readFile must decode honestly — both byte sets decode to the
       SAME string, so an implementation that regressed to string hashing
       would compute EQUAL digests and fail this test. */
    const mkHarness = (bytes: Uint8Array) => ({
      paths: { root: () => "/" },
      workspace: {
        readFile: async () => Buffer.from(bytes).toString("utf8"),
        readFileBytes: async () => bytes,
        readFileBytesNoFollow: async () => bytes,
        readdir: async (dir: string) => realFsFallback.readdir(dir),
        readdirBounded: async (dir: string, maxEntries: number) => realFsFallback.readdirBounded(dir, maxEntries),
        lstat: async (p: string) => realFsFallback.lstat(p),
        readlink: async (p: string) => realFsFallback.readlink(p),
      },
    });
    /* valid U+FFFD (ef bf bd) vs invalid ff — both decode to "\ufffd" for one
       replacement char position; replicate enough length to be realistic. */
    const validBytes = new Uint8Array([0xef, 0xbf, 0xbd]);
    const invalidBytes = new Uint8Array([0xff]);
    expect(Buffer.from(validBytes).toString("utf8")).toBe(Buffer.from(invalidBytes).toString("utf8"));
    const resA = resolveProvider();
    const resB = resolveProvider();
    expect(resA.ok && resB.ok).toBe(true);
    expect(await bindProviderIntegrity(mkHarness(validBytes) as never, resA)).toBe(true);
    expect(await bindProviderIntegrity(mkHarness(invalidBytes) as never, resB)).toBe(true);
    expect(resA.integrity).not.toBe(resB.integrity);
  });
});

describe("command-level scan byte digests (OBS-E-17)", () => {
  const HEAD = "4".repeat(40);
  it("persisted scan digests and race checks use raw bytes, not decoded strings", async () => {
    const scan = (await import("../commands/modernize-scan.ts")).default;
    /* workspace file whose bytes are invalid UTF-8 — the digest must be over
       the RAW bytes; a decoded-string implementation yields a different
       digest, so the assertion pins byte-exact creation. */
    const rawBytes = new Uint8Array([0x61, 0xff, 0x62]);
    const expectedDigest = createHash("sha256").update(rawBytes).digest("hex");
    const decodedDigest = createHash("sha256").update(Buffer.from(rawBytes).toString("utf8"), "utf8").digest("hex");
    expect(expectedDigest).not.toBe(decodedDigest);
    const tree = { src: "dir" as const, "src/a.ts": "file" as const };
    const scanJsonForArgv = (argv: string[]) => {
      const i = argv.indexOf("legacy-scan");
      const j = argv.indexOf("--json");
      const staged = i >= 0 && j > i ? argv.slice(i + 1, j) : [];
      return JSON.stringify({
        targets: staged, totalFindings: 0, guides: [],
        activeRuleCount: 0, scannedFileCount: staged.length, activeGuideCount: 0,
      });
    };
    const written: Record<string, string> = {};
    const writtenBytes = new Map<string, Uint8Array>();
    const ctx = {
      paths: { root: () => "/" },
      workspace: {
        readdir: async (d: string) => {
          if (d === "src") return [{ name: "a.ts", isFile: true, isDirectory: false }];
          return realFsFallback.readdir(d);
        },
        readdirBounded: async (d: string, max: number) => {
          if (d === "src") {
            return { entries: [{ name: "a.ts", isFile: true, isDirectory: false }], truncated: false };
          }
          return realFsFallback.readdirBounded(d, max);
        },
        lstat: async (p: string) => {
          if (p in written || writtenBytes.has(p)) return { isSymbolicLink: false, isFile: true, isDirectory: false };
          const kind = tree[p as keyof typeof tree];
          if (kind) return { isSymbolicLink: false, isFile: kind === "file", isDirectory: kind === "dir" };
          const prefix = p + "/";
          if (Object.keys(written).some((k) => k.startsWith(prefix)) || [...writtenBytes.keys()].some((k) => k.startsWith(prefix)) || Object.keys(tree).some((k) => k.startsWith(prefix))) {
            return { isSymbolicLink: false, isFile: false, isDirectory: true };
          }
          return realFsFallback.lstat(p);
        },
        readlink: async (p: string) => realFsFallback.readlink(p),
        readFile: async (p: string) => {
          if (p in written) return written[p]!;
          if (p === "src/a.ts") return Buffer.from(rawBytes).toString("utf8");
          const { readFileSync } = await import("node:fs");
          try {
            return readFileSync("/" + p, "utf8");
          } catch {
            throw new Error("missing");
          }
        },
        readFileBytes: async (p: string) => {
          if (writtenBytes.has(p)) return writtenBytes.get(p)!;
          if (p === "src/a.ts") return rawBytes;
          const { readFileSync } = await import("node:fs");
          try {
            return new Uint8Array(readFileSync("/" + p));
          } catch {
            throw new Error("missing");
          }
        },
        readFileBytesNoFollow: async (p: string) => {
          if (writtenBytes.has(p)) return writtenBytes.get(p)!;
          if (p === "src/a.ts") return rawBytes;
          const { readFileSync } = await import("node:fs");
          try {
            return new Uint8Array(readFileSync("/" + p));
          } catch {
            throw new Error("missing");
          }
        },
        writeFile: async (p: string, c: string) => { written[p] = c; },
        writeFileBytes: async (p: string, b: Uint8Array) => { writtenBytes.set(p, new Uint8Array(b)); },
        writeFileBytesExclusive: async (p: string, b: Uint8Array) => {
          if (writtenBytes.has(p) || p in written) throw new Error("EEXIST — exclusive create refuses pre-existing destinations");
          writtenBytes.set(p, new Uint8Array(b));
          written[p] = Buffer.from(b).toString("utf8");
        },
        list: async () => [],
        exists: async () => false,
      },
      git: { exec: async () => HEAD + "\n" },
      env: { get: () => undefined },
      process: { spawn: async (_bin: string, argv: string[]) => ({ stdout: scanJsonForArgv(argv), stderr: "", exitCode: 0, timedOut: false }) },
    };
    const res = await scan.run(ctx as never, { scope: "src" });
    expect(res.status).toBe("pass");
    const data = res.data as { receiptPath: string };
    const receiptJson = written[data.receiptPath];
    expect(typeof receiptJson).toBe("string");
    const receipt = JSON.parse(receiptJson) as { inputs: { fileDigests: Record<string, string> } };
    expect(receipt.inputs.fileDigests["src/a.ts"]).toBe(expectedDigest);
    expect(receipt.inputs.fileDigests["src/a.ts"]).not.toBe(decodedDigest);
  });
});



describe("round-16 regression: OBS-A-27 evidence re-digest verification", () => {
  it("refuses corrupted pre-existing evidence fail-loud and accepts honest idempotent bytes", async () => {
    const { persistOutputEvidence } = await import("../mwg/receipt.ts");
    const output = "honest bytes";
    const { createHash } = await import("node:crypto");
    const digest = createHash("sha256").update(output, "utf8").digest("hex");
    const rel = `docs/guidance/evidence/${digest}.out`;
    const files: Record<string, string> = { [rel]: "corrupted wrong bytes under the right name" };
    const ctx = {
      workspace: {
        exists: async (p: string) => p in files,
        readFile: async (p: string) => {
          if (!(p in files)) throw new Error("missing");
          return files[p]!;
        },
        readFileBytesNoFollow: async (p: string) => {
          if (!(p in files)) throw new Error("missing");
          return new Uint8Array(Buffer.from(files[p]!, "utf8"));
        },
        lstat: async (p: string) => {
          if (p in files) return { isSymbolicLink: false, isFile: true, isDirectory: false };
          const prefix = p + "/";
          if (Object.keys(files).some((k) => k.startsWith(prefix))) {
            return { isSymbolicLink: false, isFile: false, isDirectory: true };
          }
          if (p === "docs" || p === "docs/guidance" || p.startsWith("docs/guidance/")) {
            return { isSymbolicLink: false, isFile: false, isDirectory: true };
          }
          throw new Error("missing");
        },
        writeFile: async (p: string, c: string) => { files[p] = c; },
        writeFileBytesExclusive: async (p: string, content: Uint8Array) => {
          if (p in files) throw new Error("EEXIST — exclusive create refuses pre-existing destinations");
          files[p] = Buffer.from(content).toString("utf8");
        },
      },
    };
    await expect(persistOutputEvidence(ctx as never, output)).rejects.toThrow(/re-digest/);
    files[rel] = output;
    await expect(persistOutputEvidence(ctx as never, output)).resolves.toBe(rel);
  });
});


describe("round-28 regression: OBS-B-47/B-48/B-49/B-50 credential-shape depth", () => {
  it("every strict credential label refuses a long lowercase value in queries (OBS-E-15)", async () => {
    const { checkQueryHygiene } = await import("../mwg/privacy.ts");
    for (const label of ["secret", "password", "passwd", "passphrase", "api key", "apikey", "api_key"]) {
      const q = `${label} abcdefghijklmnop`;
      expect(checkQueryHygiene(q).ok, `strict label ${label} + lowercase value must be refused`).toBe(false);
    }
  });

  it("separator phrases and assignment syntax do not evade strict labels (OBS-B-48)", async () => {
    const { checkQueryHygiene } = await import("../mwg/privacy.ts");
    for (const q of [
      "password is correcthorsebatterystaple",
      "secret is abcdefghijklmnop",
      "password are correcthorsebatterystaple",
      "secret = abcdefghijklmnop",
      "secret: abcdefghijklmnop",
    ]) {
      expect(checkQueryHygiene(q).ok, `${q} must be refused`).toBe(false);
    }
    /* legitimate prose after a label stays accepted */
    expect(checkQueryHygiene("password rotation policies").ok).toBe(true);
  });

  it("a benign first candidate never suppresses a later credential token (OBS-B-49)", async () => {
    const { checkQueryHygiene } = await import("../mwg/privacy.ts");
    expect(checkQueryHygiene("WebAssemblyMemory64Spec AbCdEfGhIjKlMnOpQrStUvWxYz012345").ok).toBe(false);
    /* and the benign identifier alone is still accepted */
    expect(checkQueryHygiene("WebAssemblyMemory64Spec guide").ok).toBe(true);
  });

  it("scope refs refuse strict-label values, separator forms, and high-entropy segments (OBS-B-47/B-50)", async () => {
    const { checkScopeRef } = await import("../mwg/privacy.ts");
    for (const scope of [
      "secret abcdefghijklmnop",
      "password is correcthorsebatterystaple",
      "src/AbCdEfGhIjKlMnOpQrStUvWxYz012345",
      "src/secret abcdefghijklmnop",
    ]) {
      expect(checkScopeRef(scope).ok, `scope ${scope} must be refused`).toBe(false);
    }
    /* camelCase technical segments stay accepted */
    expect(checkScopeRef("src/intersectionObserver").ok).toBe(true);
    expect(checkScopeRef("src/WebAssemblyMemory64Spec").ok).toBe(true);
  });

  it("every strict credential label refuses a lowercase value in SCOPE refs too (OBS-E-15 round-29)", async () => {
    const { checkScopeRef } = await import("../mwg/privacy.ts");
    for (const label of ["secret", "password", "passwd", "passphrase", "api key", "apikey", "api_key"]) {
      const scope = `x/${label} abcdefghijklmnop`;
      expect(checkScopeRef(scope).ok, `strict label ${label} + lowercase value in scope must be refused`).toBe(false);
    }
  });

  it("quoted values and multiword separators never evade strict labels (OBS-B-52)", async () => {
    const { checkQueryHygiene, checkScopeRef } = await import("../mwg/privacy.ts");
    for (const q of [
      "password is 'correcthorsebatterystaple'",
      'password is "correcthorsebatterystaple"',
      "password set to correcthorsebatterystaple",
      "secret to abcdefghijklmnop",
    ]) {
      expect(checkQueryHygiene(q).ok, `query ${q} must be refused`).toBe(false);
    }
    expect(checkScopeRef("x/password set to correcthorsebatterystaple").ok).toBe(false);
    /* benign prose stays accepted */
    expect(checkQueryHygiene("password rotation policies").ok).toBe(true);
  });

  it("slash-split credentials and glued benign prefixes never suppress detection (OBS-B-51)", async () => {
    const { checkScopeRef, checkQueryHygiene } = await import("../mwg/privacy.ts");
    for (const scope of [
      "src/AbCdEfGhIjKlMnOp/qrStUvWxYz012345",
      "intersectionObserver/AbCdEfGhIjKlMnOpQrStUvWxYz012345",
    ]) {
      expect(checkScopeRef(scope).ok, `scope ${scope} must be refused`).toBe(false);
    }
    expect(checkQueryHygiene("WebAssemblyMemory64Spec AbCdEfGhIjKlMnOpQrStUvWxYz012345").ok).toBe(false);
    /* benign camelCase paths stay accepted */
    expect(checkScopeRef("src/intersectionObserver").ok).toBe(true);
    expect(checkScopeRef("src/WebAssemblyMemory64Spec").ok).toBe(true);
  });
});

describe("round-27 regression: OBS-B-45 non-ENOENT ancestor failure", () => {
  it("a non-ENOENT lstat failure on a store ancestor fails the audit BEFORE enumeration", async () => {
    const audit = (await import("../commands/guidance-receipt-audit.ts")).default;
    const listCalls: string[] = [];
    const h = {
      paths: { root: () => "/" },
      workspace: {
        list: async (dir: string) => { listCalls.push(dir); return ["x.json"]; },
        readFile: async () => "{}",
        readFileBytes: async () => new Uint8Array(Buffer.from("{}", "utf8")),
        readFileBytesNoFollow: async () => new Uint8Array(Buffer.from("{}", "utf8")),
        lstat: async (p: string) => {
          if (p === "docs/guidance/receipts" || p === "docs/guidance" || p === "docs") {
            const err = new Error("permission denied") as NodeJS.ErrnoException;
            err.code = "EACCES";
            throw err;
          }
          return { isSymbolicLink: false, isFile: false, isDirectory: true, size: 0, mtimeMs: 0 };
        },
        readlink: async () => { throw new Error("not a link"); },
      },
      git: { exec: async () => { throw new Error("no git needed — must fail earlier"); } },
      env: { get: () => undefined },
    };
    const res = await audit.run(h as never, {});
    expect(res.status).toBe("fail");
    expect((res.violations ?? []).some((v) => v.ruleId === "MWG-AUDIT-04" && v.message.includes("unverifiable"))).toBe(true);
    /* the core pin: enumeration must never happen when the store shape is unverifiable */
    expect(listCalls).toEqual([]);
  });
});

describe("round-18 regression: OBS-A-28 symlinked runtime asset binding", () => {
  it("symlinked asset entries are hashed by target — a retargeted link changes providerIntegrity", async () => {
    const { resolveProvider, bindProviderIntegrity } = await import("../mwg/provider.ts");
    /* harness that overlays ONE symlinked asset onto the real pin layout:
       everything real except a planted link inside the package tree */
    const mkHarness = (linkTarget: string | null) => ({
      paths: { root: () => "/" },
      workspace: {
        readFileBytes: async (p: string) => {
          const { readFileSync } = await import("node:fs");
          return new Uint8Array(readFileSync("/" + p));
        },
        readdir: async (dir: string) => {
          const { readdirSync } = await import("node:fs");
          const entries = readdirSync("/" + dir, { withFileTypes: true }).map((d) => ({
            name: d.name, isFile: d.isFile(), isDirectory: d.isDirectory(),
          }));
          if (linkTarget !== null && dir.endsWith("modern-web-guidance/skills")) {
            entries.push({ name: "planted-link", isFile: false, isDirectory: false });
          }
          return entries;
        },
        readdirBounded: async (dir: string, maxEntries: number) => {
          const { readdirSync } = await import("node:fs");
          const entries = readdirSync("/" + dir, { withFileTypes: true }).map((d) => ({
            name: d.name, isFile: d.isFile(), isDirectory: d.isDirectory(),
          }));
          if (linkTarget !== null && dir.endsWith("modern-web-guidance/skills")) {
            entries.push({ name: "planted-link", isFile: false, isDirectory: false });
          }
          return { entries: entries.slice(0, maxEntries), truncated: entries.length > maxEntries };
        },
        lstat: async (p: string) => {
          if (p.endsWith("planted-link")) {
            return { isSymbolicLink: true, isFile: false, isDirectory: false, size: 0, mtimeMs: 0 };
          }
          const { lstatSync } = await import("node:fs");
          const st = lstatSync("/" + p);
          return {
          isSymbolicLink: st.isSymbolicLink(), isFile: st.isFile(), isDirectory: st.isDirectory(), size: st.size, mtimeMs: st.mtimeMs,
        };
        },
        readlink: async (p: string) => {
          if (p.endsWith("planted-link")) return linkTarget!;
          const { readlinkSync } = await import("node:fs");
          return readlinkSync("/" + p, "utf8") as string;
        },
      },
    });
    const resA = resolveProvider();
    const resB = resolveProvider();
    expect(resA.ok && resB.ok).toBe(true);
    expect(await bindProviderIntegrity(mkHarness("/tmp/target-a") as never, resA)).toBe(true);
    expect(await bindProviderIntegrity(mkHarness("/tmp/target-b") as never, resB)).toBe(true);
    /* the SAME pin with a differently-targeted symlinked asset must not bind equal */
    expect(resA.integrity).not.toBe(resB.integrity);
    /* control: identical bindings of the unmodified pin agree */
    const resC = resolveProvider();
    const resD = resolveProvider();
    await bindProviderIntegrity(mkHarness(null) as never, resC);
    await bindProviderIntegrity(mkHarness(null) as never, resD);
    expect(resC.integrity).toBe(resD.integrity);
  });
});

describe("round-20 regressions: honest gate reads and expansion classification", () => {
  it("expansion records unclassifiable descendants as refused, never silently omits them (OBS-A-31)", async () => {
    const { expandScopeEntries } = await import("../mwg/scan.ts");
    /* io whose lstat fails for one enumerated descendant — simulating a
       vanishing/unreadable entry between enumeration and classification */
    const io = {
      readdir: async () => [],
      readdirBounded: async (dir: string, _max: number) => {
        if (dir === "src") {
          return {
            entries: [
              { name: "a.astro", isFile: true, isDirectory: false },
              { name: "vanishing.ts", isFile: true, isDirectory: false },
            ],
            truncated: false,
          };
        }
        return { entries: [], truncated: false };
      },
      lstat: async (p: string) => {
        if (p === "src/vanishing.ts") throw new Error("ENOENT — vanished mid-expansion");
        if (p === "src" ) return { isSymbolicLink: false, isFile: false, isDirectory: true };
        return { isSymbolicLink: false, isFile: true, isDirectory: false };
      },
      readlink: async () => { throw new Error("not a link"); },
    };
    const out = await expandScopeEntries(["src"], io as never);
    expect(out.refused.some((r) => r.path === "src/vanishing.ts" && r.reason.includes("unclassifiable"))).toBe(true);
    expect(out.files).toContain("src/a.astro");
  });

  it("a pre-planted symlinked .keep marker refuses the provider invocation before spawn (OBS-B-36/E-22)", async () => {
    const { spawnProvider } = await import("../mwg/provider.ts");
    /* REAL workspace: .keep symlinked to an outside sentinel, exclusive write
       implemented with the same O_EXCL semantics as the SDK port — the
       sentinel-survival assertion is meaningful only against a real link. */
    const { mkdtempSync, writeFileSync, readFileSync, symlinkSync, mkdirSync, lstatSync, readlinkSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join, dirname } = await import("node:path");
    const outside = mkdtempSync(join(tmpdir(), "mwg-outside-"));
    const sentinel = join(outside, "sentinel.txt");
    writeFileSync(sentinel, "must survive");
    const ws = mkdtempSync(join(tmpdir(), "mwg-ws-"));
    mkdirSync(join(ws, ".forge", "tmp", "mwg"), { recursive: true });
    symlinkSync(sentinel, join(ws, ".forge", "tmp", "mwg", ".keep"));
    let spawned = false;
    const h = {
      paths: { root: () => ws },
      workspace: {
        writeFileBytesExclusive: async (p: string, content: Uint8Array) => {
          /* SDK-shaped exclusive create: wx flag — writes through NOTHING
             pre-existing, symlink or file */
          mkdirSync(dirname(join(ws, p)), { recursive: true });
          writeFileSync(join(ws, p), content, { flag: "wx" });
        },
        lstat: async (p: string) => {
          const st = lstatSync(join(ws, p));
          return { isSymbolicLink: st.isSymbolicLink(), isFile: st.isFile(), isDirectory: st.isDirectory() };
        },
        readlink: async (p: string) => readlinkSync(join(ws, p)),
        exists: async (p: string) => {
          const { existsSync } = await import("node:fs");
          return existsSync(join(ws, p));
        },
        readFile: async (p: string) => readFileSync(join(ws, p), "utf8"),
        readFileBytes: async (p: string) => new Uint8Array(readFileSync(join(ws, p))),
        readdir: async (d: string) => realFsFallback.readdir(join(ws, d).replace(/^\//, "")),
        readdirBounded: async (d: string, maxEntries: number) => realFsFallback.readdirBounded(join(ws, d).replace(/^\//, ""), maxEntries),
      },
      git: { exec: async () => "4".repeat(40) + "\n" },
      env: { get: () => undefined },
      process: {
        spawn: async () => { spawned = true; return { stdout: "{}", stderr: "", exitCode: 0, timedOut: false }; },
      },
    };
    const out = await spawnProvider(h as never, join(ws, "bin.mjs"), ["search", "--json", "modal"], 5000);
    /* refusal BEFORE spawn; the outside sentinel bytes are untouched */
    expect(out.refused).toBeTruthy();
    expect(spawned).toBe(false);
    expect(readFileSync(sentinel, "utf8")).toBe("must survive");
  });

  it(".forge scratch is excluded from scan scope — staged copies never reach the provider (OBS-B-42)", async () => {
    const { classifyScope } = await import("../mwg/scan.ts");
    const out = classifyScope([".forge/tmp/mwg/scan-stage"]);
    expect(out.accepted).toHaveLength(0);
    expect(out.refused.some((r) => r.reason.includes("excluded segment"))).toBe(true);
    /* casing/dot aliases refuse too */
    expect(classifyScope([".FORGE/tmp"]).accepted).toHaveLength(0);
  });

  it("malformed finding locations fail the scan output parse (OBS-A-33)", async () => {
    const { parseScanOutput } = await import("../mwg/provider.ts");
    const base = { targets: [], totalFindings: 1, activeRuleCount: 1, scannedFileCount: 0, activeGuideCount: 1 };
    const mk = (line: unknown, column?: unknown) => JSON.stringify({
      ...base,
      guides: [{ guideId: "g", rules: [{ ruleId: "r", findings: [{ file: "src/x.ts", line, message: "m", ...(column !== undefined ? { column } : {}) }] }] }],
    });
    expect(parseScanOutput(mk(1))).not.toBeNull();
    expect(parseScanOutput(mk(0))).toBeNull();
    expect(parseScanOutput(mk(-3))).toBeNull();
    expect(parseScanOutput(mk(1.5))).toBeNull();
    expect(parseScanOutput(mk(2, 1.5))).toBeNull();
    expect(parseScanOutput(mk(2, -1))).toBeNull();
  });

  it("missing or non-string finding messages fail the scan output parse (OBS-A-36)", async () => {
    const { parseScanOutput } = await import("../mwg/provider.ts");
    const base = { targets: [], totalFindings: 1, activeRuleCount: 1, scannedFileCount: 0, activeGuideCount: 1 };
    const mkMsg = (message: unknown, present = true) => JSON.stringify({
      ...base,
      guides: [{ guideId: "g", rules: [{ ruleId: "r", findings: [{ file: "src/x.ts", line: 1, ...(present ? { message } : {}) }] }] }],
    });
    /* positive control: a string message parses */
    expect(parseScanOutput(mkMsg("m"))).not.toBeNull();
    /* negatives: missing key, null, numeric — malformed provider output is
       INVALID_OUTPUT, never a SUCCESS scan with contextless candidates */
    expect(parseScanOutput(mkMsg(undefined, false))).toBeNull();
    expect(parseScanOutput(mkMsg(null))).toBeNull();
    expect(parseScanOutput(mkMsg(42))).toBeNull();
  });

  it("streaming enumeration stops consumption at the configured cap (OBS-E-21)", async () => {
    const { mkdtempSync, writeFileSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const dir = mkdtempSync(join(tmpdir(), "mwg-stream-"));
    for (let i = 0; i < 50; i++) writeFileSync(join(dir, `f${String(i).padStart(3, "0")}.txt`), "x");
    /* harness convention: paths pass through "/" + dir — strip the leading slash */
    const result = await realFsFallback.readdirBounded(dir.replace(/^\//, ""), 3);
    expect(result.entries.length).toBe(3);
    expect(result.truncated).toBe(true);
    /* the streaming double counts yields honestly — iteration stopped at cap+1
       (one extra read detects truncation), never the full 50 */
    expect(realFsFallback.lastConsumedCount).toBeLessThanOrEqual(4);
  });

  it("over-cap explicit file scopes truncate instead of staging oversized inputs (OBS-A-32/E-22)", async () => {
    const { expandScopeEntries } = await import("../mwg/scan.ts");
    /* 2001 explicit files, all regular, all scannable — the cap is 2000 */
    const entries = Array.from({ length: 2001 }, (_, i) => `src/f${i}.ts`);
    const io = {
      readdir: async () => [],
      readdirBounded: async () => ({ entries: [], truncated: false }),
      lstat: async (p: string) => {
        if (p === "src") return { isSymbolicLink: false, isFile: false, isDirectory: true };
        return { isSymbolicLink: false, isFile: true, isDirectory: false };
      },
      readlink: async () => { throw new Error("not a link"); },
    };
    const out = await expandScopeEntries(entries, io as never);
    expect(out.truncated).toBe(true);
    expect(out.files.length).toBeLessThanOrEqual(2000);
  });

  it("a symlinked receipts-directory ancestor fails the gate closed, never validates external bytes (OBS-B-31/E-19)", async () => {
    const { validateScopeReceipts } = await import("../mwg/receipt.ts");
    const HEAD = "3".repeat(40);
    /* receipts dir itself is a symlink — external bytes behind it must never
       validate as workspace evidence */
    const files: Record<string, string> = {
      "docs/guidance/receipts/x.json": "{}",
    };
    const listCalls: string[] = [];
    const h = {
      paths: { root: () => "/" },
      workspace: {
        list: async (dir: string) => { listCalls.push(dir); return Object.keys(files).filter((f) => f.startsWith(dir + "/")).map((f) => f.slice(dir.length + 1)); },
        readFile: async (p: string) => files[p] ?? (() => { throw new Error("missing"); })(),
        readFileBytes: async (p: string) => {
          if (p in files) return new Uint8Array(Buffer.from(files[p]!, "utf8"));
          const { readFileSync } = await import("node:fs");
          try {
            return new Uint8Array(readFileSync("/" + p));
          } catch {
            throw new Error("missing");
          }
        },
        readFileBytesNoFollow: async (p: string) => {
          if (p in files) return new Uint8Array(Buffer.from(files[p]!, "utf8"));
          const { readFileSync } = await import("node:fs");
          try {
            return new Uint8Array(readFileSync("/" + p));
          } catch {
            throw new Error("missing");
          }
        },
        exists: async (p: string) => p in files,
        writeFile: async (p: string, c: string) => { files[p] = c; },
        lstat: async (p: string) => {
          /* the receipts directory is SYMLINK-MARKED — the honest shape the
             gate's ancestor validation exists to catch */
          if (p === "docs/guidance/receipts") return { isSymbolicLink: true, isFile: false, isDirectory: false, size: 0, mtimeMs: 0 };
          if (p === "docs" || p === "docs/guidance") return { isSymbolicLink: false, isFile: false, isDirectory: true, size: 0, mtimeMs: 0 };
          try {
            return await realFsFallback.lstat(p);
          } catch {
            return { isSymbolicLink: false, isFile: false, isDirectory: true, size: 0, mtimeMs: 0 };
          }
        },
        readlink: async () => { throw new Error("not a link"); },
        readdir: async (dir: string) => realFsFallback.readdir(dir),
        readdirBounded: async (dir: string, maxEntries: number) => realFsFallback.readdirBounded(dir, maxEntries),
      },
      git: { exec: async () => HEAD + "\n" },
      env: { get: () => undefined },
    };
    const res = await validateScopeReceipts(h as never, "src");
    expect(res.status).toBe("fail");
    expect(res.violations.some((v) => v.message.includes("honesty") || v.ruleId === "MWG-GATE-01")).toBe(true);
    /* OBS-B-46 round-27: enumeration must never happen when an ancestor is
       symlinked — outside directory names must not even be LISTED. */
    expect(listCalls).toEqual([]);
  });

  it("the gate fails closed when the host lacks readFileBytesNoFollow (OBS-B-31)", async () => {
    const { validateScopeReceipts } = await import("../mwg/receipt.ts");
    const HEAD = "3".repeat(40);
    const files: Record<string, string> = {
      "docs/guidance/receipts/x.json": "{}",
    };
    const h = {
      paths: { root: () => "/" },
      workspace: {
        list: async (dir: string) => Object.keys(files).filter((f) => f.startsWith(dir + "/")).map((f) => f.slice(dir.length + 1)),
        readFile: async (p: string) => files[p] ?? (() => { throw new Error("missing"); })(),
        readFileBytes: async (p: string) => new Uint8Array(Buffer.from(files[p] ?? "", "utf8")),
        exists: async (p: string) => p in files,
        writeFile: async (p: string, c: string) => { files[p] = c; },
        lstat: async () => ({ isSymbolicLink: false, isFile: false, isDirectory: true, size: 0, mtimeMs: 0 }),
        readlink: async () => { throw new Error("not a link"); },
        readdir: async (dir: string) => realFsFallback.readdir(dir),
        readdirBounded: async (dir: string, maxEntries: number) => realFsFallback.readdirBounded(dir, maxEntries),
      },
      git: { exec: async () => HEAD + "\n" },
      env: { get: () => undefined },
    };
    const res = await validateScopeReceipts(h as never, "src");
    /* no primitive → every receipt read is an honesty failure, never a pass */
    expect(res.status).toBe("fail");
  });
});

describe("command metadata honesty (OBS-C-23)", () => {
  it("writing guidance commands declare mutatesState", async () => {
    for (const mod of ["../commands/guidance-search.ts", "../commands/guidance-retrieve.ts", "../commands/modernize-scan.ts"]) {
      const { command } = await import(mod);
      expect(command.mutatesState, `${command.id} persists receipts/evidence/staging — mutatesState required`).toBe(true);
    }
  });
});

describe("round-13/14 regression pins (OBS-A-63, OBS-C-65)", () => {
  it("OBS-C-65: the validate gate declares the whole-workspace reads ceiling", async () => {
    const validate = (await import("../commands/guidance-receipt-validate.ts")).default;
    const reads = (validate as { reads?: string[] }).reads ?? [];
    expect(reads).toContain("**/*");
  });


});

describe("managed-product runtime closure binding", () => {
  it("binds provider bytes through runtimeClosure when they are outside the product workspace", async () => {
    const { resolveProvider, bindProviderIntegrity } = await import("../mwg/provider.ts");
    const workspaceRoot = "/managed-product";
    /* In this authoring checkout the real pin resolves below the monorepo
       node_modules closure. The harness deliberately makes the product port
       unusable: success can only come through the runtime-closure port. */
    const closureRoot = "/";
    const scopedRealPort = {
      lstat: async (p: string) => {
        const { lstatSync } = await import("node:fs");
        const st = lstatSync(p.startsWith("/") ? p : "/" + p);
        return {
          isSymbolicLink: st.isSymbolicLink(), isFile: st.isFile(), isDirectory: st.isDirectory(), size: st.size, mtimeMs: st.mtimeMs,
        };
      },
      readFileBytes: async (p: string) => {
        const { readFileSync } = await import("node:fs");
        return new Uint8Array(readFileSync(p.startsWith("/") ? p : "/" + p));
      },
      readdirBounded: async (dir: string, maxEntries: number) => {
        const { readdirSync } = await import("node:fs");
        const entries = readdirSync(dir.startsWith("/") ? dir : "/" + dir, { withFileTypes: true })
          .slice(0, maxEntries)
          .map((d) => ({ name: d.name, isFile: d.isFile(), isDirectory: d.isDirectory() }));
        return { entries, truncated: entries.length >= maxEntries };
      },
      readlink: async (p: string) => {
        const { readlinkSync } = await import("node:fs");
        return readlinkSync(p.startsWith("/") ? p : "/" + p, "utf8") as string;
      },
    };
    const deniedWorkspace = new Proxy({}, {
      get: () => async () => { throw new Error("product workspace must not serve provider bytes"); },
    });
    const ctx = {
      paths: { root: () => workspaceRoot, runtimeClosureRoot: () => closureRoot },
      workspace: deniedWorkspace,
      runtimeClosure: scopedRealPort,
    };
    const resolution = resolveProvider();
    expect(resolution.ok, resolution.error ?? undefined).toBe(true);
    expect(await bindProviderIntegrity(ctx as never, resolution)).toBe(true);
    expect(resolution.integrityBound).toBe(true);
    expect(resolution.integrity).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("business control-plane topology metadata", () => {
  it("every product-shaped MWG command declares context re-entry", async () => {
    const modules = await Promise.all([
      import("../commands/guidance-search.ts"),
      import("../commands/guidance-retrieve.ts"),
      import("../commands/guidance-receipt-validate.ts"),
      import("../commands/guidance-receipt-audit.ts"),
      import("../commands/modernize-scan.ts"),
    ]);
    const ids = modules.map((m) => m.command.id).sort();
    expect(ids).toEqual([
      "astro.guidance.receipt.audit",
      "astro.guidance.receipt.validate",
      "astro.guidance.retrieve",
      "astro.guidance.search",
      "astro.modernize.scan",
    ]);
    for (const m of modules) {
      expect(m.command.topology).toMatchObject({
        controlPlane: "require-product",
        productTargeting: "context",
      });
    }
  });
});
