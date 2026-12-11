import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { skillFrontmatterSchema } from "../../../forge/src/skill-schema.ts";

/* OBS-C-18: the plugin-shipped skill must validate through the applicable
   Forge skill validator surface — the canonical frontmatter schema plus the
   SKILL-16 category/trigger invariant — not merely be well-formed yaml. */
describe("astro-web-guidance skill contract (OBS-C-18)", () => {
  const content = readFileSync(join(__dirname, "../../skills/astro-web-guidance/SKILL.md"), "utf8");
  const fmMatch = content.match(/^---\n([\s\S]*?)\n---\n/);
  const parseFm = (): Record<string, unknown> => {
    if (!fmMatch) return {};
    const out: Record<string, unknown> = {};
    let currentKey: string | null = null;
    for (const line of fmMatch[1]!.split("\n")) {
      const kv = line.match(/^(\w[\w-]*):\s*(.*)$/);
      if (kv) {
        currentKey = kv[1]!;
        const v = kv[2]!.trim();
        out[currentKey] = v === "" ? [] : v;
      } else {
        const item = line.match(/^\s+-\s+"?(.*?)"?\s*$/);
        if (item && currentKey && Array.isArray(out[currentKey])) {
          (out[currentKey] as string[]).push(item[1]!);
        }
      }
    }
    return out;
  };

  it("frontmatter validates against the canonical forge skill schema", () => {
    const parsed = skillFrontmatterSchema.safeParse(parseFm());
    if (!parsed.success) {
      console.error(parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("\n"));
    }
    expect(parsed.success).toBe(true);
  });

  it("SKILL-16: triggerPhrases absent on non-fo category skills", () => {
    const fm = parseFm();
    if (fm.category !== "fo") {
      expect(fm.triggerPhrases).toBeUndefined();
    }
  });
});
