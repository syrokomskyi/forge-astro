/*
<MODULE_CONTRACT>
<purpose>
MWG privacy guards (RFC-0059 C01): query hygiene (no path-like, URL-like or
secret-shaped content ever reaches the provider argv) and project .mwgrc
telemetry-off enforcement with fail-closed merge semantics. Defense in depth:
argv --telemetry=false (always appended by the provider) + project config;
the ProcessPort has no per-spawn env control, so DISABLE_TELEMETRY cannot be
injected per child — the two verified upstream mechanisms used here are the
argv flag and .mwgrc, both confirmed effective against the pin. Retrieval and
scanning are offline operations in the pin, so no network egress occurs at all.
</purpose>
<CHANGE_SUMMARY><item>RFC-0059: initial.</item></CHANGE_SUMMARY>
*/

export interface QueryHygieneResult {
  ok: boolean;
  reason: string | null;
  query: string;
}

const SECRET_SHAPED = /(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]+PRIVATE KEY-----|[A-Za-z0-9_-]{32,}\.[A-Za-z0-9_-]{32,}\.[A-Za-z0-9_-]{10,}|(?:api[_-]?key|token|secret|password)\s*[:=])/i;
const PATH_LIKE = /(?:^|[\s"'`(=])(?:\.{0,2}\/|\/|~\/|[A-Za-z]:[\\/])/;
const SEPARATOR_TOKEN = /(?:^|\s)\S*[\\/]\S*/;
const URL_LIKE = /(?:https?:\/\/|www\.)/i;

/** Guidance queries are generic capability phrases (2–5 words recommended).
   Anything shaped like a path, URL, or credential is refused before spawn. */
export function checkQueryHygiene(raw: string): QueryHygieneResult {
  const query = raw.trim().replace(/\s+/g, " ");
  if (query.length === 0) return { ok: false, reason: "empty query", query };
  if (query.length > 160) return { ok: false, reason: "query exceeds 160 chars", query };
  if (SECRET_SHAPED.test(query)) return { ok: false, reason: "query carries secret-shaped content", query };
  if (PATH_LIKE.test(query) || SEPARATOR_TOKEN.test(query)) return { ok: false, reason: "query carries path-like content", query };
  if (URL_LIKE.test(query)) return { ok: false, reason: "query carries URL-like content", query };
  const words = query.split(" ").length;
  if (words < 2) return { ok: false, reason: "query must be a generic 2-5 word capability phrase — single words are too broad", query };
  if (words > 5) return { ok: false, reason: "query exceeds 5 words — guidance queries must be generic 2-5 word capability phrases", query };
  return { ok: true, reason: null, query };
}

export interface MwgrcState {
  pathExists: boolean;
  telemetryOff: boolean;
  malformed: boolean;
}

/** Parse .mwgrc content strictly: malformed JSON is fail-closed (never merge,
   never repair silently) — matching upstream isTelemetryDisabledByMwgrc. */
export function parseMwgrc(content: string): MwgrcState {
  try {
    const parsed = JSON.parse(content) as Record<string, unknown>;
    return { pathExists: true, telemetryOff: parsed["telemetry"] === false, malformed: false };
  } catch {
    return { pathExists: true, telemetryOff: false, malformed: true };
  }
}

/** Content for a telemetry-off project .mwgrc. Minimal and declarative. */
export const MWGRC_TELEMETRY_OFF = JSON.stringify({ telemetry: false }, null, 2) + "\n";
