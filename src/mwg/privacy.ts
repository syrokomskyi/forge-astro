/*
<MODULE_CONTRACT>
<purpose>
MWG privacy guards (RFC-0059 C01): query hygiene (no path-like, URL-like or
secret-shaped content ever reaches the provider argv) and project .mwgrc
telemetry-off enforcement with fail-closed merge semantics. Defense in depth:
argv --telemetry=false (always appended by the child wrapper) + project config
merge-refusal + DISABLE_TELEMETRY=1 injected by the child wrapper INSIDE the
spawned process before the provider bin loads — host-independent (OBS-B-6).
The SDK ProcessPort env contract is defense-in-depth on hosts that honor it.
Retrieval and scanning are offline operations in the pin, so no network
egress occurs at all.
</purpose>
<CHANGE_SUMMARY><item>RFC-0059: initial.</item></CHANGE_SUMMARY>
*/

export interface QueryHygieneResult {
  ok: boolean;
  reason: string | null;
  query: string;
}

/* OBS-B-38: credential-shaped queries need no colon/equals — a label followed
   by a long high-entropy value IS the leak shape ("AWS secret access key
   AAAA…"). The keyword rule covers `label[:=]`; the label+value rule covers
   `label <long-token>`. Legitimate guidance queries ("how to rotate api keys")
   carry no long unbroken value token after the label and stay accepted. */
/* OBS-B-52 round-29: bounded multiword separators ("set to", "to") and
   quote-wrapped values are the same credential shape — the quote characters
   are optional wrappers, never part of the entropy body. */
const LABEL_VALUE_GAP = "(?:\\s+(?:is|are|set\\s+to|to)\\s+|\\s*[:=]\\s*|\\s+)";
const LABEL_VALUE_BODY = "['\"\\`]?[A-Za-z0-9+/_=-]{16,}['\"\\`]?";
const SECRET_LABEL_VALUE = new RegExp("(?:api[\\s_-]?key|secret(?:[\\s_-]access[\\s_-]?key)?|token|password)" + LABEL_VALUE_GAP + LABEL_VALUE_BODY, "i");
/* OBS-B-47 round-27: STRICT credential labels (secret/password/passwd/passphrase/
   api-key) admit NO lowercase-language exemption — a 16+ lowercase run after one
   of these labels is a credential value, not prose. Only the generic technical
   word "token" keeps the OBS-B-39 exemption ("token interoperability patterns"
   is legitimate language); nobody needs "secret <16+lowercase>" as a capability
   phrase, and the cost of refusal is a reworded query.
   OBS-B-58 final-round-4: the token-label carve-out is a documented RFC
   threat-model residual (amendment item 5) — the shapes are inseparable,
   not merely unpinned. */
/* OBS-B-48 round-28: the value may follow the label through a short separator
   phrase ("is"/"are") or assignment syntax, not only bare whitespace —
   "password is correcthorsebatterystaple" is as credential-shaped as the bare
   juxtaposition. Separator words are strictly bounded so natural prose after
   a label ("password rotation policies") never matches. */

const STRICT_SECRET_LABEL_VALUE = new RegExp("(?:api[\\s_-]?key|secret(?:[\\s_-]access[\\s_-]?key)?|password|passwd|passphrase)" + LABEL_VALUE_GAP + LABEL_VALUE_BODY, "i");
/* OBS-B-41: high-entropy tokens need no label — a 20+ char unbroken token
   mixing uppercase, lowercase, AND digits is credential-shaped by construction:
   natural language and ordinary technical terms never produce that class
   mixture in one unbroken run. Pure-shape detection, no keyword required.
   Documented residual: single-class long strings (all-lowercase prose joined,
   all-uppercase acronyms) remain the label rules' domain. */
/* OBS-B-51 round-29: the first-match candidate regex was superseded by the
   sliding-window detector above — the B-41 shape rule (upper+lower+digit in
   an unbroken 20+ run) lives on inside carriesCredentialShapedWindow. */
/* OBS-B-51 round-29: entropy detection uses fixed 20-char WINDOWS over every
   maximal charset run, never whole-run judgment. Whole-run gluing let a benign
   lowercase-carrying segment ("src", "intersectionObserver") suppress a
   credential across or beside separators; per-segment splitting let a
   credential divided by a slash fall under the length threshold. Windows make
   suppression structurally impossible: any 20 consecutive credential chars
   with the full class mixture and no 4+ lowercase run are a hit regardless of
   what surrounds them. The lowercase-run threshold is 4+ because camelCase
   morphemes carry 4-7 char lowercase bodies ("ssembly", "emory") while the
   shortest meaningful path words ("src") stay under it. Documented residual:
   credentials lacking the full upper+lower+digit mixture remain the label
   rules' domain — shape detection is never the only control (argv text is
   inert to the offline pin). */
/* OBS-B-53 round-30, documented design limitation (RFC-0059 threat model
   item 4): tokens whose character structure mimics camelCase morphemes
   (4+ lowercase runs) are information-theoretically indistinguishable from
   legitimate technical identifiers — this detector deliberately does not
   reject them, and the RFC bounds the residual instead of escalating regex. */
function carriesCredentialShapedWindow(text: string): boolean {
  for (const run of text.matchAll(/[A-Za-z0-9+/=_-]{20,}/g)) {
    const str = run[0];
    for (let i = 0; i + 20 <= str.length; i++) {
      const w = str.slice(i, i + 20);
      if (!/[a-z]/.test(w) || !/[A-Z]/.test(w) || !/[0-9]/.test(w)) continue;
      if (/[a-z]{4,}/.test(w)) continue;
      return true;
    }
  }
  return false;
}

const SECRET_SHAPED = /(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]+PRIVATE KEY-----|[A-Za-z0-9_-]{32,}\.[A-Za-z0-9_-]{32,}\.[A-Za-z0-9_-]{10,}|(?:api[_-]?key|token|secret|password)\s*[:=])/i;
const PATH_LIKE = /(?:^|[\s"'`(=])(?:\.{0,2}\/|\/|~\/|[A-Za-z]:[\\/])/;
const SEPARATOR_TOKEN = /(?:^|\s)\S*[\\/]\S*/;
const URL_LIKE = /(?:https?:\/\/|www\.)/i;
/* OBS-B-5: bare domains, email-shaped values, and any URI scheme are URL-like
   even without http(s) — none may reach provider argv. */
/* Domain-shaped tokens are refused structurally, not by TLD allowlist: any
   token with dot-separated alphanumeric labels ending in an alpha-only label
   of 2+ chars is domain-shaped (example.com, example.co.uk, example.cloud,
   whatever the next TLD is). Generic guidance phrases never need dots. */
const BARE_DOMAIN = /(?:^|[\s(\[{<"\'`,;:])[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.[a-z]{2,}(?:\/[^\s]*)?(?=[\s,.;:!?)\]"'`]|$)/i;
const EMAIL_LIKE = /[^\s@]+@[^\s@]+\.[^\s@]+/;
/* OBS-B-17: IP host literals are URL-like — IPv4 dotted quads and IPv6
   forms never reach provider argv. */
/* OBS-B-17 round-11: the boundary class matches BARE_DOMAIN — literals after
   punctuation ((192.168.1.1), ,[::1]) are exactly as URL-like as after
   whitespace; restricting to whitespace boundaries left a reachability gap. */
const HOST_BOUNDARY = "(?:^|[\\s(\\[{<\"'`,;:])";
const IPV4_LITERAL = new RegExp(HOST_BOUNDARY + "(?:\\d{1,3}\\.){3}\\d{1,3}(?=[\\s,.;:!?)\\]\"'`]|$)");
const IPV6_LITERAL = new RegExp(HOST_BOUNDARY + "(?:\\[[0-9a-f:]+\\]|[0-9a-f]*(?::[0-9a-f]*){2,})(?=[\\s,.;:!?)\\]\"'`]|$)", "i");
/* OBS-B-18 round-13/obs-B-21 round-14: URI schemes are refused at any
   boundary — but RFC 3986 scheme characters (+, -, .) also appear in
   legitimate CSS capability syntax: "pseudo-class:focus-visible" and custom
   properties are valid web-guidance queries, never resource locators. The
   lookbehind therefore treats +, -, . as token-continuation characters: a
   colon-terminated run is scheme-shaped only when NOT preceded by those
   characters either — "javascript:x", "a:bc", "!data:…" stay refused while
   hyphenated CSS tokens pass. Documented residual: exotic compound schemes
   (git+ssh:) evade — acceptable, argv text is inert to the offline pin and
   the refusal is defense-in-depth, never the primary isolation. The scheme
   BODY is letters/digits only: RFC 3986's +/-/. scheme characters make
   hyphenated CSS pseudo-classes syntactically indistinguishable from real
   schemes, so the conservative-but-useful rule refuses the schemes that
   actually matter (javascript, data, vbscript, file, ftp — none carry
   punctuation) while CSS capability syntax stays searchable. */
/* OBS-B-23 round-15: FULL RFC 3986 scheme syntax (incl. +, -, .) is refused —
   compound schemes like web+demo: or foo-bar: never reach provider argv. The
   single carve-out is the explicitly identified CSS capability form
   "pseudo-class:<name>" / "pseudo-element:<name>" (OBS-B-21) — nothing else. */
const CSS_EXPLICIT_FORM = /^pseudo-(?:class|element)::?[a-z][a-z0-9-]*$/i;
const URI_SCHEME_TOKEN = new RegExp("(?<![A-Za-z0-9+.-])([a-z][a-z0-9+.-]*:[^\\s,;!?)\\]\"'`]+)", "gi");
export function carriesRefusedUriScheme(text: string): boolean {
  for (const m of text.matchAll(URI_SCHEME_TOKEN)) {
    const token = m[1]!;
    if (CSS_EXPLICIT_FORM.test(token)) continue;
    return true;
  }
  return false;
}

/** Guidance queries are generic capability phrases (2–5 words recommended).
   Anything shaped like a path, URL, or credential is refused before spawn. */
export function checkQueryHygiene(raw: string): QueryHygieneResult {
  const query = raw.trim().replace(/\s+/g, " ");
  if (query.length === 0) return { ok: false, reason: "empty query", query };
  if (query.length > 160) return { ok: false, reason: "query exceeds 160 chars", query };
  /* OBS-B-39: the label+value rule must not eat natural language — "token
     interoperability patterns" carries a long lowercase WORD, not a secret.
     Secret values are high-entropy by shape: digits, uppercase, or symbols;
     a purely lowercase alpha token is language, not credential material. */
  const labelValueMatch = query.match(SECRET_LABEL_VALUE);
  const labelValueToken = labelValueMatch ? (labelValueMatch[0].split(/\s+/).pop() ?? "") : "";
  const labelValueHit = labelValueMatch !== null && !/^[a-z]+$/.test(labelValueToken);
  /* OBS-B-47: strict labels reject even pure-lowercase long values. */
  const strictLabelHit = STRICT_SECRET_LABEL_VALUE.test(query);
  /* OBS-B-43: raw class-mixture alone false-positives on legitimate technical
     identifiers — WebAssemblyMemory64Spec, ContentSecurityPolicy2025 ARE
     upper+lower+digit 20+ runs, yet they are concatenated WORDS: camelCase
     morphemes carry lowercase bodies (runs of 3+ lowercase). Credential-shaped
     secrets alternate case rapidly and never produce such runs. Refine: the
     entropy hit requires the class mixture AND no lowercase run of 3+. */
  /* OBS-B-49/B-51: window-based detection — suppression-proof by construction. */
  const entropyHit = carriesCredentialShapedWindow(query);
  if (SECRET_SHAPED.test(query) || labelValueHit || strictLabelHit || entropyHit) return { ok: false, reason: "query carries secret-shaped content", query };
  if (PATH_LIKE.test(query) || SEPARATOR_TOKEN.test(query)) return { ok: false, reason: "query carries path-like content", query };
  if (URL_LIKE.test(query) || BARE_DOMAIN.test(query) || EMAIL_LIKE.test(query) || carriesRefusedUriScheme(query) || IPV4_LITERAL.test(query) || IPV6_LITERAL.test(query)) return { ok: false, reason: "query carries URL-like content", query };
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

/** OBS-B-8: scopeRef is committed verbatim into receipts — it must be a safe
   repo-relative reference: never absolute, never traversing, never
   secrets-shaped, bounded length. "workspace" is the conventional root slug. */
export function checkScopeRef(scopeRef: string): { ok: boolean; reason: string | null } {
  if (scopeRef.length === 0 || scopeRef.length > 200) return { ok: false, reason: "scope empty or overlong" };
  if (scopeRef === "workspace") return { ok: true, reason: null };
  const normalized = scopeRef.replace(/\\/g, "/");
  if (normalized.startsWith("/") || /^[A-Za-z]:/.test(scopeRef)) return { ok: false, reason: "absolute scope refused — receipts carry repo-relative references" };
  if (normalized.split("/").includes("..")) return { ok: false, reason: "scope traversal refused" };
  /* OBS-B-24: Windows strips trailing dots/spaces from path segments —
     "secrets /x" IS secrets/x there. Canonicalize each segment before the
     secrets-shaped test so aliases never reach the filesystem. */
  const canonical = normalized.split("/").map((seg) => seg.replace(/[. ]+$/, "")).join("/");
  if (/(?:^|\/)(?:\.env(?:\/|\.|$)|secrets?(?:\/|\.|$))/i.test(canonical)) return { ok: false, reason: "secrets-shaped scope refused" };
  if (/[\x00-\x1f]/.test(scopeRef)) return { ok: false, reason: "control characters in scope refused" };
  /* Credential-shaped, URL-shaped, and secret-shaped values are never
     persisted — the receipt commits this string verbatim into the repository
     (OBS-B-8 round-6: reuse the query-hygiene classes wholesale). */
  if (/(?:api[_-]?key|token|secret|password)\s*[:=]/i.test(scopeRef)) return { ok: false, reason: "credential-shaped scope refused" };
  /* OBS-B-47: strict-label long values are credential-shaped in scope refs too —
     the receipt commits this string verbatim. */
  if (STRICT_SECRET_LABEL_VALUE.test(scopeRef)) return { ok: false, reason: "credential-shaped scope refused" };
  /* OBS-B-50 round-28: high-entropy tokens are credential-shaped in path
     segments as much as in queries — same class-mixture rule, same camelCase
     exemption (3+ lowercase runs are concatenated words, not secrets). */
  /* Windows span separators: a credential split across a slash is still 20+
     consecutive charset chars, and no neighboring benign segment can suppress
     the window that covers it. */
  if (carriesCredentialShapedWindow(scopeRef)) return { ok: false, reason: "secret-shaped scope refused" };
  if (SECRET_SHAPED.test(scopeRef)) return { ok: false, reason: "secret-shaped scope refused" };
  if (URL_LIKE.test(scopeRef) || BARE_DOMAIN.test(scopeRef) || EMAIL_LIKE.test(scopeRef) || carriesRefusedUriScheme(scopeRef)) return { ok: false, reason: "URL-shaped scope refused" };
  return { ok: true, reason: null };
}
