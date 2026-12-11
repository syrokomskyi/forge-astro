/*
<MODULE_CONTRACT>
<purpose>
MWG child wrapper (RFC-0059 C01) — the child-environment contract enforced
INSIDE the child, independent of host spawn capabilities. Spawned as
`node child-wrapper.mjs <binPath> <tmpDir> [args...]`: scrubs the inherited
environment to the PATH/locale/tmp allowlist plus DISABLE_TELEMETRY=1, points
TMPDIR at the workspace-confined dir, then imports the provider bin. Works on
every host forge version — no reliance on the host honoring spawn env.
</purpose>
<CHANGE_SUMMARY><item>RFC-0059 round-3: initial — host-independent env isolation.</item></CHANGE_SUMMARY>
*/
/* RFC-0059 allowlist exactly: PATH + locale keys. SYSTEMROOT/COMSPEC were
   dropped (OBS-B-9) — the privacy contract outranks Windows convenience;
   Windows hosts needing them are a documented non-goal for this pin era. */
const ALLOWED_KEYS = new Set(["PATH", "LANG", "LC_ALL", "LC_CTYPE"]);

export async function runChildWrapper(argv: string[], env: NodeJS.ProcessEnv): Promise<void> {
  const [binPath, tmpDir, ...rest] = argv;
  if (!binPath || !tmpDir) {
    process.stderr.write("child-wrapper: usage: child-wrapper.mjs <binPath> <tmpDir> [args...]\n");
    process.exit(2);
  }
  for (const key of Object.keys(env)) {
    if (!ALLOWED_KEYS.has(key)) delete env[key];
  }
  env["DISABLE_TELEMETRY"] = "1";
  env["TMPDIR"] = tmpDir;
  env["TEMP"] = tmpDir;
  env["TMP"] = tmpDir;
  const { pathToFileURL } = await import("node:url");
  const binUrl = pathToFileURL(binPath).href;
  /* The bin reads process.argv — reconstruct it as if invoked directly. */
  process.argv = [process.execPath, binPath, ...rest, "--telemetry=false"];
  await import(binUrl);
}

await runChildWrapper(process.argv.slice(2), process.env);
