export { resolveProvider, spawnProvider, parseSearchOutput, parseScanOutput, buildReceipt, bindProviderIntegrity, readGuideTempFile } from "./mwg/provider.ts";
export { checkQueryHygiene, parseMwgrc, MWGRC_TELEMETRY_OFF } from "./mwg/privacy.ts";
export { persistReceipt, validateReceiptContent, validateScopeReceipts, receiptFileName, RECEIPT_DIR } from "./mwg/receipt.ts";
export { classifyScope, normalizeCandidates, candidateKey } from "./mwg/scan.ts";
export { MWG_POLICY, MWG_PIN_VERSION, canonicalJson } from "./mwg/types.ts";
export type { MwgReceipt, MwgReceiptStatus, MwgOperation, MwgPolicy } from "./mwg/types.ts";
export type { SearchHit, ScanFinding, ScanReport, ProviderResolution } from "./mwg/provider.ts";
export type { Candidate, ScopeDecision } from "./mwg/scan.ts";
