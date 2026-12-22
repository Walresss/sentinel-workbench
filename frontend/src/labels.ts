/** Words and tones for the codes that the backend stores. An unknown code is shown as it is, in a neutral tone. */

export type Tone = "good" | "active" | "warn" | "bad" | "quiet";

const TONES: Record<Exclude<Tone, "quiet">, string[]> = {
  good: [
    ...["SUCCEEDED", "COMPLETED", "READY", "AVAILABLE", "VERIFIED_EXACT", "CURRENT", "IN_SCOPE", "approved", "active"],
    ...["confirmed", "accepted", "permitted", "enabled", "unchanged", "exact", "local_exact", "passed"],
  ],
  active: ["RUNNING", "QUEUED", "PENDING", "RETRY_WAIT", "CANCELLING", "OPEN", "in_review"],
  warn: [
    ...["BLOCKED", "STALLED", "STALE", "PENDING_REVIEW", "NO_RULES", "NOT_ACTIVE", "COMPLETED_WITH_ERRORS", "DEGRADED"],
    ...["DISABLED_REQUIRES_ISOLATED_EXECUTION", "TOOL_UNAVAILABLE", "VERIFIED_PARTIAL", "STALE_SOURCE", "NEEDS_REVIEW"],
    ...["INCOMPLETE_METADATA", "AMBIGUOUS", "UNKNOWN", "NOT_PERMITTED", "BLOCKED_BY_POLICY", "BLOCKED_BY_SCOPE"],
    ...["pending", "pending_approval", "needs_review", "needs_validation", "draft", "conflict", "INCONCLUSIVE"],
    ...["PROVIDER_UNAVAILABLE", "unreachable", "partial", "local_partial", "paused", "unknown_no_rpc"],
  ],
  bad: ["FAILED", "TIMED_OUT", "ERROR", "OUT_OF_SCOPE", "PROHIBITED", "forbidden", "changed", "expired", "failed"],
};
const TONE_OF = new Map(Object.entries(TONES).flatMap(([tone, codes]) => codes.map((code) => [code, tone as Tone])));

export function toneOf(code: string): Tone {
  return TONE_OF.get(code) ?? (code.startsWith("BLOCKED") ? "warn" : "quiet");
}

const WORDS: Record<string, string> = {
  NOT_VALIDATED: "Not validated",
  REPRODUCED_LOCALLY: "Reproduced in a local test",
  NOT_REPRODUCED: "Not reproduced",
  unrated: "Not rated",
  appcontainer: "Windows AppContainer",
  limited_process: "Limited process, no sandbox",
  PENDING_REVIEW: "Waiting for human review",
  NO_RULES: "No rules recorded",
  NOT_ACTIVE: "Programme not active",
  DISABLED_REQUIRES_ISOLATED_EXECUTION: "Blocked: needs isolated execution",
  TOOL_UNAVAILABLE: "Blocked: tool not available",
  unknown_no_rpc: "Unknown (no chain access)",
  validated_in_test: "Reproduced in a test",
  duplicate_candidate: "Possible duplicate",
  OPEN: "No result yet",
  in_review: "In review",
  approved: "Approved",
  not_checked: "Not checked",
  rpc: "Chain access (RPC)",
};

export function words(code: string | null | undefined): string {
  if (code === null || code === undefined || code === "") return "Not recorded";
  if (WORDS[code]) return WORDS[code];
  if (!/^[A-Za-z][A-Za-z0-9_]*$/.test(code)) return code;
  const text = code.replaceAll("_", " ");
  const plain = text === text.toUpperCase() ? text.toLowerCase() : text;
  return plain.charAt(0).toUpperCase() + plain.slice(1);
}

export const JOB_STATES = [
  ...["PENDING", "QUEUED", "RUNNING", "RETRY_WAIT", "CANCELLING", "STALLED"],
  ...["SUCCEEDED", "FAILED", "TIMED_OUT", "BLOCKED", "CANCELLED"],
];
const FINISHED = new Set(["SUCCEEDED", "FAILED", "TIMED_OUT", "BLOCKED", "CANCELLED"]);
export const isFinished = (state: string) => FINISHED.has(state);

export const SEVERITIES = ["critical", "high", "medium", "low", "informational", "unrated"] as const;
export const FINDING_STATUSES = [
  "new",
  "needs_review",
  "likely_false_positive",
  "needs_validation",
  "validated_in_test",
  "rejected",
  "duplicate_candidate",
  "report_ready",
] as const;
export const VERIFICATION = [
  ...["VERIFIED_EXACT", "VERIFIED_PARTIAL", "MANUAL_SOURCE", "UNVERIFIED", "PROVIDER_UNAVAILABLE"],
  ...["NOT_FOUND", "BLOCKED_BY_POLICY", "NOT_CHECKED"],
];
export const CONFIDENCE = ["HIGH", "MEDIUM", "LOW", "CONFLICT"];

/** The only state in which a finding may be called reproduced. */
export const REPRODUCED = "REPRODUCED_LOCALLY";
