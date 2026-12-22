/** Invented records for tests. Their types come from the API contract, so a change of the contract breaks them. */
import type { Schemas } from "../src/api/client";

export const NOW = "2026-12-16T09:00:00Z";
export const IDS = {
  analyst: "019b0000-0000-7000-8000-000000000001",
  lead: "019b0000-0000-7000-8000-000000000002",
  job: "019b0000-0000-7000-8000-000000000003",
  finding: "019b0000-0000-7000-8000-000000000004",
  contract: "019b0000-0000-7000-8000-000000000005",
  snapshot: "019b0000-0000-7000-8000-000000000006",
  program: "019b0000-0000-7000-8000-000000000007",
  policy: "019b0000-0000-7000-8000-000000000008",
  report: "019b0000-0000-7000-8000-000000000009",
  export: "019b0000-0000-7000-8000-00000000000a",
};

export const ANALYST = [
  ...["read", "job.create", "job.cancel", "compliance.read", "system.details", "findings.triage"],
  ...["validation.request", "scope.record", "report.edit"],
];

export const me: Schemas["MeOut"] = {
  user: {
    id: IDS.analyst,
    username: "analyst",
    display_name: "Test Analyst",
    role: "analyst",
    is_active: true,
    created_at: NOW,
    last_login_at: NOW,
  },
  permissions: ANALYST,
};

export const people: Schemas["PersonOut"][] = [
  { id: IDS.analyst, display_name: "Test Analyst", role: "analyst" },
  { id: IDS.lead, display_name: "Test Lead", role: "lead" },
];

export const execution: Schemas["ExecutionOut"] = {
  isolated_execution_available: false,
  reason: "No Linux sandbox is configured on this host.",
  sandbox_runtime: "none",
  tier: "T1",
  platform: null,
  engines: [
    {
      id: "slither",
      name: "Slither",
      component_id: "slither-analyzer",
      status: "DISABLED_REQUIRES_ISOLATED_EXECUTION",
      detail: "Slither compiles the source. That needs the isolated worker.",
      execution: "isolated",
      on_host_path: false,
    },
  ],
};

export const overview: Schemas["OverviewOut"] = {
  generated_at: NOW,
  jobs_by_state: { SUCCEEDED: 1204, RUNNING: 2 },
  workers: 1,
  worker_window_seconds: 60,
  tool_runs: [{ tool: "sentinel-rules", status: "SUCCEEDED", runs: 7 }],
  findings_by_status: { new: 3 },
  findings_by_severity: { medium: 3 },
  findings_by_validation: { NOT_VALIDATED: 3 },
  validation_by_result: { BLOCKED: 1 },
  contracts_by_source: { VERIFIED_EXACT: 28 },
  reports_by_status: {},
  campaigns_by_status: {},
  programs_by_attention: { PENDING_REVIEW: 1 },
  totals: { chains: 18, chains_enabled: 1, protocols: 12, source_snapshots: 4, programs: 1 },
  latest: { job_finished: NOW },
};

export const emptyOverview: Schemas["OverviewOut"] = {
  ...overview,
  jobs_by_state: {},
  workers: 0,
  tool_runs: [],
  findings_by_status: {},
  findings_by_severity: {},
  findings_by_validation: {},
  validation_by_result: {},
  contracts_by_source: {},
  programs_by_attention: {},
  totals: {},
  latest: {},
};

export const job: Schemas["JobDetailOut"] = {
  id: IDS.job,
  job_type: "analysis.snapshot",
  state: "RUNNING",
  input: { snapshot_id: IDS.snapshot },
  result: null,
  attempt_count: 1,
  max_attempts: 3,
  blocked_reason: null,
  error_class: null,
  error_message: null,
  correlation_id: "corr-1",
  idempotency_key: "key-1",
  pool: "analysis",
  priority: 0,
  requested_by: IDS.analyst,
  timeout_seconds: 300,
  usage_mode: "PERSONAL_NON_COMMERCIAL_RESEARCH",
  created_at: NOW,
  queued_at: NOW,
  started_at: NOW,
  finished_at: null,
  next_attempt_at: null,
  updated_at: NOW,
  events: [
    {
      id: 1,
      at: NOW,
      attempt_no: 1,
      from_state: "QUEUED",
      to_state: "RUNNING",
      reason: "picked up",
      error_class: null,
      duration_ms: null,
      worker_id: "worker-1",
    },
  ],
};

export const finding: Schemas["FindingOut"] = {
  id: IDS.finding,
  contract_id: IDS.contract,
  snapshot_id: IDS.snapshot,
  title: "External call before the balance is updated",
  rule_id: "SEN-REENTRANCY",
  rules_revision: "1",
  category: "reentrancy",
  taxonomy_refs: ["CWE-841"],
  status: "new",
  severity: "high",
  severity_basis: { impact: "high", likelihood: "medium" },
  confidence: "medium",
  confidence_by_analyst: false,
  exploitability: "not_assessed",
  validation_state: "NOT_VALIDATED",
  assessment: "OBSERVATION",
  priority: 55,
  priority_band: "medium",
  priority_reasons: [{ factor: "severity", points: 30, why: "Severity is high" }],
  origin: "tool",
  path: "src/Vault.sol",
  line_start: 12,
  line_end: 14,
  excerpt: 'function withdraw() external { // <img src=x onerror="window.hacked=1">\n  msg.sender.call("");',
  function_name: "withdraw",
  contract_name: "Vault",
  resolution: null,
  duplicate_of_id: null,
  predecessor_id: null,
  version_state: null,
  next_version_state: null,
  revision: 1,
  first_detected_at: NOW,
  updated_at: NOW,
};

export const findingRow: Schemas["FindingRowOut"] = {
  finding,
  chain_id: 1,
  address: "0x1111111111111111111111111111111111111111",
  is_current_version: true,
};

export const findingDetail: Schemas["FindingDetailOut"] = {
  finding,
  chain_id: 1,
  address: findingRow.address,
  allowed_transitions: ["needs_review", "rejected"],
  annotations: [],
  duplicates: [],
  evidence_gaps: [{ code: "NO_LOCAL_TEST", text: "No local test exists.", annotation_id: null }],
  history: [],
  known_issues: [],
  links: [],
  related: [],
  sources: [],
  snapshot: {
    id: IDS.snapshot,
    contract_id: IDS.contract,
    match_type: "exact",
    language: "Solidity",
    compiler_version: "0.8.24",
    contract_name: "Vault",
    fully_qualified_name: "src/Vault.sol:Vault",
    bundle_sha256: "ab".repeat(32),
    file_count: 1,
    total_bytes: 100,
    abi_entry_count: 2,
    declared_licenses: ["MIT"],
    created_at: NOW,
    provider_id: null,
    retrieval_url: null,
    source_component_id: "manual-upload",
    supersedes_snapshot_id: null,
    uploaded_by: IDS.analyst,
    usage_mode: "PERSONAL_NON_COMMERCIAL_RESEARCH",
    verification_origin: "analyst",
  },
};

export const snapshotDetail: Schemas["SnapshotDetailOut"] = {
  snapshot: { ...findingDetail.snapshot, abi_entry_count: null },
  compiler_settings: {},
  dependency_graph: {},
  diff: null,
  files: [{ id: "file-1", path: "src/Vault.sol", sha256: "ab".repeat(32), size_bytes: 100, spdx_license_id: "MIT" }],
};

export const aiConnected: Schemas["AiStatusOut"] = {
  configured: true,
  provider_id: "anthropic",
  reason: "Claude through the Anthropic API",
  model_id: "claude-opus-5-6",
  run_limit_usd: 2,
  daily_limit_usd: 5,
  cost_today_usd: 0.42,
};

export const sourceReview: Schemas["AiAssistanceOut"] = {
  runs: [
    {
      id: "run-1",
      job_id: IDS.job,
      task: "source_review",
      provider_id: "anthropic",
      model_id: "claude-opus-5-6",
      prompt_version: "2",
      status: "COMPLETED",
      status_reason: "",
      turns: 9,
      input_tokens: 210000,
      output_tokens: 9000,
      cost_usd: 0.42,
      flow_policy_decision: {},
      input_component_ids: [],
      started_at: NOW,
      finished_at: NOW,
    },
  ],
  proposals: [
    {
      id: "idea-bad",
      verifier_status: "REJECTED_BY_VERIFIER",
      verifier_problems: ["the quote is not in the file"],
      review_status: "proposed",
      title: "An invented quote",
    },
    {
      id: "idea-good",
      verifier_status: "PASSED",
      verifier_problems: [],
      review_status: "accepted",
      title: "Shares round up",
    },
  ].map(({ title, ...rest }) => ({
    ...rest,
    ai_run_id: "run-1",
    finding_id: null,
    kind: "HYPOTHESIS",
    label: "ai_generated_assistance",
    created_at: NOW,
    reviewed_at: rest.review_status === "accepted" ? NOW : null,
    reviewed_by: rest.review_status === "accepted" ? IDS.analyst : null,
    review_reason: "",
    payload: {
      title,
      explanation: "A withdrawal can round in favour of the caller.",
      how_to_check: "Withdraw one unit many times.",
      references: [{ type: "source", path: "src/Vault.sol", line_start: 3, line_end: 4, quote: "shares * total" }],
    },
  })),
};

export const fixtures: Schemas["FixturesOut"] = {
  framework: {
    available: false,
    reason: "The test container needs isolated execution.",
    targets_available: false,
    targets_reason: "The test container needs isolated execution.",
    network: "none",
  },
  fixtures: [],
};

/** A host whose sandbox may run the training contracts only. */
export const ownedOnly: Schemas["FixturesOut"] = {
  framework: {
    available: true,
    reason: "The tools are installed.",
    targets_available: false,
    targets_reason: "Only the training contracts may run here.",
    network: "none",
  },
  fixtures: [],
};

export const aiStatus: Schemas["AiStatusOut"] = {
  configured: false,
  provider_id: "disabled",
  reason: "No AI provider is configured.",
  model_id: null,
  run_limit_usd: 2,
  daily_limit_usd: 5,
  cost_today_usd: 0,
};

export const program: Schemas["ProgramRowOut"] = {
  id: IDS.program,
  slug: "example",
  name: "Example programme",
  operator: "Example Labs",
  platform: "self_hosted",
  created_by: IDS.analyst,
  created_at: NOW,
  version: 1,
  version_status: "pending",
  program_status: "active",
  source_url: "https://example.org/bounty",
  eligible_assets: 1,
  excluded_assets: 0,
  last_checked_at: NOW,
  check_due_at: "2026-12-23T09:00:00Z",
  stale_reason: null,
  attention: ["PENDING_REVIEW"],
};

export const policy: Schemas["PolicyDetailOut"] = {
  policy: {
    id: IDS.policy,
    program_id: IDS.program,
    version: 1,
    status: "pending",
    origin: "manual",
    source_url: "https://example.org/bounty",
    source_version: null,
    checked_at: NOW,
    valid_until: "2027-01-15T00:00:00Z",
    program_status: "active",
    summary: "Rewards reports about the vault.",
    accepted_classes: ["Loss of funds"],
    excluded_classes: ["Gas use"],
    local_testing: "permitted",
    fork_testing: "not_stated",
    testnet_testing: "not_stated",
    mainnet_testing: "forbidden",
    testing_notes: "",
    severity_rules: [{ level: "High", criteria: "Loss of user funds" }],
    severity_notes: "",
    disclosure_channel: "Form on the page",
    disclosure_rules: "Do not publish before a fix.",
    notes: "",
    content_sha256: "cd".repeat(32),
    created_by: IDS.analyst,
    created_at: NOW,
    approval_id: null,
    withdrawn_by: null,
    withdrawn_reason: null,
  },
  assets: [],
  checks: [],
  changes: [],
  last_checked_at: NOW,
  check_due_at: "2026-12-23T09:00:00Z",
  stale_reason: null,
};

export const programDetail: Schemas["ProgramDetailOut"] = {
  program: {
    id: IDS.program,
    slug: "example",
    name: "Example programme",
    operator: "Example Labs",
    platform: "self_hosted",
    created_by: IDS.analyst,
    created_at: NOW,
  },
  policies: [policy],
};

export const catalogue: Schemas["CatalogEntryOut"] = {
  slug: "uniswap",
  name: "Uniswap",
  operator: "Uniswap",
  source_url: "https://example.org/uniswap",
  checked_at: NOW,
  importable: true,
  importable_until: "2026-12-22T00:00:00Z",
  eligible_assets: 30,
  excluded_assets: 2,
  program_id: null,
  stored_status: null,
  stored_version: null,
};

const assumption = (text: string) => [{ text, basis: "assumption", references: [] }];

export const report: Schemas["ReportDetailOut"] = {
  report: {
    id: IDS.report,
    program_id: IDS.program,
    program_name: "Example programme",
    finding_id: IDS.finding,
    title: "Withdraw can be entered twice",
    status: "draft",
    status_note: "Draft. Nobody has reviewed it, and it was not sent.",
    revision: 1,
    approval_id: null,
    created_by: IDS.analyst,
    created_at: NOW,
    updated_at: NOW,
  },
  content: {
    title: "Withdraw can be entered twice",
    summary: assumption("The call comes before the update."),
    root_cause: assumption("Order of operations."),
    impact: assumption("Funds may be lost."),
    severity_rationale: assumption("Fits the High level."),
    program_severity: "High",
    remediation: ["Update the balance first."],
    limitations: [],
  },
  document: {
    validation_state: "NOT_VALIDATED",
    confirmed_by_local_test: false,
    sections: { summary: [{ id: "C1", ...assumption("The call comes before the update.")[0] }] },
    claims_check: { total: 1, backed_by_evidence: 0 },
    remediation: ["Update the balance first."],
    limitations: ["No local test."],
  },
  revisions: [
    {
      revision: 1,
      ready: false,
      problems: [{ code: "NO_EVIDENCE", text: "The summary cites no evidence." }],
      document_sha256: "ef".repeat(32),
      finding_revision: 1,
      policy_id: IDS.policy,
      scope_decision_id: IDS.policy,
      validation_result: null,
      validation_run_id: null,
      created_by: IDS.analyst,
      created_at: NOW,
    },
  ],
  exports: [],
  submissions: [],
};

export const provider: Schemas["ProviderSettingOut"] = {
  provider_id: "example-rpc",
  component_id: "example-rpc",
  adapter: "jsonrpc",
  status: "NOT_CONFIGURED",
  reason: "The credential is missing.",
  how_to_enable: null,
  enabled: true,
  capabilities: ["bytecode"],
  chain_id: 1,
  priority: 1,
  public_endpoint: null,
  rate_limit_per_sec: 2,
  daily_quota: 1000,
  timeout_ms: 5000,
  last_health_at: null,
  last_health_status: null,
  secret_name: "EXAMPLE_RPC_URL",
  secret_note: "Can be stored here.",
  secret_source: null,
  secret_protection: null,
  can_save_secret: true,
};

export const smallProjects: Schemas["SmallProjectsOut"] = {
  source: [
    { chain_id: 1, chain_name: "Ethereum Mainnet", ready: true, reasons: [] },
    { chain_id: 8453, chain_name: "Base", ready: false, reasons: ["etherscan_v2: no credential is stored"] },
  ],
  projects: [
    {
      protocol_id: "019b0000-0000-7000-8000-0000000000a1",
      name: "Tiny Vault",
      category: "Yield",
      chain_id: 1,
      listed_on: "2026-12-01",
      audits: 0,
      website: "https://tiny.example.org",
      github: ["tiny-vault"],
      found_at: NOW,
      contracts: [
        {
          contract_id: IDS.contract,
          address: "0x1111111111111111111111111111111111111111",
          role: "holds_funds",
          verification_status: "VERIFIED_PARTIAL",
          analysis_readiness: "READY",
          contract_name: "Vault",
          snapshot_id: IDS.snapshot,
          findings: 2,
        },
      ],
    },
    {
      protocol_id: "019b0000-0000-7000-8000-0000000000a2",
      name: "Nameless",
      category: null,
      chain_id: 8453,
      listed_on: null,
      audits: 1,
      website: null,
      github: [],
      found_at: NOW,
      contracts: [],
    },
  ],
  attribution: "Data by DefiLlama.",
};
