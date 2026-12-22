import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import * as data from "./data";
import { as, heading, open, page, problem, Server } from "./server";

const { IDS, ANALYST } = data;
const FINDING = `/api/v1/findings/${IDS.finding}`;
const PROGRAM = `/api/v1/programs/${IDS.program}`;
const REPORT = `/api/v1/reports/${IDS.report}`;

const findingServer = (detail = data.findingDetail) =>
  new Server({
    [`GET ${FINDING}`]: detail,
    [`GET ${FINDING}/ai`]: { runs: [], proposals: [] },
    "GET /api/v1/ai/status": data.aiStatus,
    "GET /api/v1/validation-fixtures": data.fixtures,
    "GET /api/v1/validation-runs": page([]),
  });

// --- findings ---------------------------------------------------------------------------------------------------------

test("every row of the findings list says that it is unconfirmed", async () => {
  new Server({ "GET /api/v1/findings": page([data.findingRow]) });
  open("/findings");
  const row = (await screen.findByRole("link", { name: data.finding.title })).closest("tr");
  expect(row).toHaveTextContent("Unconfirmed");
  expect(row).toHaveTextContent("High");
});

test("a finding without a local test is marked as unconfirmed, and tests as blocked", async () => {
  findingServer();
  open(`/findings/${IDS.finding}`);
  await heading(data.finding.title);
  expect(await screen.findByText(/It is not a validated vulnerability/)).toBeInTheDocument();
  expect(await screen.findByText("Tests of findings are blocked on this host")).toBeInTheDocument();
  expect(screen.getByText("No local test exists.")).toBeInTheDocument();
  expect(await screen.findByText("No AI provider is in use")).toBeInTheDocument();
});

test("where only training contracts can run, tests of findings are still shown as blocked", async () => {
  const server = findingServer();
  server.on({ "GET /api/v1/validation-fixtures": data.ownedOnly });
  open(`/findings/${IDS.finding}`);
  expect(await screen.findByText("Only the training contracts may run here.")).toBeInTheDocument();
});

test("the validation page separates training contracts from findings", async () => {
  new Server({
    "GET /api/v1/validation-fixtures": data.ownedOnly,
    "GET /api/v1/validation-runs": page([]),
  });
  open("/validation-runs");
  expect(await screen.findByText("Training contracts can be tested")).toBeInTheDocument();
  expect(screen.getByText("Tests of findings are blocked on this host")).toBeInTheDocument();
  expect(screen.getByText(/No finding can be confirmed on this host/)).toBeInTheDocument();
});

test("only a local test that reproduced the finding removes the warning", async () => {
  findingServer({ ...data.findingDetail, finding: { ...data.finding, validation_state: "REPRODUCED_LOCALLY" } });
  open(`/findings/${IDS.finding}`);
  expect(await screen.findByText("Reproduced in a local test")).toBeInTheDocument();
  expect(screen.queryByText(/It is not a validated vulnerability/)).toBeNull();
});

test("text from a contract stays text", async () => {
  findingServer();
  const { container } = open(`/findings/${IDS.finding}`);
  expect(await screen.findByText(/onerror="window.hacked=1"/)).toBeInTheDocument();
  expect(container.querySelector("img")).toBeNull();
});

test("a review sends the state, the reason and the revision that was read", async () => {
  const user = userEvent.setup();
  const server = findingServer();
  server.on({ [`POST ${FINDING}/transitions`]: problem(409, "CONFLICT", "Somebody changed the finding.") });
  open(`/findings/${IDS.finding}`);
  await user.click(await screen.findByRole("button", { name: "Change review state" }));
  const form = within(screen.getByRole("form", { name: "Change review state" }));
  const offered = within(form.getByLabelText("New state")).getAllByRole<HTMLOptionElement>("option");
  expect(offered.map((option) => option.value)).toEqual(["", "needs_review", "rejected"]);
  await user.selectOptions(form.getByLabelText("New state"), "needs_review");
  await user.type(form.getByLabelText("Reason"), "Worth a look");
  await user.click(form.getByLabelText(/Cite the lines/));
  await user.click(form.getByRole("button", { name: "Change review state" }));
  expect(await form.findByRole("alert")).toHaveTextContent("Somebody changed the finding.");
  expect(server.of("POST")[0]?.body).toEqual({
    to: "needs_review",
    reason: "Worth a look",
    expected_revision: 1,
    resolution: null,
    duplicate_of_id: null,
    evidence_refs: [{ type: "source", path: "src/Vault.sol", line_start: 12, line_end: 14 }],
  });
});

test("a viewer sees the finding but no way to change it", async () => {
  findingServer().on({ "GET /api/v1/auth/me": as("viewer", ["read"]) });
  open(`/findings/${IDS.finding}`);
  await heading(data.finding.title);
  await screen.findByText("No local test exists.");
  for (const name of ["Change review state", "Rate", "Add a comment", "Request a test"]) {
    expect(screen.queryByRole("button", { name })).toBeNull();
  }
  expect(screen.queryByRole("link", { name: "Draft a report" })).toBeNull();
});

// --- programmes -------------------------------------------------------------------------------------------------------

test("programmes show pending and stale rules, and the prepared file as not reviewed", async () => {
  const stale = { ...data.program, id: IDS.policy, name: "Old programme", attention: ["STALE"] };
  new Server({
    "GET /api/v1/programs": [data.program, stale],
    "GET /api/v1/program-catalog": [data.catalogue],
  });
  open("/programs");
  const row = async (name: string) => (await screen.findByText(name)).closest("tr");
  expect(await row("Example programme")).toHaveTextContent("Waiting for human review");
  expect(await row("Old programme")).toHaveTextContent("Stale");
  expect(await row("Uniswap")).toHaveTextContent("Not imported, not reviewed");
});

test("whoever recorded the rules is not offered the decision", async () => {
  new Server({
    "GET /api/v1/auth/me": as("lead", [...ANALYST, "scope.approve"]),
    [`GET ${PROGRAM}`]: data.programDetail,
  });
  open(`/programs/${IDS.program}`);
  expect(await screen.findByText("Waiting for human review")).toBeInTheDocument();
  expect(screen.getByText(/another lead has to decide/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Decide" })).toBeNull();
});

test("stale rules are said to permit nothing", async () => {
  const policy = {
    ...data.policy,
    policy: { ...data.policy.policy, status: "approved" },
    stale_reason: "The page was last checked more than 7 days ago.",
  };
  new Server({ [`GET ${PROGRAM}`]: { ...data.programDetail, policies: [policy] } });
  open(`/programs/${IDS.program}`);
  expect(await screen.findByText("These rules are stale and permit nothing")).toBeInTheDocument();
  expect(screen.getByText(policy.stale_reason)).toBeInTheDocument();
});

test("a new version starts from the last one and sends structured assets", async () => {
  const user = userEvent.setup();
  const server = new Server({ [`GET ${PROGRAM}`]: data.programDetail });
  server.on({ [`POST ${PROGRAM}/policies`]: data.policy });
  open(`/programs/${IDS.program}`);
  await user.click(await screen.findByRole("button", { name: "Record a new version" }));
  const form = within(screen.getByRole("form", { name: "Record a new version" }));
  expect(form.getByLabelText("Summary")).toHaveValue(data.policy.policy.summary);
  expect(form.getByLabelText(/When you read it/)).toHaveValue("");
  await user.type(form.getByLabelText(/When you read it/), "2026-12-16T10:00");
  await user.type(form.getByLabelText("Valid until"), "2027-01-15");
  const { address } = data.findingRow;
  await user.type(form.getByLabelText("Assets, one per line"), "eligible | contract_address | Vault");
  await user.click(form.getByRole("button", { name: "Record a new version" }));
  expect(await form.findByRole("alert")).toHaveTextContent("This asset line is incomplete");
  expect(server.of("POST")).toEqual([]);
  await user.type(form.getByLabelText("Assets, one per line"), ` | 1 | ${address} | Table of contracts`);
  await user.click(form.getByRole("button", { name: "Record a new version" }));
  expect(await screen.findByText("Stored as pending.")).toBeInTheDocument();
  expect(server.of("POST")[0]?.body).toMatchObject({
    valid_until: "2027-01-15T00:00:00.000Z",
    severity_rules: [{ level: "High", criteria: "Loss of user funds" }],
    mainnet_testing: "forbidden",
    assets: [{ type: "contract_address", in_scope: true, chain_id: 1, address, source_note: "Table of contracts" }],
  });
});

// --- reports ----------------------------------------------------------------------------------------------------------

test("a report is marked as unconfirmed, cannot be sent, and lists what is missing", async () => {
  new Server({ [`GET ${REPORT}`]: data.report });
  open(`/reports/${IDS.report}`);
  await heading(data.report.report.title);
  expect(await screen.findByText(/It is not a validated vulnerability/)).toBeInTheDocument();
  expect(screen.getByText("Sending reports is disabled")).toBeInTheDocument();
  expect(screen.getByText("The summary cites no evidence.")).toBeInTheDocument();
  expect(screen.getByText("Assumption")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /submit|send|authori[sz]e/i })).toBeNull();
  expect(screen.queryByRole("button", { name: "Ask for a review" })).toBeNull();
});

test("an export is created by the server and offered as a download", async () => {
  const user = userEvent.setup();
  const server = new Server({ [`GET ${REPORT}`]: data.report });
  const made = {
    id: IDS.export,
    report_id: IDS.report,
    format: "markdown",
    revision: 1,
    report_status: "draft",
    sha256: "12".repeat(32),
    exported_by: IDS.analyst,
    exported_at: data.NOW,
  };
  server.on({
    [`POST ${REPORT}/exports`]: () => {
      server.on({ [`GET ${REPORT}`]: { ...data.report, exports: [made] } });
      return made;
    },
  });
  open(`/reports/${IDS.report}`);
  await user.click(await screen.findByRole("button", { name: "Export" }));
  const form = within(screen.getByRole("form", { name: "Export" }));
  await user.selectOptions(form.getByLabelText("Format"), "markdown");
  await user.click(form.getByRole("button", { name: "Export" }));
  expect(await screen.findByRole("link", { name: "Download Markdown" })).toHaveAttribute(
    "href",
    `/api/v1/report-exports/${IDS.export}`,
  );
  expect(server.of("POST")[0]?.body).toEqual({ format: "markdown" });
});

test("evidence that a draft cites already is shown and can be kept", async () => {
  const user = userEvent.setup();
  const cited = [
    { id: IDS.finding, type: "finding" },
    { id: IDS.job, type: "tool_run" },
  ];
  const content = { ...data.report.content, summary: [{ text: "Text", basis: "evidence", references: cited }] };
  new Server({
    [`GET ${REPORT}`]: { ...data.report, content },
    [`GET ${PROGRAM}`]: data.programDetail,
    [`GET ${FINDING}`]: data.findingDetail,
    "GET /api/v1/validation-runs": page([]),
  });
  open(`/reports/${IDS.report}`);
  await user.click(await screen.findByRole("button", { name: "Edit draft" }));
  expect(await screen.findByLabelText("The finding as recorded")).toBeChecked();
  expect(screen.getByLabelText(`Cited before: tool run ${IDS.job}`)).toBeChecked();
  expect(screen.getByLabelText(/^Source lines/)).not.toBeChecked();
});

test("an edited draft becomes a new revision and cites only chosen evidence", async () => {
  const user = userEvent.setup();
  const server = new Server({
    [`GET ${REPORT}`]: data.report,
    [`GET ${PROGRAM}`]: data.programDetail,
    [`GET ${FINDING}`]: data.findingDetail,
    "GET /api/v1/validation-runs": page([]),
  });
  server.on({ [`POST ${REPORT}/revisions`]: data.report });
  open(`/reports/${IDS.report}`);
  await user.click(await screen.findByRole("button", { name: "Edit draft" }));
  const editor = within(screen.getByRole("form", { name: "Report" }));
  const summary = within(editor.getByRole("group", { name: "Summary" }));
  await user.click(summary.getByLabelText(/Stored evidence shows this/));
  await user.click(await summary.findByLabelText("The finding as recorded"));
  await user.click(editor.getByRole("button", { name: "Store as new revision" }));
  expect(await screen.findByRole("button", { name: "Edit draft" })).toBeInTheDocument();
  expect(server.of("POST")[0]?.body).toMatchObject({
    expected_revision: 1,
    content: {
      summary: [{ basis: "evidence", references: [{ type: "finding", id: IDS.finding }] }],
      impact: [{ basis: "assumption", references: [] }],
      program_severity: "High",
    },
  });
});

// --- review of a source version by Claude ------------------------------------------------------------------------------

const VERSION = `/api/v1/snapshots/${IDS.snapshot}`;

const versionServer = (status: object = data.aiConnected) =>
  new Server({
    [`GET ${VERSION}`]: data.snapshotDetail,
    [`GET ${VERSION}/files/file-1`]: () => new Response("contract Vault {}\n"),
    [`GET ${VERSION}/tool-runs`]: [],
    [`GET ${VERSION}/ai`]: data.sourceReview,
    "GET /api/v1/ai/status": status,
    [`POST ${VERSION}/ai-review`]: data.job,
    [`POST ${VERSION}/findings`]: data.finding,
    [`GET /api/v1/jobs/${IDS.job}`]: data.job,
  });

test("a review is started only after the person confirmed that the source may be sent", async () => {
  const user = userEvent.setup();
  const server = versionServer();
  open(`/contracts/${IDS.contract}/snapshots/${IDS.snapshot}`);
  expect(
    await screen.findByText(/at most about \$2\.00 for a review and \$5\.00 a day\. Today: \$0\.42/),
  ).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Start a review" }));
  const form = within(screen.getByRole("form", { name: "Start a review" }));
  await user.click(form.getByRole("button", { name: "Start a review" }));
  expect(server.of("POST")).toEqual([]);
  await user.click(form.getByRole("checkbox"));
  await user.click(form.getByRole("button", { name: "Start a review" }));
  await heading(data.job.job_type);
  expect(server.of("POST")).toMatchObject([{ path: `${VERSION}/ai-review`, body: { sender_confirmed: true } }]);
});

test("ideas are shown as ideas, refused ones last, and become a finding only by hand", async () => {
  const user = userEvent.setup();
  const server = versionServer();
  open(`/contracts/${IDS.contract}/snapshots/${IDS.snapshot}`);
  const good = await screen.findByRole("heading", { name: "Shares round up" });
  const bad = screen.getByRole("heading", { name: "An invented quote" });
  expect(good.compareDocumentPosition(bad)).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
  expect(screen.getByText(/Nothing here is a confirmed weakness/)).toBeInTheDocument();
  expect(screen.getByText("the quote is not in the file")).toBeInTheDocument();
  const [place] = screen.getAllByRole("link", { name: "src/Vault.sol, line 3–4" });
  expect(place).toHaveAttribute("href", expect.stringContaining("line=3"));
  await user.click(screen.getByRole("button", { name: "Record as a finding" }));
  const form = within(screen.getByRole("form", { name: "Record as a finding" }));
  await user.type(form.getByLabelText(/Category/), "rounding");
  await user.click(form.getByRole("button", { name: "Record as a finding" }));
  expect(await screen.findByText("Finding stored.")).toBeInTheDocument();
  expect(server.of("POST")).toMatchObject([
    { body: { title: "Shares round up", category: "rounding", path: "src/Vault.sol", line_start: 3, line_end: 4 } },
  ]);
});

test("without a connection the page says what is missing and offers no review", async () => {
  versionServer(data.aiStatus);
  open(`/contracts/${IDS.contract}/snapshots/${IDS.snapshot}`);
  expect(await screen.findByText("Claude is not connected")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Start a review" })).toBeNull();
});
