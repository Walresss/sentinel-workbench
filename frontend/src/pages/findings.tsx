import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { api, unwrap, type Schemas } from "../api/client";
import { FINDING_STATUSES, REPRODUCED, SEVERITIES, words } from "../labels";
import { useCan } from "../session";
import { useChainOptions } from "../system";
import {
  Chips,
  ContractLink,
  External,
  Facts,
  Json,
  Notice,
  Page,
  Panel,
  Person,
  Severity,
  ShortId,
  Status,
  Validation,
  When,
} from "../ui/basics";
import { Action, AreaField, ReasonField, SelectField, TextField, type Fields } from "../ui/forms";
import { ListEnd, Loaded, useList } from "../ui/query";
import { FilterBar, SelectFilter, Table, TextFilter, useFilters } from "../ui/table";
import { AiRuns, Proposals } from "./ai";
import { TextOnDemand } from "./analysis";
import { TargetsBlocked, VALIDATION_COLUMNS } from "./validation";

type Finding = Schemas["FindingOut"];
type Detail = Schemas["FindingDetailOut"];
type StatusName = (typeof FINDING_STATUSES)[number];

/** A link to the cited lines inside the stored source version. */
export function Place({ finding }: { finding: Finding }) {
  if (!finding.path) return <span className="none">No place recorded</span>;
  const query = new URLSearchParams({ file: finding.path });
  if (finding.line_start) query.set("line", String(finding.line_start));
  if (finding.line_end) query.set("to", String(finding.line_end));
  const same = finding.line_end === finding.line_start;
  const lines = finding.line_start ? `:${finding.line_start}${same ? "" : `-${finding.line_end}`}` : "";
  return (
    <Link to={`/contracts/${finding.contract_id}/snapshots/${finding.snapshot_id}?${query}`}>
      <code className="hash">
        {finding.path}
        {lines}
      </code>
    </Link>
  );
}

export function FindingsPage() {
  const filters = useFilters([
    ...(["status", "severity", "priority_band", "chain_id", "rule_id"] as const),
    ...(["contract_id", "snapshot_id", "versions"] as const),
  ]);
  const { rule_id, contract_id, snapshot_id, versions } = filters.values;
  const status = filters.values.status as StatusName | undefined;
  const severity = filters.values.severity as (typeof SEVERITIES)[number] | undefined;
  const priority_band = filters.values.priority_band as "high" | "medium" | "low" | undefined;
  const chain_id = filters.values.chain_id ? Number(filters.values.chain_id) : undefined;
  const current_only = versions === "current" ? true : undefined;
  const query = { status, severity, priority_band, chain_id, rule_id, contract_id, snapshot_id, current_only };
  const chainOptions = useChainOptions();
  const findings = useList(["findings", query], (cursor) =>
    unwrap(api.GET("/api/v1/findings", { params: { query: { ...query, cursor } } })),
  );
  return (
    <Page title="Findings">
      <p className="note">
        A finding is something to check, not a proven vulnerability. “Unconfirmed” means that no local test has
        reproduced it.
      </p>
      <FilterBar filters={filters}>
        <SelectFilter filters={filters} name="status" label="Review state" options={FINDING_STATUSES} />
        <SelectFilter filters={filters} name="severity" label="Severity" options={SEVERITIES} />
        <SelectFilter filters={filters} name="priority_band" label="Priority" options={["high", "medium", "low"]} />
        <SelectFilter filters={filters} name="chain_id" label="Chain" options={chainOptions} />
        <SelectFilter
          filters={filters}
          name="versions"
          label="Source versions"
          options={[["current", "Current only"]]}
        />
        <TextFilter filters={filters} name="rule_id" label="Rule (exact)" />
        {(contract_id ?? snapshot_id) && (
          <p className="note">Limited to one {contract_id ? "contract" : "source version"}.</p>
        )}
      </FilterBar>
      <Loaded
        query={findings}
        what="findings"
        isEmpty={(data) => data.items.length === 0}
        empty={
          filters.active
            ? "No finding matches."
            : "No finding is stored. That does not show that the analysed contracts are safe."
        }
      >
        {(data) => (
          <Table
            label="Findings"
            rows={data.items}
            rowKey={(row) => row.finding.id}
            columns={[
              {
                head: "Finding",
                cell: ({ finding }) => <Link to={`/findings/${finding.id}`}>{finding.title}</Link>,
              },
              { head: "Confirmed", cell: ({ finding }) => <Validation state={finding.validation_state} /> },
              { head: "Review state", cell: ({ finding }) => <Status code={finding.status} /> },
              { head: "Severity", cell: ({ finding }) => <Severity level={finding.severity} /> },
              { head: "Confidence", cell: ({ finding }) => words(finding.confidence) },
              { head: "Priority", cell: ({ finding }) => `${words(finding.priority_band)} (${finding.priority})` },
              {
                head: "Contract",
                cell: (row) => (
                  <>
                    <ContractLink id={row.finding.contract_id} chainId={row.chain_id} address={row.address} />
                    {!row.is_current_version && <p className="note">Older source version</p>}
                  </>
                ),
              },
            ]}
          />
        )}
      </Loaded>
      <ListEnd query={findings} />
    </Page>
  );
}

export function FindingPage() {
  const id = useParams().id ?? "";
  const finding = useQuery({
    queryKey: ["finding", id],
    queryFn: () => unwrap(api.GET("/api/v1/findings/{finding_id}", { params: { path: { finding_id: id } } })),
  });
  return (
    <Page title={finding.data?.finding.title ?? "Finding"} kicker={<Link to="/findings">Findings</Link>}>
      <Loaded query={finding} what="finding">
        {(data) => <FindingDetail key={data.finding.id} data={data} />}
      </Loaded>
      <LocalTests id={id} finding={finding.data?.finding} />
      <AiAssistance id={id} />
    </Page>
  );
}

function FindingDetail({ data }: { data: Detail }) {
  const { finding } = data;
  return (
    <>
      {finding.validation_state !== REPRODUCED && (
        <Notice tone="warn" title="Unconfirmed">
          No local test has reproduced this finding. It is not a validated vulnerability.
        </Notice>
      )}
      <Assessment data={data} />
      <Evidence data={data} />
      <Comments data={data} />
      <Connections data={data} />
      <History data={data} />
    </>
  );
}

function Assessment({ data }: { data: Detail }) {
  const { finding } = data;
  const can = useCan();
  return (
    <Panel title="Assessment" aside={<Status code={finding.status} />}>
      <Facts
        rows={[
          ["Local test", <Validation key="v" state={finding.validation_state} />],
          ["Severity", <Severity key="s" level={finding.severity} />],
          ["Severity basis", <Json key="sb" value={finding.severity_basis} label="Show" />],
          [
            "Confidence",
            `${words(finding.confidence)}, ${finding.confidence_by_analyst ? "set by an analyst" : "from the rule"}`,
          ],
          ["Exploitability", words(finding.exploitability)],
          ["Review priority", `${words(finding.priority_band)} (${finding.priority} of 100)`],
          finding.resolution ? ["Resolution", words(finding.resolution)] : null,
          ["Found by", finding.origin === "tool" ? "Tool" : "Analyst"],
          ["Rule", <code key="r">{finding.rule_id}</code>],
          ["Category", words(finding.category)],
          ["Taxonomy", <Chips key="t" items={finding.taxonomy_refs} />],
          ["First detected", <When key="f" at={finding.first_detected_at} />],
          ["Updated", <When key="u" at={finding.updated_at} />],
          ["Revision", finding.revision],
        ]}
      />
      <details className="raw">
        <summary>How the priority is made up</summary>
        <ul>
          {finding.priority_reasons.map((reason, index) => (
            <li key={index}>
              {Number(reason.points) > 0 ? "+" : ""}
              {String(reason.points)}: {String(reason.why)}
            </li>
          ))}
        </ul>
        <p className="note">Priority orders the review. It is not a severity.</p>
      </details>
      <div className="buttons">
        <Transition data={data} />
        <Assess finding={finding} />
        {can("report.edit") && <Link to={`/reports/new?finding=${finding.id}`}>Draft a report</Link>}
      </div>
    </Panel>
  );
}

/** Cites the lines of the finding itself. The server looks them up again. */
function citation(finding: Finding, fields: Fields) {
  if (!fields.text("cite") || !finding.path || !finding.line_start || !finding.line_end) return [];
  const { path, line_start, line_end } = finding;
  return [{ type: "source" as const, path, line_start, line_end }];
}

function Cite({ finding }: { finding: Finding }) {
  if (!finding.path || !finding.line_start) return null;
  return (
    <label className="check">
      <input type="checkbox" name="cite" value="yes" /> Cite the lines of this finding as evidence
    </label>
  );
}

function Transition({ data }: { data: Detail }) {
  const { finding, allowed_transitions } = data;
  const [to, setTo] = useState("");
  if (allowed_transitions.length === 0) return null;
  return (
    <Action
      label="Change review state"
      permission="findings.triage"
      intro="The confirmed states need a local test that reproduced the finding. The server refuses them without it."
      run={(fields) =>
        unwrap(
          api.POST("/api/v1/findings/{finding_id}/transitions", {
            params: { path: { finding_id: finding.id } },
            body: {
              to: to as StatusName,
              reason: fields.text("reason"),
              expected_revision: finding.revision,
              resolution:
                to === "rejected"
                  ? fields.pick<NonNullable<Schemas["TransitionIn"]["resolution"]>>("resolution")
                  : null,
              duplicate_of_id: to === "duplicate_candidate" ? fields.text("duplicate_of_id") : null,
              evidence_refs: citation(finding, fields),
            },
          }),
        )
      }
    >
      <label className="field">
        New state
        <select value={to} onChange={(event) => setTo(event.target.value)} required>
          <option value="">Choose…</option>
          {allowed_transitions.map((status) => (
            <option key={status} value={status}>
              {words(status)}
            </option>
          ))}
        </select>
      </label>
      {to === "rejected" && (
        <SelectField
          name="resolution"
          label="Why it is rejected"
          options={[
            ...["false_positive", "not_a_security_issue", "intended_behaviour", "accepted_risk"],
            ...(finding.status === "duplicate_candidate" ? ["confirmed_duplicate"] : []),
          ]}
        />
      )}
      {to === "duplicate_candidate" && <TextField name="duplicate_of_id" label="Id of the original finding" />}
      <ReasonField />
      <Cite finding={finding} />
    </Action>
  );
}

function Assess({ finding }: { finding: Finding }) {
  return (
    <Action
      label="Rate"
      permission="findings.triage"
      intro="Severity follows from impact and likelihood. Leave out what you do not want to change."
      run={(fields) => {
        const impact = fields.pick<Schemas["SeverityIn"]["impact"] | "">("impact");
        const likelihood = fields.pick<Schemas["SeverityIn"]["likelihood"] | "">("likelihood");
        return unwrap(
          api.POST("/api/v1/findings/{finding_id}/assessments", {
            params: { path: { finding_id: finding.id } },
            body: {
              reason: fields.text("reason"),
              expected_revision: finding.revision,
              // Half a rating is sent as it is, so that the server explains what is missing.
              severity: impact || likelihood ? ({ impact, likelihood } as Schemas["SeverityIn"]) : null,
              confidence: fields.pick<"high" | "medium" | "low" | "unknown" | "">("confidence") || null,
              exploitability:
                fields.pick<NonNullable<Schemas["AssessmentIn"]["exploitability"]> | "">("exploitability") || null,
              evidence_refs: citation(finding, fields),
            },
          }),
        );
      }}
    >
      <SelectField name="impact" label="Impact" options={["high", "medium", "low", "none"]} required={false} />
      <SelectField name="likelihood" label="Likelihood" options={["high", "medium", "low"]} required={false} />
      <SelectField
        name="confidence"
        label="Confidence"
        options={["high", "medium", "low", "unknown"]}
        required={false}
      />
      <SelectField
        name="exploitability"
        label="Exploitability"
        options={["not_assessed", "unlikely", "conditional", "plausible", "demonstrated_in_test"]}
        required={false}
      />
      <ReasonField />
      <Cite finding={finding} />
    </Action>
  );
}

function Evidence({ data }: { data: Detail }) {
  const { finding, sources, evidence_gaps, snapshot } = data;
  return (
    <Panel title="Evidence">
      <Facts
        rows={[
          [
            "Contract",
            <ContractLink key="c" id={finding.contract_id} chainId={data.chain_id} address={data.address} />,
          ],
          ["Place", <Place key="p" finding={finding} />],
          ["Contract name", finding.contract_name],
          ["Function", finding.function_name],
          ["Source version", `${words(snapshot.match_type)}, stored ${snapshot.created_at.slice(0, 10)}`],
          finding.version_state ? ["Compared with the version before", words(finding.version_state)] : null,
          finding.next_version_state ? ["In the next version", words(finding.next_version_state)] : null,
        ]}
      />
      {finding.excerpt && (
        <pre className="output" tabIndex={0} role="region" aria-label="Cited source">
          {finding.excerpt}
        </pre>
      )}
      <h3>What is missing</h3>
      {evidence_gaps.length === 0 ? (
        <p className="none">No open gap is recorded.</p>
      ) : (
        <ul>
          {evidence_gaps.map((gap) => (
            <li key={gap.annotation_id ?? gap.code}>{gap.text}</li>
          ))}
        </ul>
      )}
      <h3>Tool provenance</h3>
      {sources.length === 0 ? (
        <p className="none">No tool reported this. An analyst recorded it.</p>
      ) : (
        <Table
          label="Tool provenance"
          rows={sources}
          rowKey={(source) => source.warning.id}
          columns={[
            { head: "Tool", cell: (s) => <Link to={`/analysis-runs/${s.run.id}`}>{s.run.tool}</Link> },
            { head: "Version", cell: (s) => s.run.tool_version ?? "" },
            { head: "Detector", cell: (s) => s.warning.detector_id },
            { head: "Severity given by the tool", cell: (s) => words(s.warning.tool_severity) },
            { head: "What the tool said", cell: (s) => s.warning.description },
            { head: "Run", cell: (s) => <When at={s.run.started_at} /> },
          ]}
        />
      )}
    </Panel>
  );
}

function Comments({ data }: { data: Detail }) {
  const params = { path: { finding_id: data.finding.id } };
  return (
    <Panel title="Comments">
      {data.annotations.length === 0 ? (
        <p className="empty">No comment yet.</p>
      ) : (
        <ul className="comments">
          {data.annotations.map((note) => (
            <li key={note.id}>
              <p className="note">
                <Person id={note.created_by} />, <When at={note.created_at} />
                {note.kind === "EVIDENCE_GAP" && (
                  <>
                    {" "}
                    <Status code={note.resolved_at ? "approved" : "pending"}>
                      {note.resolved_at ? "Evidence gap, closed" : "Evidence gap, open"}
                    </Status>
                  </>
                )}
              </p>
              <p className="text">{note.body}</p>
              {note.resolution_note && (
                <p className="text">
                  Closed by <Person id={note.resolved_by} />: {note.resolution_note}
                </p>
              )}
              {note.kind === "EVIDENCE_GAP" && !note.resolved_at && (
                <Action
                  label="Close this gap"
                  permission="findings.triage"
                  run={(fields) =>
                    unwrap(
                      api.POST("/api/v1/finding-annotations/{annotation_id}/resolve", {
                        params: { path: { annotation_id: note.id } },
                        body: { note: fields.text("note") },
                      }),
                    )
                  }
                >
                  <AreaField name="note" label="How it was closed" />
                </Action>
              )}
            </li>
          ))}
        </ul>
      )}
      <Action
        label="Add a comment"
        permission="findings.triage"
        run={(fields) =>
          unwrap(
            api.POST("/api/v1/findings/{finding_id}/annotations", {
              params,
              body: {
                kind: fields.pick<"ANALYST_NOTE" | "EVIDENCE_GAP">("kind"),
                body: fields.text("body"),
                evidence_refs: citation(data.finding, fields),
              },
            }),
          )
        }
      >
        <SelectField
          name="kind"
          label="Kind"
          options={[
            ["ANALYST_NOTE", "Comment"],
            ["EVIDENCE_GAP", "Missing evidence; blocks a report until closed"],
          ]}
        />
        <AreaField name="body" label="Text" />
        <Cite finding={data.finding} />
      </Action>
    </Panel>
  );
}

function Connections({ data }: { data: Detail }) {
  const { finding } = data;
  const params = { path: { finding_id: finding.id } };
  const open = (id: string) => (
    <Link to={`/findings/${id}`}>
      <ShortId id={id} />
    </Link>
  );
  const nothing =
    !finding.duplicate_of_id &&
    !finding.predecessor_id &&
    data.duplicates.length + data.links.length + data.related.length === 0;
  return (
    <Panel title="Related findings and known issues">
      {nothing && <p className="empty">No related finding is recorded.</p>}
      <ul>
        {finding.predecessor_id && <li>Same finding in the version before: {open(finding.predecessor_id)}</li>}
        {finding.duplicate_of_id && <li>Possible duplicate of {open(finding.duplicate_of_id)}</li>}
        {data.duplicates.map((id) => (
          <li key={id}>Has the duplicate {open(id)}</li>
        ))}
        {data.links.map((link) => (
          <li key={link.id}>
            {words(link.kind)}: {open(link.finding_a_id === finding.id ? link.finding_b_id : link.finding_a_id)}.{" "}
            {link.reason}
          </li>
        ))}
        {data.related.map((row) => (
          <li key={row.finding.id}>
            <Link to={`/findings/${row.finding.id}`}>{row.finding.title}</Link>: {words(row.reason)}
          </li>
        ))}
      </ul>
      {data.known_issues.length > 0 && (
        <Table
          label="Known issues"
          rows={data.known_issues}
          rowKey={(issue) => issue.id}
          columns={[
            { head: "Known issue", cell: (i) => <External url={i.source_url}>{i.title}</External> },
            { head: "Source", cell: (i) => `${i.source_name}, ${i.published_on}` },
            { head: "Why it may match", cell: (i) => i.match_basis },
            { head: "Review", cell: (i) => <Status code={i.review_status} /> },
            {
              head: "Action",
              cell: (i) =>
                i.reviewed_at ? (
                  <Person id={i.reviewed_by} />
                ) : (
                  <Action
                    label="Review match"
                    permission="findings.triage"
                    run={(fields) =>
                      unwrap(
                        api.POST("/api/v1/known-issues/{match_id}/review", {
                          params: { path: { match_id: i.id } },
                          body: {
                            decision: fields.pick<"confirmed" | "dismissed">("decision"),
                            reason: fields.text("reason"),
                          },
                        }),
                      )
                    }
                  >
                    <SelectField name="decision" label="Decision" options={["confirmed", "dismissed"]} />
                    <ReasonField />
                  </Action>
                ),
            },
          ]}
        />
      )}
      <div className="buttons">
        <Action
          label="Link a finding"
          permission="findings.triage"
          run={(fields) =>
            unwrap(
              api.POST("/api/v1/findings/{finding_id}/links", {
                params,
                body: {
                  other_id: fields.text("other_id"),
                  kind: fields.pick<"same_root_cause" | "related">("kind"),
                  reason: fields.text("reason"),
                },
              }),
            )
          }
        >
          <TextField name="other_id" label="Id of the other finding" />
          <SelectField name="kind" label="Relation" options={["same_root_cause", "related"]} />
          <ReasonField />
        </Action>
        <Action
          label="Record a known issue"
          permission="findings.triage"
          run={(fields) =>
            unwrap(
              api.POST("/api/v1/findings/{finding_id}/known-issues", {
                params,
                body: {
                  title: fields.text("title"),
                  source_name: fields.text("source_name"),
                  source_url: fields.text("source_url"),
                  published_on: fields.text("published_on"),
                  match_basis: fields.text("match_basis"),
                },
              }),
            )
          }
        >
          <TextField name="title" label="Title" />
          <TextField name="source_name" label="Published by" />
          <TextField name="source_url" label="Address of the publication" type="url" />
          <TextField name="published_on" label="Published on" type="date" />
          <AreaField name="match_basis" label="Why it may be the same issue" />
        </Action>
      </div>
    </Panel>
  );
}

function History({ data }: { data: Detail }) {
  return (
    <Panel title="History" note="Insert-only. Nobody can change or remove an entry.">
      {data.history.length === 0 ? (
        <p className="empty">Nobody has changed this finding.</p>
      ) : (
        <Table
          label="History"
          rows={data.history}
          rowKey={(change) => change.id}
          columns={[
            { head: "Time", cell: (c) => <When at={c.changed_at} short /> },
            { head: "Who", cell: (c) => <Person id={c.changed_by} /> },
            { head: "What", cell: (c) => words(c.field) },
            { head: "From", cell: (c) => words(c.from_value) },
            { head: "To", cell: (c) => words(c.to_value) },
            {
              head: "Reason",
              cell: (c) => (
                <>
                  {c.reason}
                  {c.approval_id && <p className="note">Approved by a lead</p>}
                  {c.ai_output_id && <p className="note">Followed an accepted AI proposal</p>}
                </>
              ),
            },
            { head: "Evidence", cell: (c) => <Json value={c.evidence_refs} label="Show" /> },
          ]}
        />
      )}
    </Panel>
  );
}

function LocalTests({ id, finding }: { id: string; finding: Finding | undefined }) {
  const navigate = useNavigate();
  const health = useQuery({
    queryKey: ["validation-fixtures"],
    queryFn: () => unwrap(api.GET("/api/v1/validation-fixtures")),
  });
  const runs = useList(["validation-runs", "finding", id], (cursor) =>
    unwrap(api.GET("/api/v1/validation-runs", { params: { query: { finding_id: id, cursor } } })),
  );
  return (
    <Panel
      title="Local tests"
      note="The only way to confirm a finding: an isolated test without network or real funds."
    >
      <Loaded query={health} what="test environment">
        {({ framework }) => <TargetsBlocked framework={framework} />}
      </Loaded>
      <Loaded query={runs} what="local tests" isEmpty={(d) => d.items.length === 0} empty="No test was requested.">
        {(data) => <Table label="Local tests" columns={VALIDATION_COLUMNS} rows={data.items} rowKey={(r) => r.id} />}
      </Loaded>
      {finding && (
        <Action
          label="Request a test"
          permission="validation.request"
          intro="Needs approved programme rules that permit local tests of this contract. While the host is blocked, the run ends as blocked and has no result."
          run={(fields) =>
            unwrap(
              api.POST("/api/v1/validation-runs", {
                body: {
                  kind: "target",
                  finding_id: id,
                  statement: fields.text("statement"),
                  preconditions: fields.lines("preconditions"),
                  test_source: fields.text("test_source"),
                },
              }),
            )
          }
          onDone={(run) => void navigate(`/validation-runs/${run.id}`)}
        >
          <TextField name="statement" label="What a passing test shows" />
          <AreaField name="preconditions" label="Preconditions, one per line" />
          <AreaField
            name="test_source"
            label="Test source (Solidity)"
            rows={8}
            hint="One contract ClaimTest with test_preconditions and test_claim. The claim has to fail with the reason SENTINEL_CLAIM_NOT_SHOWN if it is not shown."
          />
        </Action>
      )}
    </Panel>
  );
}

function AiAssistance({ id }: { id: string }) {
  const params = { path: { finding_id: id } };
  const status = useQuery({ queryKey: ["ai-status"], queryFn: () => unwrap(api.GET("/api/v1/ai/status")) });
  const assistance = useQuery({
    queryKey: ["finding", id, "ai"],
    queryFn: () => unwrap(api.GET("/api/v1/findings/{finding_id}/ai", { params })),
  });
  return (
    <Panel
      title="AI assistance"
      note="AI proposal — not evidence. It changes nothing until a person accepts it and acts."
    >
      <Loaded query={status} what="AI state">
        {(data) =>
          data.configured ? (
            <Action
              label="Ask for a review"
              permission="findings.triage"
              run={(fields) =>
                unwrap(
                  api.POST("/api/v1/findings/{finding_id}/ai-review", {
                    params,
                    body: {
                      task: fields.pick<Schemas["AiReviewIn"]["task"]>("task"),
                      sender_confirmed: fields.text("confirmed") === "yes",
                    },
                  }),
                )
              }
            >
              <SelectField
                name="task"
                label="Task"
                options={["finding_review", "pattern_review", "correlation", "test_proposal"]}
              />
              <label className="check">
                <input type="checkbox" name="confirmed" value="yes" /> I may send this source to the provider
              </label>
            </Action>
          ) : (
            <Notice tone="warn" title="No AI provider is in use">
              {data.reason}
            </Notice>
          )
        }
      </Loaded>
      <Loaded
        query={assistance}
        what="AI proposals"
        isEmpty={(data) => data.runs.length + data.proposals.length === 0}
        empty="No AI run exists for this finding."
      >
        {(data) => (
          <>
            <Proposals items={data.proposals} />
            <AiRuns runs={data.runs} />
          </>
        )}
      </Loaded>
    </Panel>
  );
}

export function AiRunPage() {
  const id = useParams().id ?? "";
  return (
    <Page title="AI run" kicker="AI proposal — not evidence">
      <Panel title="Transcript" note="Everything that was sent and received, with secrets removed.">
        <TextOnDemand path={`/api/v1/ai/runs/${id}/transcript`} label="Show transcript" name="transcript" />
      </Panel>
    </Page>
  );
}
