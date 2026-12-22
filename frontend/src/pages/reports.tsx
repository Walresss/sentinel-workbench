import { useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { api, unwrap, type Schemas } from "../api/client";
import { words } from "../labels";
import { Facts, Hash, Json, Notice, Page, Panel, Person, Status, Validation, When } from "../ui/basics";
import { Action, ReasonField, SelectField, useChange } from "../ui/forms";
import { ListEnd, Loaded, Problem, useList } from "../ui/query";
import { FilterBar, SelectFilter, Table, useFilters } from "../ui/table";

type Content = Schemas["ReportContent"];
type Claim = Schemas["Claim"];
type Reference = NonNullable<Claim["references"]>[number];
type Detail = Schemas["ReportDetailOut"];
type ReportStatus = "draft" | "in_review" | "approved" | "withdrawn";

const SECTIONS = [
  ["summary", "Summary"],
  ["root_cause", "Root cause"],
  ["impact", "Impact"],
  ["severity_rationale", "Severity rationale"],
] as const;

export function ReportsPage() {
  const filters = useFilters(["status"] as const);
  const status = filters.values.status as ReportStatus | undefined;
  const reports = useList(["reports", status], (cursor) =>
    unwrap(api.GET("/api/v1/reports", { params: { query: { status, cursor } } })),
  );
  return (
    <Page title="Reports">
      <NoSubmission />
      <FilterBar filters={filters}>
        <SelectFilter
          filters={filters}
          name="status"
          label="Status"
          options={["draft", "in_review", "approved", "withdrawn"]}
        />
      </FilterBar>
      <Loaded
        query={reports}
        what="reports"
        isEmpty={(data) => data.items.length === 0}
        empty={filters.active ? "No report matches." : "No report is stored. A draft starts from a finding."}
      >
        {(data) => (
          <Table
            label="Reports"
            rows={data.items}
            rowKey={(r) => r.id}
            columns={[
              { head: "Report", cell: (r) => <Link to={`/reports/${r.id}`}>{r.title}</Link> },
              { head: "Status", cell: (r) => <Status code={r.status} /> },
              { head: "Programme", cell: (r) => <Link to={`/programs/${r.program_id}`}>{r.program_name}</Link> },
              { head: "Revision", cell: (r) => r.revision, number: true },
              { head: "Author", cell: (r) => <Person id={r.created_by} /> },
              { head: "Updated", cell: (r) => <When at={r.updated_at} /> },
            ]}
          />
        )}
      </Loaded>
      <ListEnd query={reports} />
    </Page>
  );
}

function NoSubmission() {
  return (
    <Notice tone="quiet" title="Sending reports is disabled">
      Sentinel has no function that sends a report to a programme. It only drafts, reviews and exports.
    </Notice>
  );
}

// --- one report -------------------------------------------------------------------------------------------------------

export function ReportPage() {
  const id = useParams().id ?? "";
  const report = useQuery({
    queryKey: ["report", id],
    queryFn: () => unwrap(api.GET("/api/v1/reports/{report_id}", { params: { path: { report_id: id } } })),
  });
  return (
    <Page title={report.data?.report.title ?? "Report"} kicker={<Link to="/reports">Reports</Link>}>
      <Loaded query={report} what="report">
        {(data) => <ReportDetail data={data} />}
      </Loaded>
    </Page>
  );
}

/** The stored document. Its shape is fixed by `sentinel.report/…` in the backend. */
interface Document {
  validation_state?: string;
  confirmed_by_local_test?: boolean;
  program?: { rules_version?: number; disclosure_channel?: string; disclosure_rules?: string };
  scope?: { membership?: string; reason?: string; named_as?: string; named_in?: string };
  affected_asset?: Record<string, string | number | null>;
  sections?: Record<string, { id: string; text: string; basis: string; references: unknown[] }[]>;
  severity?: { sentinel?: string; program_level?: string | null };
  local_test?: { result?: string; reason?: string };
  remediation?: string[];
  limitations?: string[];
  claims_check?: { total?: number; backed_by_evidence?: number };
}

function ReportDetail({ data }: { data: Detail }) {
  const { report } = data;
  const current = data.revisions.find((r) => r.revision === report.revision);
  const document = data.document as Document;
  const problems = current?.problems ?? [];
  return (
    <>
      <Notice tone={report.status === "withdrawn" ? "bad" : "quiet"} title={report.status_note} />
      {!document.confirmed_by_local_test && (
        <Notice tone="warn" title="Unconfirmed">
          No local test has reproduced this finding. It is not a validated vulnerability.
        </Notice>
      )}
      <Panel title="Review" aside={<Status code={report.status} />}>
        <Facts
          rows={[
            [
              "Programme",
              <Link key="p" to={`/programs/${report.program_id}`}>
                {report.program_name}
              </Link>,
            ],
            [
              "Finding",
              <Link key="f" to={`/findings/${report.finding_id}`}>
                Open the finding
              </Link>,
            ],
            ["Revision", report.revision],
            ["Author", <Person key="a" id={report.created_by} />],
            ["Updated", <When key="u" at={report.updated_at} />],
            ["Document hash", <Hash key="h" value={current?.document_sha256} />],
          ]}
        />
        {problems.length > 0 && (
          <>
            <h3>What prevents a review</h3>
            <ul>
              {problems.map((problem, index) => (
                <li key={index}>{String(problem.text ?? problem.code)}</li>
              ))}
            </ul>
          </>
        )}
        <ReviewActions data={data} ready={current?.ready ?? false} />
      </Panel>
      <DocumentView document={document} />
      <Exports data={data} />
      <Panel title="External submission">
        <NoSubmission />
        {data.submissions.length > 0 && (
          <Table
            label="Permissions to submit by hand"
            rows={data.submissions}
            rowKey={(s) => s.id}
            columns={[
              { head: "Revision", cell: (s) => s.revision, number: true },
              { head: "Channel", cell: (s) => s.channel },
              { head: "Permitted", cell: (s) => <When at={s.authorized_at} /> },
              { head: "Permission ends", cell: (s) => <When at={s.expires_at} /> },
              {
                head: "Submitted by a person",
                cell: (s) =>
                  s.sent_at ? (
                    <>
                      <Person id={s.sent_by} />, <When at={s.sent_at} />, reference {s.external_reference}
                    </>
                  ) : (
                    "No"
                  ),
              },
            ]}
          />
        )}
      </Panel>
      <Panel title="Revisions" note="Earlier revisions stay stored.">
        <Table
          label="Revisions"
          rows={[...data.revisions].reverse()}
          rowKey={(r) => String(r.revision)}
          columns={[
            { head: "Revision", cell: (r) => r.revision, number: true },
            { head: "Ready for review", cell: (r) => (r.ready ? "Yes" : `No, ${r.problems.length} open points`) },
            { head: "Local test", cell: (r) => words(r.validation_result ?? "NOT_VALIDATED") },
            { head: "Author", cell: (r) => <Person id={r.created_by} /> },
            { head: "Stored", cell: (r) => <When at={r.created_at} /> },
          ]}
        />
      </Panel>
    </>
  );
}

function ReviewActions({ data, ready }: { data: Detail; ready: boolean }) {
  const { report } = data;
  const params = { path: { report_id: report.id } };
  const expected_revision = report.revision;
  const [editing, setEditing] = useState(false);
  if (report.status === "withdrawn") return null;
  return (
    <>
      <div className="buttons">
        {report.status === "draft" && ready && (
          <Action
            label="Ask for a review"
            permission="report.edit"
            run={() => unwrap(api.POST("/api/v1/reports/{report_id}/review", { params, body: { expected_revision } }))}
          />
        )}
        {report.status === "in_review" && (
          <Action
            label="Decide"
            permission="report.approve"
            intro="An approval is internal. It sends nothing. The server refuses a decision by the author."
            run={(fields) =>
              unwrap(
                api.POST("/api/v1/reports/{report_id}/decision", {
                  params,
                  body: {
                    expected_revision,
                    decision: fields.pick<"approved" | "rejected">("decision"),
                    reason: fields.text("reason"),
                  },
                }),
              )
            }
          >
            <SelectField
              name="decision"
              label="Decision"
              options={[
                ["approved", "Approve"],
                ["rejected", "Reject"],
              ]}
            />
            <ReasonField />
          </Action>
        )}
        <Action
          label="Withdraw"
          permission="report.edit"
          danger
          run={(fields) =>
            unwrap(
              api.POST("/api/v1/reports/{report_id}/withdrawal", {
                params,
                body: { expected_revision, reason: fields.text("reason") },
              }),
            )
          }
        >
          <ReasonField />
        </Action>
        {report.status === "draft" && !editing && (
          <button type="button" onClick={() => setEditing(true)}>
            Edit draft
          </button>
        )}
      </div>
      {editing && (
        <Editor
          key={report.revision}
          findingId={report.finding_id}
          programId={report.program_id}
          initial={data.content as unknown as Content}
          submit="Store as new revision"
          save={(content) =>
            unwrap(api.POST("/api/v1/reports/{report_id}/revisions", { params, body: { expected_revision, content } }))
          }
          onDone={() => setEditing(false)}
          onCancel={() => setEditing(false)}
        />
      )}
    </>
  );
}

function DocumentView({ document }: { document: Document }) {
  const asset = document.affected_asset ?? {};
  const list = (title: string, lines: string[] | undefined) =>
    lines && lines.length > 0 ? (
      <>
        <h3>{title}</h3>
        <ul>
          {lines.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
      </>
    ) : null;
  return (
    <Panel
      title="Document"
      note={`${document.claims_check?.backed_by_evidence ?? 0} of ${document.claims_check?.total ?? 0} statements cite stored evidence. The others are marked as assumptions.`}
    >
      <Facts
        rows={[
          ["Local test", <Validation key="v" state={document.validation_state ?? "NOT_VALIDATED"} />],
          [
            "Test result",
            document.local_test && `${words(document.local_test.result)}. ${document.local_test.reason ?? ""}`,
          ],
          ["Contract", <Hash key="a" value={asset.address ? String(asset.address) : null} />],
          ["Chain", asset.chain_id],
          ["Contract name", asset.contract_name],
          ["Function", asset.function],
          ["Scope", document.scope && `${words(document.scope.membership)}. ${document.scope.reason ?? ""}`],
          ["Named in the rules as", document.scope?.named_as],
          ["Severity, Sentinel", words(document.severity?.sentinel)],
          ["Severity, programme level", document.severity?.program_level],
          ["Disclosure channel", document.program?.disclosure_channel],
          ["Disclosure rules", document.program?.disclosure_rules],
        ]}
      />
      {SECTIONS.map(([key, title]) => (
        <section key={key}>
          <h3>{title}</h3>
          <ul className="claims">
            {(document.sections?.[key] ?? []).map((claim) => (
              <li key={claim.id}>
                <p className="text">{claim.text}</p>
                <p className="note">
                  <Status code={claim.basis} tone={claim.basis === "evidence" ? "good" : "warn"}>
                    {claim.basis === "evidence" ? "Cites evidence" : "Assumption"}
                  </Status>
                </p>
                {claim.references.length > 0 && <Json value={claim.references} label="References" />}
              </li>
            ))}
          </ul>
        </section>
      ))}
      {list("Suggested remediation, not tested", document.remediation)}
      {list("Limitations", document.limitations)}
    </Panel>
  );
}

function Exports({ data }: { data: Detail }) {
  return (
    <Panel title="Exports" note="A file on this machine. The review status is printed in it.">
      <Action
        label="Export"
        permission="report.edit"
        run={(fields) =>
          unwrap(
            api.POST("/api/v1/reports/{report_id}/exports", {
              params: { path: { report_id: data.report.id } },
              body: { format: fields.pick<"markdown" | "json">("format") },
            }),
          )
        }
        doneText="Stored. Download it below."
      >
        <SelectField
          name="format"
          label="Format"
          options={[
            ["markdown", "Markdown"],
            ["json", "JSON"],
          ]}
        />
      </Action>
      {data.exports.length === 0 ? (
        <p className="empty">Nothing was exported.</p>
      ) : (
        <Table
          label="Exports"
          rows={[...data.exports].reverse()}
          rowKey={(e) => e.id}
          columns={[
            {
              head: "File",
              cell: (e) => (
                <a href={`/api/v1/report-exports/${e.id}`} download>
                  Download {e.format === "markdown" ? "Markdown" : "JSON"}
                </a>
              ),
            },
            { head: "Revision", cell: (e) => e.revision, number: true },
            { head: "Status then", cell: (e) => <Status code={e.report_status} /> },
            { head: "SHA-256", cell: (e) => <Hash value={e.sha256} /> },
            { head: "By", cell: (e) => <Person id={e.exported_by} /> },
            { head: "Exported", cell: (e) => <When at={e.exported_at} /> },
          ]}
        />
      )}
    </Panel>
  );
}

// --- writing ----------------------------------------------------------------------------------------------------------

const EMPTY: Content = {
  title: "",
  summary: [{ text: "", basis: "assumption", references: [] }],
  root_cause: [{ text: "", basis: "assumption", references: [] }],
  impact: [{ text: "", basis: "assumption", references: [] }],
  severity_rationale: [{ text: "", basis: "assumption", references: [] }],
  program_severity: null,
  remediation: [""],
  limitations: [],
};

export function NewReportPage() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const findingId = params.get("finding") ?? "";
  const programs = useQuery({ queryKey: ["programs"], queryFn: () => unwrap(api.GET("/api/v1/programs")) });
  const [programId, setProgramId] = useState("");
  if (!findingId) {
    return (
      <Page title="New report" kicker={<Link to="/reports">Reports</Link>}>
        <p className="empty">
          A draft starts from a finding. <Link to="/findings">Choose a finding</Link>
        </p>
      </Page>
    );
  }
  return (
    <Page title="New report" kicker={<Link to={`/findings/${findingId}`}>Finding</Link>}>
      <p className="note">
        The server accepts a draft only if approved and current programme rules name the contract of the finding.
      </p>
      <Loaded
        query={programs}
        what="programmes"
        isEmpty={(data) => data.length === 0}
        empty="No programme is recorded, so no report can be drafted."
      >
        {(data) => (
          <label className="field">
            Programme
            <select value={programId} onChange={(event) => setProgramId(event.target.value)}>
              <option value="">Choose…</option>
              {data.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.attention.map(words).join(", ")})
                </option>
              ))}
            </select>
          </label>
        )}
      </Loaded>
      {programId && (
        <Editor
          findingId={findingId}
          programId={programId}
          initial={EMPTY}
          submit="Store draft"
          save={(content) =>
            unwrap(api.POST("/api/v1/reports", { body: { program_id: programId, finding_id: findingId, content } }))
          }
          onDone={(detail) => void navigate(`/reports/${detail.report.id}`)}
        />
      )}
    </Page>
  );
}

interface EditorProps {
  findingId: string;
  programId: string;
  initial: Content;
  submit: string;
  save: (content: Content) => Promise<Detail>;
  onDone: (detail: Detail) => void;
  onCancel?: () => void;
}

/** The database does not keep the order of the fields. */
function same(a: Reference, b: Reference): boolean {
  const [x, y] = [a, b] as unknown as Record<string, unknown>[];
  const keys = Object.keys({ ...a, ...b });
  return keys.every((key) => (x?.[key] ?? null) === (y?.[key] ?? null));
}

/** What a statement cites already stays visible, even if it is not among the suggestions. */
function withCited(options: Option[], references: Reference[]): Option[] {
  const others = references.filter((r) => !options.some((option) => same(option.reference, r)));
  const name = (r: Reference) => (r.type === "source" ? `${r.path}:${r.line_start}` : r.id);
  return [
    ...options,
    ...others.map((reference) => ({
      key: JSON.stringify(reference),
      label: `Cited before: ${words(reference.type).toLowerCase()} ${name(reference)}`,
      reference,
    })),
  ];
}

function Editor({ findingId, programId, initial, submit, save, onDone, onCancel }: EditorProps) {
  const [content, setContent] = useState<Content>(initial);
  const options = useReferences(findingId);
  const program = useQuery({
    queryKey: ["program", programId],
    queryFn: () => unwrap(api.GET("/api/v1/programs/{program_id}", { params: { path: { program_id: programId } } })),
  });
  const rules = program.data?.policies.find((p) => p.policy.status === "approved")?.policy.severity_rules ?? [];
  const levels = rules.map((rule) => String(rule.level));
  const change = useChange(save, onDone);
  const set = (part: Partial<Content>) => setContent((before) => ({ ...before, ...part }));
  return (
    <form
      className="editor"
      aria-label="Report"
      onSubmit={(event) => {
        event.preventDefault();
        change.mutate({
          ...content,
          remediation: content.remediation.filter((line) => line.trim()),
          limitations: (content.limitations ?? []).filter((line) => line.trim()),
        });
      }}
    >
      <label className="field">
        Title
        <input
          value={content.title}
          onChange={(event) => set({ title: event.target.value })}
          required
          minLength={5}
          maxLength={200}
        />
      </label>
      {SECTIONS.map(([key, title]) => (
        <Claims
          key={key}
          title={title}
          claims={content[key]}
          options={options}
          onChange={(claims) => set({ [key]: claims })}
        />
      ))}
      <label className="field">
        Severity level of the programme
        <select
          value={content.program_severity ?? ""}
          onChange={(event) => set({ program_severity: event.target.value || null })}
        >
          <option value="">Not chosen</option>
          {[...new Set([...levels, ...(content.program_severity ? [content.program_severity] : [])])].map((level) => (
            <option key={level}>{level}</option>
          ))}
        </select>
      </label>
      <Lines
        label="Suggested remediation, one per line"
        required
        value={content.remediation}
        onChange={(remediation) => set({ remediation })}
      />
      <Lines
        label="Further limitations, one per line"
        value={content.limitations ?? []}
        onChange={(limitations) => set({ limitations })}
      />
      {change.error && <Problem error={change.error} />}
      <div className="buttons">
        <button type="submit" className="primary" disabled={change.isPending}>
          {change.isPending ? "Working…" : submit}
        </button>
        {onCancel && (
          <button type="button" className="plain" onClick={onCancel}>
            Cancel
          </button>
        )}
      </div>
    </form>
  );
}

function Lines(props: { label: string; value: string[]; required?: boolean; onChange: (lines: string[]) => void }) {
  return (
    <label className="field">
      {props.label}
      <textarea
        rows={3}
        required={props.required}
        value={props.value.join("\n")}
        onChange={(event) => props.onChange(event.target.value.split("\n"))}
      />
    </label>
  );
}

interface Option {
  label: ReactNode;
  key: string;
  reference: Reference;
}

/** What is stored about the finding and can be cited. The server looks up every reference again. */
function useReferences(findingId: string): Option[] {
  const finding = useQuery({
    queryKey: ["finding", findingId],
    queryFn: () => unwrap(api.GET("/api/v1/findings/{finding_id}", { params: { path: { finding_id: findingId } } })),
  });
  const runs = useQuery({
    queryKey: ["validation-runs", "finding", findingId, "for-report"],
    queryFn: () => unwrap(api.GET("/api/v1/validation-runs", { params: { query: { finding_id: findingId } } })),
  });
  const options: Option[] = [];
  const data = finding.data;
  if (!data) return options;
  const { path, line_start, line_end, excerpt } = data.finding;
  const quote = excerpt.split("\n").find((line) => line.trim().length >= 3);
  if (path && line_start && line_end && quote) {
    options.push({
      key: "source",
      label: `Source lines ${path}:${line_start}`,
      reference: { type: "source", path, line_start, line_end, quote: quote.trim().slice(0, 600) },
    });
  }
  options.push({ key: "finding", label: "The finding as recorded", reference: { type: "finding", id: findingId } });
  for (const { warning, run } of data.sources) {
    options.push({
      key: warning.id,
      label: `Warning of ${run.tool}: ${warning.detector_id}`,
      reference: { type: "tool_finding", id: warning.id },
    });
  }
  for (const run of runs.data?.items ?? []) {
    if (run.validated_finding_id !== findingId) continue;
    options.push({
      key: run.id,
      label: `Local test: ${words(run.result).toLowerCase()}`,
      reference: { type: "validation_run", id: run.id },
    });
  }
  return options;
}

function Claims(props: { title: string; claims: Claim[]; options: Option[]; onChange: (claims: Claim[]) => void }) {
  const { claims, options } = props;
  const replace = (index: number, part: Partial<Claim>) =>
    props.onChange(claims.map((claim, i) => (i === index ? { ...claim, ...part } : claim)));
  return (
    <fieldset>
      <legend>{props.title}</legend>
      {claims.map((claim, index) => {
        const references = claim.references ?? [];
        return (
          <div key={index} className="claim">
            <label className="field">
              Statement {index + 1}
              <textarea
                rows={3}
                required
                value={claim.text}
                onChange={(event) => replace(index, { text: event.target.value })}
              />
            </label>
            <label className="check">
              <input
                type="checkbox"
                checked={claim.basis === "evidence"}
                onChange={(event) =>
                  replace(index, event.target.checked ? { basis: "evidence" } : { basis: "assumption", references: [] })
                }
              />{" "}
              Stored evidence shows this. Otherwise the report marks it as an assumption.
            </label>
            {claim.basis === "evidence" && (
              <div className="references" role="group" aria-label={`Evidence for statement ${index + 1}`}>
                {withCited(options, references).map((option) => {
                  const used = references.some((r) => same(r, option.reference));
                  return (
                    <label key={option.key} className="check">
                      <input
                        type="checkbox"
                        checked={used}
                        onChange={() =>
                          replace(index, {
                            references: used
                              ? references.filter((r) => !same(r, option.reference))
                              : [...references, option.reference],
                          })
                        }
                      />{" "}
                      {option.label}
                    </label>
                  );
                })}
              </div>
            )}
            {claims.length > 1 && (
              <button
                type="button"
                className="plain"
                onClick={() => props.onChange(claims.filter((_, i) => i !== index))}
              >
                Remove statement {index + 1}
              </button>
            )}
          </div>
        );
      })}
      <button
        type="button"
        onClick={() => props.onChange([...claims, { text: "", basis: "assumption", references: [] }])}
      >
        Add a statement
      </button>
    </fieldset>
  );
}
