/** What a model proposed and the runs behind it. Shared by the page of a finding and the page of a source version. */
import { Link } from "react-router";
import { api, unwrap, type Schemas } from "../api/client";
import { words } from "../labels";
import { Chips, count, Json, Status, When } from "../ui/basics";
import { Action, AreaField, ReasonField, SelectField, TextField } from "../ui/forms";
import { Table } from "../ui/table";

type Proposal = Schemas["AiOutputOut"];

interface SourceRef {
  type: "source";
  path: string;
  line_start: number;
  line_end: number;
  quote: string;
}

/** The parts of a hypothesis, or null for another kind and for a payload that did not match its schema. */
function hypothesis(proposal: Proposal) {
  const { title, explanation, how_to_check, references } = proposal.payload as Record<string, unknown>;
  if (proposal.kind !== "HYPOTHESIS" || typeof title !== "string" || !Array.isArray(references)) return null;
  return {
    title,
    explanation: String(explanation),
    check: String(how_to_check),
    places: (references as SourceRef[]).filter((r) => r.type === "source"),
  };
}

/** `snapshotId` is given on the page of a source version: there an accepted idea can be recorded as a finding. */
export function Proposals({ items, snapshotId }: { items: Proposal[]; snapshotId?: string }) {
  // what the reference check refused comes last
  const ordered = [...items].sort(
    (a, b) => Number(a.verifier_status !== "PASSED") - Number(b.verifier_status !== "PASSED"),
  );
  return ordered.map((proposal) => {
    const idea = hypothesis(proposal);
    return (
      <article key={proposal.id} className="proposal">
        <h3>{idea ? idea.title : `${proposal.label}: ${words(proposal.kind)}`}</h3>
        <p>
          <Status code={proposal.verifier_status}>References: {words(proposal.verifier_status).toLowerCase()}</Status>{" "}
          <Status code={proposal.review_status}>Review: {words(proposal.review_status).toLowerCase()}</Status>
        </p>
        {proposal.verifier_problems.length > 0 && <Chips items={proposal.verifier_problems} />}
        {idea ? (
          <>
            <p>{idea.explanation}</p>
            <p>
              <strong>How to check:</strong> {idea.check}
            </p>
            <ul>
              {idea.places.map((place, index) => (
                <li key={index}>
                  {snapshotId ? <Link to={placeLink(place)}>{placeName(place)}</Link> : placeName(place)}{" "}
                  <code>{place.quote}</code>
                </li>
              ))}
            </ul>
          </>
        ) : (
          <Json value={proposal.payload} label="Proposal" />
        )}
        {!proposal.reviewed_at && <Decide id={proposal.id} />}
        {snapshotId && idea?.places[0] && proposal.review_status === "accepted" && (
          <Record snapshotId={snapshotId} proposal={proposal} idea={idea} place={idea.places[0]} />
        )}
      </article>
    );
  });
}

const placeName = (r: SourceRef) =>
  `${r.path}, line ${r.line_start}${r.line_end > r.line_start ? `–${r.line_end}` : ""}`;

const placeLink = (r: SourceRef) =>
  `?${new URLSearchParams({ file: r.path, line: String(r.line_start), to: String(r.line_end) }).toString()}`;

function Decide({ id }: { id: string }) {
  return (
    <Action
      label="Decide"
      permission="findings.triage"
      run={(fields) =>
        unwrap(
          api.POST("/api/v1/ai/outputs/{output_id}/decision", {
            params: { path: { output_id: id } },
            body: {
              decision: fields.pick<"accepted" | "rejected">("decision"),
              reason: fields.text("reason"),
            },
          }),
        )
      }
    >
      <SelectField name="decision" label="Decision" options={["accepted", "rejected"]} />
      <ReasonField />
    </Action>
  );
}

function Record(props: {
  snapshotId: string;
  proposal: Proposal;
  idea: NonNullable<ReturnType<typeof hypothesis>>;
  place: SourceRef;
}) {
  const { snapshotId, proposal, idea, place } = props;
  return (
    <Action
      label="Record as a finding"
      permission="findings.triage"
      intro={`Stored as new and unconfirmed, with you as its author, at ${placeName(place)}.`}
      run={(fields) =>
        unwrap(
          api.POST("/api/v1/snapshots/{snapshot_id}/findings", {
            params: { path: { snapshot_id: snapshotId } },
            body: {
              title: fields.text("title"),
              category: fields.text("category"),
              path: place.path,
              line_start: place.line_start,
              line_end: place.line_end,
              statement: fields.text("statement"),
            },
          }),
        )
      }
      doneText="Finding stored."
    >
      <TextField name="title" label="Title" defaultValue={idea.title} />
      <TextField name="category" label="Category" hint="Lower-case letters, digits and hyphens" />
      <AreaField
        name="statement"
        label="What you saw in the code"
        defaultValue={`${idea.explanation}\n\nFrom AI proposal ${proposal.id}, checked by me.`}
      />
    </Action>
  );
}

export function AiRuns({ runs }: { runs: Schemas["AiRunOut"][] }) {
  if (runs.length === 0) return null;
  return (
    <Table
      label="AI runs"
      rows={runs}
      rowKey={(run) => run.id}
      columns={[
        { head: "Task", cell: (r) => <Link to={`/ai/runs/${r.id}`}>{words(r.task)}</Link> },
        { head: "Model", cell: (r) => r.model_id ?? r.provider_id },
        { head: "Status", cell: (r) => <Status code={r.status} /> },
        { head: "Reason", cell: (r) => r.status_reason },
        { head: "Tokens in and out", cell: (r) => `${count(r.input_tokens)} / ${count(r.output_tokens)}` },
        { head: "Cost, about", cell: (r) => `$${r.cost_usd.toFixed(2)}` },
        { head: "Started", cell: (r) => <When at={r.started_at} /> },
      ]}
    />
  );
}
