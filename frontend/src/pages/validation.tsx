import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router";
import { api, unwrap, type Schemas } from "../api/client";
import { isFinished, words } from "../labels";
import { Facts, Hash, Json, Notice, Page, Panel, Person, Status, When } from "../ui/basics";
import { Action } from "../ui/forms";
import { ListEnd, Loaded, useList } from "../ui/query";
import { Table, type Column } from "../ui/table";
import { TextOnDemand } from "./analysis";

type Run = Schemas["ValidationRunOut"];

const subject = (run: Run) => (run.subject_kind === "fixture" ? `Training contract ${run.fixture_id}` : "Finding");

function Result({ run }: { run: Run }) {
  return <Status code={run.result ?? run.job_state} />;
}

export const VALIDATION_COLUMNS: Column<Run>[] = [
  { head: "Test", cell: (r) => <Link to={`/validation-runs/${r.id}`}>{subject(r)}</Link> },
  { head: "Result", cell: (r) => <Result run={r} /> },
  { head: "Reason", cell: (r) => r.result_reason },
  { head: "Requested by", cell: (r) => <Person id={r.requested_by} /> },
  { head: "Requested", cell: (r) => <When at={r.created_at} /> },
];

/** Tests of real findings can be blocked although the training contracts run. */
export function TargetsBlocked({ framework }: { framework: Record<string, unknown> }) {
  if (framework.targets_available === true) return null;
  return (
    <Notice tone="warn" title="Tests of findings are blocked on this host">
      <p>{String(framework.targets_reason)}</p>
      <p>A request is recorded and ends as blocked. No finding can be confirmed on this host.</p>
    </Notice>
  );
}

export function ValidationRunsPage() {
  const navigate = useNavigate();
  const fixtures = useQuery({
    queryKey: ["validation-fixtures"],
    queryFn: () => unwrap(api.GET("/api/v1/validation-fixtures")),
  });
  const runs = useList(["validation-runs"], (cursor) =>
    unwrap(api.GET("/api/v1/validation-runs", { params: { query: { cursor } } })),
  );
  return (
    <Page title="Validation">
      <p className="note">
        A validation runs a small test of one claim in isolation. It never uses a live contract, a network or real
        funds.
      </p>
      <Loaded query={fixtures} what="test environment">
        {({ framework, fixtures: rows }) => (
          <>
            {framework.available === true ? (
              <>
                <Notice tone="good" title="Training contracts can be tested">
                  {String(framework.reason)}
                </Notice>
                <TargetsBlocked framework={framework} />
              </>
            ) : (
              <Notice tone="warn" title="Tests are blocked on this host">
                <p>{String(framework.reason)}</p>
                <p>A request is recorded and ends as blocked. No result is ever made up.</p>
              </Notice>
            )}
            <Panel title="Training contracts" note="Written for this project, to show that the test method works.">
              <Table
                label="Training contracts"
                rows={rows}
                rowKey={(f) => f.id}
                columns={[
                  { head: "Contract", cell: (f) => f.title },
                  { head: "Variant", cell: (f) => words(f.variant) },
                  { head: "Claim", cell: (f) => f.statement },
                  { head: "Expected result", cell: (f) => words(f.expected_result) },
                  {
                    head: "Action",
                    cell: (f) => (
                      <Action
                        label="Request run"
                        permission="validation.request"
                        run={() =>
                          unwrap(api.POST("/api/v1/validation-runs", { body: { kind: "fixture", fixture_id: f.id } }))
                        }
                        onDone={(run) => void navigate(`/validation-runs/${run.id}`)}
                      />
                    ),
                  },
                ]}
              />
            </Panel>
          </>
        )}
      </Loaded>
      <Panel title="Requested tests">
        <Loaded query={runs} what="tests" isEmpty={(d) => d.items.length === 0} empty="No test was requested.">
          {(data) => (
            <Table label="Requested tests" columns={VALIDATION_COLUMNS} rows={data.items} rowKey={(r) => r.id} />
          )}
        </Loaded>
        <ListEnd query={runs} />
      </Panel>
    </Page>
  );
}

export function ValidationRunPage() {
  const id = useParams().id ?? "";
  const run = useQuery({
    queryKey: ["validation-run", id],
    queryFn: () => unwrap(api.GET("/api/v1/validation-runs/{run_id}", { params: { path: { run_id: id } } })),
    refetchInterval: (query) => (query.state.data && !isFinished(query.state.data.job_state) ? 3_000 : false),
  });
  return (
    <Page title="Validation run" kicker={<Link to="/validation-runs">Validation</Link>}>
      <Loaded query={run} what="validation run">
        {(data) => <Detail run={data} />}
      </Loaded>
    </Page>
  );
}

function Detail({ run }: { run: Run }) {
  return (
    <>
      {run.result === "BLOCKED" && (
        <Notice tone="warn" title="Blocked: nothing was run">
          {run.result_reason}
        </Notice>
      )}
      <Panel title="Result" aside={<Result run={run} />}>
        <Facts
          rows={[
            ["Claim", run.statement],
            ["Reason", run.result_reason],
            ["What it shows", run.proves],
            ["Expected", run.expected_result && words(run.expected_result)],
            ["Live contract", words(run.live_target)],
            run.finding_id
              ? [
                  "Finding",
                  <Link key="f" to={`/findings/${run.finding_id}`}>
                    Open the finding
                  </Link>,
                ]
              : ["Training contract", run.fixture_id],
            [
              "Job",
              <Link key="j" to={`/jobs/${run.job_id}`}>
                Open the job and its log
              </Link>,
            ],
            run.scope_result ? ["Programme scope", <Status key="s" code={run.scope_result} />] : null,
          ]}
        />
        <h3>What it does not show</h3>
        <ul>
          {run.does_not_prove.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
        <h3>Preconditions</h3>
        <ul>
          {run.preconditions.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
      </Panel>
      <Panel title="Environment">
        <Facts
          rows={[
            ["Framework", `${run.framework} ${run.framework_version ?? "(did not start)"}`],
            ["Compiler", run.compiler_version],
            ["Isolation", words(run.isolation)],
            ["Network", words(run.network)],
            ["Transactions sent", run.broadcast ? "Yes" : "No"],
            ["Image", <Hash key="i" value={run.image_digest} />],
            ["Test hash", <Hash key="t" value={run.test_sha256} />],
            ["Test written by", words(run.test_origin)],
            ["Command", <Json key="a" value={run.argv} label="Show" />],
            ["Limits", <Json key="l" value={run.limits} label="Show" />],
            ["Requested by", <Person key="p" id={run.requested_by} />],
            ["Requested", <When key="c" at={run.created_at} />],
            ["Started", run.started_at && <When key="s" at={run.started_at} />],
            ["Finished", run.finished_at && <When key="f" at={run.finished_at} />],
          ]}
        />
      </Panel>
      <Panel title="Stored evidence">
        {run.evidence_artifact_id ? (
          <TextOnDemand path={`/api/v1/validation-runs/${run.id}/evidence`} label="Show evidence" name="evidence" />
        ) : (
          <p className="none">No evidence was stored, because no test produced any.</p>
        )}
      </Panel>
    </>
  );
}
