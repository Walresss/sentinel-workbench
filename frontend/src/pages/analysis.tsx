import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useParams } from "react-router";
import { api, fetchText, unwrap, type Schemas } from "../api/client";
import { words } from "../labels";
import { useExecution } from "../system";
import { ContractLink, count, Facts, Hash, Json, Notice, Page, Panel, Status, When } from "../ui/basics";
import { ListEnd, Loaded, Problem, useList } from "../ui/query";
import { FilterBar, SelectFilter, Table, useFilters, type Column } from "../ui/table";

type Run = Schemas["ToolRunOut"];
type RunRow = Schemas["ToolRunRowOut"];
const RUN_STATUSES = [
  ...["RUNNING", "COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "TIMED_OUT", "TOOL_UNAVAILABLE", "CANCELLED"],
];

export const RUN_COLUMNS: Column<Run>[] = [
  { head: "Run", cell: (r) => <Link to={`/analysis-runs/${r.id}`}>{r.tool}</Link> },
  { head: "Version", cell: (r) => r.tool_version ?? <span className="none">Did not start</span> },
  { head: "Status", cell: (r) => <Status code={r.status} /> },
  { head: "Reason", cell: (r) => r.status_reason },
  { head: "Warnings", cell: (r) => count(r.finding_count), number: true },
  { head: "Started", cell: (r) => <When at={r.started_at} /> },
];

export function AnalysisRunsPage() {
  const filters = useFilters(["tool", "status"] as const);
  const { tool, status } = filters.values;
  const execution = useExecution();
  const engines = execution.data?.engines ?? [];
  const blocked = engines.filter((engine) => engine.status !== "AVAILABLE");
  const runs = useList(
    ["tool-runs", tool, status],
    (cursor) => unwrap(api.GET("/api/v1/tool-runs", { params: { query: { tool, status, cursor } } })),
    (items) => (items.some((row) => row.run.status === "RUNNING") ? 5_000 : false),
  );
  return (
    <Page title="Analysis runs">
      <p className="note">
        A run starts from a stored source version of a contract. Its warnings are raw tool output, not confirmed
        problems.
      </p>
      {blocked.length > 0 && (
        <Notice tone="warn" title={`Blocked on this host: ${blocked.map((engine) => engine.name).join(", ")}`}>
          <Link to="/#limits">See the reasons</Link>
        </Notice>
      )}
      <FilterBar filters={filters}>
        <SelectFilter
          filters={filters}
          name="tool"
          label="Tool"
          options={engines.map((engine): [string, string] => [engine.id, engine.name])}
        />
        <SelectFilter filters={filters} name="status" label="Status" options={RUN_STATUSES} />
      </FilterBar>
      <Loaded
        query={runs}
        what="analysis runs"
        isEmpty={(data) => data.items.length === 0}
        empty={filters.active ? "No analysis run matches." : "No analysis has been run."}
      >
        {(data) => (
          <Table
            label="Analysis runs"
            rows={data.items}
            rowKey={(row) => row.run.id}
            columns={[
              ...RUN_COLUMNS.map((column) => ({ ...column, cell: (row: RunRow) => column.cell(row.run) })),
              {
                head: "Contract",
                cell: (r) => <ContractLink id={r.contract_id} chainId={r.chain_id} address={r.address} />,
              },
            ]}
          />
        )}
      </Loaded>
      <ListEnd query={runs} />
    </Page>
  );
}

/** Loaded only on request, because it can be large. Shown as text, never as markup. */
export function TextOnDemand({ path, label, name }: { path: string; label: string; name: string }) {
  const [wanted, setWanted] = useState(false);
  const text = useQuery({
    queryKey: ["text", path],
    enabled: wanted,
    staleTime: Infinity,
    queryFn: () => fetchText(path),
  });
  if (!wanted) {
    return (
      <button type="button" onClick={() => setWanted(true)}>
        {label}
      </button>
    );
  }
  if (text.error) return <Problem error={text.error} retry={text.refetch} />;
  if (text.data === undefined) {
    return (
      <p className="loading" role="status">
        Loading {name}…
      </p>
    );
  }
  return (
    <pre className="output" tabIndex={0} role="region" aria-label={name}>
      {text.data || "(empty)"}
    </pre>
  );
}

export function AnalysisRunPage() {
  const id = useParams().id ?? "";
  const path = { run_id: id };
  const run = useQuery({
    queryKey: ["tool-run", id],
    queryFn: () => unwrap(api.GET("/api/v1/tool-runs/{run_id}", { params: { path } })),
    refetchInterval: (query) => (query.state.data?.status === "RUNNING" ? 3_000 : false),
  });
  const warnings = useList(["tool-run", id, "warnings"], (cursor) =>
    unwrap(api.GET("/api/v1/tool-runs/{run_id}/warnings", { params: { path, query: { cursor } } })),
  );
  const finished = run.data && ["COMPLETED", "COMPLETED_WITH_ERRORS"].includes(run.data.status);
  return (
    <Page
      title={run.data ? `${run.data.tool} run` : "Analysis run"}
      kicker={<Link to="/analysis-runs">Analysis runs</Link>}
    >
      <Loaded query={run} what="analysis run">
        {(data) => <RunDetail run={data} />}
      </Loaded>
      <Panel title="Warnings" note="Exactly what the tool reported. Not validated.">
        <Loaded
          query={warnings}
          what="warnings"
          isEmpty={(data) => data.items.length === 0}
          empty={
            finished
              ? "The run reported no warning. That does not show that the contract is safe."
              : "This run has no result, so there is nothing to conclude."
          }
        >
          {(data) => (
            <Table
              label="Tool warnings"
              rows={data.items}
              rowKey={(w) => w.id}
              columns={[
                {
                  head: "Warning",
                  cell: (w) => (
                    <>
                      <strong>{w.title}</strong>
                      <p>{w.description}</p>
                    </>
                  ),
                },
                { head: "Detector", cell: (w) => w.detector_id },
                { head: "Severity given by the tool", cell: (w) => words(w.tool_severity) },
                {
                  head: "Place",
                  cell: (w) => (
                    <>
                      <pre>{w.excerpt}</pre>
                      <Json value={w.locations} label="Locations" />
                    </>
                  ),
                },
              ]}
            />
          )}
        </Loaded>
        <ListEnd query={warnings} />
      </Panel>
    </Page>
  );
}

function RunDetail({ run }: { run: Run }) {
  return (
    <>
      {run.status === "TOOL_UNAVAILABLE" && (
        <Notice tone="warn" title="Blocked: this tool did not run">
          {run.status_reason}
        </Notice>
      )}
      <Panel title="Run" aside={<Status code={run.status} />}>
        <Facts
          rows={[
            ["Tool version", run.tool_version],
            ["Reason", run.status_reason],
            run.error_class ? ["Error", words(run.error_class)] : null,
            ["Isolation", words(run.isolation)],
            ["Profile", run.profile_id],
            ["Started", <When key="s" at={run.started_at} />],
            ["Finished", run.finished_at && <When key="f" at={run.finished_at} />],
            ["Duration", run.duration_ms === null ? null : `${count(run.duration_ms)} ms`],
            ["Exit code", run.exit_code],
            ["Warnings", count(run.finding_count)],
            ["Input hash", <Hash key="h" value={run.input_bundle_sha256} />],
            ["Command", <Json key="a" value={run.argv} label="Show" />],
            ["Limits", <Json key="l" value={run.limits} label="Show" />],
            [
              "Job",
              <Link key="j" to={`/jobs/${run.job_id}`}>
                Open the job and its log
              </Link>,
            ],
            [
              "Findings",
              <Link key="fi" to={`/findings?snapshot_id=${run.snapshot_id}`}>
                Findings of this source version
              </Link>,
            ],
          ]}
        />
      </Panel>
      <Panel title="Raw output">
        {run.output_truncated && (
          <Notice tone="warn" title="Partial output">
            The tool wrote more than the limit. The rest was not stored.
          </Notice>
        )}
        {run.has_raw_output ? (
          <TextOnDemand path={`/api/v1/tool-runs/${run.id}/raw`} label="Show raw output" name="raw output" />
        ) : (
          <p className="none">No output was stored.</p>
        )}
      </Panel>
    </>
  );
}
