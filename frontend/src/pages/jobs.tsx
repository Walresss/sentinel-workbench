import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router";
import { api, unwrap, type Schemas } from "../api/client";
import { isFinished, JOB_STATES, words } from "../labels";
import { ContractLink, Facts, Json, Notice, Page, Panel, Person, ShortId, Status, When } from "../ui/basics";
import { Action } from "../ui/forms";
import { ListEnd, Loaded, useList } from "../ui/query";
import { FilterBar, SelectFilter, Table, TextFilter, useFilters, type Column } from "../ui/table";

type Job = Schemas["JobOut"];

export const JOB_COLUMNS: Column<Job>[] = [
  { head: "Job", cell: (job) => <Link to={`/jobs/${job.id}`}>{job.job_type}</Link> },
  { head: "State", cell: (job) => <Status code={job.state} /> },
  { head: "Reason", cell: (job) => job.blocked_reason ?? job.error_message ?? "" },
  { head: "Attempts", cell: (job) => `${job.attempt_count} of ${job.max_attempts}`, number: true },
  { head: "Requested by", cell: (job) => <Person id={job.requested_by} /> },
  { head: "Created", cell: (job) => <When at={job.created_at} /> },
];

export function JobsPage() {
  const filters = useFilters(["state", "job_type"] as const);
  const { state, job_type } = filters.values;
  const jobs = useList(
    ["jobs", state, job_type],
    (cursor) => unwrap(api.GET("/api/v1/jobs", { params: { query: { state, job_type, cursor } } })),
    (items) => (items.some((job) => !isFinished(job.state)) ? 5_000 : false),
  );
  return (
    <Page title="Jobs">
      <FilterBar filters={filters}>
        <SelectFilter filters={filters} name="state" label="State" options={JOB_STATES} />
        <TextFilter filters={filters} name="job_type" label="Job type (exact)" />
      </FilterBar>
      <Loaded
        query={jobs}
        what="jobs"
        isEmpty={(data) => data.items.length === 0}
        empty={filters.active ? "No job matches." : "No job yet. A job appears when somebody requests work."}
      >
        {(data) => <Table label="Jobs" columns={JOB_COLUMNS} rows={data.items} rowKey={(job) => job.id} />}
      </Loaded>
      <ListEnd query={jobs} />
    </Page>
  );
}

export function JobPage() {
  const id = useParams().id ?? "";
  const job = useQuery({
    queryKey: ["job", id],
    queryFn: () => unwrap(api.GET("/api/v1/jobs/{job_id}", { params: { path: { job_id: id } } })),
    refetchInterval: (query) => (query.state.data && !isFinished(query.state.data.state) ? 3_000 : false),
  });
  const runs = useQuery({
    queryKey: ["tool-runs", "job", id],
    queryFn: () => unwrap(api.GET("/api/v1/tool-runs", { params: { query: { job_id: id } } })),
    refetchInterval: job.data && !isFinished(job.data.state) ? 3_000 : false,
  });
  return (
    <Page title={job.data?.job_type ?? "Job"} kicker={<Link to="/jobs">Jobs</Link>}>
      <Loaded query={job} what="job">
        {(data) => <JobDetail job={data} />}
      </Loaded>
      <Panel title="Analyzer runs of this job">
        <Loaded
          query={runs}
          what="analyzer runs"
          isEmpty={(data) => data.items.length === 0}
          empty="This job started no analyzer."
        >
          {(data) => (
            <Table
              label="Analyzer runs"
              rows={data.items}
              rowKey={(row) => row.run.id}
              columns={[
                { head: "Run", cell: (r) => <Link to={`/analysis-runs/${r.run.id}`}>{r.run.tool}</Link> },
                { head: "Version", cell: (r) => r.run.tool_version ?? "" },
                { head: "Status", cell: (r) => <Status code={r.run.status} /> },
                {
                  head: "Contract",
                  cell: (r) => <ContractLink id={r.contract_id} chainId={r.chain_id} address={r.address} />,
                },
              ]}
            />
          )}
        </Loaded>
      </Panel>
    </Page>
  );
}

function JobDetail({ job }: { job: Schemas["JobDetailOut"] }) {
  const cancellable = !isFinished(job.state) && job.state !== "CANCELLING";
  return (
    <>
      {job.blocked_reason && (
        <Notice tone="warn" title="Blocked">
          {job.blocked_reason}
        </Notice>
      )}
      {job.error_message && (
        <Notice tone="bad" title={`Last error: ${words(job.error_class)}`}>
          {job.error_message}
        </Notice>
      )}
      <Panel title="State" aside={<Status code={job.state} />}>
        <Facts
          rows={[
            ["Attempts", `${job.attempt_count} of ${job.max_attempts}`],
            ["Time limit", `${job.timeout_seconds} s per attempt`],
            job.next_attempt_at ? ["Next attempt", <When key="n" at={job.next_attempt_at} />] : null,
            ["Requested by", <Person key="p" id={job.requested_by} />],
            job.campaign_id
              ? [
                  "Campaign",
                  <Link key="c" to={`/campaigns/${job.campaign_id}`}>
                    Open the campaign
                  </Link>,
                ]
              : null,
            job.parent_job_id
              ? [
                  "Started by",
                  <Link key="j" to={`/jobs/${job.parent_job_id}`}>
                    Open the job
                  </Link>,
                ]
              : null,
            ["Created", <When key="cr" at={job.created_at} />],
            ["Started", job.started_at && <When key="s" at={job.started_at} />],
            ["Finished", job.finished_at && <When key="f" at={job.finished_at} />],
            ["Worker pool", job.pool],
            ["Usage mode", words(job.usage_mode)],
            ["Job id", <ShortId key="i" id={job.id} />],
          ]}
        />
        {job.state === "CANCELLING" && (
          <p className="note">Cancellation was requested. The worker stops at its next check.</p>
        )}
        {cancellable && (
          <Action
            label="Cancel job"
            permission="job.cancel"
            danger
            intro="A running job stops at its next check. What it stored before that stays."
            run={() => unwrap(api.POST("/api/v1/jobs/{job_id}/cancel", { params: { path: { job_id: job.id } } }))}
          />
        )}
      </Panel>
      <Panel title="Log" note="Every change of state, as the server recorded it.">
        <Table
          label="Job log"
          rows={job.events}
          rowKey={(event) => String(event.id)}
          columns={[
            { head: "Time", cell: (e) => <When at={e.at} short /> },
            { head: "Attempt", cell: (e) => e.attempt_no, number: true },
            { head: "State", cell: (e) => <Status code={e.to_state} /> },
            {
              head: "Reason",
              cell: (e) => [e.error_class && words(e.error_class), e.reason].filter(Boolean).join(": "),
            },
            { head: "Duration", cell: (e) => (e.duration_ms === null ? "" : `${e.duration_ms} ms`), number: true },
            { head: "Worker", cell: (e) => e.worker_id ?? "" },
          ]}
        />
      </Panel>
      <Panel title="Input and result">
        <Json value={job.input} label="Input" />
        {job.result ? <Json value={job.result} label="Result" /> : <p className="none">No result.</p>}
      </Panel>
    </>
  );
}
