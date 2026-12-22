import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { api, unwrap, type Schemas } from "../api/client";
import { isFinished, words } from "../labels";
import { useExecution } from "../system";
import { count, Facts, Notice, Page, Panel, Status, When } from "../ui/basics";
import { Loaded } from "../ui/query";

type Overview = Schemas["OverviewOut"];

const total = (groups: Record<string, number>) => Object.values(groups).reduce((sum, n) => sum + n, 0);

/** One stored group: its codes, counts and a link to exactly those rows. */
function Breakdown(props: {
  title: string;
  groups: Record<string, number>;
  to?: (code: string) => string;
  none: string;
}) {
  const rows = Object.entries(props.groups);
  return (
    <div className="breakdown">
      <h3>
        {props.title} <span className="sum">{count(total(props.groups))}</span>
      </h3>
      {rows.length === 0 ? (
        <p className="none">{props.none}</p>
      ) : (
        <ul>
          {rows.map(([code, n]) => (
            <li key={code}>
              {props.to ? (
                <Link to={props.to(code)}>
                  <Status code={code} />
                </Link>
              ) : (
                <Status code={code} />
              )}
              <span className="number">{count(n)}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

interface Item {
  key: string;
  text: string;
  to: string;
}

function attention(data: Overview): Item[] {
  const items: Item[] = [];
  const add = (key: string, n: number | undefined, one: string, many: string, to: string) => {
    if (n) items.push({ key, text: n === 1 ? `1 ${one}` : `${count(n)} ${many}`, to });
  };
  const open = Object.entries(data.jobs_by_state).reduce((sum, [state, n]) => sum + (isFinished(state) ? 0 : n), 0);
  if (data.workers === 0) {
    const where = "but no worker is running";
    add("worker", open, `unfinished job, ${where}`, `unfinished jobs, ${where}`, "/jobs");
  }
  const { PENDING_REVIEW, STALE } = data.programs_by_attention;
  add("review", PENDING_REVIEW, "programme waits for review", "programmes wait for review", "/programs");
  add("stale", STALE, "programme has stale rules", "programmes have stale rules", "/programs");
  const { in_review } = data.reports_by_status;
  add("reports", in_review, "report waits for a decision", "reports wait for a decision", "/reports?status=in_review");
  const { pending_approval } = data.campaigns_by_status;
  add("campaigns", pending_approval, "campaign waits for approval", "campaigns wait for approval", "/campaigns");
  const { new: fresh } = data.findings_by_status;
  add("new", fresh, "finding nobody has reviewed", "findings nobody has reviewed", "/findings?status=new");
  for (const state of ["STALLED", "FAILED", "TIMED_OUT", "BLOCKED"]) {
    const label = words(state).toLowerCase();
    add(state, data.jobs_by_state[state], `job is ${label}`, `jobs are ${label}`, `/jobs?state=${state}`);
  }
  return items;
}

const LATEST: Record<string, string> = {
  job_finished: "Last finished job",
  discovery_observation: "Last discovery observation",
  contract_evidence: "Last contract evidence",
  source_snapshot: "Last stored source version",
  tool_run: "Last analyzer run",
};

export function OverviewPage() {
  const overview = useQuery({
    queryKey: ["overview"],
    refetchInterval: 15_000,
    queryFn: () => unwrap(api.GET("/api/v1/overview")),
  });
  return (
    <Page title="Overview">
      <Loaded query={overview} what="stored counts">
        {(data) => <Counts data={data} />}
      </Loaded>
      <Limits />
    </Page>
  );
}

function Counts({ data }: { data: Overview }) {
  const waiting = attention(data);
  const runs = data.tool_runs.map((r): [string, number] => [`${r.tool}: ${words(r.status).toLowerCase()}`, r.runs]);
  const records: [label: string, key: string, to?: string][] = [
    ["Chains in the registry", "chains", "/chains"],
    ["Chains switched on", "chains_enabled", "/chains?enabled=yes"],
    ["Protocols", "protocols", "/protocols"],
    ["Source versions", "source_snapshots"],
    ["Programmes", "programs", "/programs"],
  ];
  return (
    <>
      <p className="note">
        Counted from the database at <When at={data.generated_at} short />. Refreshes every 15 seconds.
      </p>
      <Panel title="Needs a person">
        {waiting.length === 0 ? (
          <p className="empty">Nothing stored waits for a person.</p>
        ) : (
          <ul className="attention">
            {waiting.map((item) => (
              <li key={item.key}>
                <Link to={item.to}>{item.text}</Link>
              </li>
            ))}
          </ul>
        )}
      </Panel>
      <Panel
        title="Work"
        aside={
          <Status code="workers" tone={data.workers > 0 ? "active" : "warn"}>
            {data.workers === 0 ? "No worker alive" : `Workers alive: ${count(data.workers)}`}
          </Status>
        }
        note={`A worker counts as alive if it reported in the last ${data.worker_window_seconds} seconds.`}
      >
        <div className="breakdowns">
          <Breakdown
            title="Jobs"
            groups={data.jobs_by_state}
            to={(state) => `/jobs?state=${state}`}
            none="No job was ever created."
          />
          <Breakdown title="Analyzer runs" groups={Object.fromEntries(runs)} none="No analyzer has run." />
          <Breakdown title="Local tests" groups={data.validation_by_result} none="No test was requested." />
        </div>
      </Panel>
      <Panel
        title="Findings"
        note="A finding is an observation to check. Until a local test reproduces it, it is unconfirmed."
      >
        <div className="breakdowns">
          <Breakdown
            title="Review state"
            groups={data.findings_by_status}
            to={(status) => `/findings?status=${status}`}
            none="No finding is stored."
          />
          <Breakdown
            title="Severity"
            groups={data.findings_by_severity}
            to={(severity) => `/findings?severity=${severity}`}
            none="No finding is stored."
          />
          <Breakdown title="Local test" groups={data.findings_by_validation} none="No finding is stored." />
        </div>
      </Panel>
      <Panel title="Inventory">
        <div className="breakdowns">
          <Breakdown
            title="Contracts by source"
            groups={data.contracts_by_source}
            to={(status) => `/contracts?verification_status=${status}`}
            none="No contract is stored."
          />
          <Breakdown
            title="Reports"
            groups={data.reports_by_status}
            to={(status) => `/reports?status=${status}`}
            none="No report is stored."
          />
          <div className="breakdown">
            <h3>Stored records</h3>
            <ul>
              {records.map(([label, key, to]) => (
                <li key={key}>
                  {to ? <Link to={to}>{label}</Link> : label}
                  <span className="number">{count(data.totals[key] ?? 0)}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </Panel>
      <Panel title="Freshness">
        <Facts rows={Object.entries(LATEST).map(([key, label]) => [label, <When key={key} at={data.latest[key]} />])} />
      </Panel>
    </>
  );
}

export function LimitsPage() {
  return (
    <Page title="What this installation cannot do">
      <Limits />
    </Page>
  );
}

/** Every line comes from the backend: what is blocked on this host, and the reason it gives. */
export function Limits() {
  const execution = useExecution();
  return (
    <Panel title="Limits of this installation">
      <Loaded query={execution} what="execution state">
        {(data) => (
          <>
            {!data.isolated_execution_available && (
              <Notice tone="warn" title="Isolated execution is not available">
                <p>{data.reason}</p>
                <p>
                  Slither and every other analyzer that compiles or runs code are blocked, and so are all contract
                  tests. No finding can be confirmed on this host.
                </p>
              </Notice>
            )}
            <ul className="engines">
              {data.engines.map((engine) => (
                <li key={engine.id}>
                  <div>
                    <strong>{engine.name}</strong> <Status code={engine.status} />
                  </div>
                  <p className="note">{engine.detail}</p>
                </li>
              ))}
            </ul>
          </>
        )}
      </Loaded>
    </Panel>
  );
}
