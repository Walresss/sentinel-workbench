import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router";
import { api, unwrap, type Schemas } from "../api/client";
import { useCan } from "../session";
import { ContractLink, External, Notice, Page, Status, When } from "../ui/basics";
import { Action, SelectField, TextField } from "../ui/forms";
import { Loaded } from "../ui/query";
import { Table } from "../ui/table";

type Found = Schemas["SmallProjectsOut"];
type Channel = Schemas["SourceChannelOut"];
type Project = Schemas["SmallProjectOut"];

const ROLES: Record<string, string> = {
  holds_funds: "Named in the TVL adapter",
  token: "Token",
  implementation: "Logic of a proxy",
};

/** Small, young projects from DefiLlama, the contracts named for them, and how far reading their source has come. */
export function SmallProjectsPage() {
  const found = useQuery({
    queryKey: ["small-projects"],
    queryFn: () => unwrap(api.GET("/api/v1/discovery/small-projects")),
    refetchInterval: 15_000,
  });
  return (
    <Page title="Small projects" actions={<Search chains={found.data?.source ?? []} />}>
      <p className="note">
        Projects with little money in them, found on DefiLlama. Sentinel looks up their contracts, reads the source that
        was published for them and searches it for known weak patterns. A warning is a hint to read on, not a proven
        fault.
      </p>
      <Loaded
        query={found}
        what="small projects"
        isEmpty={(data) => data.projects.length === 0 && data.source.every((s) => s.ready)}
        empty="Nothing was searched yet. Start with “Find projects”."
      >
        {(data) => <Results data={data} />}
      </Loaded>
    </Page>
  );
}

function Search({ chains }: { chains: Channel[] }) {
  const navigate = useNavigate();
  return (
    <Action
      label="Find projects"
      permission="discovery.submit"
      intro="Asks DefiLlama, and CoinGecko if needed. Each search looks at projects that no earlier search looked at."
      run={(fields) => {
        const chain = fields.optional("chain_id");
        return unwrap(
          api.POST("/api/v1/discovery/small-projects", {
            body: {
              chain_id: chain ? Number(chain) : null,
              min_tvl_usd: Number(fields.text("min_tvl_usd")),
              max_tvl_usd: Number(fields.text("max_tvl_usd")),
              max_projects: Number(fields.text("max_projects")),
            },
          }),
        );
      }}
      onDone={(job) => void navigate(`/jobs/${job.id}`)}
    >
      <SelectField
        name="chain_id"
        label="Chain"
        required={false}
        hint="Leave this open for every chain that is switched on."
        options={chains.map((c): [string, string] => [String(c.chain_id), c.chain_name])}
      />
      <TextField name="min_tvl_usd" label="Lowest TVL in US dollars" type="number" defaultValue="300" />
      <TextField name="max_tvl_usd" label="Highest TVL in US dollars" type="number" defaultValue="5000" />
      <TextField name="max_projects" label="Projects to look at (1 to 50)" type="number" defaultValue="10" />
    </Action>
  );
}

function Results({ data }: { data: Found }) {
  const closed = data.source.filter((s) => !s.ready);
  return (
    <>
      {closed.length > 0 && <SourceNotice closed={closed} />}
      {data.projects.length === 0 ? (
        <p className="empty">Nothing was searched yet. Start with “Find projects”.</p>
      ) : (
        <Table
          label="Small projects"
          rows={data.projects}
          rowKey={(p) => p.protocol_id}
          columns={[
            { head: "Project", cell: (p) => <Name project={p} /> },
            {
              head: "Chain",
              cell: (p) => data.source.find((s) => s.chain_id === p.chain_id)?.chain_name ?? p.chain_id,
            },
            { head: "Listed on", cell: (p) => p.listed_on ?? "Unknown" },
            { head: "Audits named", cell: (p) => (p.audits === 0 ? "None" : p.audits) },
            { head: "Contracts", cell: (p) => <Contracts project={p} /> },
            { head: "Found", cell: (p) => <When at={p.found_at} /> },
          ]}
        />
      )}
      <p className="note">{data.attribution}</p>
    </>
  );
}

function SourceNotice({ closed }: { closed: Channel[] }) {
  const can = useCan();
  return (
    <Notice tone="warn" title={`No source can be fetched now: ${closed.map((s) => s.chain_name).join(", ")}`}>
      <p>
        Projects and contracts are found anyway. Their source is asked for on the next search after this is settled:
      </p>
      <ul className="plain-list">
        {[...new Set(closed.flatMap((s) => s.reasons))].map((reason) => (
          <li key={reason}>{reason}</li>
        ))}
      </ul>
      <p>
        {can("providers.manage") && <Link to="/admin/providers">Store the Etherscan key</Link>}
        {can("providers.manage") && can("compliance.read") && " · "}
        {can("compliance.read") && (
          <Link to={`/admin/compliance/${encodeURIComponent("data:third-party-verified-source")}`}>
            Licence record for published source
          </Link>
        )}
      </p>
    </Notice>
  );
}

function Name({ project }: { project: Project }) {
  return (
    <div>
      <Link to={`/protocols/${project.protocol_id}`}>{project.name}</Link>
      {project.category && (
        <>
          <br />
          <small>{project.category}</small>
        </>
      )}
      {project.website && (
        <>
          <br />
          <External url={project.website}>Website</External>
        </>
      )}
      {project.github.map((account) => (
        <span key={account}>
          <br />
          <External url={`https://github.com/${account}`}>{account}</External>
        </span>
      ))}
    </div>
  );
}

function Contracts({ project }: { project: Project }) {
  if (project.contracts.length === 0) return <span className="none">No address found</span>;
  return (
    <ul className="plain-list">
      {project.contracts.map((c) => (
        <li key={c.contract_id}>
          <ContractLink id={c.contract_id} chainId={project.chain_id} address={c.address} />{" "}
          <small>{ROLES[c.role ?? ""] ?? c.role}</small>{" "}
          {c.snapshot_id ? (
            <Link to={`/contracts/${c.contract_id}/snapshots/${c.snapshot_id}`}>{c.contract_name ?? "Source"}</Link>
          ) : (
            <Status code={c.verification_status} />
          )}{" "}
          {c.findings > 0 && (
            <Link to={`/findings?contract_id=${c.contract_id}`}>
              {c.findings} {c.findings === 1 ? "warning" : "warnings"}
            </Link>
          )}
        </li>
      ))}
    </ul>
  );
}
