import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router";
import { api, ApiError, unwrap, type Schemas } from "../api/client";
import { VERIFICATION, words } from "../labels";
import { useChainOptions, useChains } from "../system";
import { count, External, Facts, Hash, Json, Notice, Page, Panel, Person, Status, When } from "../ui/basics";
import { Action, AreaField, FileField, SelectField, TextField, type Fields } from "../ui/forms";
import { ListEnd, Loaded, useList } from "../ui/query";
import { FilterBar, SelectFilter, Table, TextFilter, useFilters } from "../ui/table";

type Contract = Schemas["ContractOut"];

const READINESS = [
  ...["READY", "NOT_ASSESSED", "SOURCE_UNAVAILABLE", "INCOMPLETE_METADATA", "NEEDS_REVIEW"],
  ...["NOT_A_CONTRACT", "BLOCKED_BY_POLICY", "STALE_SOURCE"],
];
const PROXY: Record<string, string> = {
  not_checked: "Nobody has checked yet whether this contract is a proxy.",
  not_proxy: "The last check found no known proxy pattern. Other patterns are possible.",
  proxy: "This contract is a proxy. The code that runs is in another contract, listed below.",
  unknown_no_rpc: "Unknown, because no chain access was available.",
};

export function ContractsPage() {
  const filters = useFilters(["address", "chain_id", "verification_status", "readiness"] as const);
  const { address, verification_status, readiness } = filters.values;
  const chain_id = filters.values.chain_id ? Number(filters.values.chain_id) : undefined;
  const chainOptions = useChainOptions();
  const navigate = useNavigate();
  const contracts = useList(["contracts", address, chain_id, verification_status, readiness], (cursor) =>
    unwrap(
      api.GET("/api/v1/contracts", {
        params: { query: { address, chain_id, verification_status, readiness, cursor } },
      }),
    ),
  );
  return (
    <Page
      title="Contracts"
      actions={
        <Action
          label="Add a contract"
          permission="contracts.manage"
          intro="Stores the address only. Source and chain state are fetched by separate steps."
          run={(fields) =>
            unwrap(
              api.POST("/api/v1/contracts", {
                body: {
                  chain_id: Number(fields.text("chain_id")),
                  address: fields.text("address"),
                  note: fields.text("note"),
                },
              }),
            )
          }
          onDone={(contract) => void navigate(`/contracts/${contract.id}`)}
        >
          <SelectField name="chain_id" label="Chain" options={chainOptions} />
          <TextField name="address" label="Address" pattern="0x[0-9a-fA-F]{40}" hint="0x and 40 hexadecimal digits" />
          <TextField name="note" label="Note" required={false} />
        </Action>
      }
    >
      <FilterBar filters={filters}>
        <TextFilter filters={filters} name="address" label="Address starts with" pattern="(0x)?[0-9a-fA-F]{1,40}" />
        <SelectFilter filters={filters} name="chain_id" label="Chain" options={chainOptions} />
        <SelectFilter filters={filters} name="verification_status" label="Source" options={VERIFICATION} />
        <SelectFilter filters={filters} name="readiness" label="Ready to analyse" options={READINESS} />
      </FilterBar>
      <Loaded
        query={contracts}
        what="contracts"
        isEmpty={(data) => data.items.length === 0}
        empty={filters.active ? "No contract matches." : "No contract is stored."}
      >
        {(data) => (
          <Table
            label="Contracts"
            rows={data.items}
            rowKey={(c) => c.id}
            columns={[
              {
                head: "Address",
                cell: (c) => (
                  <Link to={`/contracts/${c.id}`}>
                    <code>{c.address}</code>
                  </Link>
                ),
              },
              { head: "Chain", cell: (c) => c.chain_id, number: true },
              { head: "Kind", cell: (c) => words(c.kind) },
              { head: "Source", cell: (c) => <Status code={c.verification_status} /> },
              { head: "Proxy", cell: (c) => words(c.proxy_status) },
              { head: "Ready to analyse", cell: (c) => <Status code={c.analysis_readiness} /> },
              { head: "Updated", cell: (c) => <When at={c.updated_at} /> },
            ]}
          />
        )}
      </Loaded>
      <ListEnd query={contracts} />
    </Page>
  );
}

function parseJson(text: string): Record<string, unknown> {
  try {
    return JSON.parse(text) as Record<string, unknown>;
  } catch {
    throw new ApiError(422, "INVALID_INPUT", "The file is not valid JSON.");
  }
}

async function uploadSources(contract_id: string, fields: Fields) {
  const picked = fields.files("files");
  const files = await Promise.all(picked.map(async (file) => ({ path: file.name, content: await file.text() })));
  const standard = files.length === 1 && files[0]?.path.endsWith(".json") ? files[0] : null;
  return unwrap(
    api.POST("/api/v1/contracts/{contract_id}/sources", {
      params: { path: { contract_id } },
      body: {
        ...(standard ? { standard_json: parseJson(standard.content) } : { files, language: "solidity" }),
        compiler_version: fields.optional("compiler_version"),
        contract_name: fields.optional("contract_name"),
        attestation: fields.text("attestation"),
      },
    }),
  );
}

export function ContractPage() {
  const id = useParams().id ?? "";
  const path = { contract_id: id };
  const contract = useQuery({
    queryKey: ["contract", id],
    queryFn: () => unwrap(api.GET("/api/v1/contracts/{contract_id}", { params: { path } })),
  });
  return (
    <Page title="Contract" kicker={<Link to="/contracts">Contracts</Link>}>
      <Loaded query={contract} what="contract">
        {(data) => (
          <>
            <Identity data={data} />
            <Source contract={data.contract} />
          </>
        )}
      </Loaded>
      <Versions id={id} latest={contract.data?.contract.latest_snapshot_id ?? null} />
      <Loaded query={contract} what="proxy information">
        {(data) => <ProxyPanel data={data} />}
      </Loaded>
      <Scope id={id} />
      <Loaded query={contract} what="protocol links">
        {(data) => (
          <Panel title="Protocols">
            {data.associations.length === 0 ? (
              <p className="empty">This contract is not linked to a protocol.</p>
            ) : (
              <Table
                label="Protocols"
                rows={data.associations}
                rowKey={(a) => a.id}
                columns={[
                  {
                    head: "Protocol",
                    cell: (a) => <Link to={`/protocols/${a.protocol_id}`}>{a.protocol_name}</Link>,
                  },
                  { head: "Role", cell: (a) => a.role ?? "" },
                  { head: "Review", cell: (a) => <Status code={a.review_status} /> },
                  { head: "Confidence", cell: (a) => words(a.confidence) },
                  { head: "Evidence", cell: (a) => <Link to={`/research/${a.id}`}>{words(a.evidence_type)}</Link> },
                ]}
              />
            )}
          </Panel>
        )}
      </Loaded>
      <Attempts id={id} />
      <Changes id={id} />
    </Page>
  );
}

function Identity({ data }: { data: Schemas["ContractDetailOut"] }) {
  const { contract } = data;
  const chains = useChains();
  const chain = chains.data?.find((c) => c.chain.id === contract.chain_id)?.chain.name;
  return (
    <Panel
      title="Identity"
      note="Chain and address together identify a contract. The same address on another chain is another contract."
    >
      <Facts
        rows={[
          ["Address", <Hash key="a" value={contract.address} />],
          [
            "Chain",
            <Link key="c" to={`/chains/${contract.chain_id}`}>
              {chain ? `${chain} (${contract.chain_id})` : contract.chain_id}
            </Link>,
          ],
          ["Kind", words(contract.kind)],
          ["Code hash", <Hash key="h" value={contract.code_hash} />],
          ["Code read at block", contract.code_checked_block && count(contract.code_checked_block)],
          ["Confidence", `${words(contract.confidence)} (${contract.confidence_score})`],
          ["Assessed by", words(contract.assessment_origin)],
          ["First seen", <When key="f" at={contract.first_seen_at} />],
          ["Updated", <When key="u" at={contract.updated_at} />],
          ["Next check due", contract.next_change_check_at && <When key="n" at={contract.next_change_check_at} />],
        ]}
      />
      <p>
        <Link to={`/findings?contract_id=${contract.id}`}>Findings of this contract</Link>
      </p>
    </Panel>
  );
}

function Source({ contract }: { contract: Contract }) {
  const path = { contract_id: contract.id };
  return (
    <Panel title="Source" aside={<Status code={contract.verification_status} />}>
      {contract.verification_status === "MANUAL_SOURCE" && (
        <Notice tone="warn" title="Uploaded by a person">
          Nobody has shown that this source produces the code on the chain.
        </Notice>
      )}
      <Facts
        rows={[
          ["Verified by", contract.verification_origin && words(contract.verification_origin)],
          ["Compiler, from the code", contract.compiler_hint],
          ["Metadata hash", <Hash key="m" value={contract.metadata_hash} />],
          ["Ready to analyse", <Status key="r" code={contract.analysis_readiness} />],
          ["Reason", contract.readiness_reason],
        ]}
      />
      <p className="note">
        “Ready” means that the source is complete. Which analyzers can run on this host is a separate question.{" "}
        <Link to="/limits">See the limits</Link>
      </p>
      <div className="buttons">
        <Action
          label="Fetch source"
          permission="contracts.manage"
          intro="Asks the permitted source providers. Disabled or blocked providers are not contacted."
          run={() => unwrap(api.POST("/api/v1/contracts/{contract_id}/retrievals", { params: { path } }))}
          doneText="Job created. See Jobs."
        />
        <Action
          label="Check on the chain"
          permission="contracts.manage"
          intro="Read-only: code, proxy slots and events. Nothing is sent to the chain."
          run={() => unwrap(api.POST("/api/v1/contracts/{contract_id}/onchain-checks", { params: { path } }))}
          doneText="Job created. See Jobs."
        />
        <Action
          label="Upload source"
          permission="contracts.manage"
          intro="Stored as text and labelled as your statement. It is never run on this host."
          run={(fields) => uploadSources(contract.id, fields)}
          doneText="Source stored."
        >
          <FileField
            name="files"
            label="Source files"
            multiple
            accept=".sol,.vy,.json"
            hint="Solidity files, or one standard JSON input"
          />
          <TextField name="compiler_version" label="Compiler version" required={false} hint="For example 0.8.28" />
          <TextField name="contract_name" label="Contract name" required={false} />
          <AreaField name="attestation" label="Where this source comes from" />
        </Action>
      </div>
    </Panel>
  );
}

function Versions({ id, latest }: { id: string; latest: string | null }) {
  const snapshots = useQuery({
    queryKey: ["contract", id, "snapshots"],
    queryFn: () =>
      unwrap(api.GET("/api/v1/contracts/{contract_id}/snapshots", { params: { path: { contract_id: id } } })),
  });
  return (
    <Panel title="Source versions" note="A stored version never changes. A new source becomes a new version.">
      <Loaded
        query={snapshots}
        what="source versions"
        isEmpty={(data) => data.length === 0}
        empty="No source is stored, so there is nothing to analyse yet."
      >
        {(data) => (
          <Table
            label="Source versions"
            rows={data}
            rowKey={(s) => s.id}
            columns={[
              {
                head: "Version",
                cell: (s) => (
                  <>
                    <Link to={`/contracts/${id}/snapshots/${s.id}`}>{s.contract_name ?? "Unnamed contract"}</Link>
                    {s.id === latest && <small> (current)</small>}
                  </>
                ),
              },
              { head: "Match", cell: (s) => <Status code={s.match_type} /> },
              { head: "Compiler", cell: (s) => s.compiler_version ?? "" },
              { head: "Files", cell: (s) => count(s.file_count), number: true },
              { head: "Source", cell: (s) => s.provider_id ?? (s.uploaded_by ? "Upload" : s.source_component_id) },
              { head: "Stored", cell: (s) => <When at={s.created_at} /> },
            ]}
          />
        )}
      </Loaded>
    </Panel>
  );
}

function ProxyPanel({ data }: { data: Schemas["ContractDetailOut"] }) {
  const { contract, relations, evidence } = data;
  const link = (id: string, address: string) =>
    id === contract.id ? (
      "This contract"
    ) : (
      <Link to={`/contracts/${id}`}>
        <code>{address}</code>
      </Link>
    );
  return (
    <Panel
      title="Proxy and related contracts"
      aside={<Status code={contract.proxy_status} tone={contract.proxy_status === "proxy" ? "active" : undefined} />}
      note={PROXY[contract.proxy_status]}
    >
      {relations.length === 0 ? (
        <p className="empty">No related contract is recorded.</p>
      ) : (
        <Table
          label="Related contracts"
          rows={relations}
          rowKey={(r) => r.id}
          columns={[
            { head: "Relation", cell: (r) => words(r.relation) },
            { head: "From", cell: (r) => link(r.from_contract_id, r.from_address) },
            { head: "To", cell: (r) => link(r.to_contract_id, r.to_address) },
            {
              head: "State",
              cell: (r) => <Status code={r.status} tone={r.status === "current" ? "good" : undefined} />,
            },
            { head: "From block", cell: (r) => r.valid_from_block ?? "", number: true },
            { head: "To block", cell: (r) => r.valid_to_block ?? "", number: true },
            { head: "Observed", cell: (r) => <When at={r.observed_at} /> },
          ]}
        />
      )}
      <h3>Evidence</h3>
      <EvidenceTable rows={evidence} label="Evidence" empty="No evidence from the chain is stored." />
    </Panel>
  );
}

function EvidenceTable(props: { rows: Schemas["EvidenceOut"][]; label: string; empty: string }) {
  if (props.rows.length === 0) return <p className="empty">{props.empty}</p>;
  return (
    <Table
      label={props.label}
      rows={props.rows}
      rowKey={(e) => e.id}
      columns={[
        { head: "Method", cell: (e) => words(e.method) },
        { head: "Kind", cell: (e) => words(e.evidence_class) },
        { head: "Result", cell: (e) => (e.decoded_address ? <code className="hash">{e.decoded_address}</code> : "") },
        { head: "Block", cell: (e) => e.block_number ?? "", number: true },
        { head: "Source", cell: (e) => e.provider_id ?? e.source_component_id },
        { head: "Recorded", cell: (e) => <When at={e.created_at} /> },
        {
          head: "Details",
          cell: (e) => <Json value={{ raw_value: e.raw_value, block_hash: e.block_hash, ...e.detail }} label="Show" />,
        },
      ]}
    />
  );
}

/** What the approved programme rules say about this address. The gate decides, not this page. */
function Scope({ id }: { id: string }) {
  const scope = useQuery({
    queryKey: ["contract", id, "scope"],
    queryFn: () => unwrap(api.GET("/api/v1/contracts/{contract_id}/scope", { params: { path: { contract_id: id } } })),
  });
  return (
    <Panel title="Programme scope">
      <Loaded query={scope} what="scope">
        {(data) => (
          <>
            <Facts
              rows={[
                ["Result", <Status key="r" code={data.result} />],
                ["Reason", data.reason],
                ["Local tests", data.local_testing_allowed ? "Permitted by the rules" : "Not permitted"],
              ]}
            />
            {data.evidence.length > 0 && (
              <Table
                label="Rules that name this address"
                rows={data.evidence}
                rowKey={(e) => e.policy_id}
                columns={[
                  {
                    head: "Rules",
                    cell: (e) => <Link to={`/programs/${e.program_id}`}>Version {e.version}</Link>,
                  },
                  { head: "Review", cell: (e) => <Status code={e.status} /> },
                  { head: "Listed as", cell: (e) => e.listed_as.join("; ") },
                  { head: "Last checked", cell: (e) => <When at={e.last_checked_at} /> },
                  { head: "Official page", cell: (e) => <External url={e.source_url} /> },
                ]}
              />
            )}
          </>
        )}
      </Loaded>
    </Panel>
  );
}

function Attempts({ id }: { id: string }) {
  const attempts = useQuery({
    queryKey: ["contract", id, "acquisitions"],
    queryFn: () =>
      unwrap(api.GET("/api/v1/contracts/{contract_id}/acquisitions", { params: { path: { contract_id: id } } })),
  });
  return (
    <Panel title="Attempts to get the source">
      <Loaded query={attempts} what="attempts" isEmpty={(d) => d.length === 0} empty="Nobody has tried yet.">
        {(data) => (
          <Table
            label="Attempts to get the source"
            rows={data}
            rowKey={(a) => a.id}
            columns={[
              { head: "Result", cell: (a) => <Status code={a.outcome} /> },
              { head: "Asked", cell: (a) => <Json value={a.attempts} label="Providers asked" /> },
              { head: "Not asked", cell: (a) => <Json value={a.blocked_providers} label="Blocked providers" /> },
              { head: "Requested by", cell: (a) => <Person id={a.requested_by} /> },
              { head: "Finished", cell: (a) => <When at={a.finished_at} /> },
            ]}
          />
        )}
      </Loaded>
    </Panel>
  );
}

function Changes({ id }: { id: string }) {
  const changes = useQuery({
    queryKey: ["contract", id, "changes"],
    queryFn: () =>
      unwrap(api.GET("/api/v1/contracts/{contract_id}/changes", { params: { path: { contract_id: id } } })),
  });
  return (
    <Panel title="Recorded changes">
      <Loaded query={changes} what="changes">
        {(data) => <EvidenceTable rows={data} label="Recorded changes" empty="No change has been recorded." />}
      </Loaded>
    </Panel>
  );
}
