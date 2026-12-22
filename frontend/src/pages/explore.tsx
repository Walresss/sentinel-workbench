import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router";
import { api, unwrap, type Schemas } from "../api/client";
import { CONFIDENCE, words } from "../labels";
import { useChainOptions, useChains } from "../system";
import { Chips, External, Facts, Hash, Json, Page, Panel, Status, When } from "../ui/basics";
import { Action, ReasonField, TextField } from "../ui/forms";
import { ListEnd, Loaded, useList } from "../ui/query";
import { FilterBar, SelectFilter, Table, TextFilter, useFilters } from "../ui/table";

type Chain = Schemas["ChainDetailOut"];

function InUse({ enabled }: { enabled: boolean }) {
  return <Status code={enabled ? "enabled" : "disabled"}>{enabled ? "Switched on" : "Switched off"}</Status>;
}

export function ChainsPage() {
  const filters = useFilters(["q", "enabled", "network"] as const);
  const chains = useChains();
  const { q, enabled, network } = filters.values;
  const matches = ({ chain }: Chain) =>
    (!q || chain.name.toLowerCase().includes(q.toLowerCase()) || String(chain.id) === q) &&
    (!enabled || chain.enabled === (enabled === "yes")) &&
    (!network || chain.is_testnet === (network === "test"));
  return (
    <Page title="Chains">
      <FilterBar filters={filters}>
        <TextFilter filters={filters} name="q" label="Name or chain id" />
        <SelectFilter
          filters={filters}
          name="enabled"
          label="In use"
          options={[
            ["yes", "Switched on"],
            ["no", "Switched off"],
          ]}
        />
        <SelectFilter
          filters={filters}
          name="network"
          label="Network"
          options={[
            ["main", "Main networks"],
            ["test", "Test networks"],
          ]}
        />
      </FilterBar>
      <Loaded
        query={chains}
        what="chains"
        isEmpty={(data) => data.length === 0}
        empty="The chain registry is empty. An administrator imports it."
      >
        {(data) => <ChainTable all={data.length} rows={data.filter(matches)} />}
      </Loaded>
    </Page>
  );
}

function ChainTable({ rows, all }: { rows: Chain[]; all: number }) {
  if (rows.length === 0) return <p className="empty">No chain matches.</p>;
  return (
    <>
      <Table
        label="Chains"
        rows={rows}
        rowKey={(row) => String(row.chain.id)}
        columns={[
          { head: "Chain", cell: (r) => <Link to={`/chains/${r.chain.id}`}>{r.chain.name}</Link> },
          { head: "Id", cell: (r) => r.chain.id, number: true },
          { head: "Network", cell: (r) => (r.chain.is_testnet ? "Test" : "Main") },
          { head: "In use", cell: (r) => <InUse enabled={r.chain.enabled} /> },
          { head: "Chain access", cell: (r) => <Status code={r.onchain_access} /> },
          { head: "Discovery", cell: (r) => <Status code={r.discovery_status} /> },
          { head: "Last indexed", cell: (r) => <When at={r.last_indexed_at} /> },
        ]}
      />
      <p className="list-end">
        {rows.length} of {all} chains shown.
      </p>
    </>
  );
}

export function ChainPage() {
  const id = Number(useParams().id);
  const chain = useQuery({
    queryKey: ["chain", id],
    queryFn: () => unwrap(api.GET("/api/v1/chains/{chain_id}", { params: { path: { chain_id: id } } })),
  });
  return (
    <Page title={chain.data?.chain.name ?? "Chain"} kicker={<Link to="/chains">Chains</Link>}>
      <Loaded query={chain} what="chain">
        {(data) => <ChainDetail data={data} />}
      </Loaded>
    </Page>
  );
}

function ChainDetail({ data }: { data: Chain }) {
  const { chain } = data;
  return (
    <>
      <Panel title="State" aside={<InUse enabled={chain.enabled} />}>
        <Facts
          rows={[
            ["Chain id", chain.id],
            ["Network", chain.is_testnet ? "Test network" : "Main network"],
            ["Currency", chain.native_currency_symbol],
            ["Data", <Status key="d" code={data.data_availability} />],
            ["Chain access", <Status key="o" code={data.onchain_access} />],
            ["Discovery", <Status key="s" code={data.discovery_status} />],
            ["Last indexed", <When key="l" at={data.last_indexed_at} />],
            ["Last discovery", <When key="ld" at={chain.last_discovery_at} />],
          ]}
        />
        <div className="buttons">
          <Action
            label={chain.enabled ? "Switch chain off" : "Switch chain on"}
            permission="chains.manage"
            intro="This decides whether Sentinel may work on the chain. It gives no access to a provider."
            run={(fields) =>
              unwrap(
                api.PATCH("/api/v1/chains/{chain_id}", {
                  params: { path: { chain_id: chain.id } },
                  body: { enabled: !chain.enabled, reason: fields.text("reason") },
                }),
              )
            }
          >
            <ReasonField />
          </Action>
          <Link to={`/contracts?chain_id=${chain.id}`}>Contracts on this chain</Link>
          <Link to={`/protocols?chain_id=${chain.id}`}>Protocols on this chain</Link>
        </div>
      </Panel>
      <Panel title="Where the metadata comes from">
        <Facts
          rows={[
            ["Source", chain.source_component_id],
            ["Revision", <Hash key="r" value={chain.source_revision} />],
            ["Read at", <When key="m" at={chain.metadata_synced_at} />],
            ["Other data", <Json key="e" value={chain.extras} label="Show" />],
          ]}
        />
      </Panel>
      <Panel title="Providers">
        {data.providers.length === 0 ? (
          <p className="empty">No provider is configured for this chain.</p>
        ) : (
          <Table
            label="Providers"
            rows={data.providers}
            rowKey={(p) => `${p.provider_id}/${p.capability}`}
            columns={[
              { head: "Provider", cell: (p) => p.provider_id },
              { head: "Used for", cell: (p) => words(p.capability) },
              { head: "Status", cell: (p) => <Status code={p.status} /> },
              { head: "Reason", cell: (p) => p.reason },
              { head: "How to enable", cell: (p) => p.how_to_enable ?? "" },
            ]}
          />
        )}
      </Panel>
      <Panel title="Indexer positions">
        {data.cursors.length === 0 ? (
          <p className="empty">Nothing on this chain has been indexed.</p>
        ) : (
          <Table
            label="Indexer positions"
            rows={data.cursors}
            rowKey={(c) => `${c.provider_id}/${c.watch_key}`}
            columns={[
              { head: "Watch", cell: (c) => c.watch_key },
              { head: "Provider", cell: (c) => c.provider_id },
              { head: "Last block", cell: (c) => c.last_block, number: true },
              { head: "Status", cell: (c) => <Status code={c.status} /> },
              { head: "Last run", cell: (c) => <When at={c.last_run_at} /> },
            ]}
          />
        )}
      </Panel>
    </>
  );
}

function RecordProtocol() {
  return (
    <Action
      label="Record a protocol"
      permission="discovery.submit"
      intro="Recorded as your statement, with the page that shows it. That does not verify it."
      run={(fields) =>
        unwrap(
          api.POST("/api/v1/protocols", {
            body: {
              slug: fields.text("slug"),
              name: fields.text("name"),
              category: fields.optional("category"),
              website_url: fields.optional("website_url"),
              evidence_url: fields.text("evidence_url"),
            },
          }),
        )
      }
    >
      <TextField name="name" label="Name" />
      <TextField name="slug" label="Short name" hint="Lower-case letters, digits and hyphens" />
      <TextField name="category" label="Category" required={false} />
      <TextField name="website_url" label="Website" type="url" required={false} />
      <TextField name="evidence_url" label="Page that shows this" type="url" />
    </Action>
  );
}

export function ProtocolsPage() {
  const filters = useFilters(["q", "chain_id", "category", "confidence"] as const);
  const { q, category, confidence } = filters.values;
  const chain_id = filters.values.chain_id ? Number(filters.values.chain_id) : undefined;
  const chainOptions = useChainOptions();
  const protocols = useList(["protocols", q, chain_id, category, confidence], (cursor) =>
    unwrap(api.GET("/api/v1/protocols", { params: { query: { q, chain_id, category, confidence, cursor } } })),
  );
  return (
    <Page title="Protocols" actions={<RecordProtocol />}>
      <FilterBar filters={filters}>
        <TextFilter filters={filters} name="q" label="Name" />
        <SelectFilter filters={filters} name="chain_id" label="Chain" options={chainOptions} />
        <TextFilter filters={filters} name="category" label="Category (exact)" />
        <SelectFilter filters={filters} name="confidence" label="Confidence" options={CONFIDENCE} />
      </FilterBar>
      <Loaded
        query={protocols}
        what="protocols"
        isEmpty={(data) => data.items.length === 0}
        empty={filters.active ? "No protocol matches." : "No protocol is stored."}
      >
        {(data) => (
          <Table
            label="Protocols"
            rows={data.items}
            rowKey={(p) => p.id}
            columns={[
              { head: "Protocol", cell: (p) => <Link to={`/protocols/${p.id}`}>{p.name}</Link> },
              { head: "Category", cell: (p) => words(p.category) },
              { head: "Confidence", cell: (p) => `${words(p.confidence)} (${p.confidence_score})` },
              { head: "Assessed by", cell: (p) => words(p.confidence_origin) },
              { head: "First seen", cell: (p) => <When at={p.first_seen_at} short /> },
              { head: "Last seen", cell: (p) => <When at={p.last_seen_at} /> },
            ]}
          />
        )}
      </Loaded>
      <ListEnd query={protocols} />
    </Page>
  );
}

/** Who saw what, when, with which method. Nothing is merged or smoothed over. */
export function Observations({ rows, label }: { rows: Schemas["ObservationOut"][]; label: string }) {
  return (
    <Table
      label={label}
      rows={rows}
      rowKey={(o) => o.id}
      columns={[
        { head: "Observed", cell: (o) => <When at={o.observed_at} /> },
        { head: "Method", cell: (o) => words(o.method) },
        { head: "Kind of evidence", cell: (o) => words(o.evidence_class) },
        { head: "Source", cell: (o) => o.provider_id ?? o.source_component_id },
        { head: "Block", cell: (o) => o.block_number ?? "", number: true },
        {
          head: "Content",
          cell: (o) => (
            <>
              {o.retracted && (
                <Status code="retracted" tone="warn">
                  Withdrawn
                </Status>
              )}
              <Json value={o.claim} label="Claim" />
              <Json value={o.evidence} label="Evidence" />
            </>
          ),
        },
      ]}
    />
  );
}

export function ProtocolPage() {
  const id = useParams().id ?? "";
  const protocol = useQuery({
    queryKey: ["protocol", id],
    queryFn: () => unwrap(api.GET("/api/v1/protocols/{protocol_id}", { params: { path: { protocol_id: id } } })),
  });
  const contracts = useList(["candidates", "protocol", id], (cursor) =>
    unwrap(api.GET("/api/v1/discovery/candidates", { params: { query: { protocol_id: id, cursor } } })),
  );
  const chains = useChains();
  const nameOf = (chainId: number) =>
    chains.data?.find((c) => c.chain.id === chainId)?.chain.name ?? `Chain ${chainId}`;
  return (
    <Page title={protocol.data?.protocol.name ?? "Protocol"} kicker={<Link to="/protocols">Protocols</Link>}>
      <Loaded query={protocol} what="protocol">
        {({ protocol: p, ...data }) => (
          <Panel
            title="Identity"
            note="Confidence says how well the record is supported. It says nothing about security."
          >
            <Facts
              rows={[
                ["Category", p.category && words(p.category)],
                ["Chains", <Chips key="c" items={data.chain_ids.map(nameOf)} />],
                ["Confidence", `${words(p.confidence)} (${p.confidence_score})`],
                ["Assessed by", words(p.confidence_origin)],
                ["Factors", <Json key="b" value={data.confidence_basis} label="Show" />],
                ["Website", <External key="w" url={p.website_url} />],
                ["Documentation", <External key="d" url={p.docs_url} />],
                ["First seen", <When key="f" at={p.first_seen_at} />],
                ["Last seen", <When key="l" at={p.last_seen_at} />],
              ]}
            />
          </Panel>
        )}
      </Loaded>
      <Panel title="Contracts">
        <Loaded
          query={contracts}
          what="contracts"
          isEmpty={(data) => data.items.length === 0}
          empty="No contract is linked to this protocol."
        >
          {(data) => (
            <Table
              label="Contracts of this protocol"
              rows={data.items}
              rowKey={(c) => c.id}
              columns={[
                {
                  head: "Address",
                  cell: (c) => (
                    <Link to={`/contracts/${c.contract_id}`}>
                      <code>{c.address}</code>
                    </Link>
                  ),
                },
                { head: "Chain", cell: (c) => nameOf(c.chain_id) },
                { head: "Role", cell: (c) => c.role ?? "" },
                { head: "Review", cell: (c) => <Status code={c.review_status} /> },
                { head: "Confidence", cell: (c) => words(c.confidence) },
                { head: "Evidence", cell: (c) => <Link to={`/research/${c.id}`}>{words(c.evidence_type)}</Link> },
              ]}
            />
          )}
        </Loaded>
        <ListEnd query={contracts} />
      </Panel>
      <Panel title="Provenance">
        <Loaded
          query={protocol}
          what="observations"
          isEmpty={(data) => data.evidence.length === 0}
          empty="No observation is stored."
        >
          {(data) => <Observations label="Observations of this protocol" rows={data.evidence} />}
        </Loaded>
      </Panel>
    </Page>
  );
}
