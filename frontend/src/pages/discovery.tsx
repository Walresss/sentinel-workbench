import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router";
import { api, unwrap } from "../api/client";
import { CONFIDENCE, words } from "../labels";
import { useChainOptions } from "../system";
import { Chips, ContractLink, Facts, Hash, Json, Notice, Page, Panel, Person, Status, When } from "../ui/basics";
import { Action, ReasonField, SelectField, TextField } from "../ui/forms";
import { ListEnd, Loaded, useList } from "../ui/query";
import { FilterBar, SelectFilter, Table, useFilters } from "../ui/table";
import { Observations } from "./explore";
import { JOB_COLUMNS } from "./jobs";

const DECISIONS = [
  ["approved", "Approve"],
  ["rejected", "Reject"],
] as const;

// --- candidates: links between protocols and contracts ---------------------------------------------------------------

export function ResearchPage() {
  const filters = useFilters(["chain_id", "confidence"] as const);
  const { confidence } = filters.values;
  const chain_id = filters.values.chain_id ? Number(filters.values.chain_id) : undefined;
  const chainOptions = useChainOptions();
  const summary = useQuery({
    queryKey: ["discovery-summary"],
    queryFn: () => unwrap(api.GET("/api/v1/discovery/summary")),
  });
  const candidates = useList(["candidates", chain_id, confidence], (cursor) =>
    unwrap(api.GET("/api/v1/discovery/candidates", { params: { query: { chain_id, confidence, cursor } } })),
  );
  return (
    <Page title="Candidates">
      <p className="note">Each row links a contract to a protocol and says how well that link is supported.</p>
      <Loaded query={summary} what="discovery state">
        {(data) => (
          <Notice
            tone={data.live_onchain_discovery ? "active" : "warn"}
            title={data.live_onchain_discovery ? "Discovery reads the chain" : "Discovery does not read the chain now"}
          >
            {data.note}
          </Notice>
        )}
      </Loaded>
      <FilterBar filters={filters}>
        <SelectFilter filters={filters} name="chain_id" label="Chain" options={chainOptions} />
        <SelectFilter filters={filters} name="confidence" label="Confidence" options={CONFIDENCE} />
      </FilterBar>
      <Loaded
        query={candidates}
        what="candidates"
        isEmpty={(data) => data.items.length === 0}
        empty={filters.active ? "No candidate matches." : "No candidate is stored."}
      >
        {(data) => (
          <Table
            label="Candidates"
            rows={data.items}
            rowKey={(c) => c.id}
            columns={[
              {
                head: "Protocol",
                cell: (c) => <Link to={`/research/${c.id}`}>{c.protocol_name}</Link>,
              },
              {
                head: "Contract",
                cell: (c) => <ContractLink id={c.contract_id} chainId={c.chain_id} address={c.address} />,
              },
              { head: "Evidence", cell: (c) => words(c.evidence_type) },
              { head: "Confidence", cell: (c) => `${words(c.confidence)} (${c.confidence_score})` },
              { head: "Review", cell: (c) => <Status code={c.review_status} /> },
              { head: "May be researched", cell: (c) => <Status code={c.research_eligibility} /> },
              { head: "Last verified", cell: (c) => <When at={c.last_verified_at} /> },
            ]}
          />
        )}
      </Loaded>
      <ListEnd query={candidates} />
    </Page>
  );
}

export function CandidatePage() {
  const id = useParams().id ?? "";
  const path = { candidate_id: id };
  const candidate = useQuery({
    queryKey: ["candidate", id],
    queryFn: () => unwrap(api.GET("/api/v1/discovery/candidates/{candidate_id}", { params: { path } })),
  });
  return (
    <Page title="Candidate" kicker={<Link to="/research">Candidates</Link>}>
      <Loaded query={candidate} what="candidate">
        {({ candidate: c, provenance }) => (
          <>
            <Panel title="Link" aside={<Status code={c.review_status} />}>
              <Facts
                rows={[
                  [
                    "Protocol",
                    <Link key="p" to={`/protocols/${c.protocol_id}`}>
                      {c.protocol_name}
                    </Link>,
                  ],
                  ["Contract", <ContractLink key="c" id={c.contract_id} chainId={c.chain_id} address={c.address} />],
                  ["Role", c.role],
                  ["Evidence", words(c.evidence_type)],
                  ["Confidence", `${words(c.confidence)} (${c.confidence_score})`],
                  ["Factors", <Json key="b" value={c.confidence_basis} label="Show" />],
                  ["Assessed by", words(c.assessment_origin)],
                  ["May be researched", <Status key="e" code={c.research_eligibility} />],
                  ["Reason", c.eligibility_reason],
                  ["Code hash", <Hash key="h" value={c.code_hash} />],
                  ["First seen", <When key="f" at={c.first_discovered_at} />],
                  ["Last verified", <When key="l" at={c.last_verified_at} />],
                ]}
              />
              <Action
                label="Review this link"
                permission="discovery.review"
                run={(fields) =>
                  unwrap(
                    api.POST("/api/v1/discovery/candidates/{candidate_id}/review", {
                      params: { path },
                      body: {
                        decision: fields.pick<"confirmed" | "rejected">("decision"),
                        reason: fields.text("reason"),
                      },
                    }),
                  )
                }
              >
                <SelectField name="decision" label="Decision" options={["confirmed", "rejected"]} />
                <ReasonField />
              </Action>
            </Panel>
            <Panel title="Provenance">
              {provenance.length === 0 ? (
                <p className="empty">No observation is stored.</p>
              ) : (
                <Observations label="Observations" rows={provenance} />
              )}
            </Panel>
          </>
        )}
      </Loaded>
    </Page>
  );
}

// --- campaigns --------------------------------------------------------------------------------------------------------

export function CampaignsPage() {
  const campaigns = useQuery({
    queryKey: ["campaigns"],
    queryFn: () => unwrap(api.GET("/api/v1/campaigns")),
  });
  return (
    <Page title="Campaigns">
      <p className="note">
        A campaign repeats discovery within fixed limits. It runs only after a person has approved it.
      </p>
      <Loaded
        query={campaigns}
        what="campaigns"
        isEmpty={(data) => data.length === 0}
        empty="No campaign is stored. New campaigns are created through the API."
      >
        {(data) => (
          <Table
            label="Campaigns"
            rows={data}
            rowKey={(c) => c.id}
            columns={[
              { head: "Campaign", cell: (c) => <Link to={`/campaigns/${c.id}`}>{c.name}</Link> },
              { head: "Status", cell: (c) => <Status code={c.status} /> },
              { head: "Chains", cell: (c) => c.chains.join(", ") },
              { head: "Last run", cell: (c) => <When at={c.last_run_at} /> },
              { head: "Next run", cell: (c) => (c.next_run_at ? <When at={c.next_run_at} /> : "Not planned") },
              { head: "Approval ends", cell: (c) => (c.expires_at ? <When at={c.expires_at} /> : "") },
            ]}
          />
        )}
      </Loaded>
    </Page>
  );
}

export function CampaignPage() {
  const id = useParams().id ?? "";
  const params = { path: { campaign_id: id } };
  const campaign = useQuery({
    queryKey: ["campaign", id],
    queryFn: () => unwrap(api.GET("/api/v1/campaigns/{campaign_id}", { params })),
  });
  const jobs = useQuery({
    queryKey: ["campaign", id, "jobs"],
    queryFn: () => unwrap(api.GET("/api/v1/campaigns/{campaign_id}/jobs", { params })),
  });
  return (
    <Page title={campaign.data?.name ?? "Campaign"} kicker={<Link to="/campaigns">Campaigns</Link>}>
      <Loaded query={campaign} what="campaign">
        {(c) => (
          <Panel title="Policy" aside={<Status code={c.status} />} note={c.description}>
            <Facts
              rows={[
                ["Chains", c.chains.join(", ")],
                ["Methods", <Chips key="m" items={c.discovery_methods.map(words)} />],
                ["Permitted providers", <Chips key="p" items={c.provider_allowlist} />],
                ["Runs every", `${c.cadence_minutes} minutes`],
                ["Limits", <Json key="b" value={c.budgets} label="Show" />],
                ["Block ranges", <Json key="r" value={c.block_ranges} label="Show" />],
                ["Sources", <Json key="s" value={c.sources} label="Show" />],
                ["Policy revision", c.policy_revision],
                ["Approval ends", c.expires_at && <When key="e" at={c.expires_at} />],
                ["Last run", <When key="l" at={c.last_run_at} />],
                ["Created by", <Person key="cb" id={c.created_by} />],
              ]}
            />
            <div className="buttons">
              {c.status === "draft" && (
                <Action
                  label="Ask for approval"
                  permission="campaign.edit"
                  run={() => unwrap(api.POST("/api/v1/campaigns/{campaign_id}/submit", { params }))}
                />
              )}
              {c.status === "pending_approval" && (
                <Action
                  label="Decide"
                  permission="campaign.approve"
                  intro="The server refuses a decision by the author."
                  run={(fields) => {
                    const until = fields.optional("valid_until");
                    return unwrap(
                      api.POST("/api/v1/campaigns/{campaign_id}/approvals", {
                        params,
                        body: {
                          decision: fields.pick<"approved" | "rejected">("decision"),
                          valid_until: until && new Date(`${until}T00:00:00Z`).toISOString(),
                          reason: fields.text("reason"),
                        },
                      }),
                    );
                  }}
                >
                  <SelectField name="decision" label="Decision" options={DECISIONS.map(([v, l]) => [v, l])} />
                  <TextField name="valid_until" label="Valid until" type="date" required={false} />
                  <ReasonField />
                </Action>
              )}
              {c.status === "active" && (
                <>
                  <Action
                    label="Run now"
                    permission="campaign.edit"
                    run={() => unwrap(api.POST("/api/v1/campaigns/{campaign_id}/runs", { params }))}
                  />
                  <Action
                    label="Pause"
                    permission="campaign.edit"
                    run={(fields) =>
                      unwrap(
                        api.POST("/api/v1/campaigns/{campaign_id}/pause", {
                          params,
                          body: { reason: fields.text("reason") },
                        }),
                      )
                    }
                  >
                    <ReasonField />
                  </Action>
                </>
              )}
              {c.status === "paused" && (
                <Action
                  label="Resume"
                  permission="campaign.edit"
                  run={() => unwrap(api.POST("/api/v1/campaigns/{campaign_id}/resume", { params }))}
                />
              )}
            </div>
          </Panel>
        )}
      </Loaded>
      <Panel title="Recent jobs">
        <Loaded query={jobs} what="jobs" isEmpty={(data) => data.length === 0} empty="This campaign has not run.">
          {(data) => <Table label="Jobs" columns={JOB_COLUMNS} rows={data} rowKey={(job) => job.id} />}
        </Loaded>
      </Panel>
    </Page>
  );
}
