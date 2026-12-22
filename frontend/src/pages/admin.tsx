import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router";
import { api, unwrap, type Schemas } from "../api/client";
import { words } from "../labels";
import { External, Facts, Json, Notice, Page, Panel, Person, Status, When } from "../ui/basics";
import { Action, AreaField, SelectField, TextField } from "../ui/forms";
import { ListEnd, Loaded, useList } from "../ui/query";
import { FilterBar, SelectFilter, Table, TextFilter, useFilters } from "../ui/table";

const LICENCE_STATUS = [
  ...["ALLOWED", "ALLOWED_WITH_OBLIGATIONS", "REQUIRES_PAID_PLAN"],
  ...["REQUIRES_AGREEMENT", "REVIEW_REQUIRED", "PROHIBITED"],
];
const REVIEW_TYPES = [
  ...["operator_acknowledgement", "legal_review", "paid_plan"],
  ...["written_consent", "licence_purchase", "data_processing_agreement"],
];
const tone = (status: string) => (status.startsWith("ALLOWED") ? "good" : status === "PROHIBITED" ? "bad" : "warn");

export function CompliancePage() {
  const filters = useFilters(["status", "q"] as const);
  const { status, q } = filters.values;
  const components = useQuery({
    queryKey: ["components", status],
    queryFn: () => unwrap(api.GET("/api/v1/compliance/components", { params: { query: { status } } })),
  });
  const needle = q?.toLowerCase();
  return (
    <Page title="Licences">
      <p className="note">
        Every tool, library, provider and data source, with the terms that were read. What is not listed may not be
        used.
      </p>
      <FilterBar filters={filters}>
        <TextFilter filters={filters} name="q" label="Name or id" />
        <SelectFilter filters={filters} name="status" label="Commercial use" options={LICENCE_STATUS} />
      </FilterBar>
      <Loaded query={components} what="components" isEmpty={(d) => d.length === 0} empty="No component matches.">
        {(data) => {
          const rows = data.filter((c) => !needle || `${c.id} ${c.name}`.toLowerCase().includes(needle));
          return (
            <>
              <Table
                label="Components"
                rows={rows}
                rowKey={(c) => c.id}
                columns={[
                  {
                    head: "Component",
                    cell: (c) => <Link to={`/admin/compliance/${encodeURIComponent(c.id)}`}>{c.name}</Link>,
                  },
                  { head: "Kind", cell: (c) => words(c.kind) },
                  { head: "Licence", cell: (c) => c.licence_spdx ?? "" },
                  {
                    head: "Commercial use",
                    cell: (c) => <Status code={c.commercial_status} tone={tone(c.commercial_status)} />,
                  },
                  {
                    head: "Personal research",
                    cell: (c) =>
                      c.personal_status ? (
                        <Status code={c.personal_status} tone={tone(c.personal_status)} />
                      ) : (
                        "As commercial"
                      ),
                  },
                  { head: "Checked", cell: (c) => c.checked_at ?? "" },
                ]}
              />
              <p className="list-end">
                {rows.length} of {data.length} components shown.
              </p>
            </>
          );
        }}
      </Loaded>
    </Page>
  );
}

export function ComponentPage() {
  const id = useParams().id ?? "";
  const params = { path: { component_id: id } };
  const component = useQuery({
    queryKey: ["component", id],
    queryFn: () => unwrap(api.GET("/api/v1/compliance/components/{component_id}", { params })),
  });
  return (
    <Page title={component.data?.name ?? "Component"} kicker={<Link to="/admin/compliance">Licences</Link>}>
      <Loaded query={component} what="component">
        {(c) => (
          <>
            <Panel title="Terms" aside={<Status code={c.commercial_status} tone={tone(c.commercial_status)} />}>
              <Facts
                rows={[
                  ["Id", <code key="i">{c.id}</code>],
                  ["Licence", c.licence_spdx],
                  ["Personal research", c.personal_status ? words(c.personal_status) : "Same as commercial use"],
                  ["Terms", <External key="t" url={c.terms_url} />],
                  ["Project", <External key="u" url={c.upstream_url} />],
                  ["Obligations", <Json key="o" value={c.obligations} label="Show" />],
                  ["For personal research", <Json key="p" value={c.personal_obligations} label="Show" />],
                  ["Purposes", <Json key="pu" value={c.purposes} label="Show" />],
                  ["Checked", c.checked_at],
                ]}
              />
            </Panel>
            <Panel title="Recorded reviews">
              {c.reviews.length === 0 ? (
                <p className="empty">No review is recorded.</p>
              ) : (
                <Table
                  label="Recorded reviews"
                  rows={c.reviews}
                  rowKey={(r) => r.id}
                  columns={[
                    { head: "Type", cell: (r) => words(r.review_type) },
                    { head: "Reference", cell: (r) => r.reference },
                    { head: "Note", cell: (r) => r.scope_note },
                    { head: "Valid", cell: (r) => `${r.valid_from} to ${r.valid_until ?? "further notice"}` },
                    { head: "By", cell: (r) => <Person id={r.recorded_by} /> },
                  ]}
                />
              )}
              <Action
                label="Record a review"
                permission="compliance.manage"
                intro="This can allow a component that is blocked now. Record only what you can show."
                run={(fields) =>
                  unwrap(
                    api.POST("/api/v1/compliance/components/{component_id}/reviews", {
                      params,
                      body: {
                        review_type:
                          fields.pick<Schemas["sentinel__api__schemas__ReviewIn"]["review_type"]>("review_type"),
                        reference: fields.text("reference"),
                        scope_note: fields.text("scope_note"),
                        valid_from: fields.text("valid_from"),
                        valid_until: fields.optional("valid_until"),
                      },
                    }),
                  )
                }
              >
                <SelectField name="review_type" label="Type" options={REVIEW_TYPES} />
                <TextField name="reference" label="Reference" hint="Document, contract number or message" />
                <AreaField name="scope_note" label="What it covers" />
                <TextField name="valid_from" label="Valid from" type="date" />
                <TextField name="valid_until" label="Valid until" type="date" required={false} />
              </Action>
            </Panel>
          </>
        )}
      </Loaded>
    </Page>
  );
}

export function AuditPage() {
  const filters = useFilters(["action"] as const);
  const { action } = filters.values;
  const events = useList(["audit", action], async (cursor) => {
    const query = { action, cursor: cursor ? Number(cursor) : undefined };
    return unwrap(api.GET("/api/v1/audit-events", { params: { query } }));
  });
  const verify = useQuery({
    queryKey: ["audit-verify"],
    enabled: false,
    queryFn: () => unwrap(api.GET("/api/v1/audit-events/verify")),
  });
  return (
    <Page title="Audit log">
      <Panel title="Integrity" note="Every entry carries a hash of the one before, so a later change is visible.">
        <button type="button" disabled={verify.isFetching} onClick={() => void verify.refetch()}>
          {verify.isFetching ? "Checking…" : "Check the whole log"}
        </button>
        {(verify.data ?? verify.error) && (
          <Loaded query={verify} what="result">
            {(data) =>
              data.ok === true ? (
                <Notice tone="good" title={`All ${String(data.checked)} entries are intact`} />
              ) : (
                <Notice tone="bad" title={`The log was changed at entry ${String(data.first_bad_id)}`} alert />
              )
            }
          </Loaded>
        )}
      </Panel>
      <FilterBar filters={filters}>
        <TextFilter filters={filters} name="action" label="Action (exact)" hint="scope.approved" />
      </FilterBar>
      <Loaded query={events} what="entries" isEmpty={(d) => d.items.length === 0} empty="No entry matches.">
        {(data) => (
          <Table
            label="Audit log"
            rows={data.items}
            rowKey={(e) => String(e.id)}
            columns={[
              { head: "Time", cell: (e) => <When at={e.occurred_at} short /> },
              { head: "Who", cell: (e) => (e.actor_id ? <Person id={e.actor_id} /> : words(e.actor_type)) },
              { head: "Action", cell: (e) => <code>{e.action}</code> },
              {
                head: "Object",
                cell: (e) => (
                  <>
                    {words(e.object_type)} <code className="hash">{e.object_id}</code>
                  </>
                ),
              },
              { head: "Details", cell: (e) => <Json value={e.details} label="Show" /> },
            ]}
          />
        )}
      </Loaded>
      <ListEnd query={events} />
    </Page>
  );
}

export function UsersPage() {
  const users = useQuery({ queryKey: ["users"], queryFn: () => unwrap(api.GET("/api/v1/admin/users")) });
  return (
    <Page
      title="Users"
      actions={
        <Action
          label="Add a user"
          permission="users.manage"
          run={(fields) =>
            unwrap(
              api.POST("/api/v1/admin/users", {
                body: {
                  username: fields.text("username"),
                  display_name: fields.text("display_name"),
                  role: fields.pick<Schemas["CreateUserRequest"]["role"]>("role"),
                  password: fields.data.get("password") as string,
                },
              }),
            )
          }
          doneText="User added."
        >
          <TextField name="username" label="User name" autoComplete="off" />
          <TextField name="display_name" label="Name shown to others" />
          <SelectField name="role" label="Role" options={["viewer", "analyst", "lead", "admin"]} />
          <TextField name="password" label="First password" type="password" autoComplete="new-password" />
        </Action>
      }
    >
      <Loaded query={users} what="users" isEmpty={(d) => d.length === 0}>
        {(data) => (
          <Table
            label="Users"
            rows={data}
            rowKey={(u) => u.id}
            columns={[
              { head: "Name", cell: (u) => u.display_name },
              { head: "User name", cell: (u) => u.username },
              { head: "Role", cell: (u) => words(u.role) },
              {
                head: "State",
                cell: (u) => (
                  <Status code={u.is_active ? "active" : "disabled"}>{u.is_active ? "Active" : "Disabled"}</Status>
                ),
              },
              { head: "Last sign-in", cell: (u) => <When at={u.last_login_at} /> },
            ]}
          />
        )}
      </Loaded>
    </Page>
  );
}
