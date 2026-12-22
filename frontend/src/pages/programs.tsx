import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router";
import { api, ApiError, unwrap, type Schemas } from "../api/client";
import { words } from "../labels";
import { useMe } from "../session";
import { External, Facts, Hash, Notice, Page, Panel, Person, Status, When } from "../ui/basics";
import { Action, AreaField, ReasonField, SelectField, TextField, type Fields } from "../ui/forms";
import { Loaded } from "../ui/query";
import { Table } from "../ui/table";

type Row = Schemas["ProgramRowOut"];
type Version = Schemas["PolicyDetailOut"];
type Testing = "permitted" | "forbidden" | "not_stated";
const TESTING = ["permitted", "forbidden", "not_stated"];

function Attention({ row }: { row: Row }) {
  return (
    <ul className="plain-list">
      {row.attention.map((code) => (
        <li key={code}>
          <Status code={code} />
        </li>
      ))}
    </ul>
  );
}

export function ProgramsPage() {
  const programs = useQuery({ queryKey: ["programs"], queryFn: () => unwrap(api.GET("/api/v1/programs")) });
  const navigate = useNavigate();
  return (
    <Page
      title="Programmes"
      actions={
        <Action
          label="Add a programme"
          permission="scope.record"
          intro="The programme only. Its rules are recorded as a version afterwards."
          run={(fields) =>
            unwrap(
              api.POST("/api/v1/programs", {
                body: {
                  slug: fields.text("slug"),
                  name: fields.text("name"),
                  operator: fields.text("operator"),
                  platform: fields.pick<Schemas["ProgramIn"]["platform"]>("platform"),
                },
              }),
            )
          }
          onDone={(program) => void navigate(`/programs/${program.id}`)}
        >
          <TextField name="name" label="Name" />
          <TextField name="slug" label="Short name" hint="Lower-case letters, digits and hyphens" />
          <TextField name="operator" label="Operator" />
          <SelectField
            name="platform"
            label="Platform"
            options={["self_hosted", "cantina", "immunefi", "hackerone", "other"]}
          />
        </Action>
      }
    >
      <p className="note">
        Rules permit something only after a lead has compared them with the official page, and only while somebody
        checks that page every seven days. Unknown or old rules permit nothing.
      </p>
      <Panel title="Recorded programmes">
        <Loaded
          query={programs}
          what="programmes"
          isEmpty={(data) => data.length === 0}
          empty="No programme is recorded, so every contract has an unknown scope."
        >
          {(data) => (
            <Table
              label="Recorded programmes"
              rows={data}
              rowKey={(row) => row.id}
              columns={[
                { head: "Programme", cell: (r) => <Link to={`/programs/${r.id}`}>{r.name}</Link> },
                { head: "State", cell: (r) => <Attention row={r} /> },
                { head: "Rules", cell: (r) => (r.version ? `Version ${r.version}` : "None") },
                {
                  head: "Assets",
                  cell: (r) => `${r.eligible_assets} eligible, ${r.excluded_assets} excluded`,
                },
                { head: "Official page last checked", cell: (r) => <When at={r.last_checked_at} /> },
                { head: "Next check due", cell: (r) => (r.check_due_at ? <When at={r.check_due_at} /> : "") },
                { head: "Official page", cell: (r) => <External url={r.source_url}>Open</External> },
              ]}
            />
          )}
        </Loaded>
      </Panel>
      <Catalogue />
    </Page>
  );
}

/** Files that were prepared by hand. They permit nothing, whether they are imported or not. */
function Catalogue() {
  const catalogue = useQuery({
    queryKey: ["program-catalog"],
    queryFn: () => unwrap(api.GET("/api/v1/program-catalog")),
  });
  const navigate = useNavigate();
  return (
    <Panel
      title="Prepared files, waiting for a person"
      note="Facts copied by hand from official pages. An import stores a pending version. Whoever imports it cannot approve it."
    >
      <Loaded
        query={catalogue}
        what="prepared files"
        isEmpty={(data) => data.length === 0}
        empty="No file is prepared."
      >
        {(data) => (
          <Table
            label="Prepared files"
            rows={data}
            rowKey={(entry) => entry.slug}
            columns={[
              {
                head: "Programme",
                cell: (e) => (e.program_id ? <Link to={`/programs/${e.program_id}`}>{e.name}</Link> : e.name),
              },
              {
                head: "State",
                cell: (e) =>
                  e.stored_version === null ? (
                    <Status code="PENDING_REVIEW">Not imported, not reviewed</Status>
                  ) : (
                    <Status code={e.stored_status ?? ""}>
                      Version {e.stored_version}: {words(e.stored_status).toLowerCase()}
                    </Status>
                  ),
              },
              { head: "Assets", cell: (e) => `${e.eligible_assets} eligible, ${e.excluded_assets} excluded` },
              { head: "Page read", cell: (e) => <When at={e.checked_at} /> },
              {
                head: "Can be imported until",
                cell: (e) =>
                  e.importable ? (
                    <When at={e.importable_until} />
                  ) : (
                    <Status code="STALE">Too old; read the page again</Status>
                  ),
              },
              { head: "Official page", cell: (e) => <External url={e.source_url}>Open</External> },
              {
                head: "Action",
                cell: (e) =>
                  e.importable && e.stored_version === null ? (
                    <Action
                      label="Import as pending"
                      permission="scope.record"
                      intro="This does not approve anything. Another person, a lead, has to decide."
                      run={() =>
                        unwrap(
                          api.POST("/api/v1/program-catalog/{slug}/imports", { params: { path: { slug: e.slug } } }),
                        )
                      }
                      onDone={(detail) => void navigate(`/programs/${detail.program.id}`)}
                    />
                  ) : null,
              },
            ]}
          />
        )}
      </Loaded>
    </Panel>
  );
}

export function ProgramPage() {
  const id = useParams().id ?? "";
  const program = useQuery({
    queryKey: ["program", id],
    queryFn: () => unwrap(api.GET("/api/v1/programs/{program_id}", { params: { path: { program_id: id } } })),
  });
  return (
    <Page title={program.data?.program.name ?? "Programme"} kicker={<Link to="/programs">Programmes</Link>}>
      <Loaded query={program} what="programme">
        {({ program: p, policies }) => (
          <>
            <Panel title="Programme">
              <Facts
                rows={[
                  ["Operator", p.operator],
                  ["Platform", words(p.platform)],
                  ["Added by", <Person key="c" id={p.created_by} />],
                  ["Added", <When key="w" at={p.created_at} />],
                ]}
              />
              <RecordVersion programId={p.id} previous={policies[0]} />
            </Panel>
            {policies.length === 0 && (
              <Notice tone="warn" title="No rules are recorded">
                Nothing is in scope until a version of the rules is recorded and approved.
              </Notice>
            )}
            {policies.map((version, index) => (
              <VersionPanel key={version.policy.id} version={version} open={index === 0} />
            ))}
          </>
        )}
      </Loaded>
    </Page>
  );
}

function VersionPanel({ version, open }: { version: Version; open: boolean }) {
  const { policy } = version;
  const live = policy.status === "pending" || policy.status === "approved";
  return (
    <Panel title={`Rules, version ${policy.version}`} aside={<Status code={policy.status} />}>
      {policy.status === "pending" && (
        <Notice tone="warn" title="Waiting for human review">
          These rules permit nothing. A lead who did not record them has to compare them with the official page.
        </Notice>
      )}
      {live && version.stale_reason && (
        <Notice tone="warn" title="These rules are stale and permit nothing">
          {version.stale_reason}
        </Notice>
      )}
      {policy.status === "withdrawn" && (
        <Notice tone="bad" title="Withdrawn">
          <Person id={policy.withdrawn_by} />: {policy.withdrawn_reason}
        </Notice>
      )}
      {live && <Decisions version={version} />}
      <details className="raw" open={open}>
        <summary>Content of version {policy.version}</summary>
        <Rules version={version} />
      </details>
    </Panel>
  );
}

function Rules({ version }: { version: Version }) {
  const { policy, assets, checks, changes } = version;
  return (
    <>
      <Facts
        rows={[
          ["Official page", <External key="u" url={policy.source_url} />],
          ["Version on the page", policy.source_version],
          ["Page last found unchanged", <When key="l" at={version.last_checked_at} />],
          ["Next check due", <When key="d" at={version.check_due_at} />],
          ["Valid until", <When key="v" at={policy.valid_until} />],
          ["Programme is", words(policy.program_status)],
          ["Summary", policy.summary],
          ["Local tests", <Status key="lt" code={policy.local_testing} />],
          ["Fork tests", <Status key="ft" code={policy.fork_testing} />],
          ["Test networks", <Status key="tt" code={policy.testnet_testing} />],
          ["Main network", <Status key="mt" code={policy.mainnet_testing} />],
          policy.testing_notes ? ["Notes on testing", policy.testing_notes] : null,
          ["Accepted", policy.accepted_classes.join("; ")],
          ["Excluded", policy.excluded_classes.join("; ")],
          ["Disclosure channel", policy.disclosure_channel],
          ["Disclosure rules", policy.disclosure_rules],
          policy.notes ? ["Notes", policy.notes] : null,
          ["Recorded by", <Person key="p" id={policy.created_by} />],
          ["Came from", policy.origin === "catalog" ? "Prepared file" : "Entered by a person"],
          ["Hash", <Hash key="h" value={policy.content_sha256} />],
        ]}
      />
      {policy.severity_rules.length > 0 && (
        <>
          <h3>Severity levels of the programme</h3>
          <dl className="facts">
            {policy.severity_rules.map((rule) => (
              <div key={String(rule.level)}>
                <dt>{String(rule.level)}</dt>
                <dd>{String(rule.criteria)}</dd>
              </div>
            ))}
          </dl>
        </>
      )}
      <h3>Assets</h3>
      <Table
        label={`Assets of version ${policy.version}`}
        rows={assets.map((asset, index) => ({ ...asset, index }))}
        rowKey={(asset) => String(asset.index)}
        columns={[
          { head: "Asset", cell: (a) => a.label },
          {
            head: "Rule",
            cell: (a) => (
              <Status code={a.in_scope ? "eligible" : "excluded"} tone={a.in_scope ? "good" : "bad"}>
                {a.in_scope ? "Eligible" : "Excluded"}
              </Status>
            ),
          },
          { head: "Kind", cell: (a) => words(a.asset_type) },
          { head: "Chain", cell: (a) => a.chain_id ?? "", number: true },
          { head: "Address or name", cell: (a) => <code className="hash">{a.address ?? a.identifier}</code> },
          { head: "Where the page says so", cell: (a) => a.source_note },
        ]}
      />
      {changes.length > 0 && (
        <>
          <h3>Changed since the version before</h3>
          <ul>
            {changes.map((change) => (
              <li key={change}>{change}</li>
            ))}
          </ul>
        </>
      )}
      <h3>Checks of the official page</h3>
      {checks.length === 0 ? (
        <p className="none">Not checked again since it was recorded.</p>
      ) : (
        <Table
          label={`Checks of version ${policy.version}`}
          rows={checks}
          rowKey={(check) => check.id}
          columns={[
            { head: "Checked", cell: (c) => <When at={c.checked_at} /> },
            { head: "Result", cell: (c) => <Status code={c.outcome} /> },
            { head: "Who", cell: (c) => <Person id={c.checked_by} /> },
            { head: "Note", cell: (c) => c.note },
          ]}
        />
      )}
    </>
  );
}

function Decisions({ version }: { version: Version }) {
  const { policy } = version;
  const me = useMe();
  const params = { path: { policy_id: policy.id } };
  return (
    <div className="buttons">
      {policy.status === "pending" &&
        (policy.created_by === me.user.id ? (
          <p className="note">You recorded this version, so another lead has to decide.</p>
        ) : (
          <Action
            label="Decide"
            permission="scope.approve"
            intro="Open the official page and compare every asset and rule first. An approval lets Sentinel rely on them."
            run={(fields) =>
              unwrap(
                api.POST("/api/v1/program-policies/{policy_id}/decision", {
                  params,
                  body: {
                    decision: fields.pick<"approved" | "rejected">("decision"),
                    reason: fields.text("reason"),
                  },
                }),
              )
            }
          >
            <SelectField
              name="decision"
              label="Decision"
              options={[
                ["approved", "Approve"],
                ["rejected", "Reject"],
              ]}
            />
            <ReasonField hint="Say what you compared. It goes into the audit log." />
          </Action>
        ))}
      <Action
        label="Record a check of the page"
        permission="scope.record"
        intro="Open the official page now. “Changed” ends this version at once."
        run={(fields) =>
          unwrap(
            api.POST("/api/v1/program-policies/{policy_id}/checks", {
              params,
              body: {
                outcome: fields.pick<"unchanged" | "changed" | "unreachable">("outcome"),
                checked_at: new Date().toISOString(),
                note: fields.text("note"),
              },
            }),
          )
        }
      >
        <SelectField name="outcome" label="The page is" options={["unchanged", "changed", "unreachable"]} />
        <AreaField name="note" label="Note" />
      </Action>
      <Action
        label="Withdraw"
        permission="scope.record"
        danger
        intro="Ends this version. Versions before it do not come back."
        run={(fields) =>
          unwrap(
            api.POST("/api/v1/program-policies/{policy_id}/withdrawal", {
              params,
              body: { reason: fields.text("reason") },
            }),
          )
        }
      >
        <ReasonField />
      </Action>
    </div>
  );
}

const SEPARATOR = " | ";

function assetLine(a: Schemas["AssetOut"]): string {
  const rule = a.in_scope ? "eligible" : "excluded";
  return [rule, a.asset_type, a.label, a.chain_id ?? "-", a.address ?? a.identifier, a.source_note].join(SEPARATOR);
}

function parseAsset(line: string): Schemas["AssetIn"] {
  const [rule = "", type = "", label = "", chain = "", place = "", ...note] = line
    .split("|")
    .map((part) => part.trim());
  if (!["eligible", "excluded"].includes(rule) || !place) {
    throw new ApiError(422, "INVALID_INPUT", `This asset line is incomplete: ${line}`);
  }
  const onChain = type === "contract_address";
  return {
    type: type as Schemas["AssetIn"]["type"],
    in_scope: rule === "eligible",
    label,
    chain_id: onChain ? Number(chain) : null,
    address: onChain ? place : null,
    identifier: onChain ? null : place,
    source_note: note.join(" | "),
  };
}

function parseLevel(line: string): Schemas["SeverityRule"] {
  const at = line.indexOf(":");
  return { level: line.slice(0, at < 0 ? undefined : at).trim(), criteria: at < 0 ? "" : line.slice(at + 1).trim() };
}

function policyFrom(fields: Fields): Schemas["PolicyIn"] {
  return {
    source_url: fields.text("source_url"),
    source_version: fields.optional("source_version"),
    checked_at: new Date(fields.text("checked_at")).toISOString(),
    valid_until: new Date(`${fields.text("valid_until")}T00:00:00Z`).toISOString(),
    program_status: fields.pick<Schemas["PolicyIn"]["program_status"]>("program_status"),
    summary: fields.text("summary"),
    accepted_classes: fields.lines("accepted_classes"),
    excluded_classes: fields.lines("excluded_classes"),
    local_testing: fields.pick<Testing>("local_testing"),
    fork_testing: fields.pick<Testing>("fork_testing"),
    testnet_testing: fields.pick<Testing>("testnet_testing"),
    mainnet_testing: fields.pick<Testing>("mainnet_testing"),
    testing_notes: fields.text("testing_notes"),
    severity_rules: fields.lines("severity_rules").map(parseLevel),
    severity_notes: fields.text("severity_notes"),
    disclosure_channel: fields.text("disclosure_channel"),
    disclosure_rules: fields.text("disclosure_rules"),
    notes: fields.text("notes"),
    assets: fields.lines("assets").map(parseAsset),
  };
}

/** Starts from the newest version, so that only differences have to be typed. The two dates are always new. */
function RecordVersion({ programId, previous }: { programId: string; previous: Version | undefined }) {
  const old = previous?.policy;
  return (
    <Action
      label={old ? "Record a new version" : "Record the rules"}
      permission="scope.record"
      intro="Write down what the official page says. “Not stated” is an answer. The version stays pending until another person approves it. Amounts of money are not recorded."
      run={(fields) =>
        unwrap(
          api.POST("/api/v1/programs/{program_id}/policies", {
            params: { path: { program_id: programId } },
            body: policyFrom(fields),
          }),
        )
      }
      doneText="Stored as pending."
    >
      <TextField name="source_url" label="Official page" type="url" defaultValue={old?.source_url} />
      <TextField
        name="source_version"
        label="Version or date on the page"
        required={false}
        defaultValue={old?.source_version ?? undefined}
      />
      <TextField name="checked_at" label="When you read it (your local time)" type="datetime-local" />
      <TextField name="valid_until" label="Valid until" type="date" hint="At most 90 days after reading" />
      <SelectField
        name="program_status"
        label="The programme is"
        options={["active", "paused", "closed", "not_stated"]}
        defaultValue={old?.program_status}
      />
      <AreaField name="summary" label="Summary" defaultValue={old?.summary} />
      <SelectField name="local_testing" label="Local tests" options={TESTING} defaultValue={old?.local_testing} />
      <SelectField name="fork_testing" label="Fork tests" options={TESTING} defaultValue={old?.fork_testing} />
      <SelectField name="testnet_testing" label="Test networks" options={TESTING} defaultValue={old?.testnet_testing} />
      <SelectField name="mainnet_testing" label="Main network" options={TESTING} defaultValue={old?.mainnet_testing} />
      <AreaField name="testing_notes" label="Notes on testing" required={false} defaultValue={old?.testing_notes} />
      <AreaField
        name="accepted_classes"
        label="Accepted classes, one per line"
        required={false}
        defaultValue={old?.accepted_classes.join("\n")}
      />
      <AreaField
        name="excluded_classes"
        label="Excluded classes, one per line"
        required={false}
        defaultValue={old?.excluded_classes.join("\n")}
      />
      <AreaField
        name="severity_rules"
        label="Severity levels, one per line"
        hint="Level: what the page says about it"
        required={false}
        defaultValue={old?.severity_rules.map((r) => `${String(r.level)}: ${String(r.criteria)}`).join("\n")}
      />
      <AreaField name="severity_notes" label="Notes on severity" required={false} defaultValue={old?.severity_notes} />
      <AreaField name="disclosure_channel" label="Disclosure channel" defaultValue={old?.disclosure_channel} />
      <AreaField name="disclosure_rules" label="Disclosure rules" defaultValue={old?.disclosure_rules} />
      <AreaField name="notes" label="Notes" required={false} defaultValue={old?.notes} />
      <AreaField
        name="assets"
        label="Assets, one per line"
        rows={8}
        hint="eligible or excluded | contract_address, repository, domain or other | name | chain id or - | address or identifier | where the page says so"
        defaultValue={previous?.assets.map(assetLine).join("\n")}
      />
    </Action>
  );
}
