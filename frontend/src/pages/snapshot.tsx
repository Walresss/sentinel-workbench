import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { api, fetchText, unwrap, type Schemas } from "../api/client";
import { words } from "../labels";
import { useExecution } from "../system";
import { Chips, count, External, Facts, Hash, Json, Notice, Page, Panel, Person, Status, When } from "../ui/basics";
import { Action, AreaField, SelectField, TextField } from "../ui/forms";
import { Loaded } from "../ui/query";
import { Table } from "../ui/table";
import { AiRuns, Proposals } from "./ai";
import { RUN_COLUMNS } from "./analysis";

type Detail = Schemas["SnapshotDetailOut"];

export function SnapshotPage() {
  const { id = "", sid = "" } = useParams();
  const path = { snapshot_id: sid };
  const snapshot = useQuery({
    queryKey: ["snapshot", sid],
    queryFn: () => unwrap(api.GET("/api/v1/snapshots/{snapshot_id}", { params: { path } })),
  });
  return (
    <Page
      title={snapshot.data?.snapshot.contract_name ?? "Source version"}
      kicker={<Link to={`/contracts/${id}`}>Contract</Link>}
    >
      <Loaded query={snapshot} what="source version">
        {(data) => (
          <>
            <Summary data={data} />
            <Files files={data.files} snapshotId={sid} />
            {data.snapshot.abi_entry_count === null ? (
              <Panel title="Interface (ABI)">
                <p className="empty">No ABI is stored for this version.</p>
              </Panel>
            ) : (
              <Abi snapshotId={sid} />
            )}
          </>
        )}
      </Loaded>
      <Runs snapshotId={sid} />
      <SourceReview snapshotId={sid} />
    </Page>
  );
}

function Summary({ data }: { data: Detail }) {
  const { snapshot, diff } = data;
  return (
    <Panel title="Source version" aside={<Status code={snapshot.match_type} />}>
      <Facts
        rows={[
          ["Origin", words(snapshot.verification_origin)],
          ["Language", words(snapshot.language)],
          ["Compiler", snapshot.compiler_version],
          ["Full name", snapshot.fully_qualified_name],
          ["Licences named in the files", <Chips key="l" items={snapshot.declared_licenses} />],
          ["Size", `${count(snapshot.file_count)} files, ${count(snapshot.total_bytes)} bytes`],
          ["Hash of all files", <Hash key="h" value={snapshot.bundle_sha256} />],
          ["Provider", snapshot.provider_id ?? snapshot.source_component_id],
          snapshot.uploaded_by ? ["Uploaded by", <Person key="p" id={snapshot.uploaded_by} />] : null,
          snapshot.retrieval_url ? ["Fetched from", <External key="u" url={snapshot.retrieval_url} />] : null,
          ["Stored", <When key="w" at={snapshot.created_at} />],
          ["Compiler settings", <Json key="s" value={data.compiler_settings} label="Show" />],
          ["Imports", <Json key="g" value={data.dependency_graph} label="Show" />],
        ]}
      />
      {diff && (
        <>
          <h3>Compared with the version before</h3>
          <Json value={diff} label="Changed files" />
        </>
      )}
    </Panel>
  );
}

/** `?file=<path>&line=<from>&to=<until>` opens the cited lines, so a finding can point at its place. */
function Files({ files, snapshotId }: { files: Detail["files"]; snapshotId: string }) {
  const [params, setParams] = useSearchParams();
  const wanted = params.get("file");
  const file = files.find((f) => f.path === wanted) ?? files[0];
  if (!file) return null;
  const first = file.path === wanted ? Number(params.get("line")) || 0 : 0;
  const last = first ? Number(params.get("to")) || first : 0;
  return (
    <Panel title="Files" note="Shown as text. Nothing in these files is run or interpreted here.">
      <label className="picker">
        File
        <select value={file.path} onChange={(event) => setParams({ file: event.target.value }, { replace: true })}>
          {files.map((f) => (
            <option key={f.id} value={f.path}>
              {f.path} ({count(f.size_bytes)} bytes)
            </option>
          ))}
        </select>
      </label>
      <p className="note">
        SHA-256 <Hash value={file.sha256} />
      </p>
      <FileText key={file.id} url={`/api/v1/snapshots/${snapshotId}/files/${file.id}`} first={first} last={last} />
      <Action
        label="Record a finding by hand"
        permission="findings.triage"
        intro="Stored as new and unconfirmed, with you as its author."
        run={(fields) =>
          unwrap(
            api.POST("/api/v1/snapshots/{snapshot_id}/findings", {
              params: { path: { snapshot_id: snapshotId } },
              body: {
                title: fields.text("title"),
                category: fields.text("category"),
                path: file.path,
                line_start: Number(fields.text("line_start")),
                line_end: Number(fields.text("line_end")),
                statement: fields.text("statement"),
              },
            }),
          )
        }
        doneText="Finding stored."
      >
        <TextField name="title" label="Title" />
        <TextField name="category" label="Category" hint="Lower-case letters, digits and hyphens" />
        <TextField
          name="line_start"
          label="First line"
          type="number"
          defaultValue={first ? String(first) : undefined}
        />
        <TextField name="line_end" label="Last line" type="number" defaultValue={last ? String(last) : undefined} />
        <AreaField name="statement" label="What you observed" />
      </Action>
    </Panel>
  );
}

const MAX_LINES = 5_000;

function FileText({ url, first, last }: { url: string; first: number; last: number }) {
  const text = useQuery({ queryKey: ["text", url], staleTime: Infinity, queryFn: () => fetchText(url) });
  const cited = useRef<HTMLLIElement>(null);
  useEffect(() => {
    if (text.data !== undefined) cited.current?.scrollIntoView?.({ block: "center" });
  }, [text.data, first]);
  return (
    <Loaded query={text} what="file">
      {(content) => {
        const lines = content.split(/\r?\n/);
        return (
          <>
            <div className="source" tabIndex={0} role="region" aria-label="Source text">
              <ol>
                {lines.slice(0, MAX_LINES).map((line, index) => {
                  const number = index + 1;
                  const marked = number >= first && number <= last;
                  return (
                    <li
                      key={number}
                      ref={number === first ? cited : undefined}
                      className={marked ? "cited" : undefined}
                    >
                      <code>{line || " "}</code>
                    </li>
                  );
                })}
              </ol>
            </div>
            {lines.length > MAX_LINES && (
              <p className="note">
                The first {count(MAX_LINES)} of {count(lines.length)} lines are shown.{" "}
                <a href={url}>Download the file</a>
              </p>
            )}
          </>
        );
      }}
    </Loaded>
  );
}

function Runs({ snapshotId }: { snapshotId: string }) {
  const path = { snapshot_id: snapshotId };
  const navigate = useNavigate();
  const execution = useExecution();
  const runs = useQuery({
    queryKey: ["snapshot", snapshotId, "runs"],
    queryFn: () => unwrap(api.GET("/api/v1/snapshots/{snapshot_id}/tool-runs", { params: { path } })),
  });
  // Only these two engines have an adapter. The server says whether they can run here.
  const engines = (["sentinel-lexical", "slither"] as const).map((id): [string, string] => {
    const engine = execution.data?.engines.find((e) => e.id === id);
    const state = engine ? (engine.status === "AVAILABLE" ? "available" : "blocked on this host") : "state unknown";
    return [id, `${engine?.name ?? id}, ${state}`];
  });
  return (
    <Panel title="Analysis" aside={<Link to={`/findings?snapshot_id=${snapshotId}`}>Findings of this version</Link>}>
      <Action
        label="Start an analysis"
        permission="job.create"
        intro="A blocked analyzer is recorded as not available. It never produces a result."
        run={(fields) =>
          unwrap(
            api.POST("/api/v1/snapshots/{snapshot_id}/analyses", {
              params: { path },
              body: { engine: fields.pick<"sentinel-lexical" | "slither">("engine") },
            }),
          )
        }
        onDone={(result) => void navigate(`/jobs/${result.job.id}`)}
      >
        <SelectField name="engine" label="Analyzer" options={engines} />
      </Action>
      <Loaded query={runs} what="runs" isEmpty={(d) => d.length === 0} empty="This version has not been analysed.">
        {(data) => <Table label="Analysis runs" columns={RUN_COLUMNS} rows={data} rowKey={(r) => r.id} />}
      </Loaded>
    </Panel>
  );
}

function SourceReview({ snapshotId }: { snapshotId: string }) {
  const params = { path: { snapshot_id: snapshotId } };
  const navigate = useNavigate();
  const status = useQuery({ queryKey: ["ai-status"], queryFn: () => unwrap(api.GET("/api/v1/ai/status")) });
  const reviews = useQuery({
    queryKey: ["snapshot", snapshotId, "ai"],
    queryFn: () => unwrap(api.GET("/api/v1/snapshots/{snapshot_id}/ai", { params })),
  });
  return (
    <Panel
      title="Review by Claude"
      note="Claude reads every file and lists places worth checking. Nothing here is a confirmed weakness, and no result does not mean safe."
    >
      <Loaded query={status} what="AI state">
        {(data) =>
          data.configured ? (
            <>
              <p className="note">
                {data.model_id}: at most about ${data.run_limit_usd.toFixed(2)} for a review and $
                {data.daily_limit_usd.toFixed(2)} a day. Today: ${data.cost_today_usd.toFixed(2)}.
              </p>
              <Action
                label="Start a review"
                permission="findings.triage"
                intro="Sends the source files of this version to Anthropic and costs money on your Anthropic account."
                run={(fields) =>
                  unwrap(
                    api.POST("/api/v1/snapshots/{snapshot_id}/ai-review", {
                      params,
                      body: { sender_confirmed: fields.text("confirmed") === "yes" },
                    }),
                  )
                }
                onDone={(job) => void navigate(`/jobs/${job.id}`)}
              >
                <label className="check">
                  <input type="checkbox" name="confirmed" value="yes" required /> I may send this source to Anthropic
                </label>
              </Action>
            </>
          ) : (
            <Notice tone="warn" title="Claude is not connected">
              {data.reason} <Link to="/admin/providers">Providers</Link>
            </Notice>
          )
        }
      </Loaded>
      <Loaded
        query={reviews}
        what="reviews"
        isEmpty={(d) => d.runs.length === 0}
        empty="Claude has not reviewed this version."
      >
        {(data) => (
          <>
            <Proposals items={data.proposals} snapshotId={snapshotId} />
            <AiRuns runs={data.runs} />
          </>
        )}
      </Loaded>
    </Panel>
  );
}

interface AbiItem {
  kind: string;
  name: string | null;
  signature: string | null;
  selector: string | null;
  mutability: string | null;
}

function Abi({ snapshotId }: { snapshotId: string }) {
  const abi = useQuery({
    queryKey: ["snapshot", snapshotId, "abi"],
    queryFn: () =>
      unwrap(api.GET("/api/v1/snapshots/{snapshot_id}/abi", { params: { path: { snapshot_id: snapshotId } } })),
  });
  return (
    <Panel title="Interface (ABI)">
      <Loaded query={abi} what="ABI">
        {(data) => {
          const summary = data.summary as Partial<Record<"functions" | "events" | "errors", AbiItem[]>>;
          const items = [...(summary.functions ?? []), ...(summary.events ?? []), ...(summary.errors ?? [])];
          return (
            <>
              {items.length > 0 && (
                <Table
                  label="ABI entries"
                  rows={items.map((item, index) => ({ ...item, index }))}
                  rowKey={(item) => String(item.index)}
                  columns={[
                    { head: "Kind", cell: (i) => words(i.kind) },
                    { head: "Signature", cell: (i) => <code className="hash">{i.signature ?? i.name ?? ""}</code> },
                    { head: "Selector", cell: (i) => (i.selector ? <code className="hash">{i.selector}</code> : "") },
                    { head: "State", cell: (i) => (i.mutability ? words(i.mutability) : "") },
                  ]}
                />
              )}
              <Json value={data.abi} label="Complete ABI" />
            </>
          );
        }}
      </Loaded>
    </Panel>
  );
}
