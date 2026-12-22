import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, type ReactNode } from "react";
import { Link } from "react-router";
import { api, unwrap } from "../api/client";
import { REPRODUCED, toneOf, words, type Tone } from "../labels";

const MARKS: Record<Tone, string> = { good: "✓", active: "▸", warn: "!", bad: "✕", quiet: "·" };

/** Word, mark and colour say the same thing, so colour is never the only sign. */
export function Status({ code, tone, children }: { code: string; tone?: Tone; children?: ReactNode }) {
  const shown = tone ?? toneOf(code);
  return (
    <span className={`status ${shown}`} title={code}>
      <span aria-hidden="true">{MARKS[shown]}</span>
      {children ?? words(code)}
    </span>
  );
}

const STEPS: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };

export function Severity({ level }: { level: string }) {
  const steps = STEPS[level] ?? 0;
  return (
    <span className={`severity ${level}`}>
      <span className="steps" aria-hidden="true">
        {[1, 2, 3, 4].map((n) => (
          <i key={n} className={n <= steps ? "on" : ""} />
        ))}
      </span>
      {words(level)}
    </span>
  );
}

/** Every finding carries this, in lists and in detail. */
export function Validation({ state }: { state: string }) {
  if (state === REPRODUCED) return <Status code={state} tone="active" />;
  return (
    <Status code={state} tone="warn">
      Unconfirmed{state === "NOT_VALIDATED" ? "" : `: ${words(state).toLowerCase()}`}
    </Status>
  );
}

let firstPage = true;

/** The heading takes the focus after a page change, so a screen reader announces where you are. */
export function Page(props: { title: string; kicker?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    document.title = `${props.title} · Sentinel`;
  }, [props.title]);
  useEffect(() => {
    if (!firstPage) heading.current?.focus();
    firstPage = false;
  }, []);
  return (
    <>
      <header className="page-head">
        <div>
          {props.kicker && <p className="kicker">{props.kicker}</p>}
          <h1 ref={heading} tabIndex={-1}>
            {props.title}
          </h1>
        </div>
        {props.actions && <div className="actions">{props.actions}</div>}
      </header>
      {props.children}
    </>
  );
}

export function Panel(props: { title: string; note?: ReactNode; aside?: ReactNode; children: ReactNode }) {
  return (
    <section className="panel" aria-label={props.title}>
      <header>
        <h2>{props.title}</h2>
        {props.aside}
      </header>
      {props.note && <p className="note">{props.note}</p>}
      {props.children}
    </section>
  );
}

export function Notice(props: { tone: Tone; title: string; children?: ReactNode; alert?: boolean }) {
  return (
    <div className={`notice ${props.tone}`} role={props.alert ? "alert" : "note"}>
      <strong>
        <span aria-hidden="true">{MARKS[props.tone]} </span>
        {props.title}
      </strong>
      {props.children && <div>{props.children}</div>}
    </div>
  );
}

export type Fact = [term: string, value: ReactNode] | false | null | undefined;

export function Facts({ rows }: { rows: Fact[] }) {
  return (
    <dl className="facts">
      {rows
        .filter((row): row is [string, ReactNode] => Boolean(row))
        .map(([term, value]) => (
          <div key={term}>
            <dt>{term}</dt>
            <dd>
              {value === null || value === undefined || value === "" ? (
                <span className="none">Not recorded</span>
              ) : (
                value
              )}
            </dd>
          </div>
        ))}
    </dl>
  );
}

export function age(at: string, now = Date.now()): string {
  const seconds = (now - Date.parse(at)) / 1000;
  const size = Math.abs(seconds);
  const text =
    size < 60
      ? "under a minute"
      : size < 3600
        ? `${Math.floor(size / 60)} min`
        : size < 172_800
          ? `${Math.floor(size / 3600)} h`
          : `${Math.floor(size / 86_400)} days`;
  return seconds < 0 ? `in ${text}` : `${text} ago`;
}

export function When({ at, short }: { at: string | null | undefined; short?: boolean }) {
  if (!at) return <span className="none">Never</span>;
  const utc = new Date(at).toISOString();
  return (
    <time dateTime={at} title={utc} className="when">
      {utc.slice(0, 16).replace("T", " ")} UTC{!short && <small> ({age(at)})</small>}
    </time>
  );
}

/** Long identifiers stay complete in the text, so they can be copied and compared. */
export function Hash({ value }: { value: string | null | undefined }) {
  return value ? <code className="hash">{value}</code> : <span className="none">Not recorded</span>;
}

export function ShortId({ id }: { id: string }) {
  return (
    <code className="hash" title={id}>
      {id.slice(0, 8)}…{id.slice(-4)}
    </code>
  );
}

/** Addresses of other sites are data. The host stays visible and nothing is loaded before a click. */
export function External({ url, children }: { url: string | null | undefined; children?: ReactNode }) {
  if (!url) return <span className="none">Not recorded</span>;
  let parsed: URL | null = null;
  try {
    parsed = new URL(url);
  } catch {
    // shown as text
  }
  if (!parsed || !["https:", "http:"].includes(parsed.protocol)) return <code className="hash">{url}</code>;
  return (
    <a href={parsed.href} rel="noreferrer noopener" target="_blank" title={url}>
      {children ?? url} <small>({parsed.hostname}, opens a new tab)</small>
    </a>
  );
}

export function Json({ value, label }: { value: unknown; label: string }) {
  const empty = value === null || value === undefined || (typeof value === "object" && Object.keys(value).length === 0);
  if (empty) return <span className="none">Not recorded</span>;
  return (
    <details className="raw">
      <summary>{label}</summary>
      <pre tabIndex={0}>{JSON.stringify(value, null, 2)}</pre>
    </details>
  );
}

export function usePeople() {
  return useQuery({ queryKey: ["people"], staleTime: 300_000, queryFn: () => unwrap(api.GET("/api/v1/people")) });
}

export function Person({ id }: { id: string | null | undefined }) {
  const people = usePeople();
  if (!id) return <span className="none">System</span>;
  const person = people.data?.find((p) => p.id === id);
  return person ? <span title={id}>{person.display_name}</span> : <ShortId id={id} />;
}

export function ContractLink(props: { id: string; chainId: number; address: string }) {
  return (
    <Link to={`/contracts/${props.id}`} className="address">
      <code>{props.address}</code> <small>chain {props.chainId}</small>
    </Link>
  );
}

export function Chips({ items }: { items: string[] }) {
  if (items.length === 0) return <span className="none">None</span>;
  return (
    <ul className="chips">
      {items.map((item) => (
        <li key={item}>{item}</li>
      ))}
    </ul>
  );
}

const number = new Intl.NumberFormat("en-GB");
export const count = (n: number) => number.format(n);
