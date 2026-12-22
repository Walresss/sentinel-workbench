import type { ReactNode } from "react";
import { useSearchParams } from "react-router";
import { words } from "../labels";

export interface Column<T> {
  head: string;
  cell: (row: T) => ReactNode;
  number?: boolean;
}

/** On narrow screens every row becomes a small list with the column names. */
export function Table<T>(props: { label: string; columns: Column<T>[]; rows: T[]; rowKey: (row: T) => string }) {
  return (
    <div className="table-wrap" role="group" aria-label={props.label} tabIndex={0}>
      <table>
        <thead>
          <tr>
            {props.columns.map((column) => (
              <th key={column.head} scope="col" className={column.number ? "number" : undefined}>
                {column.head}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {props.rows.map((row) => (
            <tr key={props.rowKey(row)}>
              {props.columns.map((column) => (
                <td key={column.head} data-label={column.head} className={column.number ? "number" : undefined}>
                  {column.cell(row)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Filters live in the address, so a filtered view can be bookmarked and "back" works. */
export function useFilters<K extends string>(names: readonly K[]) {
  const [params, setParams] = useSearchParams();
  const values = Object.fromEntries(names.map((name) => [name, params.get(name) || undefined])) as Record<
    K,
    string | undefined
  >;
  const set = (name: K, value: string) =>
    setParams((before) => {
      const next = new URLSearchParams(before);
      if (value) next.set(name, value);
      else next.delete(name);
      return next;
    });
  const clear = () => setParams({});
  return { values, set, clear, active: names.some((name) => values[name] !== undefined) };
}

interface Filters<K extends string> {
  values: Record<K, string | undefined>;
  set: (name: K, value: string) => void;
}

export function FilterBar({
  filters,
  children,
}: {
  filters: { active: boolean; clear: () => void };
  children: ReactNode;
}) {
  return (
    <div className="filters" role="search" aria-label="Filters">
      {children}
      {filters.active && (
        <button type="button" className="plain" onClick={filters.clear}>
          Clear filters
        </button>
      )}
    </div>
  );
}

export function SelectFilter<K extends string>(props: {
  filters: Filters<K>;
  name: NoInfer<K>;
  label: string;
  options: readonly (string | [value: string, label: string])[];
}) {
  return (
    <label>
      {props.label}
      <select
        value={props.filters.values[props.name] ?? ""}
        onChange={(event) => props.filters.set(props.name, event.target.value)}
      >
        <option value="">All</option>
        {props.options.map((option) => {
          const [value, label] = typeof option === "string" ? [option, words(option)] : option;
          return (
            <option key={value} value={value}>
              {label}
            </option>
          );
        })}
      </select>
    </label>
  );
}

export function TextFilter<K extends string>(props: {
  filters: Filters<K>;
  name: NoInfer<K>;
  label: string;
  hint?: string;
  pattern?: string;
}) {
  const value = props.filters.values[props.name] ?? "";
  return (
    <form
      className="text-filter"
      onSubmit={(event) => {
        event.preventDefault();
        const entry = new FormData(event.currentTarget).get("text");
        props.filters.set(props.name, typeof entry === "string" ? entry.trim() : "");
      }}
    >
      <label>
        {props.label}
        <input
          key={value}
          name="text"
          type="search"
          defaultValue={value}
          placeholder={props.hint}
          pattern={props.pattern}
        />
      </label>
      <button type="submit">Search</button>
    </form>
  );
}
