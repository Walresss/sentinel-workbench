import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useId, useState, type ReactNode } from "react";
import { words } from "../labels";
import { useCan } from "../session";
import { Problem } from "./query";

/** Runs one change and then reloads what is on the screen, because a change can affect any of it. */
export function useChange<V, R>(run: (input: V) => Promise<R>, onDone?: (result: R) => void) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: run,
    onSuccess: async (result) => {
      onDone?.(result);
      await client.invalidateQueries();
    },
  });
}

export class Fields {
  readonly data: FormData;
  constructor(data: FormData) {
    this.data = data;
  }
  text(name: string): string {
    const value = this.data.get(name);
    return typeof value === "string" ? value.trim() : "";
  }
  /** `as const` unions come from the options of the select. The server checks the value again. */
  pick<T extends string>(name: string): T {
    return this.text(name) as T;
  }
  optional(name: string): string | null {
    return this.text(name) || null;
  }
  lines(name: string): string[] {
    return this.text(name)
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean);
  }
  files(name: string): File[] {
    return this.data.getAll(name).filter((entry): entry is File => entry instanceof File && entry.size > 0);
  }
}

interface ActionProps<R> {
  label: string;
  permission?: string;
  danger?: boolean;
  submit?: string;
  intro?: ReactNode;
  children?: ReactNode;
  run: (fields: Fields) => Promise<R>;
  onDone?: (result: R) => void;
  doneText?: string;
}

/**
 * A button that opens its own small form. Without the permission it is not offered; the server checks it in any case.
 */
export function Action<R>(props: ActionProps<R>) {
  const can = useCan();
  const [open, setOpen] = useState(false);
  const [done, setDone] = useState(false);
  const id = useId();
  const change = useChange(props.run, (result) => {
    setOpen(false);
    setDone(true);
    props.onDone?.(result);
  });
  if (props.permission && !can(props.permission)) return null;
  return (
    <div className={open ? "action open" : "action"}>
      <button
        type="button"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => {
          change.reset();
          setDone(false);
          setOpen(!open);
        }}
      >
        {props.label}
      </button>
      {done && (
        <span role="status" className="done">
          {props.doneText ?? "Done."}
        </span>
      )}
      {open && (
        <form
          id={id}
          aria-label={props.label}
          onSubmit={(event) => {
            event.preventDefault();
            // After success nothing typed stays in memory; that matters for provider credentials.
            change.mutate(new Fields(new FormData(event.currentTarget)), { onSuccess: () => change.reset() });
          }}
        >
          {props.intro && <div className="note">{props.intro}</div>}
          {props.children}
          {change.error && <Problem error={change.error} />}
          <div className="buttons">
            <button type="submit" className={props.danger ? "danger" : "primary"} disabled={change.isPending}>
              {change.isPending ? "Working…" : (props.submit ?? props.label)}
            </button>
            <button type="button" className="plain" onClick={() => setOpen(false)}>
              Cancel
            </button>
          </div>
        </form>
      )}
    </div>
  );
}

interface FieldProps {
  name: string;
  label: string;
  hint?: ReactNode;
  required?: boolean;
  defaultValue?: string;
}

function Hint({ id, hint }: { id: string; hint?: ReactNode }) {
  return hint ? (
    <small id={id} className="hint">
      {hint}
    </small>
  ) : null;
}

export function TextField(
  props: FieldProps & {
    type?: string;
    pattern?: string;
    minLength?: number;
    maxLength?: number;
    autoComplete?: string;
  },
) {
  const { label, hint, required = true, ...input } = props;
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>
        {label}
        {!required && <small> (optional)</small>}
      </label>
      <input id={id} type="text" aria-describedby={hint ? `${id}-hint` : undefined} required={required} {...input} />
      <Hint id={`${id}-hint`} hint={hint} />
    </div>
  );
}

export function AreaField(props: FieldProps & { rows?: number; maxLength?: number }) {
  const { label, hint, required = true, rows = 3, ...input } = props;
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>
        {label}
        {!required && <small> (optional)</small>}
      </label>
      <textarea id={id} rows={rows} aria-describedby={hint ? `${id}-hint` : undefined} required={required} {...input} />
      <Hint id={`${id}-hint`} hint={hint} />
    </div>
  );
}

export function SelectField(props: FieldProps & { options: readonly (string | [value: string, label: string])[] }) {
  const { label, hint, required = true, options, ...input } = props;
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>
        {label}
        {!required && <small> (optional)</small>}
      </label>
      <select id={id} aria-describedby={hint ? `${id}-hint` : undefined} required={required} {...input}>
        <option value="">Choose…</option>
        {options.map((option) => {
          const [value, text] = typeof option === "string" ? [option, words(option)] : option;
          return (
            <option key={value} value={value}>
              {text}
            </option>
          );
        })}
      </select>
      <Hint id={`${id}-hint`} hint={hint} />
    </div>
  );
}

export function FileField(props: {
  name: string;
  label: string;
  accept?: string;
  multiple?: boolean;
  hint?: ReactNode;
  required?: boolean;
}) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{props.label}</label>
      <input
        id={id}
        type="file"
        name={props.name}
        accept={props.accept}
        multiple={props.multiple}
        required={props.required ?? true}
        aria-describedby={props.hint ? `${id}-hint` : undefined}
      />
      <Hint id={`${id}-hint`} hint={props.hint} />
    </div>
  );
}

export const ReasonField = ({ hint }: { hint?: ReactNode }) => (
  <AreaField name="reason" label="Reason" hint={hint ?? "Goes into the history and cannot be changed later."} />
);
