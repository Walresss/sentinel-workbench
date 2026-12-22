import createClient, { type Middleware } from "openapi-fetch";
import type { components, paths } from "./schema";

export type Schemas = components["schemas"];

/** An answer of the backend that is not a success. `status` 0 means that no answer came. */
export class ApiError extends Error {
  readonly status: number;
  readonly errorClass: string;
  readonly correlationId: string | null;
  readonly retryAfter: number | null;

  constructor(status: number, errorClass: string, detail: string, correlationId?: string | null, retryAfter?: number) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.errorClass = errorClass;
    this.correlationId = correlationId ?? null;
    this.retryAfter = retryAfter ?? null;
  }
}

const unreachable = () => new ApiError(0, "UNREACHABLE", "The Sentinel server did not answer.");

function toError(response: Response, body: unknown): ApiError {
  const problem = (typeof body === "object" && body !== null ? body : {}) as Record<string, unknown>;
  const text = (key: string) => (typeof problem[key] === "string" ? problem[key] : null);
  const retry = Number(response.headers.get("Retry-After"));
  return new ApiError(
    response.status,
    text("error_class") ?? "UNKNOWN",
    text("detail") ?? `The server answered with status ${response.status}.`,
    text("correlation_id"),
    retry > 0 ? retry : undefined,
  );
}

/** Not a secret: the server compares it with the session, which lives in a cookie that scripts cannot read. */
export function csrfToken(): string | null {
  const match = /(?:^|;\s*)(?:__Host-)?sentinel_csrf=([^;]+)/.exec(document.cookie);
  return match?.[1] ? decodeURIComponent(match[1]) : null;
}

const csrf: Middleware = {
  onRequest({ request }) {
    const token = request.method === "GET" ? null : csrfToken();
    if (token) request.headers.set("X-CSRF-Token", token);
    return request;
  },
};

export const api = createClient<paths>({
  baseUrl: window.location.origin,
  credentials: "same-origin",
  fetch: (request) => globalThis.fetch(request),
});
api.use(csrf);

/** Turns every failure into an ApiError, so that pages handle one kind of error. */
export async function unwrap<T>(call: Promise<{ data?: T; error?: unknown; response: Response }>): Promise<T> {
  let result;
  try {
    result = await call;
  } catch {
    throw unreachable();
  }
  if (!result.response.ok) throw toError(result.response, result.error);
  return result.data as T;
}

/** For source files, raw tool output and transcripts. They are shown as text only. */
export async function fetchText(path: string): Promise<string> {
  let response: Response;
  try {
    response = await globalThis.fetch(path, { credentials: "same-origin" });
  } catch {
    throw unreachable();
  }
  const body = await response.text();
  if (response.ok) return body;
  let problem: unknown = null;
  try {
    problem = JSON.parse(body);
  } catch {
    // not a problem document; the status is enough
  }
  throw toError(response, problem);
}
