import { QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { vi } from "vitest";
import type { Schemas } from "../src/api/client";
import { App } from "../src/app";
import { createQueryClient } from "../src/session";
import { execution, me, people } from "./data";

/** The answer to one request: a body with status 200, or a function that gives a body or a full response. */
type Answer = object | (() => Response | object);

export interface Sent {
  method: string;
  path: string;
  query: URLSearchParams;
  body: unknown;
  csrf: string | null;
}

export function problem(status: number, error_class: string, detail: string): () => Response {
  return () =>
    new Response(JSON.stringify({ status, error_class, detail, correlation_id: "corr-1" }), {
      status,
      headers: { "Content-Type": "application/problem+json" },
    });
}

export function page<T>(items: T[], next_cursor: string | null = null) {
  return { items, next_cursor };
}

const absolute = (input: Request | string) =>
  typeof input === "string" ? new URL(input, window.location.origin).href : input;

/** Stands in for the backend. It records every request, and those for which a test gave no answer. */
export class Server {
  readonly sent: Sent[] = [];
  readonly unknown: string[] = [];
  private readonly answers = new Map<string, Answer>();

  constructor(answers: Record<string, Answer> = {}) {
    this.on({
      "GET /api/v1/auth/me": me,
      "GET /api/v1/people": people,
      "GET /api/v1/system/execution": execution,
      "GET /api/v1/chains": [],
      ...answers,
    });
    vi.stubGlobal("fetch", (input: Request | string, init?: RequestInit) =>
      this.answer(new Request(absolute(input), init)),
    );
  }

  on(answers: Record<string, Answer>): void {
    for (const [request, answer] of Object.entries(answers)) this.answers.set(request, answer);
  }

  of(method: string): Sent[] {
    return this.sent.filter((request) => request.method === method);
  }

  private async answer(request: Request): Promise<Response> {
    const { pathname, searchParams } = new URL(request.url);
    const text = request.method === "GET" ? "" : await request.text();
    this.sent.push({
      method: request.method,
      path: pathname,
      query: searchParams,
      body: text ? (JSON.parse(text) as unknown) : null,
      csrf: request.headers.get("X-CSRF-Token"),
    });
    const answer = this.answers.get(`${request.method} ${pathname}`);
    if (answer === undefined) {
      this.unknown.push(`${request.method} ${pathname}`);
      return problem(404, "NOT_FOUND", "No answer in this test")();
    }
    const body = typeof answer === "function" ? (answer as () => Response | object)() : answer;
    return body instanceof Response ? body : Response.json(body);
  }
}

export function as(role: string, permissions: string[]): Schemas["MeOut"] {
  return { user: { ...me.user, role }, permissions };
}

/** The whole application at one address, with the real router, session and client. */
export function open(path: string) {
  const client = createQueryClient();
  const defaults = client.getDefaultOptions();
  client.setDefaultOptions({ ...defaults, queries: { ...defaults.queries, retryDelay: 1 } });
  const view = render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <App />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return { client, ...view };
}

export const heading = (name: string | RegExp) => screen.findByRole("heading", { level: 1, name });
