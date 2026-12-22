import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import { emptyOverview, IDS, job, overview } from "./data";
import { heading, open, page, problem, Server } from "./server";

const panel = async (name: string) => within(await screen.findByRole("region", { name }));

test("the overview shows the stored counts and what waits for a person", async () => {
  new Server({ "GET /api/v1/overview": overview });
  open("/");
  const work = await panel("Work");
  expect(work.getByText("1,204")).toBeInTheDocument();
  expect(work.getByRole("heading", { name: "Jobs 1,206" })).toBeInTheDocument();
  expect(work.getByText("Workers alive: 1")).toBeInTheDocument();
  const waiting = await panel("Needs a person");
  expect(waiting.getByRole("link", { name: "3 findings nobody has reviewed" })).toHaveAttribute(
    "href",
    "/findings?status=new",
  );
  expect(waiting.getByRole("link", { name: "1 programme waits for review" })).toBeInTheDocument();
});

test("an empty database gives plain words and no invented activity", async () => {
  new Server({ "GET /api/v1/overview": emptyOverview });
  open("/");
  expect(await screen.findByText("No job was ever created.")).toBeInTheDocument();
  expect(screen.getByText("Nothing stored waits for a person.")).toBeInTheDocument();
  expect(screen.getByText("No worker alive")).toBeInTheDocument();
  expect(screen.getAllByText("Never").length).toBeGreaterThan(0);
  expect(document.body).not.toHaveTextContent(/TVL|agents? running/i);
});

test("the blocked engines are named with the reason that the server gives", async () => {
  new Server({ "GET /api/v1/overview": emptyOverview });
  open("/");
  const limits = await panel("Limits of this installation");
  expect(await limits.findByText("No Linux sandbox is configured on this host.")).toBeInTheDocument();
  expect(limits.getByText("Slither")).toBeInTheDocument();
  expect(limits.getByText("Blocked: needs isolated execution")).toBeInTheDocument();
  expect(screen.getByText(/Slither and contract tests are blocked/)).toBeInTheDocument();
});

test("one failed request leaves the rest of the page usable and can be repeated", async () => {
  const user = userEvent.setup();
  const server = new Server({ "GET /api/v1/overview": problem(503, "DATABASE", "The database is not reachable.") });
  open("/");
  expect(await screen.findByRole("alert")).toHaveTextContent("The database is not reachable.");
  expect(screen.getByRole("alert")).toHaveTextContent("corr-1");
  expect(await screen.findByText("Slither")).toBeInTheDocument();
  server.on({ "GET /api/v1/overview": overview });
  await user.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByText("1,204")).toBeInTheDocument();
});

test("a failed refresh keeps the older data and marks it as old", async () => {
  const server = new Server({ "GET /api/v1/overview": overview });
  const { client } = open("/");
  await screen.findByText("1,204");
  server.on({ "GET /api/v1/overview": problem(500, "INTERNAL", "Broken.") });
  await client.refetchQueries({ queryKey: ["overview"] });
  expect(await screen.findByRole("alert")).toHaveTextContent("This data is old");
  expect(screen.getByText("1,204")).toBeInTheDocument();
});

test("a server that does not answer is named as such", async () => {
  new Server({
    "GET /api/v1/auth/me": () => {
      throw new TypeError("network");
    },
  });
  open("/");
  expect(await screen.findByRole("alert")).toHaveTextContent("Server not reachable");
});

test("a list says when there is more and loads it", async () => {
  const user = userEvent.setup();
  const server = new Server({ "GET /api/v1/jobs": page([job], "next-1") });
  open("/jobs?state=RUNNING");
  expect(await screen.findByText("First 1 shown. There are more.")).toBeInTheDocument();
  server.on({ "GET /api/v1/jobs": page([{ ...job, id: IDS.finding }]) });
  await user.click(screen.getByRole("button", { name: "Show more" }));
  expect(await screen.findByText("2 shown, complete.")).toBeInTheDocument();
  const last = server.sent.filter((r) => r.path === "/api/v1/jobs").at(-1);
  expect(Object.fromEntries(last?.query ?? [])).toEqual({ state: "RUNNING", cursor: "next-1" });
});

test("a filter changes the request, and an empty result is not called an empty system", async () => {
  const user = userEvent.setup();
  const server = new Server({ "GET /api/v1/jobs": page([]) });
  open("/jobs?state=");
  expect(await screen.findByText(/No job yet/)).toBeInTheDocument();
  expect(server.sent.at(-1)?.query.has("state")).toBe(false);
  await user.selectOptions(screen.getByLabelText("State"), "FAILED");
  expect(await screen.findByText("No job matches.")).toBeInTheDocument();
  expect(server.sent.at(-1)?.query.get("state")).toBe("FAILED");
});

test("a running job can be cancelled after a second click, with the CSRF token", async () => {
  const user = userEvent.setup();
  const path = `/api/v1/jobs/${IDS.job}`;
  const server = new Server({ [`GET ${path}`]: job, "GET /api/v1/tool-runs": page([]) });
  server.on({
    [`POST ${path}/cancel`]: () => {
      server.on({ [`GET ${path}`]: { ...job, state: "CANCELLING" } });
      return { ...job, state: "CANCELLING" };
    },
  });
  open(`/jobs/${IDS.job}`);
  await heading("analysis.snapshot");
  expect((await panel("Log")).getByText("picked up")).toBeInTheDocument();
  await user.click(await screen.findByRole("button", { name: "Cancel job" }));
  expect(server.of("POST")).toEqual([]);
  const form = within(screen.getByRole("form", { name: "Cancel job" }));
  await user.click(form.getByRole("button", { name: "Cancel job" }));
  expect(await screen.findByText(/Cancellation was requested/)).toBeInTheDocument();
  expect(server.of("POST")).toMatchObject([{ path: `${path}/cancel`, csrf: "csrf-of-the-test" }]);
  expect(screen.queryByRole("button", { name: "Cancel job" })).toBeNull();
});

test("an unknown address has its own page", async () => {
  new Server();
  open("/nothing-here");
  expect(await heading("Page not found")).toBeInTheDocument();
});
