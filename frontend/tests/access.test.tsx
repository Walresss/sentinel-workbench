import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import { ANALYST, me, overview, provider } from "./data";
import { as, heading, open, page, problem, Server } from "./server";

const signedOut = problem(401, "UNAUTHENTICATED", "Sign in first.");

test("sign-in sends the password once and then opens the page that was asked for", async () => {
  const user = userEvent.setup();
  const server = new Server({ "GET /api/v1/auth/me": signedOut, "GET /api/v1/jobs": page([]) });
  server.on({
    "POST /api/v1/auth/login": () => {
      server.on({ "GET /api/v1/auth/me": me });
      return me;
    },
  });
  open("/jobs");
  await user.type(await screen.findByLabelText("User name"), " analyst ");
  await user.type(screen.getByLabelText("Password"), " kept as typed ");
  await user.click(screen.getByRole("button", { name: "Sign in" }));
  await heading("Jobs");
  expect(server.of("POST").map((r) => r.body)).toEqual([{ username: "analyst", password: " kept as typed " }]);
});

test("a refused sign-in says so and stays on the page", async () => {
  const user = userEvent.setup();
  new Server({
    "GET /api/v1/auth/me": signedOut,
    "POST /api/v1/auth/login": problem(401, "UNAUTHENTICATED", "User name or password is wrong."),
  });
  open("/");
  await user.type(await screen.findByLabelText("User name"), "analyst");
  await user.type(screen.getByLabelText("Password"), "wrong");
  await user.click(screen.getByRole("button", { name: "Sign in" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("User name or password is wrong.");
});

test("a session that ends drops the loaded data and asks for a sign-in", async () => {
  const server = new Server({ "GET /api/v1/overview": overview });
  const { client } = open("/");
  await screen.findByText("1,204");
  server.on({ "GET /api/v1/overview": signedOut, "GET /api/v1/auth/me": signedOut });
  await client.refetchQueries({ queryKey: ["overview"] });
  expect(await screen.findByLabelText("Password")).toBeInTheDocument();
  expect(client.getQueryData(["overview"])).toBeUndefined();
  expect(screen.queryByText("1,204")).not.toBeInTheDocument();
});

test("signing out uses the CSRF token and ends the session in the browser", async () => {
  const user = userEvent.setup();
  const server = new Server({ "GET /api/v1/overview": overview, "POST /api/v1/auth/logout": { ok: true } });
  open("/");
  await user.click(await screen.findByRole("button", { name: "Sign out" }));
  expect(await screen.findByLabelText("Password")).toBeInTheDocument();
  expect(server.of("POST")).toMatchObject([{ path: "/api/v1/auth/logout", csrf: "csrf-of-the-test" }]);
});

test("the navigation shows only what the role may open", async () => {
  new Server({ "GET /api/v1/overview": overview });
  open("/");
  const navigation = within(await screen.findByRole("navigation", { name: "Main" }));
  expect(navigation.getByRole("link", { name: "Licences" })).toBeInTheDocument();
  for (const name of ["Providers", "Audit log", "Users"]) {
    expect(navigation.queryByRole("link", { name })).toBeNull();
  }
});

test("a page without the permission is explained and asks the server for nothing", async () => {
  const server = new Server();
  open("/admin/providers");
  expect(await screen.findByText(/lacks the permission “providers.manage”/)).toBeInTheDocument();
  expect(server.sent.some((r) => r.path.includes("providers"))).toBe(false);
});

test("a refusal by the server is shown even if the interface offered the page", async () => {
  new Server({
    "GET /api/v1/auth/me": as("admin", [...ANALYST, "providers.manage"]),
    "GET /api/v1/providers/settings": problem(403, "FORBIDDEN", "This needs providers.manage."),
    "GET /api/v1/ai/status": problem(403, "FORBIDDEN", "No."),
  });
  open("/admin/providers");
  expect(await screen.findByText("This needs providers.manage.")).toBeInTheDocument();
});

test("a provider credential is sent once and kept nowhere in the page", async () => {
  const user = userEvent.setup();
  const secret = "https://rpc.example.org/v1/not-a-real-key";
  const server = new Server({
    "GET /api/v1/auth/me": as("admin", [...ANALYST, "providers.manage"]),
    "GET /api/v1/providers/settings": [provider],
    "GET /api/v1/ai/status": { configured: false, provider_id: "disabled", reason: "None." },
  });
  server.on({
    "PUT /api/v1/providers/example-rpc/secret": () => {
      const stored = { ...provider, secret_source: "file", status: "READY" };
      server.on({ "GET /api/v1/providers/settings": [stored] });
      return stored;
    },
  });
  const { client, container } = open("/admin/providers");
  await user.click(await screen.findByRole("button", { name: "Store credential" }));
  const field = screen.getByLabelText("Endpoint address");
  expect(field).toHaveAttribute("type", "password");
  await user.type(field, secret);
  const form = within(screen.getByRole("form", { name: "Store credential" }));
  await user.click(form.getByRole("button", { name: "Store credential" }));
  expect(await screen.findByText("Set, stored on this machine")).toBeInTheDocument();

  expect(server.of("PUT")).toMatchObject([{ body: { value: secret }, csrf: "csrf-of-the-test" }]);
  expect(container).not.toContainHTML("not-a-real-key");
  expect(screen.queryByLabelText("Endpoint address")).toBeNull();
  await waitFor(() => {
    const kept = [...client.getQueryCache().getAll(), ...client.getMutationCache().getAll()].map((e) => e.state);
    expect(kept.some((state) => "data" in state)).toBe(true);
    const text = JSON.stringify(kept, (_, value: unknown) =>
      value && typeof value === "object" && "data" in value && value.data instanceof FormData
        ? [...value.data.entries()]
        : value,
    );
    expect(text).not.toContain("not-a-real-key");
  });
  expect([localStorage.length, sessionStorage.length]).toEqual([0, 0]);
});
