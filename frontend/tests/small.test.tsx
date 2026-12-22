import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import { ANALYST, IDS, job, provider, smallProjects } from "./data";
import { as, open, Server } from "./server";

const PATH = "/api/v1/discovery/small-projects";

test("a found project shows its contracts, the warnings, and why source is missing on a chain", async () => {
  new Server({ [`GET ${PATH}`]: smallProjects });
  open("/small-projects");
  const table = within(await screen.findByRole("group", { name: "Small projects" }));
  expect(table.getByRole("link", { name: "Vault" })).toHaveAttribute(
    "href",
    `/contracts/${IDS.contract}/snapshots/${IDS.snapshot}`,
  );
  expect(table.getByRole("link", { name: "2 warnings" })).toHaveAttribute(
    "href",
    `/findings?contract_id=${IDS.contract}`,
  );
  expect(table.getByText("No address found")).toBeInTheDocument();
  const notice = within(screen.getByRole("note"));
  expect(notice.getByText(/No source can be fetched now: Base/)).toBeInTheDocument();
  expect(notice.getByText("etherscan_v2: no credential is stored")).toBeInTheDocument();
  expect(notice.queryByRole("link", { name: "Store the Etherscan key" })).toBeNull(); // not for an analyst
  expect(screen.queryByRole("button", { name: "Find projects" })).toBeNull(); // needs discovery.submit
});

test("a search sends the range that was typed and opens its job", async () => {
  const user = userEvent.setup();
  const server = new Server({
    "GET /api/v1/auth/me": as("analyst", [...ANALYST, "discovery.submit"]),
    [`GET ${PATH}`]: smallProjects,
    [`POST ${PATH}`]: job,
    [`GET /api/v1/jobs/${IDS.job}`]: job,
    "GET /api/v1/tool-runs": { items: [], next_cursor: null },
  });
  open("/small-projects");
  await screen.findByRole("group", { name: "Small projects" });
  await user.click(screen.getByRole("button", { name: "Find projects" }));
  const form = within(screen.getByRole("form", { name: "Find projects" }));
  await user.selectOptions(form.getByLabelText(/^Chain/), "Base");
  const highest = form.getByLabelText("Highest TVL in US dollars");
  await user.clear(highest);
  await user.type(highest, "1500");
  await user.click(form.getByRole("button", { name: "Find projects" }));
  expect(await screen.findByRole("heading", { name: job.job_type })).toBeInTheDocument();
  expect(server.of("POST")).toMatchObject([
    { body: { chain_id: 8453, min_tvl_usd: 300, max_tvl_usd: 1500, max_projects: 10 } },
  ]);
});

test("Etherscan asks for a key, not for an address", async () => {
  const user = userEvent.setup();
  new Server({
    "GET /api/v1/auth/me": as("admin", [...ANALYST, "providers.manage"]),
    "GET /api/v1/providers/settings": [{ ...provider, provider_id: "etherscan_v2", adapter: "etherscan" }],
    "GET /api/v1/ai/status": { configured: false, provider_id: "disabled", reason: "None." },
  });
  open("/admin/providers");
  await user.click(await screen.findByRole("button", { name: "Store credential" }));
  expect(screen.getByLabelText("API key")).toHaveAttribute("type", "password");
  expect(screen.getByText(/One key serves Ethereum and Base/)).toBeInTheDocument();
});
