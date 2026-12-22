import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { expect, test, vi } from "vitest";
import * as data from "./data";
import { as, heading, open, page, problem, Server } from "./server";

const { IDS } = data;

const everything = () =>
  new Server({
    "GET /api/v1/auth/me": as("admin", [...data.ANALYST, "providers.manage", "scope.approve", "audit.read"]),
    "GET /api/v1/overview": data.overview,
    "GET /api/v1/jobs": page([data.job]),
    [`GET /api/v1/jobs/${IDS.job}`]: data.job,
    "GET /api/v1/tool-runs": page([]),
    "GET /api/v1/findings": page([data.findingRow]),
    [`GET /api/v1/findings/${IDS.finding}`]: data.findingDetail,
    [`GET /api/v1/findings/${IDS.finding}/ai`]: { runs: [], proposals: [] },
    "GET /api/v1/ai/status": data.aiConnected,
    [`GET /api/v1/snapshots/${IDS.snapshot}`]: data.snapshotDetail,
    [`GET /api/v1/snapshots/${IDS.snapshot}/files/file-1`]: () => new Response("contract Vault {}"),
    [`GET /api/v1/snapshots/${IDS.snapshot}/tool-runs`]: [],
    [`GET /api/v1/snapshots/${IDS.snapshot}/ai`]: data.sourceReview,
    "GET /api/v1/validation-fixtures": data.fixtures,
    "GET /api/v1/validation-runs": page([]),
    "GET /api/v1/programs": [data.program],
    "GET /api/v1/program-catalog": [data.catalogue],
    [`GET /api/v1/programs/${IDS.program}`]: data.programDetail,
    "GET /api/v1/reports": page([data.report.report]),
    [`GET /api/v1/reports/${IDS.report}`]: data.report,
    "GET /api/v1/providers/settings": [data.provider],
    "GET /api/v1/audit-events": page([]),
    "GET /api/v1/discovery/small-projects": data.smallProjects,
  });

/** Colour contrast needs a layout, which jsdom has not. It is checked in a browser (frontend/README.md). */
async function violations(): Promise<string[]> {
  const result = await axe.run(document.body, { rules: { "color-contrast": { enabled: false } } });
  return result.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.html).join(" ")}`);
}

const PAGES: [path: string, title: string][] = [
  ["/", "Overview"],
  ["/jobs", "Jobs"],
  [`/jobs/${IDS.job}`, data.job.job_type],
  ["/small-projects", "Small projects"],
  ["/findings", "Findings"],
  [`/findings/${IDS.finding}`, data.finding.title],
  [`/contracts/${IDS.contract}/snapshots/${IDS.snapshot}`, "Vault"],
  ["/validation-runs", "Validation"],
  ["/programs", "Programmes"],
  [`/programs/${IDS.program}`, data.program.name],
  ["/reports", "Reports"],
  [`/reports/${IDS.report}`, data.report.report.title],
  ["/admin/providers", "Providers"],
  ["/admin/audit", "Audit log"],
];

test.each(PAGES)("%s has no accessibility problem and no failed request", async (path, title) => {
  const faults = vi.spyOn(console, "error");
  const server = everything();
  open(path);
  await heading(title);
  await waitFor(() => expect(screen.queryByText(/^Loading/)).toBeNull());
  expect(await violations()).toEqual([]);
  expect(server.unknown).toEqual([]);
  expect(faults).not.toHaveBeenCalled();
  expect(document.title).toBe(`${title} · Sentinel`);
});

test("the sign-in page has no accessibility problem", async () => {
  new Server({ "GET /api/v1/auth/me": problem(401, "UNAUTHENTICATED", "Sign in first.") });
  open("/login");
  await screen.findByLabelText("Password");
  expect(await violations()).toEqual([]);
});

test("open forms have no accessibility problem", async () => {
  const user = userEvent.setup();
  everything();
  open(`/reports/${IDS.report}`);
  await user.click(await screen.findByRole("button", { name: "Edit draft" }));
  await user.click(screen.getByRole("button", { name: "Withdraw" }));
  expect(await violations()).toEqual([]);
});

test("the keyboard reaches the content first, and a page change moves the focus to its heading", async () => {
  const user = userEvent.setup();
  everything();
  open("/");
  (await heading("Overview")).blur();
  await user.tab();
  expect(screen.getByRole("link", { name: "Skip to content" })).toHaveFocus();
  screen.getByRole("link", { name: "Jobs" }).focus();
  await user.keyboard("{Enter}");
  expect(await heading("Jobs")).toHaveFocus();
});
