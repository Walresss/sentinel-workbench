// Opens pages of a running Sentinel in the installed Microsoft Edge and reports what is wrong with them. Called by
// backend/tests/test_release_workflow.py. Input (stdin): { base, username, password, pages: [{ path, text }] }.
// Output: { version, scanner, visits: [{ path, scheme, width, heading, problems }] }. The password is never printed.
import { readFileSync } from "node:fs";
import { chromium } from "playwright-core";

const { base, username, password, pages } = JSON.parse(readFileSync(0, "utf8"));
const axe = readFileSync(new URL("../node_modules/axe-core/axe.min.js", import.meta.url), "utf8");
/** A virus scanner on this computer may add its script to every page that comes over http. Sentinel does not send it. */
const SCANNER = /^https?:\/\/[^/]*\.kaspersky-labs\.com\//;
const VIEWS = [
  { scheme: "light", width: 1280 },
  { scheme: "dark", width: 1280 },
  { scheme: "light", width: 375 },
];

const browser = await chromium.launch({ channel: "msedge" });
const visits = [];
let scanner = false;
try {
  await Promise.all(
    VIEWS.map(async ({ scheme, width }) => {
      const context = await browser.newContext({ colorScheme: scheme, viewport: { width, height: 800 } });
      const page = await context.newPage();
      let problems = [];
      page.on("pageerror", (error) => problems.push(`script error: ${error.message}`));
      page.on("console", (m) => m.type() === "error" && problems.push(`console: ${m.text()}`));
      page.on("request", (r) => {
        if (SCANNER.test(r.url())) scanner = true;
        else if (!r.url().startsWith(base) && !r.url().startsWith("data:")) problems.push(`other site: ${r.url()}`);
      });
      page.on(
        "response",
        (r) => r.status() >= 400 && !SCANNER.test(r.url()) && problems.push(`${r.status()}: ${r.url()}`),
      );

      const look = async (path, text) => {
        await page.getByRole("heading", { level: 1 }).waitFor();
        if (text) {
          const shown = page.getByText(text, { exact: false }).filter({ visible: true }).first();
          await shown.waitFor({ timeout: 8000 }).catch(async () => {
            const there = (await page.locator("main").innerText()).replace(/\s+/g, " ").slice(0, 400);
            problems.push(`“${text}” is not on the page: ${there}`);
          });
        }
        await page.waitForLoadState("networkidle");
        const found = await page.evaluate(async (source) => {
          if (!window.axe) (0, eval)(source); // runs in the test's own channel, outside the page policy
          const result = await window.axe.run(document, { resultTypes: ["violations"] });
          return {
            heading: document.querySelector("h1")?.textContent ?? "",
            wide: document.documentElement.scrollWidth - document.documentElement.clientWidth,
            violations: result.violations.map(
              (v) => `${v.id}: ${v.nodes[0]?.target.join(" ")} ${v.nodes[0]?.failureSummary}`,
            ),
          };
        }, axe);
        if (found.wide > 0) problems.push(`the page is ${found.wide}px wider than the window`);
        problems.push(...found.violations.map((v) => `accessibility: ${v}`));
        visits.push({ path, scheme, width, heading: found.heading, problems });
        problems = [];
      };

      await page.goto(`${base}/login`);
      await page.getByRole("heading", { level: 1 }).waitFor();
      await page.waitForLoadState("networkidle");
      // Without a session the first question "who am I" is answered with 401. That is how it should be.
      problems = problems.filter((p) => !p.includes("401"));
      await look("/login");
      await page.getByLabel("User name").fill(username);
      await page.getByLabel("Password").fill(password);
      await page.keyboard.press("Enter");
      await page.getByRole("heading", { level: 1, name: "Overview" }).waitFor();
      problems = [];
      for (const { path, text } of pages) {
        await page.goto(base + path);
        await look(path, text);
      }
      await context.close();
    }),
  );
  console.log(JSON.stringify({ version: browser.version(), scanner, visits }));
} finally {
  await browser.close();
}
