// Checks every package of the lock file: a known licence, an integrity hash, the public registry as its source, and
// no install script that could run. `npm run licences`
import { existsSync, readFileSync } from "node:fs";
import { packages } from "./shipped.mjs";

/** Code that ships to the browser. Every one of these is also an entry of config/compliance/registry.yaml. */
const SHIPPED = new Set(["MIT"]);
/** Tools that build and test. They are not distributed. */
const TOOLS = new Set([
  ...["MIT", "MIT-0", "(MIT OR CC0-1.0)", "ISC", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "BlueOak-1.0.0"],
  ...["MPL-2.0", "Python-2.0", "CC0-1.0", "CC-BY-4.0", "0BSD"],
]);
/** Has an install script, and is for macOS only. `ignore-scripts` in .npmrc stops it there as well. */
const SCRIPT_KNOWN = new Set(["node_modules/fsevents"]);

const problems = [];
let count = 0;
for (const { path, entry, shipped, name: plain } of packages()) {
  count += 1;
  const name = `${plain}@${entry.version}`;
  if (!(shipped ? SHIPPED : TOOLS).has(entry.license)) problems.push(`${name}: licence ${entry.license}`);
  if (!entry.integrity?.startsWith("sha512-")) problems.push(`${name}: no sha512 hash`);
  if (!entry.resolved?.startsWith("https://registry.npmjs.org/")) problems.push(`${name}: from ${entry.resolved}`);
  if (entry.hasInstallScript && !SCRIPT_KNOWN.has(path)) problems.push(`${name}: has an install script`);
  const installed = new URL(`../${path}/package.json`, import.meta.url);
  if (!existsSync(installed)) continue; // for another platform
  const actual = JSON.parse(readFileSync(installed, "utf8"));
  if (actual.version !== entry.version) problems.push(`${name}: installed ${actual.version}`);
  if (typeof actual.license === "string" && actual.license !== entry.license) {
    problems.push(`${name}: the package says ${actual.license}, the lock file ${entry.license}`);
  }
}
for (const problem of problems) console.error(problem);
console.log(`npm licence check: ${count} packages, ${problems.length} problem(s)`);
process.exit(problems.length ? 1 : 0);
