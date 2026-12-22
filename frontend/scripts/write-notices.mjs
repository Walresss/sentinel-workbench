// Puts the licence texts of every package whose code is in the build next to that code. Runs as the last step of
// `npm run build`; a package without a licence file stops the build.
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { packages } from "./shipped.mjs";

const root = new URL("../", import.meta.url);
const parts = ["Software of others in this interface, with its licences.\n"];
for (const { path, entry, name, shipped } of packages()) {
  if (!shipped) continue;
  const folder = new URL(`${path}/`, root);
  const file = existsSync(folder) && readdirSync(folder).find((n) => /^licen[cs]e(\.(md|txt))?$/i.test(n));
  if (!file) throw new Error(`${name}: no licence file`);
  const text = readFileSync(new URL(file, folder), "utf8").replaceAll("\r\n", "\n").trim();
  parts.push(`${"=".repeat(80)}\n${name} ${entry.version} (${entry.license})\n${"=".repeat(80)}\n\n${text}\n`);
}
writeFileSync(new URL("dist/assets/third-party-notices.txt", root), parts.join("\n"));
console.log(`notices of ${parts.length - 1} packages written`);
