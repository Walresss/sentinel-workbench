import { readFileSync } from "node:fs";

/** The packages of the lock file, each with its path and whether its code is part of the built interface. */
export function packages() {
  const lock = JSON.parse(readFileSync(new URL("../package-lock.json", import.meta.url), "utf8"));
  return Object.entries(lock.packages)
    .filter(([path]) => path !== "")
    .map(([path, entry]) => ({
      path,
      entry,
      name: path.replace(/^.*node_modules\//, ""),
      shipped: !entry.dev && !entry.devOptional,
    }));
}
