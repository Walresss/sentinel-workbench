# Interface

React, TypeScript (strict) and Vite. The interface reads everything from the API. It contains no demo data; invented
records exist only in `tests/`. Decisions: ADR-016 and ADR-043.

## Setup and build

Needs Node 24 or newer. `npm ci` installs exactly the lock file and runs no install scripts.

```powershell
npm ci
```

```powershell
npm run build
```

The API serves the result at `http://127.0.0.1:8000/`. Restart the API after the first build.

## Development

Start the API first (`backend/README.md`), then open `http://127.0.0.1:5173/`:

```powershell
npm run dev
```

## Checks

| Command                | Checks                                                                                |
| ---------------------- | ------------------------------------------------------------------------------------- |
| `npm run typecheck`    | Types, also against the API contract                                                  |
| `npm run lint`         | ESLint, including the rules against HTML injection, inline styles and browser storage |
| `npm run format:check` | Formatting                                                                            |
| `npm test`             | Pages and flows in jsdom, and axe-core on every page                                  |
| `npm run licences`     | Licence, hash, origin and install scripts of every package in the lock file           |
| `npm audit`            | Known vulnerabilities; asks the npm registry                                          |

jsdom cannot measure colours. The backend test `test_the_built_interface_in_a_real_browser` opens every page of the build
in Microsoft Edge, light, dark and narrow, with axe-core and real data (`scripts/browser-check.mjs`). Build first, then run
it from `backend`: `.venv\Scripts\python.exe -m pytest tests/test_release_workflow.py -k browser`.

`npm run build` also writes the licence texts of the shipped packages to `dist/assets/third-party-notices.txt`.

## Contract

`openapi/openapi.json` is written by the backend and `src/api/schema.d.ts` is generated from it. Do not edit either file.
The steps are in `backend/README.md`, section "Generated files". A backend test fails if the contract is out of date.

## Rules

- The server decides permissions. Hiding a control is only orientation.
- Show text from outside as text. Never build HTML from it.
- Never show a number that the API did not return.
- A finding is unconfirmed until a local test reproduced it, and the page says so.
- Nothing can send a report.

## Layout

```
openapi/     contract of the API
scripts/     licence check, licence notices, browser check
src/api/     generated types and the client
src/ui/      shared parts: states, tables, forms
src/pages/   one file per area
tests/       stand-in for the API, invented records, tests
```
