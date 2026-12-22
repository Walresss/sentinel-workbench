# Decisions

Short versions of the decisions behind the design. The numbers are the ones in the code. Missing numbers were planning notes or were replaced later.

| No. | Decision | Why |
|---|---|---|
| ADR-001 | External analyzers run as unmodified programs in their own process, never as imported libraries | Isolation, and their licences (AGPL, GPL) stay separate |
| ADR-003 | Foundry is the test framework, pinned to a stable release | One tool with its own in-memory chain; no node needed |
| ADR-006 | PostgreSQL is also the job queue (Procrastinate) | One service less; a job and its data are saved together |
| ADR-016 | React, TypeScript and Vite, with a client generated from the API contract | The types cannot drift from the server |
| ADR-019 | A registry of licences and terms is asked before a service is used | Free data is often not free for every purpose |
| ADR-021 | Local accounts, session tokens stored as hashes, four roles | No outside login service |
| ADR-022 | Configuration and database hold only the names of secrets | A copy of the database contains no key |
| ADR-023 | Logs in JSON with one id through all processes; an audit log chained by hash | Errors can be followed, old entries cannot be changed unnoticed |
| ADR-029 | An own small indexer reads only the contracts it watches, finalized blocks only | Works with a free node and survives an interruption |
| ADR-030 | A model can read and propose. It never decides and is never evidence | Text in a contract can steer a model |
| ADR-033 | Fetching data and running tools are separate worker queues | The part with network access never runs tools |
| ADR-034 | Development on plain Windows without WSL, Docker or a virtual machine | It should run on an ordinary computer without administrator rights |

## ADR-036: Personal use is the default

DefiLlama and the free Etherscan plan are for personal, non-commercial use. In the default mode the API therefore refuses any address except this computer, and little of their data is kept. Every discovery fact stores its kind: a listing on a website, something read from the chain, or something a person said. A listing alone never makes a contract a target.

## ADR-038: Reading Ethereum through PublicNode

Read only, Ethereum mainnet only. The service sometimes refuses a log request; the job then repeats it later, and blocks it could not read are recorded as gaps.

## ADR-039: The built-in scanner runs in a limited process

512 MB, 60 seconds, one process. This protects the worker from odd input. It is not a sandbox, so only Sentinel's own code runs there. Every source version is scanned by itself.

## ADR-040: Findings

- A finding belongs to one source version and is recognised by the code, not by the line number.
- Merging only links warnings. Nothing is deleted.
- Severity starts as "unrated" and is chosen by a person. The order of the list is not a rating.
- Only a successful local test can make a finding "validated". The database enforces it.

## ADR-041: Tests

- The default answer to "may this be tested?" is no.
- Every project has the same form (`ClaimTest`, `test_preconditions()`, `test_claim()`), so no text from outside becomes part of a command.
- An unclear outcome is recorded as inconclusive, not as "safe".
- A result says nothing about a contract on a live chain.

## ADR-042: Programmes and reports

People read the page of a programme; Sentinel does not fetch it, because platforms forbid that or were not checked. A second person approves the rules, and they expire if nobody reads the page again within seven days. A report draft names the evidence for each statement. No code can send a report.

## ADR-043: Interface

Served by the API from one origin, with a strict content policy. Credentials can be entered but never read back. Every number comes from the API.

## ADR-044: Hardening

Windows encrypts stored credentials. Host name, size and number of requests are checked before any route. A lost database is a temporary state for API and worker. The bill of materials and the list of endpoints are generated, and tests compare them with the code.

## ADR-045: Three tools in a Windows AppContainer

Slither, solc and Foundry run in an AppContainer without network, with access to one input and one work folder. Tools are pinned by hash, and the sandbox checks itself. Details: [SECURITY_MODEL.md](SECURITY_MODEL.md).

Found on the way:

- The Python of the Microsoft Store cannot start a clean container, because its own package identity ends up in the child. A small program in a portable Python does it instead.
- Slither ends without a message when parent folders are hidden, so it gets an own start file.
- `forge` cannot start the compiler without the right to read machine settings (`registryRead`).
- Foundry makes solc look at the root of the drive. A wrapper of one line prevents that.

Later the other solc releases from 0.8.0 to 0.8.39 were added for Slither, because another compiler would describe other code than the deployed one. Each is pinned by the checksum in the publisher's list and checked like every other tool. They are fetched only on request, because all of them together are larger than the rest of the sandbox. Foundry stays with 0.8.30.

Rejected: rights on the root of the drive (weaker boundary), a changed `forge.exe` (no longer the published file), Windows Sandbox and Hyper-V (need administrator rights).

## ADR-046: Claude reads whole source versions

The official SDK, a fixed address and your own key. Off until you accept the terms. A confirmation before each review, a limit per run and per day. What Claude files must cite an existing place in the source, and a person decides whether it becomes a finding.

## ADR-047: Search for small projects

DefiLlama lists projects by the money in them. Sentinel takes those in a chosen range, unaudited and new ones first, looks up their contracts and fetches published source through Etherscan. The money itself is not stored. Finding a project gives no permission to test it.
