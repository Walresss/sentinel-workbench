# Architecture

One Python package, three kinds of process, one PostgreSQL database.

```mermaid
flowchart LR
  B[Browser] -->|127.0.0.1| A[API<br/>FastAPI, serves the interface]
  A --> D[(PostgreSQL)]
  W[Worker<br/>Procrastinate] --> D
  A --> S[(Stored files,<br/>addressed by hash)]
  W --> S
  W -->|read only| P[DefiLlama, Etherscan,<br/>PublicNode, Claude]
  W --> X
  subgraph X[Windows AppContainer, one per run]
    T[Slither, solc, Foundry]
  end
```

- **API** (`backend/src/sentinel/api`): checks the session and the permission, calls one service method, answers. It also serves the built interface, so there is one origin and no CORS rule.
- **Worker** (`worker.py`, `jobs/`): everything that takes time. The table `job` is the truth; the queue only transports. A job of a worker that died is taken up again.
- **Sandbox** (`sandbox/`): the only place that starts external tools. See [SECURITY_MODEL.md](SECURITY_MODEL.md).

## Layers

`tests/test_architecture.py` enforces them:

| Layer | May | May not |
|---|---|---|
| Routes (`api/routes`) | Parse input, check permission, call a service, commit | Touch SQL or database models |
| Services | Hold the rules | Build SQL |
| Repositories (`db/repositories.py`) | Build SQL | Commit, know HTTP |

## The way of a contract

```mermaid
flowchart LR
  U[Upload or Etherscan] --> V[Source version<br/>never changed]
  V --> R[Tool run<br/>scanner or Slither]
  R --> F[Finding<br/>merged and sorted]
  F --> H{Person decides}
  H -->|reject| N[Closed with a reason]
  H -->|worth checking| G{Rules of a programme<br/>approved by two people?}
  G -->|no| BL[BLOCKED with the reason]
  G -->|yes| Q[Local test]
  Q --> RD[Report draft]
```

On Windows the last step but one also ends BLOCKED: only demonstration contracts of this repository are executed (ADR-045).

## Packages

| Package | Content |
|---|---|
| `contracts` | Identity (chain, address), source versions, ABI, proxies, changes |
| `analysis` | Text scanner in a limited process, adapters for tool output, run records |
| `findings` | Merging, order of review, human decisions |
| `ai` | Optional review by Claude. Read tools and one tool to propose, nothing else |
| `scope` | Programmes, versions of their rules, the gate in front of every test |
| `validation` | Demonstration contracts, Foundry adapter, evidence |
| `reports` | Drafts, check of every statement, export as Markdown or JSON |
| `discovery`, `research`, `chains` | Finding protocols and contracts, with the origin of each fact |
| `providers`, `compliance`, `secrets` | Outside services: first the licence record, then the key, then the call |
| `auth`, `audit` | Accounts, roles, and a log whose entries are chained by hash |

## Principles

- The core is deterministic. A model can suggest, but its answer never counts as evidence and never changes the state of a finding.
- Each fact remembers where it came from. A listing on a website is never shown as something seen on a chain.
- What did not run is stored as not run, with the reason.
