# Backend

Python 3.13, FastAPI, SQLAlchemy, PostgreSQL 18 and Procrastinate. Installation: [README](../README.md#install). Daily use: [docs/GUIDE.md](../docs/GUIDE.md). Endpoints: [docs/API.md](../docs/API.md). The commands below are PowerShell and start in this folder unless noted.

## Running the parts by hand

`Sentinel.cmd` in the repository folder starts and stops everything. While you develop, separate windows are easier:

```powershell
powershell -ExecutionPolicy Bypass -File ..\scripts\dev\Start-DevDatabase.ps1
```

```powershell
.venv\Scripts\python.exe -m sentinel.api
```

```powershell
.venv\Scripts\python.exe -m sentinel.worker
```

Windows gives the worker no gentle end (KL-034). A job that was running is taken up again after five minutes, or at once with `python -m sentinel.cli recover-stalled`.

`python -m sentinel.cli --help` lists all commands. The settings are explained in `.env.example`.

## Checks

```powershell
.venv\Scripts\python.exe -m pytest
```

```powershell
.venv\Scripts\ruff.exe check src tests migrations; .venv\Scripts\ruff.exe format --check src tests migrations
```

```powershell
.venv\Scripts\mypy.exe; .venv\Scripts\mypy.exe tests --strict
```

```powershell
.venv\Scripts\python.exe -m sentinel.cli licence-check
```

The tests need the running database. Each run creates an own database `sentinel_test_<random>`, starts real API and worker processes against it, and drops it afterwards. Of `.env` only the address of the database is used.

| Tests | Need |
|---|---|
| `test_sandbox_appcontainer.py` attacks the sandbox | Fetches the pinned Python once |
| `test_real_tools.py` runs Slither, solc and Foundry | `SENTINEL_TEST_SANDBOX_DIR` = the `sandbox` folder that `Demo.cmd` filled; skipped without it |
| The browser test in `test_release_workflow.py` | Microsoft Edge and a built interface; skipped without them |
| `tests/live` ask real services | Switched on one by one, see the first lines of each file |

## Generated files

After a change of routes or schemas:

```powershell
.venv\Scripts\python.exe -m sentinel.api.openapi; .venv\Scripts\python.exe -m sentinel.api.reference; cd ..\frontend; npm run generate; npm run format
```

After a change of packages: write `requirements.lock.txt` again (its first lines say how), add the package to `config/compliance/registry.yaml`, then:

```powershell
.venv\Scripts\python.exe -m sentinel.compliance.sbom
```

Tests compare all of these with the code.

## Layout

```
backend/
  alembic.ini, migrations/        0001 core tables + audit trigger, 0002 Procrastinate schema (pinned 3.12),
                                  0003 and later: one migration per step
  src/sentinel/
    core/        config, logging (JSON, redaction, correlation ids), errors, ids, platform, artifacts
    db/          engine/session, ORM models, repositories (the only place that builds SQL)
    auth/        Argon2id passwords, sessions + CSRF, lockout, permission matrix
    audit/       hash-chained append-only audit log
    compliance/  registry loader/sync, policy engine, policy-gated secret resolution, licence check
    secrets/     env / file / chain secret providers
    jobs/        job types, state machine, service, transactional deferral, executor, recovery
    system/      readiness service (dependency probes)
    sandbox/     Windows AppContainer runner, pinned tools, self-check, argv validator
    analysis/    analysis engine: limited process, lexical Solidity scanner, adapters, run recording
    contracts/   contract identity, source snapshots, ABI, proxy and change detection
    findings/    normalization, deduplication, review order, human decisions
    ai/          optional research layer (Claude, off until you connect it)
    scope/       bug bounty programmes, versions of their rules, scope gate
    validation/  owned fixtures, test framework adapter, evidence (owned fixtures only)
    reports/     report drafts, claims check, Markdown and JSON export (nothing is ever sent)
    chains/      chain registry: pinned ethereum-lists import, enable/disable, real per-chain status
    providers/   provider catalog (config/providers.yaml), status (policy first), read-only JSON-RPC client, EVM RPC
    discovery/   seed database, deterministic confidence + eligibility, discovery service, watch-list indexer
    research/    discovery campaigns (approval, budgets, scheduler)
    api/         FastAPI app, problem responses, middleware, rate limiter, routes (HTTP mapping only)
    worker.py    `python -m sentinel.worker`;  cli.py  `python -m sentinel.cli`
  tests/         unit + PostgreSQL integration + real worker/API process tests + layering and lockfile checks
```

Layering (enforced by `tests/test_architecture.py`): **routes** parse input, check permissions, call one service
method, commit, and map results to response schemas; **services** (`AuthService`, `JobService`, `ComplianceService`,
`PolicyEngine`, audit, registry sync, `ReadinessService`, executor/recovery) hold the rules; **repositories**
(`sentinel.db.repositories`, one class per aggregate) hold every query and never commit.

Layering is enforced by `tests/test_architecture.py`: routes only map HTTP, services hold the rules, repositories hold every query and never commit. More: [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md).

## Good to know

- `requirements.lock.txt` pins every package to a version and the SHA-256 of its files. pip refuses anything else.
- Outside services are declared in `config/providers.yaml` with the names of secrets only. The licence record is asked before a secret is read.
- The chain client is read only: a fixed list of methods, checked before any request.
- Demonstration contracts: if you change a file in `fixtures/validation`, update its SHA-256 in `manifest.yaml`.
