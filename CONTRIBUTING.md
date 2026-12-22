# Contributing

Bug reports, corrections and small improvements are welcome. For something larger, open an issue first, so that you do not work for nothing.

## Set up

Run `Install.cmd` (see the [README](README.md)). It also installs the test tools. Then start the database:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\dev\Start-DevDatabase.ps1
```

## Check your change

From `backend`:

```powershell
.venv\Scripts\python.exe -m pytest
```

```powershell
.venv\Scripts\ruff.exe format src tests migrations; .venv\Scripts\ruff.exe check src tests migrations; .venv\Scripts\mypy.exe; .venv\Scripts\mypy.exe tests --strict
```

From `frontend`:

```powershell
npm run typecheck; npm run lint; npm run format:check; npm test
```

The tests create their own database and drop it. They contact no outside service, except that the sandbox tests fetch the pinned Python once. Tests of the real tools are skipped unless `SENTINEL_TEST_SANDBOX_DIR` names the installed sandbox folder.

After a change of routes, schemas or packages, write the generated files again: [backend/README.md](backend/README.md), section "Generated files".

## Rules of this project

- **Say what is true.** A blocked or failed run must never look like a clean result. No invented numbers in the interface.
- **The sandbox is not optional.** No switch that runs a tool without it. A change of the boundary needs a test that fails without it.
- **Contracts of others are data.** Do not add code that executes them on the computer of the user.
- **No transactions, no keys, no automatic reports.**
- **Demonstration contracts are your own work** and stand for no real project. If you change one, update its SHA-256 in `fixtures/validation/manifest.yaml`.
- **New packages** need a pinned version with hashes and an entry in `config/compliance/registry.yaml`.
- Never commit `.env`, keys, or source and data you fetched from others.

## Working together

Be polite, criticise code and not people, and assume good intentions. Insults, harassment and publishing private information are not accepted; such posts are removed, and whoever repeats it is blocked.

## Licence of your change

Send only code that you understand and have tested.

By sending a change you agree that it is published under the [Apache License 2.0](LICENSE).
