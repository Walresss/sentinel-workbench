# Guide

For the person who runs Sentinel on their own Windows computer. All commands are PowerShell and start in the folder of the repository. Installation: [README](../README.md#install).

The data folder is `%LOCALAPPDATA%\Sentinel` unless you chose another one with `-DataFolder`. The file `.sentinel-home` in the repository folder names it then.

## What to expect

| Sentinel does | Sentinel does not |
|---|---|
| Keep protocols, contracts, source versions, findings, programme rules and report drafts in one place | Find proven vulnerabilities. Every finding is a hint for a person |
| Read source text with its own simple text scanner | Test a finding. Slither and the demonstration contracts can run in a Windows sandbox once you set it up (below); contracts of others are never executed |
| Read public data of Ethereum mainnet through PublicNode | Sign or send a transaction. There is no key and no code for it |
| Refuse work on a contract unless two people agreed on current programme rules | Decide whether something is allowed. You read the programme page |
| Write a report draft that says what is missing | Send a report anywhere |

## Every day

Double-click `Sentinel.cmd`, or the icon on the desktop if you made one. A window shows four steps, then the browser opens. This takes about ten seconds. Press Enter in the window to stop everything, the database included.

What it does for you:
- After an update of the program it first writes a backup to `backups` in the data folder and then updates the database. If the backup fails, the database is not touched.
- It reads the licence, chain and provider configuration again.
- It builds the interface if it is missing or older than its source.
- If no account exists, it asks for a password for `admin`.
- If Sentinel already runs, it only opens the browser.
- It does not change `.env`. If `.env` names no folder for provider credentials, it uses `provider-secrets` in the data folder.

Closing the window with X ends API and worker at once and leaves the database running; the next start takes it over. If something fails, the window says what, and the details are in `logs` in the data folder.

This puts the icon on the desktop:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\Start-Sentinel.ps1 -Shortcut
```

### By hand

Only needed to look for an error. Start the database, then the API and the worker, each in its own window:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\dev\Start-DevDatabase.ps1
```

```powershell
backend\.venv\Scripts\python.exe -m sentinel.api
```

```powershell
backend\.venv\Scripts\python.exe -m sentinel.worker
```

Open `http://127.0.0.1:8000`. To finish, close the two windows and stop the database:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\dev\Stop-DevDatabase.ps1
```

Closing the worker interrupts a running job. Another worker takes it up again after five minutes.

## Find small projects and read their source

The page **Small projects** looks for projects with little money in them on DefiLlama, finds their contracts and fetches the source that was published on Etherscan or Basescan.

Once, before the first source can be fetched:

1. Create a free account on etherscan.io and an API key there (page API Dashboard). The free plan is for personal use without income; a bounty is income, then the paid plan is needed.
2. **Providers** → `etherscan_v2` → "Store credential". One key serves Ethereum and Base. Never send the key to anybody.
3. **Licences** → `data:third-party-verified-source` → record an `operator_acknowledgement`. You state that you read published source of others for your own research and do not pass it on.

Then:

1. **Small projects** → "Find projects". Choose the range of TVL and how many projects to look at. New ones without an audit come first.
2. The worker looks up the contracts, fetches their source and scans the text. For a proxy it also fetches the logic behind it. Reload the page after a minute.
3. Open the name of a contract to read its source, or the number of warnings to see what the scanner noticed. A warning is a hint, not a fault. Slither works for source of solc 0.8; Claude can read a whole version if you connected it.

Without key and acknowledgement the search still works, only without source. The next search catches up.

An address comes from DefiLlama or CoinGecko and can be wrong (KL-102). Finding a project gives you no permission to test it: read the source, and look for the rules of a bounty programme before anything else. Contracts on Base get no on-chain check (KL-104).

## From a contract to a report draft

You need two accounts: an analyst who works and a lead who approves. Nobody can approve their own text, so on a one-person installation you make both decisions yourself, under two names. The audit log shows both.

1. **Protocols** → add the protocol. **Contracts** → add the contract with chain and address. Linking the two is an API call (KL-082).
2. **Contract page** → upload the source you are allowed to use and say why you are allowed to.
3. The worker scans the text by itself. The run is under **Analysis runs**, the findings under **Findings**. With the sandbox you can also start Slither on the page of the source version, if the source was compiled with a solc release from 0.8.0 to 0.8.39. If no release is recorded, the `pragma` lines decide: 0.8.30 if they allow it, otherwise the newest release that fits. The command of the run names the compiler.
4. **Finding page** → read the line, then move the finding to "needs review" and "needs validation", or reject it with a reason.
5. **Programmes** → write down the rules of the bug bounty programme from its official page. A lead compares them with the page and approves. Read the page again at least every seven days.
6. **Finding page** → ask for a local test. On this computer it is stored as BLOCKED with the reason.
7. **Reports** → write the draft. Every statement names its evidence or is marked as an assumption. The draft says UNCONFIRMED and cannot go to review, because nothing reproduced the finding.
8. Export as Markdown or JSON.

## Slither and the demonstration tests

These tools run only in a sandbox of Windows (AppContainer, ADR-045). Turn it on once with `Demo.cmd`, or:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\Enable-Sandbox.ps1
```

It fetches the pinned tools (about 165 MB), checks them, lets a program inside try to get out, and shows Slither and Foundry on demonstration contracts. Only if all of that worked does it write three settings into `.env`. Then restart Sentinel. To check the sandbox again later:

```powershell
backend\.venv\Scripts\python.exe -m sentinel.cli sandbox-check
```

It must end with "every attempt to get out was refused".

Slither needs the release of solc that a source was compiled with. 0.8.30 is always there. Add one more, or all from 0.8.0 to 0.8.39 (about 360 MB):

```powershell
.\Demo.cmd -Compiler 0.8.20
```

```powershell
.\Demo.cmd -Compiler all
```

If a release is missing, Sentinel shows the command for it. No restart is needed.

On **Validation** you can now request the twelve demonstration contracts. A test of a real finding is still stored as BLOCKED. A warning of Slither is a hint, and no warning does not mean that the code is safe.

If the self-check fails, or one file of a tool changed, everything in the sandbox stops and jobs end as BLOCKED with the reason. There is no switch to run a tool without the sandbox. To leave it, set `SENTINEL_SANDBOX_RUNTIME=disabled` and take `exec` out of the queues.

## Review by Claude

Claude reads all files of a source version and lists places worth checking (ADR-046). It is off until you do these steps once.

1. Read the terms of Anthropic. They are written for organisations; decide whether you may use them. As administrator open **Licences**, `model:anthropic-api`, and record a review of the type *operator acknowledgement*.
2. Create an API key at `platform.claude.com` and set a spending limit there. The API is paid by use, separately from a Claude subscription.
3. As administrator open **Providers**, `anthropic`, and store the key. Windows encrypts it. The start script provides the folder for it.

Then open a contract, choose a source version and press **Start a review**. The worker must be running. The page shows what was spent today. The limits are $2 for a run and $5 for a day; change them with `SENTINEL_AI_RUN_LIMIT_USD` and `SENTINEL_AI_DAILY_LIMIT_USD` in `.env`.

Starting a review sends the source files to Anthropic. Do it only with source you may pass on.

An idea of Claude is not a finding. Read the cited lines, accept or reject the idea, and record a finding only if you see the problem yourself. No idea does not mean that the code is safe. Try it first on contracts whose mistakes you know (KL-099).

## People and passwords

```powershell
backend\.venv\Scripts\python.exe -m sentinel.cli create-user --username analyst1 --display-name "Analyst" --role analyst
```

```powershell
backend\.venv\Scripts\python.exe -m sentinel.cli set-password --username analyst1
```

```powershell
backend\.venv\Scripts\python.exe -m sentinel.cli disable-user --username analyst1
```

The last two end all sessions of the account at once. `enable-user` opens a closed account again. Accounts are never deleted, because the history names them.

## Credentials of data providers

None is needed for chain data: PublicNode works without one. Etherscan and Claude need a key of yours, see above. If you add your own node, an administrator saves its address under **Providers**. Windows encrypts it for the account that runs Sentinel.

- Another Windows account, a copy of the file or a backup cannot be decrypted. Any program that runs under your own account can ask Windows for it, as Sentinel does.
- After a new Windows installation, or if an administrator resets your Windows password, the value cannot be read any more. The page says so. Save it again.

The database password stays readable in `.env`, and PostgreSQL's passwords in the secrets folder of the setup script. Only your account may open these files. Turn on BitLocker if the computer can be lost.

## Backup

Stop the worker, then:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\dev\Backup-DevDatabase.ps1 -Target D:\sentinel-backups
```

The folder holds everything in the database, including password hashes, and the stored files. Keep it as safe as the computer itself. `.env` and stored provider credentials are not in it.

A backup counts only when it has been restored once. This loads it into a new database and leaves the current one alone:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\dev\Restore-DevDatabase.ps1 -Backup <folder> -NewDatabase sentinel_restored
```

To use it, change the database name in `.env` and point `SENTINEL_ARTIFACT_ROOT` to the `artifacts` folder of the backup. Then:

```powershell
backend\.venv\Scripts\python.exe -m sentinel.cli verify-audit
```

## Update

1. Make a backup and stop Sentinel.
2. Take the new version (`git pull`, or unpack the new download over the old folder).
3. Run `Install.cmd` again. It updates the packages, the database and the interface and keeps your data.

There is no supported way back to an older database version. Restore the backup instead.

## If something is wrong

| You see | Reason | Do |
|---|---|---|
| "the database did not answer" or 503 | PostgreSQL is not running | Start it. API and worker connect again by themselves |
| Jobs stay in "Queued" | No worker is running | Start the worker. The overview shows the last sign of life |
| A job stays in "Running" after a crash | The worker was closed | Wait five minutes, or run `sentinel.cli recover-stalled` |
| "requested host name" or 421 | You opened Sentinel under another name | Use `127.0.0.1` or `localhost` |
| 429 | More than 120 requests in a minute | Wait. Many open tabs on running jobs can cause it |
| The interface is missing, only the API answers | It was not built | Run `Install.cmd` again |
| A provider is NOT_CONFIGURED although you saved its address | The value cannot be decrypted | Save it again |
| Audit chain not ok | A row was changed outside the application | Stop. Keep the database as it is and compare it with a backup |

Every error shows a correlation id. The same id stands in the output of the API and the worker.

## Checks worth repeating

```powershell
backend\.venv\Scripts\python.exe -m sentinel.cli verify-audit
```

```powershell
backend\.venv\Scripts\python.exe -m sentinel.cli licence-check
```

```powershell
backend\.venv\Scripts\python.exe -m sentinel.cli analyzers-check
```

The last one tells which analyzers can run here. Look for known vulnerabilities in the packages about once a month: `npm audit` in `frontend`, and the packages of `docs/release/sbom.cdx.json` in the OSV database (`https://osv.dev`).
