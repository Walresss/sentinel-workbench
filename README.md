# Sentinel

**Read untrusted smart contracts on Windows, inside a sandbox. No Docker, no WSL, no administrator rights.**

Sentinel is a local workbench for reading Solidity contracts and keeping track of what you find. Slither, solc and Foundry run in a Windows AppContainer: no network, no access to your files, limits for memory and time. Before the first run a program inside the sandbox tries to get out, and one successful attempt closes it.

![The sandbox demo, then a finding of Slither in the interface](docs/images/demo.gif)

> **Status: research preview, 0.1.0.** Developed and tested on Windows 11, with about 900 automatic tests. There has been no independent security review yet. See [what it cannot do](#what-it-cannot-do).

## See it work

After the installation, double-click `Demo.cmd`. This is its real output, shortened:

```text
1/3  A program inside the sandbox tries to get out
     refused  read: canary, home, repository, .env, .git, provider secrets, ...
     refused  write to: outside, home, tools, input
     refused  use the network: this computer, elsewhere, udp, own listener, names
     refused  open the registry: user environment, user programs, write
     refused  touch the calling process, use its open file, start a scheduled task, leave the job
2/3  Slither 0.11.6 reads a vault with a known mistake, inside the sandbox
     High          reentrancy-eth (line 12)
     Informational low-level-calls (line 12)
3/3  Foundry 1.10.1 attacks each contract and its repaired version, inside the sandbox
     reentrancy      vulnerable  the attack worked
     reentrancy      safe        the attack failed
     access-control  vulnerable  the attack worked
     access-control  safe        the attack failed
```

## Install

You need 64-bit Windows 11, about 1.5 GB of space, and Python:

```powershell
winget install Python.Python.3.13
```

1. Download `sentinel-workbench-….zip` from the [latest release](https://github.com/Walresss/sentinel-workbench/releases/latest).
2. Unpack all of it into a folder of your own.
3. Double-click **`Install.cmd`**, then `Demo.cmd` or `Sentinel.cmd`.

The files are not signed, so Windows may ask before it starts them. The release page shows the SHA-256 of the package. With the GitHub CLI you can also check that GitHub built it from this repository:

```powershell
gh attestation verify sentinel-workbench-0.1.0.zip --repo Walresss/sentinel-workbench
```

The installer fetches PostgreSQL (390 MB, checked against a fixed SHA-256), installs pinned packages and creates a database that only listens on your own computer. With a clone of the repository it also builds the interface; that needs [Node.js](https://nodejs.org) 24 or newer. It changes no system setting. Your data goes to `%LOCALAPPDATA%\Sentinel`; choose another place with `-DataFolder D:\Sentinel`.

| Double-click | What it does |
|---|---|
| `Install.cmd` | Installs. Safe to run again after an update or an error |
| `Demo.cmd` | Fetches the sandbox tools once (165 MB), turns the sandbox on and shows it at work |
| `Demo.cmd -Compiler all` | Adds the other solc releases from 0.8.0 to 0.8.39 (360 MB); `-Compiler 0.8.20` adds only that one |
| `Sentinel.cmd` | Starts everything and opens the browser. The first start asks for a password |

## What it does

![The overview page](docs/images/overview.png)

- **Keeps source versions.** Upload the source of a contract, or fetch published source from Etherscan with your own free key. Every version is stored by its hash and never changed.
- **Scans.** A small text scanner runs on every version. Slither runs in the sandbox.
- **Turns warnings into findings** you can sort, discuss and reject, with the exact line, the tool run behind it, and a list of what is still unproven.
- **Looks up projects.** Searches DefiLlama by size and collects the published contracts of a project for reading.
- **Keeps you inside the rules.** You write down the rules of a bug bounty programme and a second account approves them. Without that, Sentinel refuses to test a target.
- **Writes report drafts.** Every statement needs a source or is marked as an assumption. Sentinel never sends a report.

![A finding with its line, its source and its open questions](docs/images/finding.png)

## What it cannot do

- **It does not prove vulnerabilities.** A finding is a hint for a person.
- **Slither only accepts source for solc 0.8.0 to 0.8.39.** Any other release is refused, not guessed.
- **Foundry only runs the demonstration contracts of this repository.** Contracts of other people are read, never executed.
- **An AppContainer is weaker than a virtual machine.** It shares the Windows kernel. For code you believe to be malicious, use a separate machine.
- **Windows only** for the sandbox and the scripts.
- It never signs or sends a transaction. There is no key and no code for it.

The full list: [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Data from other services

The program is free to use for anything. The services it can ask are not: **DefiLlama and the free Etherscan plan allow personal, non-commercial use only.** Paid work, bounties included, needs a paid plan. You accept their terms yourself. In its default mode Sentinel therefore stays on your own computer and stores as little of their data as possible. Details: [docs/THIRD_PARTY.md](docs/THIRD_PARTY.md).

Only test contracts that you own or that a programme clearly allows you to test. Being public does not make a contract a target.

## Documentation

| | |
|---|---|
| [Guide](docs/GUIDE.md) | Daily use, accounts, backup, update, errors |
| [Security model](docs/SECURITY_MODEL.md) | What the sandbox defends against, and the test for each point |
| [Architecture](docs/ARCHITECTURE.md) | How the parts fit together |
| [Decisions](docs/DECISIONS.md) | Why it is built this way (the `ADR-...` numbers in the code) |
| [API](docs/API.md) | Every endpoint and the permission it needs |
| [Contributing](CONTRIBUTING.md) · [Security reports](SECURITY.md) | |

## Licence

[Apache-2.0](LICENSE). Sentinel comes with no warranty. Slither (AGPL-3.0), solc (GPL-3.0), Foundry and PostgreSQL are not part of this repository; the scripts fetch the original files from their publishers. The project has no connection to them, to Microsoft Sentinel, or to any other product with this name.
