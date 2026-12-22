# Changelog

## 0.1.0 (2026-12-23)

First public version.

- One installer (`Install.cmd`) for PostgreSQL, packages, database and interface. The data folder can be chosen.
- The release package holds the finished interface, so Node.js is not needed. GitHub builds it and signs where it came from.
- `Demo.cmd` and `sentinel.cli demo` show the sandbox, Slither and Foundry at work.
- Slither 0.11.6, solc 0.8.30 and Foundry 1.10.1 in a Windows AppContainer.
- Slither also reads source for the other solc releases from 0.8.0 to 0.8.39 (`Demo.cmd -Compiler all`).
- Search for small projects, published source through Etherscan, optional review by Claude.
- Twelve demonstration contracts, each in a vulnerable and a repaired version.
