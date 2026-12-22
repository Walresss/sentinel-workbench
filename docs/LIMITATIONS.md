# Limitations

The `KL-...` numbers appear in the code.

## Analysis

- **KL-061** Slither works for source of solc 0.8.0 to 0.8.39. Older, newer and nightly releases are refused with that reason. Apart from 0.8.30, a release has to be added once with `Demo.cmd -Compiler`. Foundry uses 0.8.30 only.
- **KL-062** The built-in scanner matches text. It knows nothing about control flow. No warning says nothing about safety.
- **KL-098** Slither misses things: it does not report the missing access control in `fixtures/validation/fee_settings/Vulnerable.sol`, and it warns about harmless calls in the repaired versions.
- **KL-063, KL-065** Contract and function names come from a tokenizer. Renaming or editing the line ends the link to an earlier finding.
- **KL-056** Sentinel cannot prove that a source is the deployed code. It does not compile and compare.
- **KL-057** Source with absolute or URL-like paths is refused.

## Testing and reports

- **KL-068, KL-069** Only the twelve demonstration contracts are executed. A finding about any other contract therefore stays unconfirmed, and its report stays a draft.
- **KL-073** A test proves only what it checks.
- **KL-072, KL-075** Rules of a programme are typed in by a person and must be read again every seven days. Sentinel does not fetch the pages.

## Sandbox

- **KL-094** An AppContainer is a boundary of Windows, not a virtual machine.
- **KL-095** Settings of the computer in HKLM are readable inside, such as installed programs.
- **KL-096** `solc.exe` and `forge.exe` are not signed. They are compared with checksums of their publishers. EnterpriseDB publishes no checksum for PostgreSQL; the fixed value is that of the file used during development.
- **KL-097** The size of the work folder is measured several times a second, not limited by Windows.

## Data

- **KL-102** Addresses of small projects come from DefiLlama and CoinGecko and can be wrong or belong to somebody else.
- **KL-104** Only Ethereum mainnet is read from the chain. For Base, Sentinel relies on Etherscan, whose free plan gives source but no events.
- **KL-060** PublicNode refuses some log requests. Sentinel tries again and records gaps.
- **KL-059** Diamonds and custom proxy slots are not recognised. Changes are noticed when you ask, not at once.
- **KL-028** Discovery is incomplete by nature.
- **KL-013, KL-023, KL-030, KL-051** Open questions about the terms of services: [THIRD_PARTY.md](THIRD_PARTY.md).

## Claude

- **KL-099** The real API was never called. How good the reviews are and what they cost is unknown.
- **KL-100** Cost limits are estimates and can be passed by one answer.
- **KL-101** The model can decline security topics, also halfway.

## Operation

- **KL-092** No independent security review.
- **KL-034** Windows gives the worker no gentle end. A job that was running is taken up again after five minutes.
- **KL-036** The application owns its tables, so its database account could switch off the audit trigger. The chain of hashes would show changed rows.
- **KL-039** The request limit lives in the memory of one API process.
- **KL-089** Stored credentials belong to one Windows account and are not part of a backup.
- **KL-091** With about a million findings and several users at once, the overview takes seconds.
- **KL-084** Accessibility is checked by a program, not with a screen reader.
- **KL-082** Some actions exist only in the API or on the command line, for example linking a contract to a protocol.
