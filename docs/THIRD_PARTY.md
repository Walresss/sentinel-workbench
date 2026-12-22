# Third-party software and data

Sentinel itself is Apache-2.0. This page says what it uses from others. It is no legal advice; the notes describe the terms as read on the given date. The machine-readable list is [`config/compliance/registry.yaml`](../config/compliance/registry.yaml), the bill of materials [`docs/release/sbom.cdx.json`](release/sbom.cdx.json).

## Services

| Service | Used for | What its terms say | Read on |
|---|---|---|---|
| DefiLlama (free API) | Finding projects | **Personal, non-commercial use.** No republishing. Sentinel keeps only a few identifiers | 2026-12-15 |
| Etherscan (free plan) | Published source, events | **Personal, non-commercial use.** Needs your own key. Earning a bounty needs a paid plan | 2026-12-22 |
| PublicNode | Reading Ethereum mainnet | Free use without a key; no resale of the data | 2026-12-15 |
| CoinGecko | Contract address of a token | Attribution, no redistribution | 2026-12-22 |
| DefiLlama-Adapters (GitHub) | Contract addresses | The repository has no licence. One file is read, the addresses are taken, the text is not kept | 2026-12-22 |
| Sourcify | Published source | No terms found, so switched off | 2026-12-15 |
| Anthropic API | Review by Claude | Commercial terms, written for organisations. Off until you accept them | 2026-12-22 |

Source code you fetch stays under the licence of its author. Do not pass it on.

Powered by Etherscan.io APIs, if you use that service.

## How this is enforced

Before each request Sentinel looks up the service in the registry. The setting `SENTINEL_USAGE_MODE` decides which column counts:

| Mode | Meaning |
|---|---|
| `PERSONAL_NON_COMMERCIAL_RESEARCH` (default) | For yourself, without income. The API stays on this computer |
| `COMMERCIAL` | Services without a commercial licence are refused until you record that you have one |
| `EVALUATION` | Trying things out, with data kept apart |

| Status | Meaning |
|---|---|
| `ALLOWED`, `ALLOWED_WITH_OBLIGATIONS` | May be used, the second one with the listed duties |
| `REQUIRES_PAID_PLAN`, `REQUIRES_AGREEMENT` | Refused until you record the plan or the agreement |
| `REVIEW_REQUIRED` | Refused until a person decided |
| `PROHIBITED` | Never |

If you use Sentinel for work, choose `COMMERCIAL`. The default is not a statement about the licence of Sentinel, which allows both.

## Programs

Not in this repository. The scripts fetch the original, unmodified files from the publishers to your computer and start them as separate processes.

| Program | Licence | Fetched by |
|---|---|---|
| Slither 0.11.6, crytic-compile, solc-select | AGPL-3.0 | `Demo.cmd` |
| solc 0.8.30; on request the other releases from 0.8.0 to 0.8.39 | GPL-3.0 | `Demo.cmd` |
| Foundry 1.10.1 | MIT or Apache-2.0 | `Demo.cmd` |
| Python 3.13.17 (embeddable) | PSF-2.0 | `Demo.cmd` |
| PostgreSQL 18.7, build of EnterpriseDB | PostgreSQL Licence; the terms of the bundled libraries were not reviewed | `Install.cmd` |

## Libraries

Python packages come from PyPI and npm packages from the npm registry, with fixed versions and hashes. psycopg is LGPL-3.0 and used unmodified. The licence texts of what ships in the interface are written to `frontend/dist/assets/third-party-notices.txt` during the build. Chain metadata: [ethereum-lists/chains](https://github.com/ethereum-lists/chains), MIT.
