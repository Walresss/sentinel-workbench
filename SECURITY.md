# Security

## Reporting a problem in Sentinel

Please do not open a public issue. Use **Security → Report a vulnerability** on the GitHub page of this repository. Say which version you use, what you did, and what happened. A small test that shows it helps most.

Reports are answered as soon as possible. There is no fixed time and no payment.

Especially interesting:

- a program inside the sandbox reads, writes, connects or starts something outside
- a tool runs although the self-check failed or a file of the tool was changed
- a contract of somebody else gets executed
- text in a contract runs as script in the interface
- a stored credential ends up in a log, an error or an answer of the API

Known and accepted points are in [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Problems in other people's contracts

Do not report them here, neither as an issue nor in a pull request. Tell the project concerned, through the channel it names.

## Supported versions

Only the newest state of `main`.
