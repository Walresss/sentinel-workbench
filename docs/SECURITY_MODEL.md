# Security model

What is protected: your Windows account and your files, against Slither, solc and Foundry while they read input that may be hostile. Second: the stored research and credentials, against everything that comes in from outside.

There has been no independent review. The controls were tested by breaking them on purpose; the tests are listed below.

## The sandbox

Every command runs in its own AppContainer with a random identity, as a "less privileged" container at low integrity. Your user and the administrators group are disabled in its token, so it makes no difference if Sentinel was started as administrator.

| What could go wrong | Control | Test (`backend/tests/test_sandbox_appcontainer.py`) |
|---|---|---|
| A tool runs without its container | Token and job are read back from Windows before the first instruction; a difference ends the process | `test_an_unexpected_token_never_runs`, `test_the_token_is_a_container_without_capabilities_of_windows` |
| It reads `.env`, keys, the database, backups or your home folder | No access list names the container | `test_nothing_gets_out_and_the_probe_would_notice`, `test_real_project_folders_stay_closed` |
| Data leaves over the network, or a local service is reached | No network capability; TCP, UDP, names and an own listener are refused | `test_nothing_gets_out_and_the_probe_would_notice` |
| Credentials arrive through variables, handles or the registry | New environment, list of inherited handles, registry of the user closed | `test_credentials_of_the_worker_do_not_arrive`, `test_registry_of_the_user_and_places_of_other_programs_stay_closed` |
| One run reads another or changes a tool | Random identity per run; tools and input are read only | `test_one_run_cannot_read_another`, `test_a_tool_with_other_files_does_not_start` |
| A link in the work folder leads the worker to a foreign file | Links are not followed | `test_links_made_inside_are_not_followed_outside` |
| The computer is overloaded | Limits for memory, CPU, processes, time, output and files | `test_process_count_is_limited`, `test_memory_is_limited_for_all_processes_together`, `test_time_is_limited`, `test_output_and_files_are_limited` |
| A process survives its run | Killed on close, no way out of the job, scheduler closed | `test_nothing_keeps_running` |
| The boundary breaks and nobody notices | Self-check before use and every ten minutes; one wrong or missing answer closes the sandbox | `test_one_wrong_or_missing_answer_closes_the_sandbox` |
| A download was replaced | Fixed checksums, and a digest over all installed files before every run | `test_a_download_with_another_checksum_is_not_kept`, `test_unexpected_contents_are_not_installed` |
| Foundry executes somebody else's code | Only unchanged demonstration projects; checked at the request, before the run and by the database | `test_the_appcontainer_executes_only_unchanged_demonstrations`, `test_false_statements_cannot_be_stored` |

There is no switch to run a tool without the sandbox.

**What remains:** the container shares the Windows kernel. An error in Windows together with an error in a tool could open it. Settings of the computer that every account can read (HKLM) are readable inside. The size of the work folder is measured, not enforced by Windows. For code you believe to be malicious, use a separate machine.

## The application

| Area | Control |
|---|---|
| Reach | The API listens on `127.0.0.1` and answers known host names only. In the default mode it refuses any other address |
| Accounts | Argon2id, lockout, hashed session tokens, `HttpOnly` and `SameSite=Strict` cookies, CSRF token on every change |
| Permissions | Checked by the server on every route. One test calls every operation without session, without token and as a viewer |
| Foreign text | Source, tool output and model answers are shown as text. A strict content policy blocks inline scripts |
| Outgoing requests | Fixed addresses from the provider file, no redirects, size limits. The chain client knows read-only methods only |
| Credentials | Encrypted by Windows for your account, never returned by the API, removed from logs |
| History | Audit entries are chained by hash; changes to old entries are detected |
| Packages | Exact versions with hashes for Python and npm; npm install scripts are off |

**What remains:** any program that runs under your Windows account can read what you can read, including `.env` with the database password. The database and backups are not encrypted; BitLocker helps. There is no second factor, so do not open the API to a network.

## Claude

Off until you record that you accept the terms and store your own key. A review sends the source files of one version to Anthropic, after a confirmation. The address is fixed. The model can read this one version and file ideas, nothing else. Text in a contract can still keep it from reporting something, so an empty answer proves nothing.

## What Sentinel never does

Sign or send a transaction, run contracts of others, contact a project, send a report, or treat a public contract as permission to test it.
