"""Operator CLI: ``python -m sentinel.cli <command>``.

Commands: migrate, start-check, prepare, create-user, set-password, disable-user, enable-user, secrets-encrypt,
compliance-sync, licence-check, verify-audit, recover-stalled,
chains-import, chain-enable, small-projects, providers-sync, providers-status, seeds-validate, seeds-import,
sandbox-install, sandbox-check, demo, validation-check, validation-run, validation-show, scope-check,
programs-list, program-import, report-export,
provider-health, defillama-chains, defillama-protocol, defillama-discover (ADR-036: personal non-commercial use only;
DefiLlama output is shown to the local operator and never stored except the minimal identifiers of recorded candidates).
Passwords are read with a hidden prompt (or from stdin with --password-stdin), never from arguments.
"""

from __future__ import annotations

import argparse
import getpass
import json
import re
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy.orm import Session, sessionmaker

import sentinel.jobs.builtin  # noqa: F401 - registers job types
from sentinel.analysis.service import ENGINES, engine_health
from sentinel.audit.service import verify_chain
from sentinel.auth.permissions import Permission
from sentinel.auth.service import AuthService
from sentinel.chains.service import ChainService
from sentinel.compliance import licence_check
from sentinel.compliance.registry import load_registry, sync_registry
from sentinel.contracts.abi import MAX_ABI_BYTES
from sentinel.contracts.service import ContractService
from sentinel.contracts.sources import MAX_TOTAL_BYTES, from_standard_json
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.config import BACKEND_ROOT, Settings, get_settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evm import keccak256, parse_address, to_checksum
from sentinel.core.ids import uuid7
from sentinel.core.logging import configure_logging
from sentinel.db.repositories import ChainRepository, FindingRepository, ProviderRepository, SystemRepository
from sentinel.db.session import make_engine, make_session_factory, transaction
from sentinel.demo import run_demo
from sentinel.discovery.confidence import load_rules
from sentinel.discovery.listing import rank_chains
from sentinel.discovery.seeds import COMPONENT_ID as SEED_COMPONENT
from sentinel.discovery.seeds import PROVIDER_ID as SEED_PROVIDER
from sentinel.discovery.seeds import load_seeds
from sentinel.discovery.service import DiscoveryService, Provenance
from sentinel.findings.ingest import FindingStore
from sentinel.findings.rules import load_finding_rules
from sentinel.jobs.contracts import run_acquisition, run_onchain_check
from sentinel.jobs.discovery import ListingInput, run_health_check, run_listing_sync
from sentinel.jobs.queue import deferral_app
from sentinel.jobs.recovery import recover
from sentinel.jobs.small_projects import SmallProjectsInput, run_small_projects
from sentinel.jobs.validation import request_validation
from sentinel.providers.catalog import load_provider_catalog, sync_providers
from sentinel.providers.defillama import ATTRIBUTION, open_defillama
from sentinel.providers.etherscan import MAX_EVENT_PAGES, open_etherscan
from sentinel.providers.status import ProviderStatusService
from sentinel.reports.document import STATUS_NOTES
from sentinel.reports.service import ReportService
from sentinel.sandbox import build_sandbox_runner
from sentinel.sandbox.appcontainer import AppContainerRunner
from sentinel.scope.catalog import import_program, load_programs
from sentinel.scope.gate import PolicyView, ScopeService
from sentinel.scope.programs import ProgramService
from sentinel.secrets import build_secret_provider
from sentinel.validation.evidence import conclusions
from sentinel.validation.execution import framework_health, tools_digest
from sentinel.validation.fixtures import load_fixtures
from sentinel.validation.service import ValidationService


def _read_password(from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    first = getpass.getpass("Password: ")
    if first != getpass.getpass("Repeat password: "):
        raise SystemExit("passwords do not match")
    return first


def _contract_command(args: argparse.Namespace, factory: sessionmaker[Session], settings: Settings) -> None:
    mode = settings.usage_mode
    with transaction(factory) as session:
        service = ContractService(session, FilesystemArtifactStore(settings.artifact_root))
        if args.command == "contract-upload":
            by = AuthService(session, settings).local_operator(args.username, Permission.CONTRACTS_MANAGE)
            contract, _ = service.register(args.chain, args.address, usage_mode=mode, by=by, note="CLI upload")
            bundle = from_standard_json(
                _read_json(args.standard_json, MAX_TOTAL_BYTES * 2),
                compiler_version=args.compiler_version, contract_name=args.contract_name,
            )  # fmt: skip
            abi = _read_json(args.abi, MAX_ABI_BYTES) if args.abi else None
            stored = service.upload_source(
                contract.id, bundle, abi, attestation=args.attestation, usage_mode=mode, by=by
            )
            state = "stored" if stored.created else "already stored (identical)"
            print(f"snapshot {stored.snapshot.id} {state}; latest={stored.is_latest}")
        contract_id = service.by_address(args.chain, args.address).id
    if args.command == "contract-acquire":
        print(run_acquisition(factory, contract_id, settings=settings, secrets=build_secret_provider(settings),
                              usage_mode=mode))  # fmt: skip
    elif args.command == "contract-check":
        print(run_onchain_check(factory, contract_id, settings=settings, secrets=build_secret_provider(settings),
                                usage_mode=mode))  # fmt: skip
    with transaction(factory) as session:
        service = ContractService(session, FilesystemArtifactStore(settings.artifact_root))
        contract = service.get(contract_id)
        print(f"{contract.chain_id}:{to_checksum(contract.address)} kind={contract.kind} proxy={contract.proxy_status}")
        print(f"verification={contract.verification_status} readiness={contract.analysis_readiness}")
        print(f"reason: {contract.readiness_reason}")
        for relation, source, target in service.relations(contract_id):
            print(f"  {to_checksum(source.address)} -{relation.relation}-> {to_checksum(target.address)} "
                  f"[{relation.status}]")  # fmt: skip


def _sandbox_command(args: argparse.Namespace, settings: Settings) -> int:
    """Only ``sandbox-install`` uses the network, and it starts nothing that it fetched."""
    from sentinel.sandbox.install import install
    from sentinel.sandbox.toolchain import solc_tool

    sandbox = build_sandbox_runner(settings)
    if not isinstance(sandbox, AppContainerRunner) or settings.sandbox_dir is None:
        raise SentinelError(ErrorClass.NOT_CONFIGURED, "SENTINEL_SANDBOX_RUNTIME is not appcontainer")
    tools = sandbox.toolchain
    if args.command == "sandbox-install":
        further = {solc_tool(release): release for release in tools.lock.solc_releases}
        asked = further if "all" in args.compiler else [solc_tool(release) for release in args.compiler]
        for name in [*args.tool, *asked] or [tool for tool in tools.lock.tools if tool not in further]:
            tools.expected(name)  # a clear message for a name that is not pinned
            tool = tools.lock.tools[name]
            try:
                tools.verify(name)
                print(f"{name} {tool.version}: already installed")
            except SentinelError:
                keep = args.downloads is not None or name not in further  # these would only be stored twice
                install(tools, name, tool, args.downloads or settings.sandbox_dir / "downloads", keep=keep)
                print(f"{name} {tool.version}: installed, sha256 {tool.digest}")
        return 0
    if args.command == "demo":
        run_demo(sandbox, settings.validation_fixtures_dir)
        print("Done. Nothing left the sandbox, and no contract of anybody else was executed.")
        return 0
    for name in tools.lock.tools:
        if name.startswith(solc_tool("")) and not (tools.tools / name).is_dir():
            continue  # further releases of the compiler are a choice of the operator
        print(f"{name} {tools.expected(name)[0]}: files match, sha256 {tools.verify(name)}")
    print(json.dumps(sandbox.self_check(), indent=1))
    print("isolation: every attempt to get out was refused")
    return 0


def _validation_command(args: argparse.Namespace, factory: sessionmaker[Session], settings: Settings) -> int:
    """Exit code 1 when nothing could be run: a blocked request must not look like a finished validation."""
    sandbox = build_sandbox_runner(settings)
    if args.command == "validation-check":
        for loaded in load_fixtures(settings.validation_fixtures_dir).values():
            print(f"{loaded.spec.id}: files verified, expected {loaded.spec.expected_result}")
        health = framework_health(sandbox, tools_digest(sandbox, settings.validation_image_digest))
        print(json.dumps(health, indent=1))
        return 0 if health["available"] else 1
    with transaction(factory) as session:
        artifacts = FilesystemArtifactStore(settings.artifact_root)
        service = ValidationService(session, artifacts)
        if args.command == "scope-check":
            contract = ContractService(session, artifacts).by_address(args.chain, args.address)
            answer = ScopeService(session).preview(contract.id)
            print(f"{answer.result} (contract: {answer.membership}): {answer.reason}")
            return 0 if answer.allowed else 1
        if args.command == "validation-run":
            fixture = load_fixtures(settings.validation_fixtures_dir).get(args.fixture)
            if fixture is None:
                raise SentinelError(ErrorClass.NOT_FOUND, "validation fixture not found")
            principal = AuthService(session, settings).local_principal(args.username, Permission.VALIDATION_REQUEST)
            made = request_validation(
                session, artifacts, deferral_app(), sandbox, settings, service.prepare_fixture(fixture, None),
                principal=principal, key=f"cli:validation:{uuid7()}", correlation_id=None,
            )  # fmt: skip
            run, job = made.run, made.job
        else:
            run, job = service.get(args.id)
        proves, limits = conclusions(run, run.result)
        print(f"validation run {run.id} subject={run.fixture_id or run.finding_id} job={job.state}")
        print(f"result={run.result or 'none yet'} {run.result_reason}")
        print(f"proves: {proves}")
        for line in limits:
            print(f"does not prove: {line}")
        return 1 if run.result == "BLOCKED" else 0


def _contract_events(args: argparse.Namespace, factory: sessionmaker[Session], settings: Settings) -> None:
    if not re.fullmatch(r"[A-Za-z_]\w{0,100}\([a-z0-9,()\[\]]{0,2000}\)", args.event):
        raise SentinelError(ErrorClass.INVALID_INPUT, 'write the event as "Name(type,type)", without spaces')
    with transaction(factory) as session:
        row = ProviderRepository(session).get("etherscan_v2")
        if row is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "provider etherscan_v2 is not synced (run providers-sync)")
        client = open_etherscan(
            session, factory, row, settings=settings, secrets=build_secret_provider(settings),
            usage_mode=settings.usage_mode, max_calls=MAX_EVENT_PAGES * 2,
        )  # fmt: skip
        events = client.events(args.chain, parse_address(args.address), keccak256(args.event.encode()), args.to_block)
    print("Powered by Etherscan.io APIs. Events as Etherscan reports them; not stored.")
    for event in events:
        when = datetime.fromtimestamp(event.timestamp, UTC).strftime("%Y-%m-%d %H:%M")
        print(f"block {event.block_number} {when} tx 0x{event.tx_hash.hex()}")
        for word in [*event.topics[1:], *(event.data[i : i + 32] for i in range(0, len(event.data), 32))]:
            print(f"  0x{word.hex()}")
    print(f"{len(events)} event(s)")


def _program_command(args: argparse.Namespace, factory: sessionmaker[Session], settings: Settings) -> None:
    catalog = load_programs(settings.programs_dir) if args.command != "report-export" else {}
    with transaction(factory) as session:
        auth = AuthService(session, settings)
        if args.command == "programs-list":
            for detail in ProgramService(session).programs():
                print(f"{detail.program.slug}: {detail.program.name} ({detail.program.platform}) {detail.program.id}")
                for entry in detail.policies:
                    p = entry.policy
                    checked = PolicyView(p, frozenset(), tuple(entry.checks)).last_checked
                    print(f"  version {p.version} {p.status}, programme {p.program_status}, {len(entry.assets)} assets")
                    print(f"    last checked {checked:%Y-%m-%d}, valid until {p.valid_until:%Y-%m-%d}")
                    print(f"    {p.source_url}")
            print(f"files: {', '.join(catalog) or 'none'}")
        elif args.command == "program-import":
            if args.program not in catalog:
                raise SentinelError(ErrorClass.NOT_FOUND, f"no file for programme '{args.program}'")
            by = auth.local_principal(args.username, Permission.SCOPE_RECORD)
            done = import_program(session, catalog[args.program], principal=by)
            print(f"{args.program} version {done.policy.version} {'recorded' if done.created else 'already stored'},"
                  f" status {done.policy.status}")  # fmt: skip
            if done.policy.status == "pending":
                print("It permits nothing until a lead who did not import it compares it with the official source:")
                print(done.policy.source_url)
        else:
            by = auth.local_principal(args.username, Permission.REPORT_EDIT)
            store = FilesystemArtifactStore(settings.artifact_root)
            reports = ReportService(
                session, store, load_finding_rules(settings.finding_rules_path), settings.usage_mode
            )
            row = reports.export(args.id, args.format, principal=by)
            try:
                with args.output.open("xb") as handle:
                    handle.write(reports.exported(row.id)[1])
            except OSError:
                raise SentinelError(ErrorClass.INVALID_INPUT, "the output must be a new file in a folder") from None
            print(f"{STATUS_NOTES[row.report_status]} revision {row.revision}, sha256 {row.sha256.hex()}")


def _read_json(path: str, limit: int) -> Any:
    file = Path(path)
    if not file.is_file() or file.stat().st_size > limit:
        raise SentinelError(ErrorClass.INVALID_INPUT, f"{file.name}: not a file or larger than {limit} bytes")
    try:
        return json.loads(file.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise SentinelError(ErrorClass.INVALID_INPUT, f"{file.name}: not valid UTF-8 JSON") from None


PREPARE = (
    "migrate",
    "compliance-sync",
    "chains-import",
    "providers-sync",
)  # chains before the providers that name them


def _start_check(settings: Settings) -> dict[str, str | int]:
    """What the start script needs to know before it changes anything. Reads only."""
    scripts = ScriptDirectory.from_config(Config(str(BACKEND_ROOT / "alembic.ini")))
    engine = make_engine(settings)
    try:
        with transaction(make_session_factory(engine)) as session:
            system = SystemRepository(session)
            found = system.migration_revisions()
            users = system.user_count() if found else 0
    finally:
        engine.dispose()
    if not found:
        return {"database": "empty", "users": 0}
    if found == set(scripts.get_heads()):
        return {"database": "current", "users": users}
    known = found <= {revision.revision for revision in scripts.walk_revisions()}
    return {"database": "behind" if known else "unknown", "users": users}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m sentinel.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("migrate", help="apply database migrations (alembic upgrade head)")
    sub.add_parser("start-check", help="does the database belong to this version, and is there an account (JSON)")
    sub.add_parser("prepare", help=f"after an update, in this order: {', '.join(PREPARE)}")
    create = sub.add_parser("create-user", help="create a local user (use role admin to bootstrap)")
    create.add_argument("--username", required=True)
    create.add_argument("--display-name", required=True)
    create.add_argument("--role", choices=["viewer", "analyst", "lead", "admin"], required=True)
    create.add_argument("--password-stdin", action="store_true")
    new_password = sub.add_parser("set-password", help="set a new password; ends the sessions of the user")
    new_password.add_argument("--username", required=True)
    new_password.add_argument("--password-stdin", action="store_true")
    for name, text in (
        ("disable-user", "close an account at once; its history stays"),
        ("enable-user", "open a closed account again"),
    ):
        sub.add_parser(name, help=text).add_argument("--username", required=True)
    sub.add_parser("secrets-encrypt", help="encrypt credentials that are stored as readable text (Windows)")
    sub.add_parser("compliance-sync", help="sync config/compliance/registry.yaml into the database")
    sub.add_parser("licence-check", help="check installed Python packages against the registry")
    sub.add_parser("verify-audit", help="verify the audit log hash chain")
    sub.add_parser("recover-stalled", help="run stalled-job recovery once")
    sub.add_parser("chains-import", help="import pinned chain metadata (config/chains/ethereum-lists)")
    sub.add_parser("providers-sync", help="sync config/providers.yaml into the database")
    sub.add_parser("providers-status", help="show every provider's real status (no network access)")
    sub.add_parser("seeds-validate", help="validate the protocol seed database (no database access)")
    seeds_import = sub.add_parser("seeds-import", help="record seed-based discovery candidates (method D1)")
    seeds_import.add_argument("--chain", type=int, action="append", help="limit to chain id (repeatable)")
    seeds_import.add_argument("--protocol", action="append", help="limit to protocol slug (repeatable)")
    health = sub.add_parser("provider-health", help="contact one READY provider (read-only health check)")
    health.add_argument("--provider", required=True)
    sub.add_parser("defillama-chains", help="chain TVL from DefiLlama, mapped to the registry (shown, not stored)")
    llama_protocol = sub.add_parser("defillama-protocol", help="one protocol's DefiLlama metadata (shown, not stored)")
    llama_protocol.add_argument("slug")
    llama_discover = sub.add_parser("defillama-discover", help="record DefiLlama-listed protocol candidates (D6)")
    llama_discover.add_argument("--max-protocols", type=int)
    llama_discover.add_argument("--min-tvl-usd", type=float)
    small = sub.add_parser("small-projects", help="find small projects and their contracts (ADR-047); no source yet")
    small.add_argument("--chain", type=int, help="only this chain (default: every enabled chain)")
    small.add_argument("--min-tvl-usd", type=float, default=300)
    small.add_argument("--max-tvl-usd", type=float, default=5000)
    small.add_argument("--max-projects", type=int, default=10)
    switch = sub.add_parser("chain-enable", help="switch a chain on in the chain registry (admin, audited)")
    switch.add_argument("--chain", type=int, required=True)
    switch.add_argument("--username", required=True, help="local admin recorded as the author")
    switch.add_argument("--reason", required=True)
    sub.add_parser("analyzers-check", help="ask every integrated analyzer for its version")
    sub.add_parser("findings-ingest", help="turn the warnings of every completed tool run into findings (repeatable)")
    s_install = sub.add_parser("sandbox-install", help="fetch, check and store the pinned tools of the AppContainer")
    s_install.add_argument("--tool", action="append", default=[], help="only this tool (repeatable)")
    s_install.add_argument(
        "--compiler", action="append", default=[], metavar="RELEASE",
        help='only this further release of solc, e.g. 0.8.20 (repeatable), or "all" (about 360 MB)',
    )  # fmt: skip
    s_install.add_argument("--downloads", type=Path, help="folder that keeps the downloads (default: beside the tools)")
    sub.add_parser("sandbox-check", help="check the pinned tools and try to get out of the AppContainer")
    sub.add_parser("demo", help="show the sandbox, Slither and Foundry at work on demonstration contracts")
    sub.add_parser("validation-check", help="verify the owned fixtures and ask whether this host can run them")
    v_run = sub.add_parser("validation-run", help="request one owned demonstration fixture (isolated tier only)")
    v_run.add_argument("--fixture", required=True)
    v_run.add_argument("--username", required=True, help="local user recorded as the requester")
    v_show = sub.add_parser("validation-show", help="show one validation run and what it does not prove")
    v_show.add_argument("--id", type=uuid.UUID, required=True)
    sub.add_parser(
        "programs-list", help="stored programmes, versions of their rules, and the files that can be imported"
    )
    p_import = sub.add_parser("program-import", help="record config/programs/<slug>.yaml as a pending version")
    p_import.add_argument("--program", required=True, help="slug, the file name without .yaml")
    p_import.add_argument("--username", required=True, help="local user recorded as the author")
    r_export = sub.add_parser("report-export", help="write one report to a local file (nothing is sent)")
    r_export.add_argument("--id", type=uuid.UUID, required=True)
    r_export.add_argument("--format", choices=["markdown", "json"], default="markdown")
    r_export.add_argument("--output", type=Path, required=True, help="path of a new file")
    r_export.add_argument("--username", required=True, help="local user recorded as the exporter")
    s_check = sub.add_parser("scope-check", help="what the scope gate would answer for a contract (read-only)")
    c_show = sub.add_parser("contract-show", help="contract status, readiness, relations (no network access)")
    c_upload = sub.add_parser("contract-upload", help="register a contract and store attested source (data only)")
    c_fetch = sub.add_parser("contract-acquire", help="walk the permitted source-provider chain for a contract")
    c_check = sub.add_parser("contract-check", help="proxy/change check through a READY read-only RPC provider")
    c_events = sub.add_parser("contract-events", help="events of one contract from Etherscan (shown, not stored)")
    c_events.add_argument("--event", required=True, help='for example "Transfer(address,address,uint256)"')
    c_events.add_argument("--to-block", type=int, default=999_999_999)
    for contract_cmd in (c_show, c_upload, c_fetch, c_check, s_check, c_events):
        contract_cmd.add_argument("--chain", type=int, required=True)
        contract_cmd.add_argument("--address", required=True)
    c_upload.add_argument("--standard-json", required=True, help="path of a compiler standard-JSON input file")
    c_upload.add_argument("--compiler-version")
    c_upload.add_argument("--contract-name", help="Name or path/File.sol:Name")
    c_upload.add_argument("--abi", help="path of an ABI JSON file")
    c_upload.add_argument("--attestation", required=True, help="statement of your right to use this source")
    c_upload.add_argument("--username", required=True, help="local user recorded as the uploader")
    args = parser.parse_args(argv)

    if args.command == "licence-check":
        return licence_check.main([])
    if args.command == "seeds-validate":
        try:
            seeds = load_seeds(get_settings().seeds_dir)
        except SentinelError as exc:
            print(f"error: {exc.error_class.value}: {exc.safe_message}", file=sys.stderr)
            return 1
        for loaded in seeds.seeds:
            chains = [d.chain_id for d in loaded.file.deployments]
            print(f"ok {loaded.path}: {loaded.file.protocol.slug} chains={chains}")
        print(f"seed revision {seeds.revision}: {len(seeds.seeds)} protocols valid")
        return 0

    settings = get_settings()
    configure_logging(settings.log_level, json_output=False)
    if args.command == "migrate":
        command.upgrade(Config(str(BACKEND_ROOT / "alembic.ini")), "head")
        print("migrations applied")
        return 0

    if args.command == "start-check":
        print(json.dumps(_start_check(settings)))
        return 0
    if args.command == "prepare":
        return next((code for step in PREPARE if (code := main([step]))), 0)

    if args.command in ("sandbox-install", "sandbox-check", "demo"):
        try:
            return _sandbox_command(args, settings)
        except SentinelError as exc:
            print(f"error: {exc.error_class.value}: {exc.safe_message}", file=sys.stderr)
            return 1

    engine = make_engine(settings)
    factory = make_session_factory(engine)
    try:
        if args.command == "create-user":
            password = _read_password(args.password_stdin)
            with transaction(factory) as session:
                user = AuthService(session, settings).create_user(
                    username=args.username,
                    display_name=args.display_name,
                    role=args.role,
                    password=password,
                    created_by=None,
                )
                print(f"created user {user.username} ({user.role})")
        elif args.command == "set-password":
            password = _read_password(args.password_stdin)
            with transaction(factory) as session:
                AuthService(session, settings).set_password(args.username, password)
            print("password set; all sessions of this user have ended")
        elif args.command in ("disable-user", "enable-user"):
            with transaction(factory) as session:
                AuthService(session, settings).set_active(args.username, args.command == "enable-user")
            print(f"{args.command}: done; all sessions of this user have ended")
        elif args.command == "secrets-encrypt":
            folder = build_secret_provider(settings).file_store
            if folder is None:
                raise SentinelError(ErrorClass.NOT_CONFIGURED, "SENTINEL_SECRETS_DIR is not set")
            print(f"encrypted: {', '.join(folder.encrypt_stored()) or 'nothing to do'}")
        elif args.command == "compliance-sync":
            with transaction(factory) as session:
                report = sync_registry(session, load_registry(settings.compliance_registry_path))
            print(f"registry revision {report.revision}: {report.upserted} components; stale: {list(report.stale_ids)}")
        elif args.command == "verify-audit":
            with transaction(factory) as session:
                result = verify_chain(session)
            print(f"audit chain ok={result.ok} checked={result.checked} first_bad_id={result.first_bad_id}")
            return 0 if result.ok else 1
        elif args.command == "chains-import":
            with transaction(factory) as session:
                imported = ChainService(session).import_chains(
                    settings.chain_data_dir, settings.chains_enabled_path, usage_mode=settings.usage_mode, actor_id=None
                )
            print(
                f"chain data revision {imported.revision}: inserted {imported.inserted}, refreshed "
                f"{imported.refreshed}, enabled on insert {imported.enabled_on_insert}"
            )
        elif args.command == "providers-sync":
            with transaction(factory) as session:
                synced = sync_providers(session, load_provider_catalog(settings.providers_config_path))
            print(
                f"provider config revision {synced.revision}: {synced.upserted} providers; "
                f"disabled {synced.disabled_ids}"
            )
        elif args.command == "providers-status":
            with transaction(factory) as session:
                states = ProviderStatusService(session, build_secret_provider(settings)).all_states(settings.usage_mode)
                for s in states:
                    print(f"{s.provider_id:28} {s.capability:18} chain={s.chain_id!s:9} {s.status.value:27} {s.reason}")
        elif args.command == "seeds-import":
            seeds = load_seeds(settings.seeds_dir)
            with transaction(factory) as session:
                seeded = DiscoveryService(session, load_rules(settings.confidence_rules_path)).run_seeds(
                    seeds,
                    chains=args.chain,
                    protocols=args.protocol,
                    prov=Provenance(SEED_COMPONENT, SEED_PROVIDER, settings.usage_mode),
                )
            print(
                f"seed revision {seeded.revision}: {seeded.protocols} protocols, {seeded.candidates_seen} candidates "
                f"({seeded.new_observations} new observations, {seeded.duplicates} already recorded)"
            )
            for line in seeded.skipped_chains:
                print(f"skipped: {line}")
        elif args.command == "provider-health":
            print(
                run_health_check(
                    factory, args.provider, settings=settings, secrets=build_secret_provider(settings),
                    usage_mode=settings.usage_mode, transport=None,
                )
            )  # fmt: skip
        elif args.command in ("defillama-chains", "defillama-protocol"):
            with transaction(factory) as session:
                row = ProviderRepository(session).get("defillama")
                if row is None:
                    raise SentinelError(ErrorClass.NOT_FOUND, "provider defillama is not synced (run providers-sync)")
                client = open_defillama(session, factory, row, settings=settings, usage_mode=settings.usage_mode)
                registry = ChainRepository(session).search()
            print(ATTRIBUTION)
            if args.command == "defillama-chains":
                for c in rank_chains(client.chains(), registry):
                    if c.in_registry:
                        tvl = f"{c.tvl_usd:,.0f}" if c.tvl_usd is not None else "n/a"
                        flag = "enabled" if c.enabled else "disabled"
                        print(f"{c.chain_id!s:>9} {c.llama_name:24} TVL(USD) {tvl:>20}  registry:{flag}")
            else:
                detail = client.protocol(args.slug)
                print(f"{detail.name} [{detail.slug}] category={detail.category} website={detail.website_url}")
                print(f"listed chains: {', '.join(detail.chains)}")
                for llama_chain, chain_tvl in sorted(detail.current_chain_tvls.items(), key=lambda kv: -kv[1])[:20]:
                    print(f"  {llama_chain:32} TVL(USD) {chain_tvl:,.0f}")
        elif args.command == "contract-events":
            _contract_events(args, factory, settings)
        elif args.command == "defillama-discover":
            listing = run_listing_sync(
                factory, ListingInput(max_protocols=args.max_protocols, min_tvl_usd=args.min_tvl_usd),
                settings=settings, usage_mode=settings.usage_mode,
            )  # fmt: skip
            print(listing.attribution)
            print(
                f"listed {listing.protocols_listed}; on enabled registry chains {listing.protocols_on_enabled_chains}; "
                f"eligible {listing.protocols_eligible}; recorded {len(listing.recorded)} "
                f"({listing.new_observations} new observations, {listing.duplicates} already recorded)"
            )
            for r in listing.recorded:
                print(f"  candidate {r['slug']:32} chains={r['chain_ids']}  [third_party_metadata, unverified]")
            print(f"retained: {', '.join(listing.retained_fields)}; not retained: {', '.join(listing.not_retained)}")
        elif args.command == "small-projects":
            found = run_small_projects(
                factory, SmallProjectsInput(chain_id=args.chain, min_tvl_usd=args.min_tvl_usd,
                                            max_tvl_usd=args.max_tvl_usd, max_projects=args.max_projects),
                settings=settings, secrets=build_secret_provider(settings), usage_mode=settings.usage_mode,
            )  # fmt: skip
            print(f"{found['projects_matching']} projects match; {len(found['projects'])} looked at now")
            for p in found["projects"]:
                print(f"  {p['slug']:32} chain={p['chain_id']} audits={p['audits']}")
                for c in p["contracts"]:
                    print(f"    {c['address']} {c['role']} ({c['source']})")
                for problem in p["problems"]:
                    print(f"    {problem}")
            for gap in found["gaps"]:
                print(gap)
            print(found["attribution"])
        elif args.command == "chain-enable":
            with transaction(factory) as session:
                by = AuthService(session, settings).local_operator(args.username, Permission.CHAINS_MANAGE)
                ChainService(session).set_enabled(args.chain, True, by=by, reason=args.reason)
                DiscoveryService(session, load_rules(settings.confidence_rules_path)).refresh_eligibility(args.chain)
            print(f"chain {args.chain} is enabled")
        elif args.command in ("contract-show", "contract-upload", "contract-acquire", "contract-check"):
            _contract_command(args, factory, settings)
        elif args.command in ("validation-check", "validation-run", "validation-show", "scope-check"):
            return _validation_command(args, factory, settings)
        elif args.command in ("programs-list", "program-import", "report-export"):
            _program_command(args, factory, settings)
        elif args.command == "analyzers-check":
            for analyzer in ENGINES:
                print(engine_health(analyzer, build_sandbox_runner(settings)))
        elif args.command == "findings-ingest":
            with factory() as session:
                run_ids = FindingRepository(session).completed_runs()
            finding_rules = load_finding_rules(settings.finding_rules_path)
            for run_id in run_ids:
                with transaction(factory) as session:
                    store = FindingStore(session, FilesystemArtifactStore(settings.artifact_root), finding_rules)
                    done = store.ingest(run_id)
                print(
                    f"run {run_id}: {done.warnings} warnings, {done.linked} newly linked, {done.created} new findings"
                )
            print(f"{len(run_ids)} completed tool runs processed (rules {finding_rules.revision})")
        elif args.command == "recover-stalled":
            with transaction(factory) as session:
                rec = recover(session, settings=settings, queue_app=deferral_app())
            print(rec.as_dict())
    except SentinelError as exc:
        print(f"error: {exc.error_class.value}: {exc.safe_message}", file=sys.stderr)
        return 1
    finally:
        engine.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
