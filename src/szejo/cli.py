from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence

from szejo import __version__, metrics, previews
from szejo.apps import cmd_add, cmd_status, cmd_watch
from szejo.audit import cmd_tail, cmd_verify
from szejo.clients import cmd_discover, cmd_register
from szejo.compose import ComposeError, down_stack, status_stack, up_stack
from szejo.daemon import add_arguments as add_daemon_arguments
from szejo.daemon import run_daemon
from szejo.deploy import cmd_deploy
from szejo.discovery import SzejoDiscoveryError, SzejoPaths, find_szejo_paths
from szejo.doctor import run_doctor
from szejo.envsync import cmd_env_sync
from szejo.history import cmd_deploys, cmd_logs
from szejo.hostconfig import cmd_init
from szejo.network import cmd_network_render
from szejo.promote import cmd_promote, cmd_rollback_app
from szejo.sandbox import (
    cmd_attach,
    cmd_create,
    cmd_down,
    cmd_exec,
    cmd_interrupt,
    cmd_ls,
    cmd_pool_fill,
    cmd_reap,
)
from szejo.scopes import cmd_mint_test
from szejo.secrets import (
    SecretsError,
    check_secrets,
    decrypt_secrets,
    edit_secrets,
    init_age_key,
)


def _discover_or_fail() -> int | None:
    try:
        find_szejo_paths()
    except SzejoDiscoveryError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return None


def _cmd_up(_: argparse.Namespace) -> int:
    try:
        return up_stack()
    except (ComposeError, SzejoDiscoveryError, SecretsError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


def _cmd_down(_: argparse.Namespace) -> int:
    try:
        return down_stack()
    except (ComposeError, SzejoDiscoveryError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


def _cmd_status(_: argparse.Namespace) -> int:
    return cmd_status()


def _cmd_add(args: argparse.Namespace) -> int:
    return cmd_add(args.repo, args.name, args.branch)


def _watch_hook(paths: SzejoPaths) -> list[str]:
    return previews.watch_hook(paths) + metrics.watch_hook(paths)


def _cmd_watch(args: argparse.Namespace) -> int:
    return cmd_watch(args.interval, args.once, _watch_hook)


def _cmd_ps(_: argparse.Namespace) -> int:
    try:
        return status_stack()
    except (ComposeError, SzejoDiscoveryError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


def _cmd_sandbox_create(args: argparse.Namespace) -> int:
    return cmd_create(args.id)


def _cmd_sandbox_exec(args: argparse.Namespace) -> int:
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    return cmd_exec(args.id, command)


def _cmd_sandbox_attach(args: argparse.Namespace) -> int:
    return cmd_attach(args.id)


def _cmd_sandbox_interrupt(args: argparse.Namespace) -> int:
    return cmd_interrupt(args.id)


def _cmd_sandbox_reap(args: argparse.Namespace) -> int:
    return cmd_reap(args.idle_minutes)


def _cmd_sandbox_down(args: argparse.Namespace) -> int:
    return cmd_down(args.id)


def _cmd_sandbox_ls(_: argparse.Namespace) -> int:
    return cmd_ls()


def _cmd_sandbox_pool_fill(_: argparse.Namespace) -> int:
    return cmd_pool_fill()


def _cmd_doctor(_: argparse.Namespace) -> int:
    try:
        return run_doctor()
    except SzejoDiscoveryError as exc:
        print(str(exc), file=sys.stderr)
        return 1


def _cmd_discover(_: argparse.Namespace) -> int:
    err = _discover_or_fail()
    if err is not None:
        return err
    return cmd_discover()


def _cmd_register(args: argparse.Namespace) -> int:
    err = _discover_or_fail()
    if err is not None:
        return err
    return cmd_register(args.id)


def _cmd_deploy(args: argparse.Namespace) -> int:
    return cmd_deploy(args.id, plan_only=args.plan, as_json=args.json)


def _cmd_approve(args: argparse.Namespace) -> int:
    from szejo.approve_cli import cmd_approve

    return cmd_approve(args.id, assume_yes=args.yes)


def _cmd_reject(args: argparse.Namespace) -> int:
    from szejo.approve_cli import cmd_reject

    return cmd_reject(args.id, args.reason)


def _cmd_rollback(args: argparse.Namespace) -> int:
    if not args.id.startswith("dp-"):
        return cmd_rollback_app(args.id)
    from szejo.approve_cli import cmd_rollback

    return cmd_rollback(args.id)


def _cmd_promote(args: argparse.Namespace) -> int:
    return cmd_promote(args.app, args.branch)


def _cmd_deploys(args: argparse.Namespace) -> int:
    return cmd_deploys(args.app)


def _cmd_logs(args: argparse.Namespace) -> int:
    return cmd_logs(args.app, args.branch, args.follow, args.build, args.lines)


def _cmd_metrics(args: argparse.Namespace) -> int:
    return metrics.cmd_metrics(args.app, args.since)


def _cmd_release_key(_: argparse.Namespace) -> int:
    from szejo.approve_cli import cmd_key_generate

    return cmd_key_generate()


def _cmd_network_render(_: argparse.Namespace) -> int:
    err = _discover_or_fail()
    if err is not None:
        return err
    return cmd_network_render()


def _cmd_env_sync(_: argparse.Namespace) -> int:
    err = _discover_or_fail()
    if err is not None:
        return err
    return cmd_env_sync()


def _cmd_secrets_init(_: argparse.Namespace) -> int:
    try:
        return init_age_key()
    except SecretsError as exc:
        print(str(exc), file=sys.stderr)
        return 1


def _cmd_secrets_edit(args: argparse.Namespace) -> int:
    err = _discover_or_fail()
    if err is not None:
        return err
    try:
        return edit_secrets(args.file)
    except SecretsError as exc:
        print(str(exc), file=sys.stderr)
        return 1


def _cmd_secrets_decrypt(args: argparse.Namespace) -> int:
    err = _discover_or_fail()
    if err is not None:
        return err
    try:
        return decrypt_secrets(
            args.file,
            stdout=bool(args.stdout),
            output=args.output,
        )
    except SecretsError as exc:
        print(str(exc), file=sys.stderr)
        return 1


def _cmd_secrets_check(_: argparse.Namespace) -> int:
    err = _discover_or_fail()
    if err is not None:
        return err
    try:
        return check_secrets()
    except SecretsError as exc:
        print(str(exc), file=sys.stderr)
        return 1


def _cmd_audit_verify(args: argparse.Namespace) -> int:
    return cmd_verify(args.path)


def _cmd_audit_tail(args: argparse.Namespace) -> int:
    return cmd_tail(args.lines, args.path)


def _cmd_scopes_mint_test(args: argparse.Namespace) -> int:
    return cmd_mint_test(
        args.key,
        args.scope,
        audience=args.audience,
        ttl=args.ttl,
        print_jwks=args.print_jwks,
    )


def _cmd_daemon(args: argparse.Namespace) -> int:
    return run_daemon(args.host, args.port, allow_non_loopback=args.allow_non_loopback)


def _cmd_init(args: argparse.Namespace) -> int:
    return cmd_init(args.suffix, args.listen, args.port)


def _cmd_help(parser: argparse.ArgumentParser) -> Callable[[argparse.Namespace], int]:
    def _inner(_: argparse.Namespace) -> int:
        parser.print_help()
        return 0

    return _inner


def _need_subcommand(parser: argparse.ArgumentParser) -> Callable[[argparse.Namespace], int]:
    def _inner(_: argparse.Namespace) -> int:
        parser.print_help(sys.stderr)
        return 1

    return _inner


STORY_COMMANDS = (
    "help",
    "init",
    "add",
    "watch",
    "status",
    "promote",
    "rollback",
    "deploys",
    "logs",
    "metrics",
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="szejo",
        description="Push to GitHub, preview on your own network, promote when ready.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"szejo {__version__}",
    )
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    p_help = sub.add_parser("help", help="show this help message")
    p_help.set_defaults(func=_cmd_help(parser))

    p_init = sub.add_parser(
        "init",
        help="set where apps are served on this host and check DNS",
        description=(
            "Write .szejo/build.json and check it: the listen address is LAN or Tailscale only "
            "and on this host, and the wildcard DNS name points at it. Run again to recheck."
        ),
    )
    p_init.add_argument("--suffix", help="domain apps live under, e.g. build.example.internal")
    p_init.add_argument("--listen", help="this host's LAN or Tailscale address")
    p_init.add_argument("--port", type=int, help="port apps are served on (default 80)")
    p_init.set_defaults(func=_cmd_init)

    p_up = sub.add_parser("up", help="bring up local szejo services from compose")
    p_up.set_defaults(func=_cmd_up)

    p_down = sub.add_parser("down", help="stop and remove local szejo services")
    p_down.set_defaults(func=_cmd_down)

    p_add = sub.add_parser(
        "add",
        help="watch a GitHub repo, with a preview per branch",
    )
    p_add.add_argument("repo", help="owner/repo on GitHub (public repos for now)")
    p_add.add_argument("--name", help="app name in URLs (default: from the repo name)")
    p_add.add_argument("--branch", help="production branch (default: the repo's default)")
    p_add.set_defaults(func=_cmd_add)

    p_watch = sub.add_parser("watch", help="build each branch push and run its preview")
    p_watch.add_argument(
        "--interval", type=float, default=30.0, help="seconds between checks (default 30)"
    )
    p_watch.add_argument("--once", action="store_true", help="check once and exit")
    p_watch.set_defaults(func=_cmd_watch)

    p_status = sub.add_parser("status", help="show every app's branches and URLs")
    p_status.set_defaults(func=_cmd_status)

    p_promote = sub.add_parser(
        "promote",
        help="put a branch's built image in production after you approve it",
        description=(
            "Shows what changes, asks you to type the app name, starts the exact image the "
            "branch built, and switches production over only if GET /health answers."
        ),
    )
    p_promote.add_argument("app", help="app name, as in szejo status")
    p_promote.add_argument("branch", help="branch whose build goes live")
    p_promote.set_defaults(func=_cmd_promote)

    p_deploys = sub.add_parser("deploys", help="list an app's releases, newest first")
    p_deploys.add_argument("app", help="app name, as in szejo status")
    p_deploys.set_defaults(func=_cmd_deploys)

    p_logs = sub.add_parser(
        "logs",
        help="show an app's logs, or a branch's build log",
        description=(
            "szejo logs <app> shows production. szejo logs <app> <branch> shows that "
            "branch's preview, and --build shows how its last commit was built."
        ),
    )
    p_logs.add_argument("app", help="app name, as in szejo status")
    p_logs.add_argument("branch", nargs="?", help="a branch's preview; leave out for production")
    p_logs.add_argument("-f", "--follow", action="store_true", help="keep printing new lines")
    p_logs.add_argument("--build", action="store_true", help="show the branch's build log")
    p_logs.add_argument("-n", "--lines", type=int, default=200, help="lines to show (default 200)")
    p_logs.set_defaults(func=_cmd_logs)

    p_metrics = sub.add_parser(
        "metrics", help="requests, errors, latency, CPU and memory per version"
    )
    p_metrics.add_argument("app", help="app name, as in szejo status")
    p_metrics.add_argument("--since", default="1h", help="how far back: 30m, 6h or 7d (default 1h)")
    p_metrics.set_defaults(func=_cmd_metrics)

    p_ps = sub.add_parser("ps", help="show the szejo-build compose stack")
    p_ps.set_defaults(func=_cmd_ps)

    p_sandbox = sub.add_parser("sandbox", help="hardened throwaway sandboxes")
    p_sandbox.set_defaults(func=_need_subcommand(p_sandbox))
    sandbox_sub = p_sandbox.add_subparsers(dest="sandbox_command")

    p_sandbox_create = sandbox_sub.add_parser(
        "create",
        help="create a sandbox (claims a warm pool container when available)",
    )
    p_sandbox_create.add_argument(
        "--id",
        default=None,
        help="sandbox id (default: generate, or claim warm)",
    )
    p_sandbox_create.set_defaults(func=_cmd_sandbox_create)

    p_sandbox_exec = sandbox_sub.add_parser(
        "exec",
        help="run a command in a sandbox (stream stdin/stdout/stderr)",
    )
    p_sandbox_exec.add_argument("id", help="sandbox id")
    p_sandbox_exec.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="command to run (prefix with --)",
    )
    p_sandbox_exec.set_defaults(func=_cmd_sandbox_exec)

    p_sandbox_attach = sandbox_sub.add_parser(
        "attach",
        help="attach an interactive shell in a sandbox",
    )
    p_sandbox_attach.add_argument("id", help="sandbox id")
    p_sandbox_attach.set_defaults(func=_cmd_sandbox_attach)

    p_sandbox_interrupt = sandbox_sub.add_parser(
        "interrupt",
        help="send SIGINT to the running sandbox exec process",
    )
    p_sandbox_interrupt.add_argument("id", help="sandbox id")
    p_sandbox_interrupt.set_defaults(func=_cmd_sandbox_interrupt)

    p_sandbox_reap = sandbox_sub.add_parser(
        "reap",
        help="stop sandboxes idle longer than idle_minutes (cron-safe)",
    )
    p_sandbox_reap.add_argument(
        "--idle-minutes",
        type=int,
        default=None,
        help="override spec idle_minutes for this reap",
    )
    p_sandbox_reap.set_defaults(func=_cmd_sandbox_reap)

    p_sandbox_down = sandbox_sub.add_parser(
        "down",
        help="remove a sandbox (or all); safe to repeat",
    )
    p_sandbox_down.add_argument(
        "id",
        nargs="?",
        default=None,
        help="sandbox id (default: all sandboxes for this repo)",
    )
    p_sandbox_down.set_defaults(func=_cmd_sandbox_down)

    p_sandbox_ls = sandbox_sub.add_parser("ls", help="list sandboxes from Docker labels")
    p_sandbox_ls.set_defaults(func=_cmd_sandbox_ls)

    p_sandbox_pool = sandbox_sub.add_parser("pool", help="warm pool commands")
    p_sandbox_pool.set_defaults(func=_need_subcommand(p_sandbox_pool))
    pool_sub = p_sandbox_pool.add_subparsers(dest="pool_command")
    p_sandbox_pool_fill = pool_sub.add_parser(
        "fill",
        help="ensure pool.size warm sandboxes exist",
    )
    p_sandbox_pool_fill.set_defaults(func=_cmd_sandbox_pool_fill)

    p_doctor = sub.add_parser(
        "doctor",
        help="validate present .szejo config files against committed schemas",
    )
    p_doctor.set_defaults(func=_cmd_doctor)

    p_discover = sub.add_parser(
        "discover",
        help="write network/clients from .szejo/service.json (idempotent)",
    )
    p_discover.set_defaults(func=_cmd_discover)

    p_register = sub.add_parser(
        "register",
        help="write one network/clients/<id>.json from .szejo/service.json",
    )
    p_register.add_argument("id", help="service id to register")
    p_register.set_defaults(func=_cmd_register)

    p_deploy = sub.add_parser(
        "deploy",
        help="plan a deploy (--plan), or apply the approved plan",
        description=(
            "Build the service's image locally, scan the build context and .env* with gitleaks, "
            "and write a deploy plan to .szejo/deploys/. Changes nothing in production."
        ),
    )
    p_deploy.add_argument("id", help="service id from .szejo/service.json")
    p_deploy.add_argument("--plan", action="store_true", help="write and print the plan only")
    p_deploy.add_argument("--json", action="store_true", help="print the plan as JSON")
    p_deploy.set_defaults(func=_cmd_deploy)

    p_approve = sub.add_parser(
        "approve",
        help="a person approves a deploy plan",
        description=(
            "Show the plan, ask for confirmation (twice if destructive) and send the approval "
            "to szejod with the person token in SZEJO_ACCESS_TOKEN."
        ),
    )
    p_approve.add_argument("id", help="deploy id, dp-...")
    p_approve.add_argument("--yes", action="store_true", help="skip the prompts")
    p_approve.set_defaults(func=_cmd_approve)

    p_reject = sub.add_parser("reject", help="a person rejects a deploy plan")
    p_reject.add_argument("id", help="deploy id, dp-...")
    p_reject.add_argument("--reason", help="why, at most 500 characters")
    p_reject.set_defaults(func=_cmd_reject)

    p_rollback = sub.add_parser(
        "rollback",
        help="put an app's previous release back in production",
        description=(
            "szejo rollback <app> puts the release before the live one back, after you "
            "approve it here. szejo rollback dp-... restores the previous signed release "
            "of a gate deploy and needs no extra approval."
        ),
    )
    p_rollback.add_argument("id", metavar="app", help="app name, or a deploy id dp-...")
    p_rollback.set_defaults(func=_cmd_rollback)

    p_release = sub.add_parser("release", help="release signing")
    release_sub = p_release.add_subparsers(dest="release_command", required=True)
    p_release_key = release_sub.add_parser("key", help="release signing key")
    key_sub = p_release_key.add_subparsers(dest="key_command", required=True)
    p_key_generate = key_sub.add_parser("generate", help="create the Ed25519 release key")
    p_key_generate.set_defaults(func=_cmd_release_key)

    p_daemon = sub.add_parser(
        "daemon",
        help="serve the build API (szejod) on loopback until SIGTERM",
        description="Serve the szejo.api/v1 build routes over HTTP. Needs .szejo/bot.json.",
    )
    add_daemon_arguments(p_daemon)
    p_daemon.set_defaults(func=_cmd_daemon)

    p_network = sub.add_parser("network", help="network config commands")
    p_network.set_defaults(func=_need_subcommand(p_network))
    network_sub = p_network.add_subparsers(dest="network_command")
    p_network_render = network_sub.add_parser(
        "render",
        help="render Envoy ingress and egress configs from network/clients",
    )
    p_network_render.set_defaults(func=_cmd_network_render)

    p_env = sub.add_parser("env", help="environment sync commands")
    p_env.set_defaults(func=_need_subcommand(p_env))
    env_sub = p_env.add_subparsers(dest="env_command")
    p_env_sync = env_sub.add_parser(
        "sync",
        help="write non-secret .szejo/env.json into szejo-build.env",
    )
    p_env_sync.set_defaults(func=_cmd_env_sync)

    p_audit = sub.add_parser("audit", help="hash-chained audit.json (szejo.api/v1 rule)")
    p_audit.set_defaults(func=_need_subcommand(p_audit))
    audit_sub = p_audit.add_subparsers(dest="audit_command")
    p_audit_verify = audit_sub.add_parser(
        "verify",
        help="walk the chain and report the first break (exit 1 if broken or unchained)",
    )
    p_audit_verify.add_argument(
        "--path",
        default=None,
        help="audit file (default: audit_log from .szejo/sandbox.json, else .szejo/audit.json)",
    )
    p_audit_verify.set_defaults(func=_cmd_audit_verify)
    p_audit_tail = audit_sub.add_parser("tail", help="print the last events, one JSON per line")
    p_audit_tail.add_argument("-n", "--lines", type=int, default=10, help="how many events")
    p_audit_tail.add_argument("--path", default=None, help="audit file (default as for verify)")
    p_audit_tail.set_defaults(func=_cmd_audit_tail)

    p_scopes = sub.add_parser("scopes", help="Mainframe scopes (test helpers only)")
    p_scopes.set_defaults(func=_need_subcommand(p_scopes))
    scopes_sub = p_scopes.add_subparsers(dest="scopes_command")
    p_mint = scopes_sub.add_parser(
        "mint-test",
        help="mint a machine access token from a TEST key, for tests only",
        description=(
            "Sign a machine access token with a published test key "
            "(test_only: true, kid test-*, issuer on example.com). Refuses any other key. "
            "Real tokens come from Mainframe: POST /v1/bot/mainframe/token with a scoped key."
        ),
    )
    p_mint.add_argument(
        "--key", required=True, help="test key file, e.g. tests/fixtures/mainframe-test-key.json"
    )
    p_mint.add_argument("--scope", action="append", default=[], help="scope to grant (repeat)")
    p_mint.add_argument(
        "--audience", action="append", default=None, help="aud (repeat; default build)"
    )
    p_mint.add_argument("--ttl", type=int, default=600, help="lifetime in seconds, at most 900")
    p_mint.add_argument(
        "--print-jwks",
        action="store_true",
        help="print the test key's public JWKS instead of a token (for a fake Mainframe)",
    )
    p_mint.set_defaults(func=_cmd_scopes_mint_test)

    p_secrets = sub.add_parser("secrets", help="sops+age secrets bootstrap")
    p_secrets.set_defaults(func=_need_subcommand(p_secrets))
    secrets_sub = p_secrets.add_subparsers(dest="secrets_command")

    p_secrets_init = secrets_sub.add_parser(
        "init",
        help="create a local age key if missing (never overwrites)",
    )
    p_secrets_init.set_defaults(func=_cmd_secrets_init)

    p_secrets_edit = secrets_sub.add_parser(
        "edit",
        help="edit an encrypted .szejo/*.sops.* file via sops",
    )
    p_secrets_edit.add_argument(
        "file",
        nargs="?",
        default=None,
        help="sops file (default: .szejo/secrets.sops.json or the example)",
    )
    p_secrets_edit.set_defaults(func=_cmd_secrets_edit)

    p_secrets_decrypt = secrets_sub.add_parser(
        "decrypt",
        help="decrypt a sops file to a temp file, --output path, or --stdout",
    )
    p_secrets_decrypt.add_argument(
        "file",
        nargs="?",
        default=None,
        help="sops file (default: .szejo/secrets.sops.json or the example)",
    )
    p_secrets_decrypt.add_argument(
        "--stdout",
        action="store_true",
        help="write plaintext to stdout (default: temp file path only)",
    )
    p_secrets_decrypt.add_argument(
        "--output",
        metavar="PATH",
        default=None,
        help="write plaintext to PATH instead of a temp file",
    )
    p_secrets_decrypt.set_defaults(func=_cmd_secrets_decrypt)

    p_secrets_check = secrets_sub.add_parser(
        "check",
        help="verify committed sops files decrypt and no plaintext secrets are tracked",
    )
    p_secrets_check.set_defaults(func=_cmd_secrets_check)

    hidden = [a.dest for a in sub._choices_actions if a.dest not in STORY_COMMANDS]
    sub._choices_actions = [a for a in sub._choices_actions if a.dest in STORY_COMMANDS]
    parser.epilog = (
        "Hidden while build moves to the story in README.md, but still working: "
        + ", ".join(hidden)
        + ". Run szejo <command> --help for any of them."
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    func = getattr(args, "func", None)
    if func is None:
        parser.print_help()
        return 0
    return int(func(args))


if __name__ == "__main__":
    raise SystemExit(main())
