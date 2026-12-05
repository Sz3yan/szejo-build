from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence

from szejo import __version__
from szejo.daemon import run_daemon
from szejo.discovery import SzejoDiscoveryError, find_szejo_paths

STUB_MESSAGE = "not implemented yet"


def _discover_or_fail() -> int | None:
    try:
        find_szejo_paths()
    except SzejoDiscoveryError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return None


def _stub(command: str) -> int:
    err = _discover_or_fail()
    if err is not None:
        return err
    print(f"szejo {command}: {STUB_MESSAGE}", file=sys.stderr)
    return 1


def _cmd_up(_: argparse.Namespace) -> int:
    return _stub("up")


def _cmd_sandbox(_: argparse.Namespace) -> int:
    return _stub("sandbox")


def _cmd_doctor(_: argparse.Namespace) -> int:
    return _stub("doctor")


def _cmd_discover(_: argparse.Namespace) -> int:
    return _stub("discover")


def _cmd_register(_: argparse.Namespace) -> int:
    return _stub("register")


def _cmd_deploy(_: argparse.Namespace) -> int:
    return _stub("deploy")


def _cmd_network_render(_: argparse.Namespace) -> int:
    return _stub("network render")


def _cmd_env_sync(_: argparse.Namespace) -> int:
    return _stub("env sync")


def _cmd_daemon(_: argparse.Namespace) -> int:
    return run_daemon()


def _need_subcommand(parser: argparse.ArgumentParser) -> Callable[[argparse.Namespace], int]:
    def _inner(_: argparse.Namespace) -> int:
        parser.print_help(sys.stderr)
        return 1

    return _inner


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="szejo",
        description="Infra and guardrails for coding agents on hardware you own.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"szejo {__version__}",
    )
    sub = parser.add_subparsers(dest="command")

    p_up = sub.add_parser("up", help="bring up local szejo services (not implemented yet)")
    p_up.set_defaults(func=_cmd_up)

    p_sandbox = sub.add_parser(
        "sandbox",
        help="run a hardened throwaway sandbox (not implemented yet)",
    )
    p_sandbox.set_defaults(func=_cmd_sandbox)

    p_doctor = sub.add_parser("doctor", help="check local szejo health (not implemented yet)")
    p_doctor.set_defaults(func=_cmd_doctor)

    p_discover = sub.add_parser(
        "discover",
        help="discover network peers (not implemented yet)",
    )
    p_discover.set_defaults(func=_cmd_discover)

    p_register = sub.add_parser(
        "register",
        help="register this host (not implemented yet)",
    )
    p_register.set_defaults(func=_cmd_register)

    p_deploy = sub.add_parser(
        "deploy",
        help="deploy via Mainframe/OIDC/Vault (not implemented yet)",
    )
    p_deploy.set_defaults(func=_cmd_deploy)

    p_daemon = sub.add_parser(
        "daemon",
        help="run the szejo daemon stub until SIGTERM",
    )
    p_daemon.set_defaults(func=_cmd_daemon)

    p_network = sub.add_parser("network", help="network config commands")
    p_network.set_defaults(func=_need_subcommand(p_network))
    network_sub = p_network.add_subparsers(dest="network_command")
    p_network_render = network_sub.add_parser(
        "render",
        help="render network config (not implemented yet)",
    )
    p_network_render.set_defaults(func=_cmd_network_render)

    p_env = sub.add_parser("env", help="environment sync commands")
    p_env.set_defaults(func=_need_subcommand(p_env))
    env_sub = p_env.add_subparsers(dest="env_command")
    p_env_sync = env_sub.add_parser(
        "sync",
        help="sync environment config (not implemented yet)",
    )
    p_env_sync.set_defaults(func=_cmd_env_sync)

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
