from __future__ import annotations

import argparse
import signal
import sys
import threading

from szejo.auth import AuthError, MainframeVerifier, Verifier
from szejo.discovery import SzejoDiscoveryError, SzejoPaths, find_szejo_paths
from szejo.schemautil import ContractError
from szejo.server import Service, load_settings, make_server


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--host", help="bind address (default: .szejo daemon config, 127.0.0.1)")
    parser.add_argument("--port", type=int, help="port (default: .szejo daemon config, 8470)")
    parser.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="allow binding beyond loopback, such as 0.0.0.0",
    )


def run_daemon(
    host: str | None = None,
    port: int | None = None,
    *,
    allow_non_loopback: bool = False,
    paths: SzejoPaths | None = None,
    verifier: Verifier | None = None,
) -> int:
    try:
        szejo = paths or find_szejo_paths()
        settings = load_settings(szejo)
        service = Service(szejo, verifier or MainframeVerifier.from_paths(szejo), settings)
        server = make_server(
            service,
            host or settings.host,
            settings.port if port is None else port,
            allow_non_loopback=allow_non_loopback,
        )
    except (AuthError, ContractError, SzejoDiscoveryError, ValueError, OSError) as exc:
        print(f"szejod: {exc}", file=sys.stderr)
        return 1
    stop = threading.Event()

    def _handle(_signum: int, _frame: object | None) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)
    loop = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2})
    loop.start()
    bound_host, bound_port = server.server_address[:2]
    shown_host = bound_host.decode() if isinstance(bound_host, bytes) else bound_host
    print(f"szejod listening on http://{shown_host}:{bound_port}", flush=True)
    stop.wait()
    print("szejod draining in-flight calls", flush=True)
    server.shutdown()
    loop.join()
    server.server_close()
    print("szejod stopped", flush=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="szejod", description="serve the szejo.api/v1 build routes"
    )
    add_arguments(parser)
    args = parser.parse_args(argv)
    return run_daemon(args.host, args.port, allow_non_loopback=args.allow_non_loopback)


if __name__ == "__main__":
    raise SystemExit(main())
