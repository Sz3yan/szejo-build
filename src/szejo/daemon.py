from __future__ import annotations

import signal
import threading


def run_daemon() -> int:
    stop = threading.Event()

    def _handle(_signum: int, _frame: object | None) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)
    stop.wait()
    return 0


def main() -> int:
    return run_daemon()


if __name__ == "__main__":
    raise SystemExit(main())
