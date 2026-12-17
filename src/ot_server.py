"""Run one or more of the mutually authenticated loopback assets."""

import argparse
import asyncio
import sqlite3

from ot_pki import runtime_dir, verify_runtime_dir, check_cert_expiry
from ot_state import State
from ot_zone import ASSETS, PORT, WRITABLE, serve

GROUPS = {
    group: [name for name, cfg in ASSETS.items() if cfg["zone"] == zone]
    for group, zone in (("plcs", "Z3"), ("rtus", "Z5"), ("safety", "Z4"))
}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("assets", nargs="*", help="asset names, e.g. PLC-01 RTU-01")
    ap.add_argument("--group", choices=[*GROUPS, "all"], help="start a whole group")
    ap.add_argument("--list", action="store_true", help="list assets and exit")
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--static", action="store_true", help="freeze simulated process measurements")
    args = ap.parse_args()

    if args.list:
        for name, cfg in ASSETS.items():
            write = "none"
            if name in WRITABLE:
                write = ", ".join(
                    f"approved FC06 at {addr} [{low}..{high}]"
                    for addr, (low, high) in WRITABLE[name].items()
                )
            print(f"{name:8} {cfg['ip']:12} {cfg['zone']}  "
                  f"FC03={','.join(cfg['readers'])} write={write}")
        return

    names = list(args.assets)
    if args.group:
        names += list(ASSETS) if args.group == "all" else GROUPS[args.group]
    if not names:
        ap.error("give at least one asset, or --group, or --list")
    for name in names:
        if name not in ASSETS:
            ap.error(f"unknown asset: {name}")
    if not 1024 <= args.port <= 65535:
        ap.error("--port must be between 1024 and 65535")

    try:
        root = runtime_dir()
        verify_runtime_dir(root)
        check_cert_expiry(root)
        asyncio.run(serve(dict.fromkeys(names), root, State(root), port=args.port, static=args.static))
    except KeyboardInterrupt:
        print()
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
        ap.exit(1, f"OT assets: {exc}\n")


if __name__ == "__main__":
    main()
