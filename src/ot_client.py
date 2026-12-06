"""Read mapped Modbus registers using a named lab workload certificate."""

import argparse
import asyncio

from pymodbus.exceptions import ModbusException

from ot_pki import client_context, runtime_dir, verify_runtime_dir
from ot_zone import ASSETS, PORT, UNIT_ID, modbus_client


async def run(args, context):
    client = modbus_client(args.asset, args.asrole, context, args.port)
    tag = f"[{args.asrole}] {args.asset}"
    try:
        if not await client.connect():
            print(f"{tag}: cannot establish verified TLS to {ASSETS[args.asset]['ip']}:{args.port}")
            return 1
        reply = await client.read_holding_registers(args.read, count=args.count, device_id=UNIT_ID)
        if reply.isError():
            print(f"{tag}: REJECTED ({reply})")
            return 1
        print(f"{tag} read reg {args.read} x{args.count}: {reply.registers}")
        return 0
    except (ModbusException, OSError) as exc:
        print(f"{tag}: read did not complete ({exc})")
        return 1
    finally:
        await client.aclose()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--as", dest="asrole", choices=("scada", "hmi", "eng"), default="hmi")
    ap.add_argument("--asset", required=True, choices=ASSETS)
    ap.add_argument("--read", type=int, metavar="ADDR", default=1)
    ap.add_argument("--count", type=int, default=1)
    ap.add_argument("--port", type=int, default=PORT)
    args = ap.parse_args()
    if not 1 <= args.read <= 65535 or not 1 <= args.count <= 125:
        ap.error("address must be 1..65535 and count must be 1..125")
    if not 1024 <= args.port <= 65535:
        ap.error("--port must be between 1024 and 65535")

    try:
        root = runtime_dir()
        verify_runtime_dir(root)
        context = client_context(root, args.asrole)
        raise SystemExit(asyncio.run(run(args, context)))
    except (OSError, RuntimeError, ValueError) as exc:
        ap.exit(1, f"OT client: {exc}\n")


if __name__ == "__main__":
    main()
