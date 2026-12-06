"""Run all assets and routine read-only SCADA and HMI polling."""

import argparse
import asyncio
import sqlite3

from pymodbus.exceptions import ModbusException

from ot_pki import client_context, runtime_dir, verify_runtime_dir
from ot_state import State
from ot_zone import ASSETS, PORT, TICK, UNIT_ID, log, modbus_client, process_tick, start_servers


async def poll(name, identity, context, port):
    client = modbus_client(name, identity, context, port)
    try:
        while True:
            try:
                if client.connected or await client.connect():
                    reply = await client.read_holding_registers(1, count=len(ASSETS[name]["points"]),
                                                                device_id=UNIT_ID)
                    values = f"regs={reply.registers}" if not reply.isError() else f"read denied: {reply}"
                    log(identity, f"{name} {values}")
                else:
                    log(identity, f"{name} unavailable")
            except (ModbusException, OSError) as exc:
                log(identity, f"{name} read unavailable: {exc}")
                await client.aclose()
            await asyncio.sleep(TICK * 2)
    finally:
        await client.aclose()


async def run(root, port):
    scada = client_context(root, "scada")
    hmi = client_context(root, "hmi")
    servers = await start_servers(ASSETS, root, State(root), port)
    tasks = [asyncio.create_task(process_tick())]
    for name in ("PLC-01", "RTU-01", "SIS-01"):
        tasks.append(asyncio.create_task(poll(name, "scada", scada, port)))
    for name in ("PLC-01", "PLC-02"):
        tasks.append(asyncio.create_task(poll(name, "hmi", hmi, port)))

    log("SIM", "read-only polling; use the HMI web console for approved changes")
    try:
        await asyncio.gather(*tasks)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.gather(*(srv.shutdown() for srv in servers))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", type=int, default=PORT)
    args = ap.parse_args()
    if not 1024 <= args.port <= 65535:
        ap.error("--port must be between 1024 and 65535")
    try:
        root = runtime_dir()
        verify_runtime_dir(root)
        asyncio.run(run(root, args.port))
    except KeyboardInterrupt:
        print()
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
        ap.exit(1, f"OT simulation: {exc}\n")


if __name__ == "__main__":
    main()
