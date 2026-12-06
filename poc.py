"""PoC: OT lab attack scenarios.

Plays the attacker against the running containerized lab and shows each
control holding. Every attack here is expected to be BLOCKED.

Run against a live lab:
    docker compose up --build -d
    python poc.py
"""

import asyncio
import ssl
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "src"))

from ot_pki import client_context, runtime_dir, verify_runtime_dir
from ot_zone import PORT, UNIT_ID, modbus_client
from pymodbus.pdu import ExceptionResponse

PLC = "PLC-01"
SIS = "SIS-01"
SETPOINT = 4

RESULTS = []


def record(attack, blocked, detail=""):
    RESULTS.append((attack, blocked, detail))
    status = "BLOCKED" if blocked else "*** NOT BLOCKED ***"
    print(f"  [{status}] {attack}{' — ' + detail if detail else ''}")


async def make_client(asset, workload):
    root = runtime_dir()
    verify_runtime_dir(root)
    ctx = client_context(root, workload)
    client = modbus_client(asset, workload, ctx, PORT)
    ok = await client.connect()
    if not ok:
        raise RuntimeError(f"Could not connect {workload} to {asset}")
    return client


async def run_attacks():
    print("OT Lab Attack PoC — every control should hold\n")

    # 1. No client certificate
    print("1. Connect to Modbus without a client certificate")
    loop = asyncio.get_running_loop()
    seen = []
    previous = loop.get_exception_handler()

    def handler(lp, details):
        err = details.get("exception")
        if isinstance(err, ssl.SSLError):
            seen.append(err)
        if previous:
            previous(lp, details)

    loop.set_exception_handler(handler)
    ctx = client_context(runtime_dir(), None)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    client = modbus_client(PLC, "hmi", ctx, PORT)
    try:
        ok = await client.connect()
        record("No client cert reaches Modbus", not ok)
    finally:
        await client.aclose()
    await asyncio.sleep(0.2)
    loop.set_exception_handler(previous)

    # 2. Read outside point map
    print("2. Read registers outside the PLC point map")
    c = await make_client(PLC, "hmi")
    try:
        reply = await c.read_holding_registers(99, count=1, device_id=UNIT_ID)
        record("Read outside point map", isinstance(reply, ExceptionResponse))
    finally:
        await c.aclose()

    # 3. Wrong unit ID
    print("3. Read with wrong unit ID (2 instead of 1)")
    c = await make_client(PLC, "hmi")
    try:
        reply = await c.read_holding_registers(1, count=1, device_id=UNIT_ID + 1)
        record("Wrong unit ID accepted", isinstance(reply, ExceptionResponse))
    finally:
        await c.aclose()

    # 4. Disallowed function code
    print("4. Use FC04 (input registers)")
    c = await make_client(PLC, "hmi")
    try:
        reply = await c.read_input_registers(1, count=1, device_id=UNIT_ID)
        record("FC04 accepted", isinstance(reply, ExceptionResponse))
    finally:
        await c.aclose()

    # 5. Write as hmi (read-only workload)
    print("5. Write setpoint as hmi workload")
    c = await make_client(PLC, "hmi")
    try:
        reply = await c.write_register(SETPOINT, 260, device_id=UNIT_ID)
        record("hmi workload can write", isinstance(reply, ExceptionResponse))
    finally:
        await c.aclose()

    # 6. Write as scada (read-only workload)
    print("6. Write setpoint as scada workload")
    c = await make_client(PLC, "scada")
    try:
        reply = await c.write_register(SETPOINT, 260, device_id=UNIT_ID)
        record("scada workload can write", isinstance(reply, ExceptionResponse))
    finally:
        await c.aclose()

    # 7. Write as eng (read-only workload)
    print("7. Write setpoint as eng workload")
    c = await make_client(PLC, "eng")
    try:
        reply = await c.write_register(SETPOINT, 260, device_id=UNIT_ID)
        record("eng workload can write", isinstance(reply, ExceptionResponse))
    finally:
        await c.aclose()

    # 8. Read SIS-01 as hmi
    print("8. Read SIS-01 safety system as hmi")
    c = await make_client(SIS, "hmi")
    try:
        reply = await c.read_holding_registers(1, count=3, device_id=UNIT_ID)
        record("SIS-01 readable by hmi", isinstance(reply, ExceptionResponse))
    finally:
        await c.aclose()

    # 9. Write SIS-01
    print("9. Write to SIS-01 safety system")
    c = await make_client(SIS, "scada")
    try:
        reply = await c.write_register(1, 1, device_id=UNIT_ID)
        record("SIS-01 writable", isinstance(reply, ExceptionResponse))
    finally:
        await c.aclose()

    # 10. Out-of-bounds value
    print("10. Write out-of-bounds value (999, limit 200-280)")
    c = await make_client(PLC, "hmi-control")
    try:
        reply = await c.write_register(SETPOINT, 999, device_id=UNIT_ID)
        record("Out-of-bounds value accepted", isinstance(reply, ExceptionResponse))
    finally:
        await c.aclose()

    # 11. Wrong address
    print("11. Write to wrong address (register 1 instead of 4)")
    c = await make_client(PLC, "hmi-control")
    try:
        reply = await c.write_register(1, 260, device_id=UNIT_ID)
        record("Wrong address writable", isinstance(reply, ExceptionResponse))
    finally:
        await c.aclose()

    print("\n" + "=" * 50)
    blocked = sum(1 for _, b, _ in RESULTS if b)
    total = len(RESULTS)
    print(f"Attacks blocked: {blocked}/{total}")
    if blocked == total:
        print("RESULT: All controls hold. Lab is behaving as designed.")
        return 0
    else:
        print("RESULT: Some attacks succeeded. Security model is broken.")
        return 1


if __name__ == "__main__":
    sys.exit(asyncio.run(run_attacks()))
