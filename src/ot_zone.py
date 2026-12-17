"""Loopback assets and certificate-gated Modbus conduits."""

import asyncio
import hashlib
import os
import random
import sqlite3
import time
from functools import partial

from pymodbus.client import AsyncModbusTlsClient
from pymodbus.constants import ExcCodes
from pymodbus.framer import FramerType
from pymodbus.framer.socket import FramerSocket
from pymodbus.pdu import ExceptionResponse
from pymodbus.pdu.register_message import WriteSingleRegisterResponse
from pymodbus.server import ModbusTlsServer
from pymodbus.server.requesthandler import ServerRequestHandler
from pymodbus.simulator import DataType, SimData, SimDevice

from ot_pki import load_identities, load_revoked, server_context

PORT = 1502
TICK = 2.0
UNIT_ID = 1
def _env_ip(key, default):
    val = os.environ.get(key)
    return val if val else default


ENFORCE_SOURCE_IP = os.environ.get("OT_ENFORCE_SOURCE_IP", "true").lower() == "true"

WORKLOADS = {
    "scada": _env_ip("OT_WORKLOAD_SCADA_IP", "127.0.0.41"),
    "hmi": _env_ip("OT_WORKLOAD_HMI_IP", "127.0.0.42"),
    "eng": _env_ip("OT_WORKLOAD_ENG_IP", "127.0.0.43"),
    "hmi-control": _env_ip("OT_WORKLOAD_HMI_CONTROL_IP", "127.0.0.44"),
}


def log(tag, msg):
    print(f"{time.strftime('%H:%M:%S')} [{tag:8}] {msg}", flush=True)


# --- facility process model ---------------------------------------------------
plant = {
    "sep_pressure": 250.0, "sep_level": 55.0, "sep_flow": 1200.0,
    "tank_level": 60.0, "pump_running": 1,
    "comp_speed": 3000.0, "comp_discharge": 85.0,
    "flare_flow": 2.0, "water_pressure": 120.0,
    "trip": 0, "gas_alarm": 0,
}
wells = [{"pressure": 300.0 + 5 * i, "flow": 200.0, "choke": 40} for i in range(6)]


def walk(key, lo, hi, step):
    plant[key] = round(min(hi, max(lo, plant[key] + random.uniform(-step, step))), 1)


async def process_tick():
    while True:
        await asyncio.sleep(TICK)
        walk("sep_pressure", 200, 280, 3)
        walk("sep_level", 35, 80, 2)
        walk("sep_flow", 900, 1500, 20)
        walk("tank_level", 20, 90, 1.5)
        walk("comp_speed", 2800, 3200, 30)
        walk("comp_discharge", 70, 95, 1.5)
        walk("flare_flow", 0, 8, 0.4)
        walk("water_pressure", 90, 140, 3)
        for w in wells:
            w["pressure"] = round(min(330, max(250, w["pressure"] + random.uniform(-2, 2))), 1)
            w["flow"] = round(min(260, max(140, w["flow"] + random.uniform(-6, 6))), 1)


def regs(asset):
    """Current register values for one asset."""
    p = plant
    if asset == "PLC-01":
        return [int(p["sep_pressure"]), int(p["sep_level"]), int(p["sep_flow"]), 250]
    if asset == "PLC-02":
        return [int(p["tank_level"]), p["pump_running"], 60]
    if asset == "PLC-03":
        return [int(p["comp_speed"]), int(p["comp_discharge"]), p["trip"]]
    if asset == "PLC-04":
        return [int(p["flare_flow"] * 10), int(p["water_pressure"]), 1]
    if asset == "SIS-01":
        return [p["trip"], p["gas_alarm"], int(p["sep_pressure"])]
    if asset.startswith("RTU-"):
        w = wells[int(asset[-1]) - 1]
        return [int(w["pressure"]), int(w["flow"]), w["choke"]]
    return []


def make_action(asset, state):
    async def action(fc, start, address, count, current_registers, set_values):
        values = regs(asset)
        for register in WRITABLE.get(asset, {}):
            if address <= register < address + count:
                stored = await asyncio.to_thread(state.current_setpoint, asset, register)
                if stored is not None:
                    values[register - 1] = stored
        current_registers[address - start:address - start + count] = values[address - 1:address - 1 + count]
        return None

    return action


PLC_READERS = ("scada", "hmi", "eng")
RTU_POINTS = (("Wellhead pressure", "psi"), ("Wellhead flow", "lab units"), ("Choke position", "%"))
ASSETS = {
    "PLC-01": dict(ip=_env_ip("OT_PLC_01_IP", "127.0.0.11"), zone="Z3", label="Separator", readers=PLC_READERS,
                   points=(("Separator pressure", "psi"), ("Separator level", "%"),
                           ("Separator flow", "lab units"), ("Pressure setpoint", "psi"))),
    "PLC-02": dict(ip=_env_ip("OT_PLC_02_IP", "127.0.0.12"), zone="Z3", label="Tank farm", readers=PLC_READERS,
                   points=(("Tank level", "%"), ("Pump running", "0/1"), ("Level setpoint", "%"))),
    "PLC-03": dict(ip=_env_ip("OT_PLC_03_IP", "127.0.0.13"), zone="Z3", label="Compression", readers=PLC_READERS,
                   points=(("Compressor speed", "rpm"), ("Discharge pressure", "psi"), ("Trip status", "0/1"))),
    "PLC-04": dict(ip=_env_ip("OT_PLC_04_IP", "127.0.0.14"), zone="Z3", label="Flare and water", readers=PLC_READERS,
                   points=(("Flare flow", "0.1 lab units"), ("Water pressure", "psi"), ("System enabled", "0/1"))),
    **{f"RTU-{i:02}": dict(ip=_env_ip(f"OT_RTU_{i:02}_IP", f"127.0.0.{20 + i}"), zone="Z5",
                           label=f"Wellhead {i:02}", readers=("scada",), points=RTU_POINTS)
       for i in range(1, 7)},
    "SIS-01": dict(ip=_env_ip("OT_SIS_01_IP", "127.0.0.31"), zone="Z4", label="Safety status",
                   readers=("scada",),
                   points=(("Trip status", "0/1"), ("Gas alarm", "0/1"), ("Separator pressure", "psi"))),
}

# Writable wire addresses and inclusive lab bounds per asset. All other points are read-only.
WRITABLE = {"PLC-01": {4: (200, 280)}, "PLC-02": {3: (20, 90)}}


class ZonedHandler(ServerRequestHandler):
    def connection_made(self, transport):
        if self.server.is_closing:
            transport.abort()
            return
        tls = transport.get_extra_info("ssl_object")
        cert = tls.getpeercert(binary_form=True) if tls else None
        fingerprint = hashlib.sha256(cert).hexdigest() if cert else None
        self.identity = self.server.identities.get(fingerprint) if fingerprint else None
        # Certificate revocation check: revoked leaves are refused at the TLS layer.
        if fingerprint and fingerprint in self.server.revoked:
            transport.abort()
            return
        self.peer = transport.get_extra_info("peername") or ("unknown", 0)
        self.listener = self.server
        self.server.active_connections[self.unique_id] = self
        super().connection_made(transport)

    def respond(self, pdu, reply):
        reply.transaction_id = pdu.transaction_id
        reply.dev_id = pdu.dev_id
        self.server_send(reply, self.last_addr)

    async def deny(self, pdu, reason, code=ExcCodes.ILLEGAL_FUNCTION, *, audit=True):
        if audit:
            actor = self.identity or "unregistered-certificate"
            detail = f"{reason}; unit={pdu.dev_id} fc={pdu.function_code} peer={self.peer[0]}"
            await asyncio.to_thread(
                self.server.state.audit, "modbus", "request", "denied", actor, self.server.tag, detail,
            )
            log(self.server.tag, f"DENY {actor}: {detail}")
        self.respond(pdu, ExceptionResponse(pdu.function_code, code))

    async def handle_request(self, pdu):
        try:
            await self.enforce(pdu)
        except sqlite3.Error as exc:
            log(self.server.tag, f"Database unavailable: {exc}")
            self.respond(pdu, ExceptionResponse(pdu.function_code, ExcCodes.DEVICE_FAILURE))

    async def enforce(self, pdu):
        server = self.server
        if not self.transport:
            return
        if not self.identity or (ENFORCE_SOURCE_IP and WORKLOADS.get(self.identity) != self.peer[0]):
            await self.deny(pdu, "Certificate identity/source not enrolled for this conduit")
            if self.transport:
                self.close()
            return
        now = time.monotonic()
        # Share the request budget across connections from the same enrolled workload.
        tokens, last = server.budgets.get(self.identity, (20.0, now))
        tokens = min(20.0, tokens + (now - last) * 10)
        server.budgets[self.identity] = (tokens - 1 if tokens >= 1 else tokens, now)
        if tokens < 1:
            audit = now - server.last_limit.get(self.identity, -float("inf")) >= 1
            if audit:
                server.last_limit[self.identity] = now
            await self.deny(pdu, "Workload request budget exceeded", ExcCodes.DEVICE_BUSY, audit=audit)
            return
        if pdu.dev_id != UNIT_ID:
            await self.deny(pdu, "Only unit 1 is allowed", ExcCodes.GATEWAY_NO_RESPONSE)
            return
        if pdu.function_code == 3:
            if self.identity not in server.cfg["readers"]:
                await self.deny(pdu, "Read conduit denied for this workload")
            elif not (1 <= pdu.address and 1 <= pdu.count
                      and pdu.address + pdu.count - 1 <= len(server.cfg["points"])):
                await self.deny(pdu, "Read is outside the point map", ExcCodes.ILLEGAL_ADDRESS)
            else:
                await super().handle_request(pdu)
            return
        if pdu.function_code != 6:
            await self.deny(pdu, "Function code is not permitted")
            return

        writable = WRITABLE.get(server.tag)
        if self.identity != "hmi-control" or not writable:
            await self.deny(pdu, "Write conduit denied for this workload/asset")
            return
        if pdu.address not in writable:
            await self.deny(pdu, "Read-only point", ExcCodes.ILLEGAL_ADDRESS)
            return
        address = pdu.address
        minimum, maximum = writable[address]
        if len(pdu.registers) != 1 or not minimum <= pdu.registers[0] <= maximum:
            await self.deny(pdu, "Value is outside engineering bounds", ExcCodes.ILLEGAL_VALUE)
            return
        value = pdu.registers[0]
        change_id = await asyncio.to_thread(
            server.state.consume_change, server.tag, address, value, self.peer[1],
            f"{self.identity}@{self.peer[0]}",
        )
        if change_id is None:
            await self.deny(pdu, "No matching active dispatch for this connection")
            return
        log(server.tag, f"APPLIED change #{change_id} register {address} = {value}")
        self.respond(pdu, WriteSingleRegisterResponse(address=address, registers=[value]))


class ZonedServer(ModbusTlsServer):
    def __init__(self, *args, tag, state, identities, root, **kwargs):
        self.tag, self.state, self.identities = tag, state, identities
        self.cfg = ASSETS[tag]
        self.budgets, self.last_limit = {}, {}
        self.revoked = load_revoked(root)
        super().__init__(*args, **kwargs)
        self.call_create = partial(self.call_create, ssl_handshake_timeout=3.0, ssl_shutdown_timeout=1.0)

    def handle_new_connection(self):
        # Register only after the handshake, since failed handshakes never call the application protocol.
        return self.callback_new_connection()

    def callback_new_connection(self):
        return ZonedHandler(self, self.trace_packet, self.trace_pdu, self.trace_connect)


def build_server(name, root, state, identities, port):
    cfg = ASSETS[name]
    n = len(cfg["points"])
    device = SimDevice(
        id=UNIT_ID,
        simdata=[SimData(address=1, values=[0] * n, datatype=DataType.REGISTERS, readonly=True)],
        action=make_action(name, state),
    )
    return ZonedServer(
        context=device, address=(cfg["ip"], port), tag=name, state=state, identities=identities,
        root=root, sslctx=server_context(root, name, require_client=True), framer=FramerType.SOCKET,
    )


class LabModbusClient(AsyncModbusTlsClient):
    def __init__(self, name, identity, ssl_context, port=PORT):
        self.disconnected = asyncio.Event()
        super().__init__(
            ASSETS[name]["ip"], port=port, sslctx=ssl_context,
            source_address=(WORKLOADS[identity], 0), timeout=2, retries=0, reconnect_delay=0,
            trace_connect=self.connection_changed,
        )
        # Same MBAP bytes, with length-aware framing on both sides of the TLS stream.
        self.ctx.framer = FramerSocket(self.ctx.framer.decoder)

    def connection_changed(self, connected):
        if connected:
            self.disconnected.clear()
        else:
            self.disconnected.set()

    async def aclose(self):
        transport = self.ctx.transport
        try:
            if transport:
                transport.close()
                await asyncio.wait_for(self.disconnected.wait(), timeout=0.5)
        except TimeoutError:
            pass
        finally:
            if transport and not self.disconnected.is_set():
                transport.abort()
                await asyncio.sleep(0)
            self.close()


def modbus_client(name, identity, ssl_context, port=PORT):
    return LabModbusClient(name, identity, ssl_context, port)


async def start_servers(names, root, state, port=PORT):
    identities = load_identities(root)
    servers = []
    try:
        for name in names:
            srv = build_server(name, root, state, identities, port)
            await srv.serve_forever(background=True)
            servers.append(srv)
            host, bound_port = srv.transport.sockets[0].getsockname()
            log(name, f"mTLS listening on {host}:{bound_port} ({ASSETS[name]['zone']})")
    except BaseException:
        await asyncio.gather(*(srv.shutdown() for srv in servers))
        raise
    return servers


async def serve(names, root, state, port=PORT, static=False):
    servers = await start_servers(names, root, state, port)
    ticker = asyncio.create_task(process_tick()) if not static else None
    try:
        tasks = [srv.serving for srv in servers]
        await asyncio.gather(*tasks, *([ticker] if ticker else []))
    finally:
        if ticker:
            ticker.cancel()
            await asyncio.gather(ticker, return_exceptions=True)
        await asyncio.gather(*(srv.shutdown() for srv in servers))
