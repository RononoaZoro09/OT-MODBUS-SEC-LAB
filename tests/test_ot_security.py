"""Defensive regressions for the private, loopback-only OT lab."""

import asyncio
import os
import secrets
import ssl
import sys
import unittest
from contextlib import asynccontextmanager
from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from pymodbus.constants import ExcCodes
from pymodbus.pdu import ExceptionResponse
from werkzeug.security import generate_password_hash

import hmi
import ot_setup
import ot_zone
from ot_pki import client_context
from ot_state import Conflict, State
from ot_zone import UNIT_ID, modbus_client

PLC = "PLC-01"
SIS = "SIS-01"
SETPOINT = 4
WEB_URL = f"https://{ot_setup.WEB_HOST}"


class _PostForms(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = {}
        self.fields = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form" and (attrs.get("method") or "").lower() == "post":
            self.fields = self.forms.setdefault(attrs["action"], {})
        elif tag == "input" and self.fields is not None and attrs.get("type") == "hidden":
            self.fields[attrs["name"]] = attrs["value"]

    def handle_endtag(self, tag):
        if tag == "form":
            self.fields = None


class OTSecurityTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "lab"
        await asyncio.to_thread(ot_setup.initialize, self.root)
        self.state = State(self.root)
        assets = (PLC, SIS)
        self.servers = await ot_zone.start_servers(assets, self.root, self.state, port=0)
        for server in self.servers:
            self.addAsyncCleanup(server.shutdown)
        self.ports = {
            asset: server.transport.sockets[0].getsockname()[1]
            for asset, server in zip(assets, self.servers, strict=True)
        }

    @asynccontextmanager
    async def _client(self, asset, workload):
        client = modbus_client(asset, workload, client_context(self.root, workload), self.ports[asset])
        try:
            self.assertTrue(await client.connect(), f"{workload} could not connect to {asset}")
            yield client
        finally:
            await client.aclose()

    async def _registers(self, client, address, count):
        reply = await client.read_holding_registers(address, count=count, device_id=UNIT_ID)
        self.assertFalse(reply.isError(), str(reply))
        return reply.registers

    async def _write_setpoint(self, client, value):
        return await client.write_register(SETPOINT, value, device_id=UNIT_ID)

    def _assert_denied(self, reply, code=ExcCodes.ILLEGAL_FUNCTION):
        self.assertIsInstance(reply, ExceptionResponse)
        self.assertEqual(reply.exception_code, code)

    async def test_mapped_reads_and_sis_conduit(self):
        async with self._client(PLC, "hmi") as client:
            full = await self._registers(client, 1, 4)
            self.assertEqual(len(full), 4)
            self.assertEqual(await self._registers(client, 3, 2), full[2:])
            outside_map = await client.read_holding_registers(4, count=2, device_id=UNIT_ID)
            self._assert_denied(outside_map, ExcCodes.ILLEGAL_ADDRESS)
            self._assert_denied(await client.read_input_registers(1, count=1, device_id=UNIT_ID))
            wrong_unit = await client.read_holding_registers(1, count=1, device_id=UNIT_ID + 1)
            self._assert_denied(wrong_unit, ExcCodes.GATEWAY_NO_RESPONSE)

        async with self._client(SIS, "hmi") as client:
            self._assert_denied(await client.read_holding_registers(1, count=3, device_id=UNIT_ID))
        async with self._client(SIS, "scada") as client:
            self.assertEqual(len(await self._registers(client, 1, 3)), 3)

    async def test_modbus_tls_requires_a_client_certificate(self):
        loop = asyncio.get_running_loop()
        previous_handler = loop.get_exception_handler()

        def handle_tls_rejection(loop, details):
            error = details.get("exception")
            if isinstance(error, ssl.SSLError) and error.reason == "PEER_DID_NOT_RETURN_A_CERTIFICATE":
                return
            if previous_handler is None:
                loop.default_exception_handler(details)
            else:
                previous_handler(loop, details)

        loop.set_exception_handler(handle_tls_rejection)
        self.addCleanup(loop.set_exception_handler, previous_handler)
        for certificate in ("hmi", None):
            with self.subTest(certificate=certificate):
                context = client_context(self.root, certificate)
                # TLS 1.2 reports a missing client certificate during connect.
                context.maximum_version = ssl.TLSVersion.TLSv1_2
                client = modbus_client(PLC, "hmi", context, self.ports[PLC])
                try:
                    self.assertEqual(await client.connect(), certificate is not None)
                finally:
                    await client.aclose()
        self.assertEqual(self.servers[0].active_connections, {})

    async def test_read_only_workloads_cannot_write_a_mapped_setpoint(self):
        for workload in ("hmi", "scada", "eng"):
            with self.subTest(workload=workload):
                async with self._client(PLC, workload) as client:
                    self._assert_denied(await self._write_setpoint(client, 260))
        self.assertIsNone(self.state.current_setpoint(PLC, SETPOINT))

    def _add_user(self, username, role):
        password = secrets.token_urlsafe(24)
        self.state.set_user(username, role, generate_password_hash(password, method=ot_setup.PASSWORD_METHOD))
        return password

    async def test_control_dispatch_is_connection_bound_and_consumed_once(self):
        operator, engineer, value = "test_operator", "test_engineer", 267
        await asyncio.to_thread(self._add_user, operator, "operator")
        await asyncio.to_thread(self._add_user, engineer, "engineer")

        async with self._client(PLC, "hmi-control") as bound, self._client(PLC, "hmi-control") as other:
            self._assert_denied(await self._write_setpoint(bound, value))
            self._assert_denied(await self._write_setpoint(bound, 281), ExcCodes.ILLEGAL_VALUE)
            self._assert_denied(await bound.write_register(1, value, device_id=UNIT_ID), ExcCodes.ILLEGAL_ADDRESS)
            change_id = self.state.request_change(operator, PLC, SETPOINT, value, "Lab dispatch verification")
            self.state.approve_change(change_id, engineer)
            self._assert_denied(await self._write_setpoint(bound, value))

            port = bound.ctx.transport.get_extra_info("sockname")[1]
            self.state.dispatch_change(change_id, operator, port)
            self._assert_denied(await self._write_setpoint(other, value))
            self.assertIsNone(self.state.current_setpoint(PLC, SETPOINT))

            reply = await self._write_setpoint(bound, value)
            self.assertFalse(reply.isError(), str(reply))
            self.assertEqual((reply.address, reply.registers), (SETPOINT, [value]))
            self._assert_denied(await self._write_setpoint(bound, value))

        async with self._client(PLC, "hmi") as client:
            self.assertEqual(await self._registers(client, SETPOINT, 1), [value])

    async def test_expiry_and_account_disable_close_the_write_window(self):
        operator, engineer = "test_operator", "test_engineer"
        await asyncio.to_thread(self._add_user, operator, "operator")
        await asyncio.to_thread(self._add_user, engineer, "engineer")
        account = self.state.get_user(engineer)
        with patch("ot_state.time") as clock:
            clock.time.return_value = 1_800_000_000
            token = self.state.new_session(engineer, account["password_hash"])
            self.assertEqual(self.state.user_for_session(token)["role"], "engineer")
            change = self.state.request_change(operator, PLC, SETPOINT, 260, "Lab expiry verification")
            self.state.approve_change(change, engineer)

            clock.time.return_value += 300
            self.assertEqual(self.state.changes()[0]["state"], "expired")
            with self.assertRaises(Conflict):
                self.state.dispatch_change(change, operator, 20000)

            change = self.state.request_change(operator, PLC, SETPOINT, 260, "Lab disable verification")
            self.state.approve_change(change, engineer)
            self.state.dispatch_change(change, operator, 20000)
            self.state.disable_user(engineer)
            self.assertIsNone(self.state.user_for_session(token))
            self.assertEqual(self.state.changes()[0]["state"], "revoked")
            self.assertIsNone(self.state.consume_change(PLC, SETPOINT, 260, 20000, "hmi-control"))

    def _forms(self, browser, page="/admin"):
        response = browser.get(page, base_url=WEB_URL)
        self.assertEqual(response.status_code, 200, page)
        parser = _PostForms()
        parser.feed(response.get_data(as_text=True))
        parser.close()
        return parser.forms

    def _post(self, browser, action, fields, status=303):
        response = browser.post(action, base_url=WEB_URL, data=fields)
        self.assertEqual(response.status_code, status, action)
        return response

    def _login(self, app, username, role):
        browser = app.test_client()
        fields = self._forms(browser, "/login")["/login"]
        password = self._add_user(username, role)
        response = self._post(browser, "/login", {**fields, "username": username, "password": password})
        self.assertEqual(response.location, "/admin")
        return browser

    def _sample(self, browser):
        response = browser.get(f"/api/telemetry/{PLC}", base_url=WEB_URL)
        self.assertEqual(response.status_code, 200)
        registers = response.get_json()["registers"]
        self.assertEqual(len(registers), 4)
        return registers

    async def test_https_hmi_supervises_changes_and_audits_attempts(self):
        # Flask's synchronous routes use asyncio.run; keep the PLC loop running.
        await asyncio.to_thread(self._exercise_hmi)

    def _exercise_hmi(self):
        app = hmi.create_app(self.root, modbus_port=self.ports[PLC])
        app.config["TESTING"] = True
        anonymous = app.test_client()
        self.assertEqual(anonymous.get("/login", base_url=f"http://{ot_setup.WEB_HOST}").status_code, 400)
        for _ in range(11):
            self.assertEqual(anonymous.head("/login", base_url=WEB_URL).status_code, 200)
        page = anonymous.get("/admin", base_url=WEB_URL)
        self.assertEqual((page.status_code, page.location), (302, "/login"))
        sample = anonymous.get(f"/api/telemetry/{PLC}", base_url=WEB_URL)
        self.assertEqual(sample.status_code, 401)
        self.assertNotIn("registers", sample.get_json())

        owner, approver, non_owner = "test_operator", "test_engineer", "other_operator"
        operator = self._login(app, owner, "operator")
        engineer = self._login(app, approver, "engineer")
        other = self._login(app, non_owner, "operator")
        baseline = self._sample(operator)

        form = self._forms(operator)["/changes"]
        reason = "Lab setpoint verification"
        self._post(operator, "/changes", {"asset": PLC, "value": "260", "reason": reason}, status=403)
        self.assertEqual(self.state.changes(), [])

        for asset, value in ((PLC, "199"), (PLC, "281"), ("PLC-02", "19"), ("PLC-02", "91")):
            with self.subTest(asset=asset, value=value):
                fields = self._forms(operator, f"/admin?asset={asset}")["/changes"]
                self._post(operator, "/changes", {**fields, "value": value, "reason": reason})
                self.assertEqual(self.state.changes(), [])

        self._post(operator, "/changes", {**form, "value": "260", "reason": reason})
        pending, = self.state.changes()
        self.assertEqual(
            (pending["asset"], pending["address"], pending["value"], pending["requested_by"], pending["state"]),
            (PLC, SETPOINT, 260, owner, "pending"),
        )
        approve = f"/changes/{pending['id']}/approve"
        execute = f"/changes/{pending['id']}/execute"
        self._post(operator, approve, form, status=403)
        self.assertEqual(self.state.changes()[0]["state"], "pending")
        self._post(engineer, approve, self._forms(engineer)[approve])

        self._post(other, execute, self._forms(other)["/logout"])
        approved = self.state.changes()[0]
        self.assertEqual((approved["state"], approved["approved_by"]), ("approved", approver))
        self.assertEqual(self._sample(operator), baseline)

        execution = self._forms(operator)[execute]
        self._post(operator, execute, execution)
        self.assertEqual(self.state.changes()[0]["state"], "applied")
        applied = [*baseline[: SETPOINT - 1], 260]
        self.assertEqual(self._sample(operator), applied)
        self._post(operator, execute, execution)

        self._post(operator, "/changes", {**form, "value": "270", "reason": reason})
        withdrawn, _ = self.state.changes()
        target = f"/changes/{withdrawn['id']}"
        self._post(engineer, f"{target}/approve", self._forms(engineer)[f"{target}/approve"])
        stale = self._forms(operator)[f"{target}/execute"]
        self._post(engineer, f"{target}/revoke", self._forms(engineer)[f"{target}/revoke"])
        self._post(operator, f"{target}/execute", stale)
        self.assertEqual([change["state"] for change in self.state.changes()], ["revoked", "applied"])
        self.assertEqual(self._sample(operator), applied)

        events = self.state.events()
        self.assertEqual(
            [(row["layer"], row["action"], row["actor"]) for row in reversed(events)
             if row["outcome"] == "success" and row["asset"] == PLC],
            [("web", "request", owner), ("web", "approve", approver), ("web", "dispatch", owner),
             ("modbus", "apply", owner), ("web", "request", owner), ("web", "approve", approver),
             ("web", "revoke", approver)],
        )
        applied_event, = [row for row in events if row["action"] == "apply"]
        self.assertIn(f"id={pending['id']} ", applied_event["detail"])
        self.assertIn(f"approver={approver!r}", applied_event["detail"])
        self.assertIn(f"address={SETPOINT} value=260", applied_event["detail"])
        self.assertIn("hmi-control@", applied_event["detail"])
        self.assertCountEqual(
            [(row["action"], row["actor"]) for row in events
             if row["outcome"] == "denied" and row["action"] in {"csrf", "execute"}],
            [("csrf", owner), ("execute", non_owner), ("execute", owner), ("execute", owner)],
        )
