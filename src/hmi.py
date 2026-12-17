"""Local HTTPS HMI: telemetry, engineering review and supervised changes."""

import argparse
import asyncio
import json
import os
import re
import secrets
import sqlite3
import time
from collections import deque
from datetime import UTC, datetime, timedelta
from functools import wraps
from threading import BoundedSemaphore, Lock

from flask import Flask, abort, flash, g, jsonify, redirect, render_template, request, session, url_for
from pymodbus.exceptions import ModbusException
from werkzeug.security import check_password_hash, generate_password_hash

from ot_pki import client_context, runtime_dir, server_context, verify_runtime_dir
from ot_setup import PASSWORD_METHOD, SESSION_KEY, USERNAME, WEB_HOST
from ot_state import Conflict, State, verify_totp, generate_totp_secret
from ot_zone import ASSETS, PORT, UNIT_ID, WRITABLE, modbus_client

WEB_PORT = 8443


class DeviceUnavailable(Exception):
    """No Modbus command was sent on this connection."""


def create_app(root, modbus_port=PORT):
    verify_runtime_dir(root)
    state = State(root)
    secret = (root / SESSION_KEY).read_bytes()
    if len(secret) != 32:
        raise ValueError("invalid HMI signing key; use an initialized runtime")
    read_tls = client_context(root, "hmi")
    control_tls = client_context(root, "hmi-control")

    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=secret,
        TRUSTED_HOSTS=[h.strip() for h in os.environ.get("OT_TRUSTED_HOSTS", WEB_HOST).split(",")],
        SESSION_COOKIE_NAME="__Host-ot_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_PATH="/",
        SESSION_REFRESH_EACH_REQUEST=False,
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        MAX_CONTENT_LENGTH=8192,
        MAX_FORM_MEMORY_SIZE=8192,
        MAX_FORM_PARTS=200,
    )
    def parse_defs(text):
        if not text:
            return []
        try:
            defs = json.loads(text)
            if not isinstance(defs, list):
                defs = []
        except (TypeError, ValueError):
            defs = [
                {"name": line.split(",", 1)[0].strip(),
                 "unit": line.split(",", 1)[1].strip() if "," in line else ""}
                for line in str(text).splitlines() if line.strip()
            ]
        return [d for d in defs if isinstance(d, dict) and d.get("name")]

    def register_plc(row):
        name = row["asset_name"]
        defs = parse_defs(row.get("register_definitions"))
        points = [(d.get("name", "Register"), d.get("unit", "")) for d in defs]
        defaults = [d.get("default") if type(d.get("default")) is int else 0 for d in defs]
        writable = {}
        for index, item in enumerate(defs, start=1):
            if item.get("writable"):
                low = item.get("min") if type(item.get("min")) is int else 0
                high = item.get("max") if type(item.get("max")) is int else 65535
                writable[index] = (low, high)
        ASSETS[name] = dict(
            ip=row["ip"], zone=row["zone"], label=row["label"],
            readers=("scada", "hmi", "eng"), points=points,
            simulated=True, defaults=defaults,
        )
        if writable:
            WRITABLE[name] = writable
        else:
            WRITABLE.pop(name, None)

    for row in state.get_active_plcs():
        register_plc(row)

    dummy_hash = generate_password_hash(secrets.token_urlsafe(32), method=PASSWORD_METHOD)
    attempts, login_lock = deque(), Lock()
    password_workers = BoundedSemaphore(2)

    @app.before_request
    def protect_request():
        if not request.is_secure:
            abort(400, "This console requires HTTPS.")
        if request.endpoint == "static":
            return
        token = session.get("sid")
        g.user = state.user_for_session(token) if token else None
        if request.method == "POST":
            expected = session.get("csrf")
            submitted = request.form.get("csrf_token", "")
            if not expected or not submitted.isascii() or not secrets.compare_digest(expected, submitted):
                state.audit("web", "csrf", "denied", g.user["username"] if g.user else "anonymous")
                abort(403, "Invalid form token. Reload the console before trying again.")

    @app.context_processor
    def page_identity():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return dict(user=g.user, csrf_token=session["csrf"])

    @app.after_request
    def protect_response(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.errorhandler(sqlite3.Error)
    def database_unavailable(exc):
        app.logger.error("Lab database unavailable: %s", exc)
        return "Project database unavailable. No automatic retry; check the ledger before resubmitting.", 503

    def require_role(*roles):
        def decorate(view):
            @wraps(view)
            def authorized(*args, **kwargs):
                if not g.user:
                    if request.endpoint == "telemetry":
                        return jsonify(error="Session expired. Sign in again."), 401
                    if request.method in ("GET", "HEAD"):
                        return redirect(url_for("login"))
                    state.audit("web", request.endpoint, "denied", "anonymous", detail="No active session")
                    abort(401, "Sign in to continue.")
                if roles and g.user["role"] not in roles:
                    state.audit("web", request.endpoint, "denied", g.user["username"], detail="Role not permitted")
                    abort(403, "Your role cannot perform this action.")
                return view(*args, **kwargs)
            return authorized
        return decorate

    @app.route("/login", methods=("GET", "POST"))
    def login():
        if g.user:
            return redirect(url_for("admin"))
        if request.method != "POST":
            if request.args.get("restart"):
                session.pop("pending_totp_user", None)
                return render_template("login.html")
            pending = session.get("pending_totp_user")
            if pending:
                if state.get_user(pending):
                    return render_template("totp.html", username=pending)
                session.pop("pending_totp_user", None)
            return render_template("login.html")

        now = time.monotonic()
        with login_lock:
            while attempts and attempts[0] <= now - 60:
                attempts.popleft()
            if len(attempts) >= 10:
                retry_after = max(1, int(attempts[0] + 61 - now))
            elif password_workers.acquire(blocking=False):
                attempts.append(now)
                retry_after = 0
            else:
                retry_after = 1
        if retry_after:
            flash("Sign-in is rate limited. Wait before trying again.", "warning")
            pending = session.get("pending_totp_user")
            if pending and state.get_user(pending):
                return render_template("totp.html", username=pending), 429, {"Retry-After": str(retry_after)}
            return render_template("login.html"), 429, {"Retry-After": str(retry_after)}

        try:
            pending_user = session.get("pending_totp_user")
            if pending_user:
                account = state.get_user(pending_user)
                if not account:
                    session.pop("pending_totp_user", None)
                    state.audit("web", "login", "denied", "anonymous", detail="Invalid sign-in; peer=%s" % request.remote_addr)
                    flash("Invalid sign-in session. Enter your credentials again.", "error")
                    return render_template("login.html"), 401
                totp_code = request.form.get("totp_code", "").strip()
                # Try SOC-generated temp code first, then regular TOTP app code.
                code_ok = state.verify_temp_code(pending_user, totp_code)
                if not code_ok:
                    secret = state.get_totp_secret(pending_user)
                    if not secret or not verify_totp(totp_code, secret):
                        state.audit("web", "login", "denied", pending_user, detail="Invalid authentication code; peer=%s" % request.remote_addr)
                        flash("Invalid authentication code.", "error")
                        return render_template("totp.html", username=pending_user), 401
                session.pop("pending_totp_user", None)
                token = state.new_session(pending_user, account["password_hash"])
                state.audit("web", "login", "success", pending_user)
                session.clear()
                session.permanent = True
                session["sid"] = token
                return redirect(url_for("admin"), code=303)

            username = request.form.get("username", "").strip().lower()
            password = request.form.get("password", "")
            account = state.get_user(username) if USERNAME.fullmatch(username) else None
            stored = account["password_hash"] if account else dummy_hash
            matched = check_password_hash(stored, password) if 14 <= len(password) <= 128 else False
            if not account or not matched:
                state.audit("web", "login", "denied", "anonymous", detail="Invalid sign-in; peer=%s" % request.remote_addr)
                flash("Invalid username or password.", "error")
                return render_template("login.html"), 401

            # Password correct. If TOTP is enrolled, auto-generate a temporary
            # login code for operators and engineers only. SOC logs in with its
            # normal TOTP (gensecret/getcode) and does not get auto-generated codes.
            # The auto-generated code is shown only on the SOC dashboard
            # (Pending Login Codes panel) so the SOC can share it out-of-band.
            secret = state.get_totp_secret(username)
            if secret:
                if account["role"] in ("operator", "engineer"):
                    try:
                        state.auto_generate_temp_code(username)
                    except Conflict:
                        pass
                    flash(
                        f"A temporary login code has been generated and the SOC has been notified. "
                        f"Contact the SOC to receive your code. Code expires in 5 minutes.",
                        "info",
                    )
                else:
                    flash(
                        "Enter the 6-digit code from your authenticator app or terminal getcode command.",
                        "info",
                    )
                session["pending_totp_user"] = username
                return render_template("totp.html", username=username), 200

            token = state.new_session(username, stored)
        finally:
            password_workers.release()
        if not token:
            state.audit("web", "login", "denied", "anonymous", detail="Invalid sign-in; peer=%s" % request.remote_addr)
            flash("Invalid username or password.", "error")
            return render_template("login.html"), 401

        state.audit("web", "login", "success", username)
        session.clear()
        session.permanent = True
        session["sid"] = token
        return redirect(url_for("admin"), code=303)

    @app.post("/logout")
    def logout():
        if session.get("sid"):
            state.end_session(session["sid"])
        if g.user:
            state.audit("web", "logout", "success", g.user["username"])
        session.clear()
        return redirect(url_for("login"), code=303)

    @app.get("/")
    def index():
        return redirect(url_for("admin"))

    @app.get("/admin")
    @require_role()
    def admin():
        asset = request.args.get("asset", "PLC-01")
        assets = {name: cfg for name, cfg in ASSETS.items() if cfg["zone"] == "Z3"}
        if asset not in assets:
            abort(404)
        role = g.user["role"]
        return render_template(
            "admin.html", asset=asset, assets=assets, writable=WRITABLE.get(asset),
            changes=state.changes(None if role == "engineer" else g.user["username"]) if role != "viewer" else [],
            events=state.events() if role == "engineer" else [], modbus_port=modbus_port,
        )

    def _plcs():
        return {name: cfg for name, cfg in ASSETS.items() if cfg["zone"] == "Z3"}

    async def read_points(asset):
        plcs = _plcs()
        cfg = plcs[asset]
        if cfg.get("simulated"):
            values = list(cfg.get("defaults") or [0] * len(cfg["points"]))
            for address in WRITABLE.get(asset, {}):
                if 1 <= address <= len(values):
                    stored = await asyncio.to_thread(state.current_setpoint, asset, address)
                    if stored is not None:
                        values[address - 1] = stored
            return values[:len(cfg["points"])]
        client = modbus_client(asset, "hmi", read_tls, modbus_port)
        try:
            if not await client.connect():
                raise DeviceUnavailable()
            count = len(cfg["points"])
            reply = await client.read_holding_registers(1, count=count, device_id=UNIT_ID)
            if reply.isError() or len(reply.registers) != count:
                raise DeviceUnavailable()
            return reply.registers
        finally:
            await client.aclose()

    @app.get("/api/telemetry/<asset>")
    @require_role()
    def telemetry(asset):
        if asset not in _plcs():
            abort(404)
        try:
            values = asyncio.run(read_points(asset))
        except (DeviceUnavailable, ModbusException, OSError):
            return jsonify(error="No current sample from this PLC."), 503
        return jsonify(registers=values, sampled_at=datetime.now(UTC).isoformat(timespec="seconds"))

    def back_to_console():
        asset = request.form.get("asset")
        return redirect(url_for("admin", asset=asset if asset in _plcs() else None), code=303)

    @app.post("/changes")
    @require_role("operator")
    def new_change():
        who, asset = g.user["username"], request.form.get("asset", "")
        value, reason = request.form.get("value", ""), request.form.get("reason", "").strip()
        raw_address = request.form.get("address", "").strip()
        try:
            writable = WRITABLE.get(asset)
            if not writable:
                raise Conflict("This asset has no writable point.")
            if raw_address:
                if not (raw_address.isascii() and raw_address.isdecimal()):
                    raise Conflict("Register address must be a whole number.")
                address = int(raw_address)
            else:
                address = next(iter(writable))
            if address not in writable:
                raise Conflict("That register is not writable.")
            low, high = writable[address]
            if not (1 <= len(value) <= 5 and value.isascii() and value.isdecimal() and low <= int(value) <= high):
                raise Conflict(f"Enter a whole number between {low} and {high}.")
            if not 8 <= len(reason) <= 120 or not reason.isprintable():
                raise Conflict("Enter a ticket or reason of 8 to 120 printable characters.")
            change_id = state.request_change(who, asset, address, int(value), reason)
        except Conflict as exc:
            state.audit("web", "request", "denied", who, asset if asset in _plcs() else "", str(exc))
            flash(str(exc), "error")
        else:
            flash(f"Change #{change_id} queued for engineering review. No command sent.", "success")
        return back_to_console()

    def review(change_id, action):
        who = g.user["username"]
        try:
            if action == "approve":
                state.approve_change(change_id, who)
                flash(f"Change #{change_id} approved for five minutes. No command sent.", "success")
            else:
                state.revoke_change(change_id, who)
                flash(f"Change #{change_id} withdrawn.", "success")
        except Conflict as exc:
            state.audit("web", action, "denied", who, detail=f"Change #{change_id}: {exc}")
            flash(str(exc), "error")
        return back_to_console()

    @app.post("/changes/<int:change_id>/approve")
    @require_role("engineer")
    def approve_change(change_id):
        return review(change_id, "approve")

    @app.post("/changes/<int:change_id>/revoke")
    @require_role("engineer")
    def revoke_change(change_id):
        return review(change_id, "revoke")

    async def send_change(change_id, who, change):
        client = modbus_client(change["asset"], "hmi-control", control_tls, modbus_port)
        try:
            if not await client.connect() or not client.ctx.transport:
                raise DeviceUnavailable()
            port = client.ctx.transport.get_extra_info("sockname")[1]
            state.dispatch_change(change_id, who, port)
            try:
                reply = await client.write_register(change["address"], change["value"], device_id=UNIT_ID)
                if not reply.isError() and reply.address == change["address"] and reply.registers == [change["value"]]:
                    return True
            except (ModbusException, OSError):
                pass
            state.fail_dispatch(change_id, who)
            return False
        finally:
            await client.aclose()

    @app.post("/changes/<int:change_id>/execute")
    @require_role("operator")
    def execute_change(change_id):
        who = g.user["username"]
        try:
            change = state.preview_change(change_id, who)
            point = WRITABLE.get(change["asset"], {}).get(change["address"])
            if not point or not point[0] <= change["value"] <= point[1]:
                raise Conflict("The approved point no longer matches conduit policy.")
            if asyncio.run(send_change(change_id, who, change)):
                flash(f"Change #{change_id} applied. Verify the setpoint in telemetry.", "success")
            else:
                flash(f"Change #{change_id} has no confirmed response. Check the change status and the live register. Do not retry blindly.", "warning")
        except DeviceUnavailable:
            state.audit("web", "execute", "unavailable", who, change["asset"], f"Change #{change_id}: no command sent")
            flash("Cannot connect to the PLC. No command sent.", "warning")
        except Conflict as exc:
            state.audit("web", "execute", "denied", who, detail=f"Change #{change_id}: {exc}")
            flash(str(exc), "error")
        return back_to_console()

    # --- SOC (Security Operations Center) routes --------------------------

    @app.route("/soc", methods=["GET"])
    @require_role("soc")
    def soc_dashboard():
        users = state.get_all_users()
        alerts = state.get_detection_alerts(limit=50)
        events = state.events(limit=50)
        pending_codes = state.get_pending_temp_codes()
        return render_template(
            "soc.html", users=users, alerts=alerts, events=events,
            pending_codes=pending_codes,
        )

    @app.route("/soc/generate-code", methods=["POST"])
    @require_role("soc")
    def soc_generate_code():
        who = g.user["username"]
        target = request.form.get("target_user", "").strip().lower()
        source_ip = request.remote_addr or "unknown"
        source_port = int(request.form.get("source_port", "0") or 0)
        try:
            code, code_length = state.generate_temp_code_for_user(
                target, who, source_ip, source_port
            )
            flash(
                f"Temporary {code_length}-digit code for {target}: <strong>{code}</strong>. "
                f"Share it securely with the user. Code expires in 5 minutes.",
                "success",
            )
        except Conflict as exc:
            state.audit("web", "soc_code_gen", "denied", who, target, str(exc))
            flash(str(exc), "error")
        return redirect(url_for("soc_dashboard"))

    # --- PLC provisioning (scaling) routes ---------------------------------

    @app.route("/plc-requests", methods=["GET", "POST"])
    @require_role("operator", "engineer")
    def plc_requests():
        if request.method == "POST":
            who = g.user["username"]
            asset_name = request.form.get("asset_name", "").strip()
            ip = request.form.get("ip", "").strip()
            zone = request.form.get("zone", "").strip()
            label = request.form.get("label", "").strip()
            reason = request.form.get("reason", "").strip()
            names = request.form.getlist("reg_name")
            units = request.form.getlist("reg_unit")
            access = request.form.getlist("reg_access")
            defs = []
            for index, raw_name in enumerate(names):
                name = raw_name.strip()
                unit = units[index].strip() if index < len(units) else ""
                choice = access[index] if index < len(access) else "read"
                if not name and not unit:
                    continue
                defs.append({"name": name, "unit": unit, "writable": choice == "write"})
            if not defs:
                flash("Add at least one register with a name.", "error")
                return redirect(url_for("plc_requests"))
            try:
                request_id = state.request_plc(
                    who, asset_name, ip, zone, label, reason,
                    register_count=len(defs),
                    writable_count=sum(1 for item in defs if item["writable"]),
                    register_definitions=json.dumps(defs),
                )
                flash(f"PLC provisioning request #{request_id} submitted for engineering evaluation.", "success")
            except Conflict as exc:
                state.audit("web", "plc_request", "denied", who, asset_name, str(exc))
                flash(str(exc), "error")
            return redirect(url_for("plc_requests"))

        requests = state.get_plc_requests()
        for item in requests:
            item["defs"] = parse_defs(item.get("register_definitions"))
        active_plcs = state.get_active_plcs()
        shutdown_plcs = state.get_shutdown_plcs()
        return render_template("plc_requests.html", requests=requests, active_plcs=active_plcs, shutdown_plcs=shutdown_plcs)

    @app.post("/plc-requests/<int:request_id>/evaluate")
    @require_role("engineer")
    def plc_evaluate(request_id):
        who = g.user["username"]
        action = request.form.get("action", "").strip()
        notes = request.form.get("notes", "").strip()
        writable_approved = request.form.get("writable_approved", "").strip()
        writable_approved_val = None
        if writable_approved == "1":
            writable_approved_val = 1
        elif writable_approved == "0":
            writable_approved_val = 0
        try:
            new_state = state.evaluate_plc(request_id, who, action, notes,
                                           writable_approved=writable_approved_val)
            flash(f"PLC request #{request_id} {new_state}.", "success")
        except Conflict as exc:
            state.audit("web", "plc_evaluate", "denied", who, str(request_id), str(exc))
            flash(str(exc), "error")
        return redirect(url_for("plc_requests"))

    @app.post("/plc-requests/<int:request_id>/provision")
    @require_role("engineer")
    def plc_provision(request_id):
        who = g.user["username"]
        notes = request.form.get("notes", "").strip()
        names = request.form.getlist("prov_name")
        units = request.form.getlist("prov_unit")
        defaults = request.form.getlist("prov_default")
        access = request.form.getlist("prov_access")
        mins = request.form.getlist("prov_min")
        maxs = request.form.getlist("prov_max")
        try:
            if names:
                defs = []
                for index, raw_name in enumerate(names):
                    unit = units[index].strip() if index < len(units) else ""
                    default_raw = defaults[index].strip() if index < len(defaults) else ""
                    choice = access[index] if index < len(access) else "read"
                    writable = choice == "write"
                    entry = {
                        "name": raw_name.strip(), "unit": unit,
                        "writable": writable,
                        "default": int(default_raw) if default_raw else None,
                    }
                    if writable:
                        min_raw = mins[index].strip() if index < len(mins) else ""
                        max_raw = maxs[index].strip() if index < len(maxs) else ""
                        entry["min"] = int(min_raw) if min_raw else 0
                        entry["max"] = int(max_raw) if max_raw else 65535
                    defs.append(entry)
                register_definitions = json.dumps(defs)
            else:
                register_definitions = request.form.get("register_definitions", "").strip()
            state.provision_plc(request_id, who, notes,
                                register_definitions=register_definitions)
            flash(f"PLC request #{request_id} provisioned by engineering.", "success")
        except (ValueError, Conflict) as exc:
            state.audit("web", "plc_provision", "denied", who, str(request_id), str(exc))
            flash(str(exc) if isinstance(exc, Conflict) else "Register defaults and bounds must be whole numbers.", "error")
        return redirect(url_for("plc_requests"))

    @app.post("/plc-requests/<int:request_id>/validate")
    @require_role("operator")
    def plc_validate(request_id):
        who = g.user["username"]
        automated = request.form.get("automated") == "1"
        try:
            new_state = state.validate_plc(request_id, who, automated)
            flash(f"PLC request #{request_id} moved to {new_state}.", "success")
        except Conflict as exc:
            state.audit("web", "plc_validate", "denied", who, str(request_id), str(exc))
            flash(str(exc), "error")
        return redirect(url_for("plc_requests"))

    @app.post("/plc-requests/<int:request_id>/activate")
    @require_role("engineer")
    def plc_activate(request_id):
        who = g.user["username"]
        try:
            row = state.activate_plc(request_id, who)
            # Register the new PLC in the running system so it appears
            # in the process-control console and can be polled.
            if row and row["state"] == "active":
                register_plc(row)
            flash(f"PLC request #{request_id} activated and taking control.", "success")
        except Conflict as exc:
            state.audit("web", "plc_activate", "denied", who, str(request_id), str(exc))
            flash(str(exc), "error")
        return redirect(url_for("plc_requests"))

    @app.post("/plc-requests/<int:request_id>/shutdown")
    @require_role("engineer")
    def plc_shutdown(request_id):
        who = g.user["username"]
        try:
            state.shutdown_plc(request_id, who)
            # Remove the PLC from the running system so it no longer appears
            # in the process-control console.
            req = state.get_plc_request(request_id)
            if req and req["asset_name"] in ASSETS:
                del ASSETS[req["asset_name"]]
            if req and req["asset_name"] in WRITABLE:
                del WRITABLE[req["asset_name"]]
            flash(f"PLC request #{request_id} shut down and removed from service.", "success")
        except Conflict as exc:
            state.audit("web", "plc_shutdown", "denied", who, str(request_id), str(exc))
            flash(str(exc), "error")
        return redirect(url_for("plc_requests"))

    @app.post("/plc-requests/<int:request_id>/enable")
    @require_role("engineer")
    def plc_enable(request_id):
        who = g.user["username"]
        try:
            state.enable_plc(request_id, who)
            # Restore the PLC in the running system so it appears
            # in the process-control console again.
            req = state.get_plc_request(request_id)
            if req and req["state"] == "active":
                register_plc(req)
                flash(f"PLC request #{request_id} enabled and back in service.", "success")
            else:
                flash(f"PLC request #{request_id} enabled.", "success")
        except Conflict as exc:
            state.audit("web", "plc_enable", "denied", who, str(request_id), str(exc))
            flash(str(exc), "error")
        return redirect(url_for("plc_requests"))

    # --- Engineer user management routes ------------------------------

    @app.route("/users", methods=["GET"])
    @require_role("engineer")
    def users_dashboard():
        users = state.get_all_users()
        return render_template("users.html", users=users)

    @app.route("/users/create", methods=["POST"])
    @require_role("engineer")
    def users_create():
        who = g.user["username"]
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "operator")

        if not USERNAME.fullmatch(username):
            flash("Invalid username. Use lowercase letters, digits, underscores or hyphens, starting with a letter.", "error")
            return redirect(url_for("users_dashboard"))
        if not 14 <= len(password) <= 128:
            flash("Password must be 14 to 128 characters.", "error")
            return redirect(url_for("users_dashboard"))
        if role not in ("operator", "viewer"):
            flash("Engineers can only create operator or viewer accounts.", "error")
            return redirect(url_for("users_dashboard"))

        try:
            password_hash = generate_password_hash(password, method=PASSWORD_METHOD)
            state.set_user(username, role, password_hash, created_by=who)
            # Enroll TOTP for the new account so the operator is prompted for MFA at login.
            totp_secret = generate_totp_secret()
            state.set_totp_secret(username, totp_secret)
            flash(
                f"Account {username} ({role}) created successfully. "
                f"TOTP secret: <strong>{totp_secret}</strong>. "
                f"Share it securely with the user so they can enroll in their authenticator app.",
                "success",
            )
        except Conflict as exc:
            state.audit("web", "user_create", "denied", who, username, str(exc))
            flash(str(exc), "error")
        return redirect(url_for("users_dashboard"))

    @app.route("/users/<username>/disable", methods=["POST"])
    @require_role("soc")
    def users_disable(username):
        who = g.user["username"]
        if username == who:
            flash("Cannot disable your own account.", "error")
            return redirect(url_for("soc_dashboard"))
        try:
            state.disable_user(username, actor=who)
            flash(f"Account {username} disabled.", "success")
        except Conflict as exc:
            state.audit("web", "user_disable", "denied", who, username, str(exc))
            flash(str(exc), "error")
        return redirect(url_for("soc_dashboard"))

    @app.route("/users/<username>/enable", methods=["POST"])
    @require_role("soc")
    def users_enable(username):
        who = g.user["username"]
        try:
            state.enable_user(username, actor=who)
            flash(f"Account {username} enabled.", "success")
        except Conflict as exc:
            state.audit("web", "user_enable", "denied", who, username, str(exc))
            flash(str(exc), "error")
        return redirect(url_for("soc_dashboard"))

    return app


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", type=int, default=WEB_PORT, help="HTTPS port (default: %(default)s)")
    ap.add_argument("--modbus-port", type=int, default=PORT)
    args = ap.parse_args()
    if not all(1024 <= port <= 65535 for port in (args.port, args.modbus_port)):
        ap.error("ports must be between 1024 and 65535")
    try:
        root = runtime_dir()
        app = create_app(root, args.modbus_port)
        tls = server_context(root, "HMI-WEB")
        app.run(host=WEB_HOST, port=args.port, ssl_context=tls, debug=False, use_reloader=False, load_dotenv=False)
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
        ap.exit(1, f"HMI console: {exc}\n")


if __name__ == "__main__":
    main()
