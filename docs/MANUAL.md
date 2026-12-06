# Secure Modbus Lab: Setup Manual

This is a Linux loopback simulation of an oil and gas control network. It
includes four PLCs, six field RTUs, one read-only SIS status endpoint, and an
HTTPS HMI. Use it for training only. Do not connect it to a plant network.

See [HMI-OPERATIONS.md](HMI-OPERATIONS.md) for the engineer and operator
procedure and [OT-NETWORK.md](OT-NETWORK.md) for the architecture and limits.

## 1. Install and initialize

From this directory, with Python 3.11 or newer and the `openssl` CLI installed:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python ot_setup.py init
```

Initialization creates `.ot-lab/` with mode `0700`, local CAs, per-device
and workload certificates, an HMI signing key, and a SQLite ledger. It never
overwrites an existing runtime. No credentials are installed by default.

Create separate named accounts. Each command prompts for a unique password
of 14 to 128 characters using hidden terminal input:

```sh
python ot_setup.py set-user alex-operator --role operator
python ot_setup.py set-user sam-engineer --role engineer
python ot_setup.py set-user shift-viewer --role viewer
```

The viewer is optional. An operator requests and executes changes; a different
engineer account approves or revokes them. Do not share accounts. The `eng`
workload certificate used by the CLI is distinct from an engineer's HMI login.

## 2. Start the services

Activate the same virtual environment in each terminal. Start the device
simulator in one terminal and the HMI in another:

```sh
# Terminal 1
source .venv/bin/activate
python ot_server.py --group all --static
```

```sh
# Terminal 2
source .venv/bin/activate
python hmi.py
```

`--static` freezes the simulated process measurements for a predictable
walkthrough. Approved setpoints can still change. Omit it for dynamic values,
or run `python sim.py` **instead of** `ot_server.py` to start all assets and
watch the read-only SCADA/HMI polling demo. Stop each service with `Ctrl+C`.

## 3. Trust the lab HMI and sign in

Use `https://127.0.0.1:8443/admin` (not `localhost`: the certificate is issued
for the loopback IP). Verify the HTTPS endpoint with the private browser CA:

```sh
curl --cacert .ot-lab/pki/web-ca.pem -I https://127.0.0.1:8443/login
```

For Firefox, use a dedicated lab profile. Open **Settings > Privacy & Security
> Certificates > View Certificates > Authorities > Import**, select
`.ot-lab/pki/web-ca.pem`, and trust it to identify websites in that profile.
Do not bypass certificate warnings or add any lab CA to system-wide trust.
Only the public `web-ca.pem` is needed in the browser; never import a `.key`
file or either OT CA. If demonstrating two roles from the same workstation,
use separate browser profiles that each trust the lab CA, or sign out between
roles. No Modbus key is sent to the browser.

## 4. Read telemetry from the terminal

```sh
python ot_server.py --list
python ot_client.py --as hmi --asset PLC-01 --read 1 --count 4
python ot_client.py --as eng --asset PLC-02 --read 2 --count 1
python ot_client.py --as scada --asset SIS-01 --read 1 --count 3
```

With fresh static state, the first read returns `[250, 55, 1200, 250]`.
Register numbers in the CLI and HMI are wire addresses. The default unit ID
is `1`, and the device port is `1502` over mutual TLS only. To run a subset,
pass asset names or use `--group plcs`, `--group rtus`, or `--group safety`.

| Workload certificate | Loopback source | Access |
|---|---|---|
| `scada` | `127.0.0.41` | Mapped PLC, RTU, and SIS telemetry only |
| `hmi` | `127.0.0.42` | Mapped PLC telemetry only |
| `eng` | `127.0.0.43` | Mapped PLC telemetry only |
| `hmi-control` | `127.0.0.44` | HMI service only; one exact approved PLC action per dispatch |

IP-only overrides and direct CLI writes are no longer supported. Use the
approved HMI workflow for changes. SIS and RTU endpoints never accept writes.

## 5. Verify and troubleshoot

Run the regression suite from the project directory with the environment
activated. It initializes disposable runtimes and binds test loopback ports:

```sh
python -m unittest discover -v
```

| Symptom | Check |
|---|---|
| Address in use | Stop the duplicate process. If you change `ot_server.py --port`, pass the same device port to `ot_client.py --port` and `hmi.py --modbus-port`. Use `hmi.py --port` to change only HTTPS. |
| Missing lab path or permission error | Run `ot_setup.py init` once, from the same Linux account that runs the services. Do not loosen the private directory or certificate file modes. |
| Browser certificate warning | Check the URL and the CA imported into this browser profile. Check system time and certificate expiry. Do not continue past the warning. |
| Modbus connection or request rejected | Check the asset is running, the configured port, the certificate and zone policy, and the requested wire-address range shown in the HMI. A TLS handshake rejection may not appear in the HMI audit. |
| Telemetry marked stale | The HMI keeps the last successful sample until poll recovery. Confirm the PLC listener and selected asset are running before using the display to verify a change. |
| Can't sign in | Confirm the named account exists and is enabled. Sign-ins are rate limited across the loopback console. To reset an account, use `set-user`; there is no browser password reset. |

## 6. Manage the runtime

- Use `python ot_setup.py disable-user sam-engineer` to disable a named HMI
  account. Resetting or disabling an account invalidates its sessions and
  withdraws active changes it requested or approved. Applied values are not
  rolled back. These account actions are in the engineer audit view.
- For a separate instance, set `OT_LAB_DIR` to a new absolute directory
  outside the project, under an existing trusted parent. Export it in every
  terminal that runs lab commands. Adjust the ports if instances run at the
  same time. Never commit or share a runtime directory.
- Leaf certificates last 30 days. Check with
  `openssl x509 -in .ot-lab/pki/server-HMI-WEB.pem -noout -enddate`. This
  lab does not retain CA signing keys or renew certificates in place.
  For fresh enrollment, stop both services, archive the old runtime privately,
  initialize a new runtime, recreate accounts and replace the browser profile's
  old lab CA. The new runtime starts with default simulated setpoints.
- To withdraw a workload without replacing the PKI, stop the devices, remove
  the workload's entry from `pki/identities.json` (keep it valid JSON with mode
  `0600`), and restart the devices. This removes app authorization; it does
  not revoke the certificate at TLS handshake level.

| File | Purpose |
|---|---|
| `ot_setup.py`, `ot_pki.py` | Initialize lab trust and state; manage named accounts |
| `ot_server.py`, `ot_zone.py` | Start simulated assets and enforce the fixed zone and point policy |
| `ot_client.py`, `sim.py` | Authenticated telemetry reads and routine polling demo |
| `hmi.py`, `templates/`, `static/` | HTTPS control-room console, live sampling, and change review |
| `ot_state.py` | Durable change, setpoint, session, and audit ledger |
