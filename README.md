# Secure Modbus Lab

This is a training lab that simulates an oil and gas production facility's control network. It shows how secure remote access to industrial equipment (PLCs, RTUs, safety systems) should work — without connecting to any real plant.

Think of it as a flight simulator for OT (operational technology) security. Everything runs in containers on your computer. Nothing here talks to a real pipeline, wellhead, or factory.

## What is inside

| Folder | What it holds |
|--------|---------------|
| `src/` | The lab software: simulated PLCs, RTUs, safety system, HMI console, and the security rules that gate access |
| `docs/` | Setup manual, operator/engineer guide, and the network architecture (zones and conduits) |
| `tests/` | Security regression tests that prove the access controls work |
| `docker-compose.yml` | Starts all 14 simulated assets as containers |
| `Dockerfile` | Builds the container image |
| `requirements.txt` | Python packages the lab needs |

## What the lab simulates

A small gathering and processing facility:

- **6 wellheads** (RTU-01 to RTU-06) sending pressure, flow, and choke data
- **4 PLCs** controlling separation, tanks, compression, and flare/water
- **1 safety system** (SIS-01) that monitors trip status and gas alarms
- **1 HMI console** where operators and engineers review telemetry and request setpoint changes

The lab is divided into zones, just like a real plant network:

- **Z2 SCADA** (10.30.x): HMI console, SCADA polling
- **Z3 Process control** (10.40.x): PLCs
- **Z4 Safety** (10.50.x): SIS safety system, read-only
- **Z5 Field / remote** (10.60.x): Wellhead RTUs, read-only

No zone can talk to another unless a specific conduit allows it. By default, everything is denied.

## Security features

- **Mutual TLS** on every Modbus connection — no plaintext, no fallback
- **Workload identity** — each client (HMI, SCADA, engineer CLI) proves who it is with a certificate
- **Least privilege** — SCADA can read telemetry; HMI can read telemetry; only `hmi-control` can write a setpoint, and only to one approved register per asset
- **Segregation of duties** — an operator requests a change; a *different* engineer must approve it; the operator then executes it. One person cannot request and approve the same change.
- **Time-boxed writes** — approvals expire after 5 minutes; the execution window is 10 seconds; no automatic retries
- **Audit ledger** — every request, approval, denial, and applied setpoint is recorded with who did what and when

## How to fire it up

You need Docker and Docker Compose installed. That's it — no Python installation required on your host.

### 1. Configure accounts (optional)

Copy `.env.example` to `.env` and set your own passwords:

```bash
cp .env.example .env
# Edit .env with your preferred passwords
```

### 2. Start the lab

```bash
docker compose up --build -d
```

This builds the images, initializes the PKI and ledger, creates two accounts, and starts all 14 containers.

### 2. Open the HMI console

Open your browser to:

```
https://127.0.0.1:8443/login
```

You will get a certificate warning because the lab uses its own private CA. That is expected — do not add this CA to your system trust store.

Sign in with the operator and engineer accounts. Their passwords are set via environment variables in a `.env` file (copy `.env.example` to `.env` and change them before starting):

| Role | What you can do |
|------|-----------------|
| Operator | Request setpoint changes, execute approved changes, view telemetry |
| Engineer | Approve or revoke change requests, view audit events |

### 3. Run a telemetry read from the command line

```bash
docker compose exec -T client python src/ot_client.py --as hmi --asset PLC-01 --read 1 --count 4 --port 1502
```

Expected output: `[hmi] PLC-01 read reg 1 x4: [250, 55, 1200, 250]`

### 4. See a denial in action

Only `scada` can read the safety system. As `hmi`, this should be rejected:

```bash
docker compose exec -T client python src/ot_client.py --as hmi --asset SIS-01 --read 1 --count 3 --port 1502
```

### 5. Run the security tests (most important)

There are two test suites. The **pentest tests** are the most important — they play the attacker and try to break every control:

```bash
# Human-readable summary:
python3 run_tests.py

# Or raw unittest output:
python3 -m unittest discover -s tests -v
```

| Suite | File | What it proves |
|-------|------|----------------|
| Defensive regressions | `tests/test_ot_security.py` | The controls work when used correctly (approved changes apply, audit logs record everything, roles are enforced) |
| Offensive pentests | `tests/test_ot_pentest.py` | An attacker cannot bypass mTLS, read outside the point map, write as an unauthorized workload, replay a consumed dispatch, or steal a dispatch across connections |

### Attack scenarios tested (PoC)

The `poc.py` script plays the attacker against a running lab and verifies that all 11 attack scenarios are blocked:

| # | Attack scenario | Control tested | Result |
|---|-----------------|----------------|--------|
| 1 | Connect to Modbus without a client certificate | Mutual TLS required | Blocked |
| 2 | Read registers outside the PLC point map | Point-map bounds check | Blocked |
| 3 | Read with wrong unit ID (2 instead of 1) | Unit ID filtering | Blocked |
| 4 | Use disallowed function code (FC04 input registers) | Function-code allowlist | Blocked |
| 5 | Write setpoint as hmi workload | Read-only workload enforcement | Blocked |
| 6 | Write setpoint as scada workload | Read-only workload enforcement | Blocked |
| 7 | Write setpoint as eng workload | Read-only workload enforcement | Blocked |
| 8 | Read SIS-01 safety system as hmi | Conduit isolation (SCADA only) | Blocked |
| 9 | Write to SIS-01 safety system | Safety system write protection | Blocked |
| 10 | Write out-of-bounds value (999, limit 200–280) | Engineering bounds check | Blocked |
| 11 | Write to wrong address (register 1 instead of 4) | Single writable address per asset | Blocked |

Run the PoC against a live lab:

```bash
docker compose exec -T client python /app/poc.py
```

Expected output: all 11 attacks BLOCKED.

Every pentest test and every PoC attack asserts that the attack is **blocked**. If any test passes (meaning the attack succeeded), the lab's security model is broken and must be fixed before use.

> Run tests on your host, not inside the running containers — the containers already own those IPs and ports, so the test servers can't bind to them.

### 6. Stop and clean up

```bash
docker compose down -v
```

This removes all containers and the runtime volume (PKI keys, ledger, accounts).

## Important warnings

- **This is a lab, not a plant.** Do not connect it to any real industrial network.
- All services run on your computer in containers. The security boundaries are software-enforced here; a real plant needs firewalls, hardware-isolated keys, and independent audit storage.
- The default passwords above are for the lab only. Change them before any classroom or demonstration use.

## Directory layout after cleanup

```
.
├── Dockerfile
├── docker-compose.yml
├── README.md
├── requirements.txt
├── docs/            HMI-OPERATIONS.md, MANUAL.md, OT-NETWORK.md
├── src/             hmi.py, ot_client.py, ot_pki.py, ot_server.py,
│   │                 ot_setup.py, ot_state.py, ot_zone.py, sim.py,
│   │                 templates/, static/
├── tests/           test_ot_security.py, test_ot_pentest.py
├── poc.py           Attack proof-of-concept script
├── run_tests.py     Human-readable test runner
├── .ot-lab/         runtime data (generated, gitignored)
└── .venv/           local virtualenv (optional, gitignored)
```
