# IronSluice

This is a training project that simulates an oil and gas facility's control network. It shows how secure remote access to industrial equipment should work. Everything runs in containers on your machine. The PLCs, RTUs, safety system, and HMI are all fake. Nothing here talks to a real pipeline, wellhead, or factory.

## What is inside

| Folder | What it holds |
|--------|---------------|
| `src/` | The project code: simulated PLCs, RTUs, safety system, HMI console, and the security rules that gate access |
| `docs/` | Setup manual, operator and engineer guide, network architecture (zones and conduits) |
| `tests/` | Security tests that prove the access controls work |
| `docker-compose.yml` | Starts 14 simulated assets as containers |
| `Dockerfile` | Builds the container image |
| `requirements.txt` | Python packages the project needs |

## What the project simulates

A small gathering and processing facility:

- **6 wellheads** (RTU-01 to RTU-06) send pressure, flow, and choke data
- **4 PLCs** control separation, tanks, compression, and flare/water
- **1 safety system** (SIS-01) monitors trip status and gas alarms
- **1 HMI console** where operators and engineers review telemetry and request setpoint changes

The project uses four zones:

- **Z2 SCADA** (10.30.x): HMI console, SCADA polling
- **Z3 Process control** (10.40.x): PLCs
- **Z4 Safety** (10.50.x): SIS safety system, read-only
- **Z5 Field / remote** (10.60.x): Wellhead RTUs, read-only

No zone talks to another unless a conduit allows it. Everything else is denied.

## Topology

The diagram shows the zones, what runs in each, the transport between them, the gateway firewall, and where an attacker sits.

```mermaid
flowchart TB
    %% People
    OP[("Operator<br/>browser")]:::person
    EN[("Engineer<br/>browser")]:::person

    %% Attacker
    A[("Attacker<br/>client container<br/>10.30.0.50")]:::attacker

    %% Gateway / firewall
    GW[("Zone Gateway<br/>Firewall<br/>10.x.0.254")]:::gateway

    %% Independent audit logger
    AL[("Audit Logger<br/>Independent storage<br/>10.30.0.100:9900")]:::audit

    %% People to HMI
    OP -.->|HTTPS 8443<br/>requests changes| HMI
    EN -.->|HTTPS 8443<br/>approves / revokes| HMI

    %% Audit forwarding
    HMI -.->|TCP 9900<br/>forwarded events| AL
    GW -.->|TCP 9900<br/>denied connections| AL

    %% Z2 SCADA
    subgraph Z2["Z2 SCADA 10.30.x"]
        HMI[("HMI console<br/>10.30.0.20<br/>HTTPS 8443")]
    end

    %% Z3 Process control
    subgraph Z3["Z3 Process control 10.40.x"]
        PLC1[("PLC-01<br/>10.40.0.11<br/>mTLS Modbus 1502")]
        PLC2[("PLC-02<br/>10.40.0.12<br/>mTLS Modbus 1502")]
        PLC3[("PLC-03<br/>10.40.0.13<br/>mTLS Modbus 1502")]
        PLC4[("PLC-04<br/>10.40.0.14<br/>mTLS Modbus 1502")]
    end

    %% Z4 Safety
    subgraph Z4["Z4 Safety 10.50.x"]
        SIS[("SIS-01<br/>10.50.0.31<br/>mTLS Modbus 1502<br/>read-only")]
    end

    %% Z5 Field
    subgraph Z5["Z5 Field / remote 10.60.x"]
        RTU1[("RTU-01<br/>10.60.0.21<br/>mTLS Modbus 1502<br/>read-only")]
        RTU6[("RTU-06<br/>10.60.0.26<br/>mTLS Modbus 1502<br/>read-only")]
    end

    %% Transport through gateway
    A -.->|HTTPS 8443| GW
    GW -.->|mTLS Modbus 1502<br/>C1: Z2↔Z3| HMI
    GW -.->|mTLS Modbus 1502<br/>C1: Z2↔Z3| PLC1
    GW -.->|mTLS Modbus 1502<br/>C1: Z2↔Z3| PLC2
    GW -.->|mTLS Modbus 1502<br/>C2: Z5→Z2| RTU1
    GW -.->|mTLS Modbus 1502<br/>C7: Z4→Z2| SIS
    GW -.->|default deny| A
    GW -.->|default deny| PLC3
    GW -.->|default deny| PLC4
    GW -.->|default deny| RTU6

    classDef attacker fill:#ffdddd,stroke:#c96b5c,stroke-width:2px;
    classDef person fill:#e4eee8,stroke:#24706b,stroke-width:1px;
    classDef gateway fill:#fff4e6,stroke:#b8860b,stroke-width:2px;
    classDef audit fill:#e6e6ff,stroke:#6a5acd,stroke-width:2px;
    classDef zone fill:#fcfcf8,stroke:#9ba9a0,stroke-width:1px;
    class Z2,Z3,Z4,Z5 zone;
    class SIS,RTU1,RTU6 safe;
```

### Components

| Component | Container IP | Zone | Role |
|-----------|-------------|------|------|
| Gateway / firewall | 10.x.0.254 | All | Default-deny zone firewall, iptables |
| Audit logger | 10.30.0.100 | Z2 | Independent audit storage (TCP 9900) |
| Attacker / client | 10.30.0.50 | Z2 | Test client that plays the attacker |
| HMI console | 10.30.0.20 | Z2 | HTTPS operator and engineer console (port 8443) |
| PLC-01..04 | 10.40.0.11-14 | Z3 | Process control PLCs (mTLS Modbus port 1502) |
| SIS-01 | 10.50.0.31 | Z4 | Safety system: read-only telemetry |
| RTU-01..06 | 10.60.0.21-26 | Z5 | Wellhead RTUs: read-only telemetry |

### Network segmentation

Each zone runs on its own Docker bridge network. The gateway container is attached to all four zones and enforces default-deny inter-zone traffic with `iptables`. Only named conduits are allowed:

| Conduit | From | To | Protocol/Port | Direction |
|---------|------|-----|---------------|-----------|
| C1 | Z2 | Z3 | HTTPS 8443, Modbus 1502 | Bidirectional |
| C2 | Z5 | Z2 | Modbus 1502 | Bidirectional (RTU telemetry) |
| C7 | Z4 | Z2 | Modbus 1502 | Bidirectional (SIS status) |

All other inter-zone traffic is dropped at the gateway. Within a zone, containers can reach each other directly, but the Modbus policy (mTLS workload identity + point policy) still applies.

### Transport layers

| Layer | Protocol | Port | What it protects |
|-------|----------|------|------------------|
| Browser to HMI | HTTPS | 8443 | Sign-in, CSRF tokens, secure cookies, change requests |
| Zone to zone | TCP via gateway | 8443, 1502 | Default-deny firewall, only named conduits |
| HMI to PLCs | mTLS | 1502 | Workload identity + Modbus point policy |
| Attacker to PLCs/RTUs/SIS | mTLS | 1502 | Same workload identity + point policy. No bypass |

### Attack scenarios tested (PoC)

The `poc.py` script plays the attacker against a running project and verifies that all 11 attack scenarios are blocked:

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

Run the PoC against a live project:

```bash
docker compose up --build -d
docker compose exec -T client python /app/poc.py
```

Expected output: all 11 attacks blocked.

## Security features

**Mutual TLS** on every Modbus connection. No plaintext. No fallback.

**Workload identity**. Each client (HMI, SCADA, engineer CLI) proves who it is with a certificate.

**Least privilege**. SCADA reads telemetry. HMI reads telemetry. Only `hmi-control` writes a setpoint, and only to one approved register per asset.

**Segregation of duties**. An operator requests a change. A different engineer approves it. The operator then executes it. One person cannot request and approve the same change.

**Time-boxed writes**. Approvals expire after 5 minutes. The execution window is 10 seconds. No automatic retries.

**Audit ledger**. Every request, approval, denial, and applied setpoint is recorded with who did what and when.

### Identity management (MFA)

Every HMI account can be enrolled with TOTP multi-factor authentication. After entering their password, the user must provide a 6-digit time-based one-time password from an authenticator app (Google Authenticator, Authy, etc.).

- Enrollment: an administrator generates a TOTP secret with `ot_setup.py set-totp <username>` and shares it with the user.
- Login: password first, then the TOTP code. Without the code, access is denied even with a correct password.
- The secret is stored as a hash in the project ledger; it is never sent over the network except during enrollment.

### Certificate lifecycle

Leaf certificates for every workload and device are checked at startup:

- **Expiry**: `ot_server.py` checks all leaf certificates and warns if any expire within 7 days. Expired certificates prevent startup.
- **Revocation**: a `revoked.json` registry tracks revoked certificate fingerprints. Revoked workloads are refused at the TLS handshake before any Modbus policy runs.
- Revoke a workload: `ot_pki.revoke_workload(root, fingerprint)` or manually edit `pki/revoked.json`.

### Fail-safe audit forwarding

Audit events are forwarded in real time to an independent audit logger container running on its own Docker network with its own SQLite database. This simulates off-device, tamper-resistant audit storage:

- Every audit event (web login, Modbus deny, change approval, setpoint apply) is sent to the audit logger over TCP port 9900.
- If the logger is unreachable, events are still written to the local ledger; the forward is best-effort so a network blip never blocks control operations.
- The audit logger cannot be modified by any container in Z2-Z5. It only receives and stores events.

## How to fire it up

You need Docker and Docker Compose installed. That's it. No Python installation required on your host.

### 1. Configure accounts (optional)

Copy `.env.example` to `.env` and set your own passwords:

```bash
cp .env.example .env
# Edit .env with your preferred passwords
```

**Optional MFA enrollment:** After the project is running, enroll TOTP for any account:

```bash
./gensecret operator
```

This prints a base32 secret. Add it to your authenticator app (Google Authenticator, Authy, etc.).

**Generate a login code:**

```bash
./getcode EPL4XV5UT42NWKHSTOXQM6UMPY======
```

Output: `Your code: 246304`. Enter this on the HMI login page after your password.

The code changes every 30 seconds. Without it, access is denied even with a correct password.

### Shell aliases

Add these to your `~/.bashrc` or `~/.zshrc` for shorter commands:

```bash
alias gensecret='docker compose exec -T hmi python src/ot_setup.py set-totp'
```

Or just use the `gensecret` and `getcode` scripts in this folder. They do the same thing without editing your shell config.

When TOTP is enrolled, the HMI login page asks for a 6-digit code after you enter your password. Without the code, access is denied even with a correct password.

### 2. Start the project

```bash
docker compose up --build -d
```

This builds the images, initializes the PKI and ledger, creates two accounts, and starts all 14 containers.

### 3. Open the HMI console

Open your browser to:

```
https://127.0.0.1:8443/login
```

You will get a certificate warning because the project uses its own private CA. That is expected. Do not add this CA to your system trust store.

If TOTP MFA is enrolled for your account, after entering your password you will be prompted for a 6-digit time-based one-time code from your authenticator app. Without the code, access is denied even with a correct password.

Sign in with the operator and engineer accounts. Their passwords come from the `.env` file:

| Role | Username | What you can do | What you cannot do |
|------|----------|-----------------|--------------------|
| Operator | `operator` | View PLC telemetry; request setpoint changes; execute approved changes you requested; view your own change queue; request new PLC provisioning; validate provisioned PLCs before activation | Approve your own requests; approve another operator's requests; execute changes you didn't request; view other operators' requests; view audit events; read SIS-01; provision or activate PLCs |
| Engineer | `engineer` | View all change requests; approve or revoke pending/approved dispatches; view the full audit events ledger; evaluate, provision, and activate new PLCs; create operator/viewer accounts | Execute changes; request changes; approve a change you requested yourself |
| SOC | `soc` | View all users and their MFA status; generate temporary MFA codes for operator (6-digit) and engineer (8-digit) accounts; view detection alerts and full audit ledger; generate temp codes from terminal via `gen-code` | Execute changes; request changes; approve or revoke dispatches; provision or activate PLCs |

### Operator workflow

1. Sign in as `operator`.
2. Select a PLC (PLC-01 or PLC-02 are the only ones with writable setpoints).
3. Review telemetry. Read the live register values and confirm the current state before requesting a change.
4. Request approval. Enter the exact register value and a reason (ticket number or description, 8–120 characters). No command is sent yet.
5. Wait for an engineer to approve. Approval is valid for 5 minutes and cannot change the value you requested.
6. Execute once. Reload the console, verify the approval is still active, confirm the value matches your ticket, then select **Execute once**. This sends exactly one Modbus write to the PLC.
7. Verify. Confirm the change is **Applied** and that fresh telemetry shows the new register value.

### Engineer workflow

1. Sign in as `engineer`.
2. Review the change queue. You see all pending requests from all operators.
3. Verify each request. Match the change number, requester, asset, wire address, exact value, and ticket reason against your change ticket.
4. Approve for 5 minutes or Revoke. Approval sends no command and cannot change the requested value. Revocation withdraws the request immediately.
5. View audit events. See every request, approval, denial, and applied setpoint with actor, asset, timestamp, and detail.

### SOC workflow

1. Sign in as `soc`.
2. Open the **SOC Console** from the top navigation bar.
3. Review all users. See who has MFA enrolled and who doesn't.
4. Review detection alerts: denied Modbus requests, failed logins, and SOC code generation events.
5. Generate temporary MFA codes: when an operator or engineer needs access but can't use their authenticator app, the SOC generates a time-limited code:
   - **Operator**: 6-digit code
   - **Engineer**: 8-digit code
   - Codes expire in 5 minutes and can only be used once
6. Before generating any code, the SOC enforces peer legitimacy checks:
   - Source IP must be in the Z2 SCADA subnet (10.30.0.0/24)
   - Source port must be an ephemeral port (1024-65535)
   - Request must be during business hours (06:00-22:00 UTC)
   - Target user must exist, be enabled, and have TOTP enrolled
   - Rate limit: max 5 code generations per SOC per hour

### Terminal code generation (SOC only)

The SOC can also generate temporary MFA codes from the terminal instead of the web console:

```bash
docker compose exec -T hmi python src/ot_setup.py gen-code --target operator --soc-password SocPass1234567890
```

Options:
- `--target`: target username (required)
- `--soc`: SOC account username (default: `soc`)
- `--soc-password`: SOC account password (required, authorizes the request)

This is useful on a single machine where keeping separate browser sessions for SOC and the user is impractical.

### PLC Provisioning (Infrastructure Scaling)

When production requirements change and existing PLC capacity is insufficient, a new PLC (pump) can be provisioned through a segregated workflow:

| Step | Actor | Action | State |
|------|-------|--------|-------|
| 1 | Operator | Requests a new PLC (asset name, IP, zone, label, reason) | `pending` |
| 2 | Engineer | Evaluates the requirement | `evaluating` |
| 3 | Engineer | Revokes if existing PLC has insufficient capacity or unsuitable architecture | `revoked` |
| 4 | Engineer | Approves and proposes the new PLC | `approved` |
| 5 | Engineer | Installs, configures, tests, and integrates: enters everything into the platform | `provisioned` |
| 6 | Operations + automated | Validates the PLC before it takes control (operator validates + automated check) | `validated` |
| 7 | Engineer | Activates the PLC so it takes control | `active` |

**Segregation of duties enforced:**

- An operator requests. A different engineer evaluates and approves.
- An engineer cannot approve their own request.
- The engineer provisions, but operations validates.
- An engineer activates only after both automated validation and operations sign-off.
- All steps require TOTP MFA at login.

**To use it:**

1. Sign in as `operator`.
2. Click **PLC Provisioning** in the top navigation bar.
3. Submit a new PLC request (asset name, IP, zone, label, reason).
4. Sign in as `engineer` (separate browser/incognito window). Open **PLC Provisioning**, evaluate, then approve or revoke.
5. If approved, the engineer provisions the PLC (enter install/config/test notes).
6. Sign back in as `operator` and validate the provisioned PLC (automated check).
7. Sign back in as `engineer` and activate the PLC so it takes control.

All provisioning requests and state transitions are recorded in the audit ledger.

### Engineer user management

1. Sign in as `engineer`.
2. Click **User Management** in the top navigation bar.
3. View all accounts. See username, role, MFA enrollment status, and enabled/disabled status.
4. Create new operator or viewer accounts:
   - Enter a username (3..32 lowercase ASCII letters, digits, underscores or hyphens, starting with a letter).
   - Enter a password (14 to 128 characters).
   - Select role: operator or viewer (engineers cannot create engineer or SOC accounts).
   - Click **Create Account**.
5. A TOTP secret is automatically generated for the new account and displayed on screen. Share it securely with the new user so they can enroll in their authenticator app (Google Authenticator, Authy, etc.).
6. Passwords are hashed with scrypt and stored in the SQLite ledger. Password hashes are never displayed or transmitted in plain text.
7. When the new user logs in for the first time, they will be prompted for their 6-digit TOTP code after entering their password.

### Segregation of duties

One person cannot request and approve the same change:

- An operator requests. A different engineer approves.
- An engineer cannot approve their own request.
- The requesting operator executes. The engineer cannot execute.
- Approval is time-boxed: 5 minutes to approve, 10 seconds to execute once dispatched.
- No automatic retries. If a write fails, check the ledger and live register before deciding what to do.

### Change states

| State | Meaning | Who acts |
|-------|---------|----------|
| Pending approval | Waiting for engineering review. Expires after 30 minutes. | Engineer |
| Approved for execution | Approved; the named operator has 5 minutes to start the write. | Operator |
| Execution in progress | The write window is open for 10 seconds on the current connection. | Operator |
| Applied | Committed to the PLC and audit ledger together. Verify with fresh telemetry. | Operator + Engineer |
| Revoked or expired | Withdrawn or timed out. The PLC will not accept it. | Engineer / System |
| Execution unconfirmed | No matching response received. Check the ledger and live register before retrying. | Operator |

### Account rules

- Passwords: 14 to 128 characters, entered with hidden terminal input during setup.
- Sessions: 30 minutes, secure cookies (`HttpOnly`, `Secure`, `SameSite=Strict`), rate-limited sign-in (10 attempts per minute).
- Disabling an account invalidates its sessions and revokes its active changes. Applied values are not rolled back; a rollback requires a new request and approval.
- Do not share accounts. The `eng` workload certificate used by the CLI is distinct from an engineer's HMI login.

### 4. Run a telemetry read from the command line

```bash
docker compose exec -T client python src/ot_client.py --as hmi --asset PLC-01 --read 1 --count 4 --port 1502
```

Expected output: `[hmi] PLC-01 read reg 1 x4: [250, 55, 1200, 250]`

### 5. See a denial in action

Only `scada` can read the safety system. As `hmi`, this should be rejected:

```bash
docker compose exec -T client python src/ot_client.py --as hmi --asset SIS-01 --read 1 --count 3 --port 1502
```

### 6. Run the security tests

There are two test suites. The pentest tests are the most important: they play the attacker and try to break every control:

```bash
python3 run_tests.py
```

Or the raw output:

```bash
python3 -m unittest discover -s tests -v
```

| Suite | File | What it proves |
|-------|------|----------------|
| Defensive regressions | `tests/test_ot_security.py` | The controls work when used correctly |
| Offensive pentests | `tests/test_ot_pentest.py` | An attacker cannot bypass mTLS, read outside the point map, write as an unauthorized workload, replay a consumed dispatch, or steal a dispatch across connections |

Run tests on your host, not inside the running containers. The containers already own those IPs and ports, so the test servers cannot bind to them.

### 7. Stop and clean up

```bash
docker compose down -v
```

This removes all containers and the runtime volume (PKI keys, ledger, accounts).

## Important warnings

- This is a project, not a plant. Do not connect it to any real industrial network.
- All services run on your computer in containers. The security boundaries are software-enforced here. A real plant needs firewalls, hardware-isolated keys, and independent audit storage.
- The passwords above are for the project only. Change them before any classroom or demonstration use.

## Directory layout

```
.
├── Dockerfile
├── docker-compose.yml
├── README.md
├── requirements.txt
├── docs/            HMI-OPERATIONS.md, MANUAL.md, OT-NETWORK.md
├── src/             hmi.py, ot_client.py, ot_pki.py, ot_server.py,
│   │                 ot_setup.py, ot_state.py, ot_zone.py, sim.py,
│   │                 audit_logger.py, templates/,
│   │                 templates/ admin.html, base.html, login.html,
│   │                 plc_requests.html, soc.html, users.html,
│   │                 static/ hmi.css, hmi.js, logo.png
├── tests/           test_ot_security.py, test_ot_pentest.py
├── poc.py           Attack proof-of-concept script
├── run_tests.py     Human-readable test runner
├── firewall.sh      Zone gateway iptables rules
├── .ot-lab/         runtime data (generated, gitignored)
└── .venv/           local virtualenv (optional, gitignored)
```
