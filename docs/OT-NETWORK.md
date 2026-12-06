# Oil and Gas Production Facility: OT Network Model

Reference design for an upstream production facility: process, control assets,
and IEC 62443-style zones and conduits. Sections 1-5 describe the reference
facility, not a deployed network. Section 6 maps what the loopback lab
actually enforces.

## 1. Facility model

A small gathering and processing facility. Crude and water come from six
wellheads, get separated and treated, then stored and metered for custody
transfer. Associated gas is compressed for gas lift and export, and excess is
flared.

```
W-01..W-06 wellheads
        |
   gathering manifold
        |
   3-phase separator --> water --> water injection pumps
        |
   heater treater
        |
   crude storage T-01/T-02 --> LACT custody meter --> export
        |
   flash gas --> compressor K-01/K-02 --> gas lift / export
        |
   flare KO drum --> flare stack
```

Supporting systems: fire and gas detection, emergency shutdown (ESD), power
distribution, HVAC.

## 2. Assets by role

| Role | Tag | Location | Function |
|---|---|---|---|
| RTU | RTU-01..06 | Wellhead pads | Wellhead monitoring and choke control, radio link |
| RTU | RTU-07 | LACT skid | Custody transfer metering, DNP3 |
| PLC | PLC-01 | Separator | Separator level/pressure control |
| PLC | PLC-02 | Tank farm | Tank levels, LACT loading, pump control |
| PLC | PLC-03 | Compressor house | Compressor start/stop, surge control |
| PLC | PLC-04 | Flare / water | Flare ignition, water injection pumps |
| SIS | SIS-01 | Separator | High-pressure trip and ESD, independent of PLC-01 |
| HMI | HMI-A1/A2 | Control room | Operator consoles, redundant pair |
| HMI | HMI-B | Separator | Local operator panel |
| HMI | HMI-C | Compressor house | Local operator panel |
| SCADA | SCADA-01/02 | Control room servers | Polling, alarms, trends, primary/standby |
| Historian | HIST-01 | Control room servers | Long-term process data |
| Engineering | ENG-WS | Control room | PLC programming, maintenance only |
| DMZ | OPC-GW, JUMP, WSUS, AV | DMZ | Data replica, remote access, patching, antivirus |
| Enterprise | ERP, mail, business PCs | Office | Business systems, no control traffic |

## 3. Zone map

Zones follow IEC 62443 with a Purdue level for orientation. Each zone is a
separate VLAN and subnet.

| Zone | Purdue | Subnet | Contains | Trust |
|---|---|---|---|---|
| Z0 Enterprise | 4/5 | 10.10.0.0/24 | ERP, mail, business PCs | Lowest |
| Z1 DMZ | 3.5 | 10.20.0.0/24 | OPC replica, jump host, patch/AV | Low |
| Z2 SCADA | 3 | 10.30.0.0/24 | SCADA-01/02, HIST-01, HMI-A1/A2, ENG-WS | High |
| Z3 Process control | 2 | 10.40.0.0/22 | PLC-01..04, HMI-B/C, area switches | High |
| Z4 Safety | 2 | 10.50.0.0/24 | SIS-01, F&G panel | Highest, isolated |
| Z5 Field / remote | 1 | 10.60.0.0/24 | RTU-01..07, radios | Medium |
| Z6 Instrumentation | 0 | n/a (4-20 mA/HART) | Sensors, valves, transmitters | Physical only |

Zone rules:
- Z4 (safety) is physically and logically separate. It only sends read-only
  status out; nothing can write into it from the process network.
- Z5 remote RTUs reach SCADA only outbound over DNP3. No inbound sessions.
- Z2 and Z3 are the control core. No direct path from Z0 or Z1 into Z3.
- All inter-zone traffic passes a firewall. Default deny.

## 4. Communication paths (conduits)

| ID | From | To | Protocol / port | Direction | Purpose | Control |
|---|---|---|---|---|---|---|
| C1 | SCADA-01/02, HMI-A/B/C | PLC-01..04 | Modbus Security/TLS when supported; isolated legacy protocol segment otherwise | Request/response | Polling, setpoints, operator commands | Authenticate workloads; allow only mapped units, functions and points; bound and audit writes |
| C2 | RTU-01..07 | SCADA-01/02 | DNP3 20000 | RTU outbound only | Telemetry, alarms | Outbound-only rule, DNP3 secure auth |
| C3 | SCADA-01/02 | HIST-01 | OPC UA 4840 | SCADA to historian | Process history | Internal to Z2 |
| C4 | SCADA/HIST | OPC-GW (DMZ) | OPC UA 4840 | Control to DMZ | Read-only data replica | Data diode or one-way rule, no write-back |
| C5 | OPC-GW | Enterprise apps | HTTPS 443 | DMZ to Z0 | Reporting, dashboards | Firewall, content inspection |
| C6 | Remote engineer | JUMP (DMZ) | Site-approved VPN and privileged access broker | Inbound to DMZ only | Maintenance access | MFA, named accounts, short approvals, session recording; no direct access to controllers |
| C7 | SIS-01 / F&G status replica | SCADA-01/02 | Site-approved read-only status export | Safety to SCADA | Trip status, gas alarms | Preserve independently engineered safety isolation; never expose a write path |
| C8 | Control-zone services | Local management relays | Site time source, syslog over TLS, authenticated monitoring | Restricted management conduits | Time sync, logs, monitoring | No direct internet or enterprise management path; separate read-only monitoring from control |
| C9 | ENG-WS | PLC-01..04 | Vendor programming protocol | Bidirectional | Program download | Only in approved maintenance window, firewall opened temporarily |
| C10 | Field instruments | PLC/RTU | 4-20 mA, HART | Sensor to controller | Process measurement | Physical wiring, no IP |

Figure:

```mermaid
flowchart TB
  subgraph Z0["Z0 Enterprise 10.10.0.0/24"]
    ERP[ERP / mail / business PCs]
  end
  subgraph Z1["Z1 DMZ 10.20.0.0/24"]
    OPC[OPC replica]
    JUMP[Jump host]
    PATCH[Patch / AV]
  end
  subgraph Z2["Z2 SCADA 10.30.0.0/24"]
    SCADA[SCADA-01/02]
    HIST[Historian]
    HMIA[HMI-A1/A2]
    ENG[ENG-WS]
  end
  subgraph Z3["Z3 Process control 10.40.0.0/22"]
    PLC1[PLC-01 separator]
    PLC2[PLC-02 tank farm]
    PLC3[PLC-03 compressor]
    PLC4[PLC-04 flare/water]
    HMIB[HMI-B / HMI-C]
  end
  subgraph Z4["Z4 Safety 10.50.0.0/24"]
    SIS[SIS-01 + F and G]
  end
  subgraph Z5["Z5 Field / remote 10.60.0.0/24"]
    RTU[RTU-01..07]
  end

  ERP <-->|C5 HTTPS 443| OPC
  JUMP -.->|C6 VPN, approved| ENG
  SCADA -->|C4 export to read-only replica| OPC
  SCADA -->|C3 OPC UA| HIST
  SCADA <-->|C1 authenticated conduit| PLC1
  HMIA <-->|C1| PLC2
  HMIB <-->|C1| PLC3
  SCADA <-->|C1| PLC4
  RTU -->|C2 DNP3 outbound| SCADA
  SIS -->|C7 read-only status export| SCADA
```

## 5. Security rules summary

- Deny by default on every inter-zone firewall. Allow only the conduits above.
- No route between Z0/Z1 and Z3. The only path is through the DMZ replica.
- No internet access from Z2, Z3, Z4, or Z5.
- No wireless or remote link terminates inside Z3. Remote RTUs land in Z5.
- Engineering changes are logged, time-boxed, and require approval (C9).
- SIS (Z4) is excluded from all remote access and all write paths.
- Log and monitor all Modbus/DNP3 writes, not just reads.

## 6. Implemented lab boundaries

```mermaid
flowchart LR
  B[Named browser user] -->|HTTPS 8443| H[Z2 HMI service]
  H -->|hmi identity: FC03| P[Z3 PLC-01..04]
  H -->|hmi-control identity: one approved FC06| P
  E[Z2 engineering CLI] -->|eng identity: FC03| P
  S[Z2 SCADA] -->|scada identity: FC03| P
  S -->|scada identity: FC03 only| T[Z5 RTU-01..06 and Z4 SIS-01]
  H --- L[(Private SQLite ledger)]
  P --- L
```

| Layer | Implemented control |
|---|---|
| Browser to HMI | Loopback HTTPS with a browser-only lab CA, named accounts with scrypt password hashes, role checks, revoked and time-limited sessions, secure cookies, form tokens, and sign-in throttling. |
| Workload to device | Mutual TLS on loopback port `1502` with separate device and client CAs. The asset verifies the client certificate and checks its enrolled SHA-256 fingerprint and expected source IP. The client verifies the device IP SAN. There is no plaintext fallback. |
| Modbus policy | Default deny, unit `1`, mapped holding-register reads (`FC03`), and a per-asset, per-workload request budget. Only `hmi-control` may send one single-register write (`FC06`) to either of two bounded PLC points. All other functions and write paths are denied. |
| Change interlock | Separate operator and engineer accounts authorize one asset, address, and value. The requesting operator starts a dispatch on a single authenticated connection. The asset verifies the live dispatch, including its source port, then commits the setpoint and audit event atomically and consumes the dispatch. No automatic write retry. |
| Visibility | Engineers see recent account events, workflow transitions, and decoded application-level denials. A handshake failure occurs before the Modbus policy runs and may not appear in the ledger; budget denials are sampled. Successful polls are not individually audited. |

Z4 and Z5 are read-only *simulated* endpoints queried by SCADA. They do not
implement physical safety isolation, a one-way link, or DNP3 transport. The
browser talks only to the HMI and has no client certificate or device route
provided by the app. The lab has no deployed VLANs, firewall zones, historian,
DMZ, jump host, or remote access. See [MANUAL.md](MANUAL.md) to run it and
[HMI-OPERATIONS.md](HMI-OPERATIONS.md) to exercise the change procedure.

## 7. Before a real pilot

This implementation is **not a plant deployment**. All services and keys run
under one Linux user, so the shared SQLite database, leaf keys, and console
are one host-level trust boundary. The ledger is a local record, not a
tamper-resistant audit store. The built-in HTTPS server is for loopback lab
use. Do not expose it to a plant, business network, or the internet.

- Inventory assets and assign owners, survey the actual flows, and enforce
  per-conduit default-deny rules on industrial firewalls. Keep safety controls
  independently isolated; export only the safety status reviewed for release.
- Use organization-managed device PKI with renewal, revocation, expiry
  alerting, and keys isolated by service or hardware. Authenticate personnel
  through a managed identity provider with MFA and privileged access via the
  OT DMZ. Never rely on loopback addresses for identity outside the lab.
- Forward authenticated audit and connection events to independently managed
  storage. Synchronize time, alert on control failures and unexpected writes,
  and retain logs off-device. Validate backups and tested restore procedures.
- Verify fail-safe behavior and availability for loss of the HMI, identity
  service, network, or audit path. Review local control independence, the
  vendor protocol profile, safety engineering, recovery procedures, and IEC
  62443 risk assessment before deployment.
