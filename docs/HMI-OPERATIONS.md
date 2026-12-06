# HMI Operations: Engineer and Operator Manual

The console at `https://127.0.0.1:8443/admin` is for the loopback simulator only.
Complete the [setup manual](MANUAL.md) before signing in. Use named accounts
and keep operator and engineer sessions separate.

## Read the console

Select a PLC under **Process control / Equipment**. The point table lists
wire addresses, raw register values with lab units, and whether the point is
read-only or approval-controlled. **Last sample (UTC)** is when the HMI
received the latest successful poll. **Refresh now** starts a fresh poll;
it does not reload the change queue or audit list.

If polling pauses, the connection drops, or the session expires, the console
marks any retained sample stale. Do not use stale readings to verify a change.
The SIS and RTUs are SCADA-only telemetry endpoints and are not polled by the
HMI. This console does not issue safety resets, acknowledge safety alarms, or
start equipment.

## Change a simulated setpoint

| Asset | Wire address | Point | Allowed integer range |
|---|---:|---|---:|
| `PLC-01` | 4 | Separator pressure setpoint | 200-280 psi |
| `PLC-02` | 3 | Tank level setpoint | 20-90% |

Only one change may be active for each of these assets. All other points are
read-only. The ranges are training parameters, not operating limits for any
physical device.

1. **Operator:** Select `PLC-01`, review live telemetry, enter `260` and a reason such as `LAB-024: verify separator setpoint`, and select **Request approval**. Record the change number. This action sends no command.
2. **Engineer:** Open the **Change queue**, select **Reload console** if necessary, and match the change number, requester, asset, wire address, exact value, and ticket or reason. Select **Approve for 5 min** or **Revoke request**. Approval sends no command and cannot change the requested value.
3. **Requesting operator:** Reload the console, verify the approval and the deadline, select the correct asset, then select **Execute once** for that change. Do not execute a change you cannot verify from current telemetry and the ticket.
4. **Operator and engineer:** Verify that the change is **Applied** and fresh telemetry shows the new register value. In **Audit events**, the engineer can correlate the web request, approval and dispatch with the `modbus apply` event by change ID. The apply event records the requester, approver, value and verified workload peer.

## Understand change states

| State | Meaning and action |
|---|---|
| Pending approval | Waiting for engineering review. Expires after 30 minutes. |
| Approved for execution | The named operator has five minutes from approval to start one exact write. |
| Execution in progress | The device may accept that write on the current authenticated connection; this window is never longer than ten seconds. |
| Applied | The simulator committed the setpoint and audit event together. Confirm with a fresh read. Applied simulated setpoints survive restart. |
| Revoked or expired | The device will not accept the dispatch. Submit a new request if the change is still needed. |
| Execution unconfirmed | A matching command response was not received. Check the ledger and live register before deciding what to do. The HMI does not automatically resend. |

The queue and audit list are snapshots. Reload the console to review updates
from a different account or device. If the UI says **No command sent** after
a connection failure, check connectivity and confirm the approval is still
active before performing a new explicit execute action. If the outcome is
unconfirmed, first check for an `apply` event and read back the setpoint. Do
not submit a second request until the engineer has reconciled the outcome.

## Revoke, investigate, and hand over

- Use **Revoke request** to withdraw a pending, approved, or unapplied
  dispatch. If the device already applied the value, revocation cannot undo
  it. A rollback value requires a new request and approval.
- For unexpected denials, review the asset, layer, identity, and reason in
  **Audit events**. Check device logs if the request never reached the Modbus
  policy layer. An unavailable ledger blocks changes; recover it and verify
  actual values rather than bypassing logging.
- At handover, record the change IDs, verified values, unresolved outcomes,
  and any outstanding approvals. Sign out when done. HMI sessions are
  limited to 30 minutes and a disabled account cannot continue an old session.
- For review or preservation, stop both services before making a private copy
  of the runtime and its SQLite data. The local ledger is not tamper-proof;
  use the production design guidance in [OT-NETWORK.md](OT-NETWORK.md) for
  independent audit retention.
