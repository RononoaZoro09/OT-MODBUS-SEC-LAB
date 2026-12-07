#!/bin/sh
# Zone gateway firewall for the OT lab.
# Enforces default-deny between zones with named conduits only.
set -e

sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true

iptables -F
iptables -X
iptables -t nat -F
iptables -t nat -X
iptables -t mangle -F
iptables -t mangle -X

# Default policies: deny everything by default
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

# Loopback and established traffic
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT

# Allow DNS and SSH to the gateway itself for debugging
iptables -A INPUT -p tcp --dport 22 -j ACCEPT
iptables -A INPUT -p tcp --dport 53 -j ACCEPT
iptables -A INPUT -p udp --dport 53 -j ACCEPT

# C1: Z2 <-> Z3 on HTTPS 8443 and Modbus 1502 (HMI/SCADA to PLCs)
iptables -A FORWARD -s 10.30.0.0/24 -d 10.40.0.0/24 -p tcp -m multiport --dports 8443,1502 -j ACCEPT
iptables -A FORWARD -s 10.40.0.0/24 -d 10.30.0.0/24 -p tcp -m multiport --sports 8443,1502 -j ACCEPT

# C2: Z5 <-> Z2 on Modbus 1502 (RTU telemetry; RTU outbound, SCADA polls)
iptables -A FORWARD -s 10.60.0.0/24 -d 10.30.0.0/24 -p tcp --dport 1502 -j ACCEPT
iptables -A FORWARD -s 10.30.0.0/24 -d 10.60.0.0/24 -p tcp --dport 1502 -j ACCEPT

# C7: Z4 <-> Z2 on Modbus 1502 (SIS read-only status; SIS export, SCADA polls)
iptables -A FORWARD -s 10.50.0.0/24 -d 10.30.0.0/24 -p tcp --dport 1502 -j ACCEPT
iptables -A FORWARD -s 10.30.0.0/24 -d 10.50.0.0/24 -p tcp --dport 1502 -j ACCEPT

# Audit forwarding: all zones → audit logger on Z2 (TCP 9900)
iptables -A FORWARD -s 10.30.0.0/24 -d 10.30.0.100 -p tcp --dport 9900 -j ACCEPT
iptables -A FORWARD -s 10.40.0.0/24 -d 10.30.0.100 -p tcp --dport 9900 -j ACCEPT
iptables -A FORWARD -s 10.50.0.0/24 -d 10.30.0.100 -p tcp --dport 9900 -j ACCEPT
iptables -A FORWARD -s 10.60.0.0/24 -d 10.30.0.100 -p tcp --dport 9900 -j ACCEPT

# Log and drop everything else between zones
iptables -A FORWARD -j LOG --log-prefix "FW-DENY: "
iptables -A FORWARD -j DROP
