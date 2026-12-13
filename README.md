# Group 3 - SWDENET Midterm Project
**Design & Automate a Resilient Organization SDN**

- **Course:** Software Defined Networks (SWDENET)
- **Case:** Case B - Corporate Enterprise / BPO Hub
- **Environment:** Mininet VM (Python 2.7), Open vSwitch, OpenFlow 1.3, Ryu SDN Controller

## Group Members and Roles

| Member | Role |
|---|---|
| Patricia Mae De Lima | Role 1: Topology & Resiliency Lead |
| Miguel Tuya | Role 2: REST Automation Lead |
| Kirsten Evan Pimentel | Role 3: Packet Analysis, Documentation & Video Lead |

## Case Summary

A mid-sized Corporate Enterprise / BPO Hub with five network zones. The goals are to keep guest traffic isolated from internal zones, protect the Finance & Payroll zone and the Core Server Room, quarantine any host that floods the network, and keep working when a critical uplink fails (redundant link with Spanning Tree Protocol).

## Topology Specification

| Switch | DPID | Zone | IP Block |
|---|---|---|---|
| s1 | 1 | Core Server Room | 10.0.1.0/24 |
| s2 | 2 | IT / Security | 10.0.2.0/24 |
| s3 | 3 | Finance & Payroll | 10.0.3.0/24 |
| s4 | 4 | Operations Floor | 10.0.4.0/24 |
| s5 | 5 | Guest Lobby | 10.0.5.0/24 |

- 5 OpenFlow 1.3 switches and 24 hosts (srv1-srv4, it1-it4, fin1-fin4, ops1-ops8, gst1-gst4), generated with Python loops.
- Redundant link between s3 and s2. STP is enabled on all switches, s1 is the Root Bridge, and the redundant port is blocked until a failover happens.

### Link Performance Tiers

| Tier | Bandwidth | Delay | Used for |
|---|---|---|---|
| Backbone | 100 Mbps | 1 ms | Core uplinks and server links |
| Access | 50 Mbps | 2 ms | Employee workstation links |
| Backup | 50 Mbps | 5 ms | Redundant s3-s2 link |
| Guest | 10 Mbps | 10 ms | Guest Lobby (throttled) |

## Repository Contents

| File | Description |
|---|---|
| `midterm_topo.py` | Mininet topology (Module 3A) |
| `bpo_switch_13.py` | Ryu Layer-2 OpenFlow 1.3 forwarding app |
| `midterm_sdn_app.py` | Interactive menu-driven REST application (Module 3B, Python 2.7) |
| `midterm_capture.pcap` | OpenFlow 1.3 control-plane capture (Module 2) |
| `Case_B_SDN_Architecture.drawio.png` | Architecture & Topology Diagram (Module 1) |
| `Midterm_Report.pdf` | Technical Verification Report |

## How to Run

Open three terminals in the project folder (`~/midterm`).

**Terminal 1 - Start the Ryu controller** (L2 forwarding + Northbound REST API):

```
ryu-manager --ofp-tcp-listen-port 6633 bpo_switch_13.py ryu.app.ofctl_rest
```

**Terminal 2 - Start the topology:**

```
sudo python midterm_topo.py
```

STP takes about one minute to converge. Extra Mininet CLI commands: `stp` (spanning tree status) and `design` (case data).

**Terminal 3 - Start the REST application** (talks to Ryu at http://127.0.0.1:8080):

```
python2 midterm_sdn_app.py
```

### Application Menu

1. **Organization Network Telemetry:** lists all connected switches, active flow counts and per-port RX/TX packet counters.
2. **Enforce Firewall / Block Policy:** asks for switch ID, source IP, destination IP, priority and optional timeout, then installs a drop rule.
3. **Lift Firewall Policy (Unblock):** removes the matching block rule so traffic resumes.
4. **Automated Threat Quarantine Mode:** polls a switch port at a fixed interval and installs a temporary drop rule when packets spike above the threshold. It resumes monitoring after the timeout.
0. **Exit**

### Packet Capture (Module 2)

Start before the topology so the OpenFlow handshake is recorded:

```
sudo tcpdump -i lo -w midterm_capture.pcap port 6633
```

Open the file in Wireshark with the filter `openflow_v4`.

## Verification Proofs

1. **Topology & Link Performance:** 5 switches, 24 hosts, pingall with 0% loss, ping latency and iperf throughput per tier.
2. **STP & Live Failover:** s1 is the Root Bridge, s3-s2 is blocking. After `link s1 s3 down`, traffic reroutes through s3, s2 and s1 automatically.
3. **OpenFlow 1.3 Control Plane:** Hello, Features Reply, Packet-In and Flow-Mod captured, plus flow table dumps.
4. **Interactive Terminal Firewall:** telemetry, block and unblock demo (100% loss on the blocked pair, 0% loss on an authorized pair, and 0% loss restored after unblocking).
5. **Automated Threat Quarantine:** traffic spike alert, packets dropped during quarantine, and automatic restoration after the timeout.

Screenshots and explanations are in `Midterm_Report.pdf`.

## Video Presentation

[https://asiapacificcollege-my.sharepoint.com/:f:/g/personal/kmpimentel_student_apc_edu_ph/IgBl9TzvTYr_S5xJg7H90qmFAQOsI59pdZ-HCE7mRaqzO8k?e=sjdtNP]
