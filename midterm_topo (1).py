#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
midterm_topo.py - SWDENET Midterm, Group 3
Case B: Corporate Enterprise / BPO Hub
Module 3A: Custom Scaled Topology & Resiliency

  * 5 OpenFlow 1.3 Open vSwitch bridges (one per network zone)
  * 24 hosts generated with Python loops (no hard-coded host lines)
  * 4 link performance tiers emulated with TCLink (bandwidth + delay only, no loss)
  * 1 redundant inter-switch link (s3 <-> s2) that closes a physical loop
  * Spanning Tree Protocol enabled on every OVS bridge, s1 forced as Root Bridge
  * Remote Ryu controller (OpenFlow 1.3 L2 forwarding + ofctl_rest northbound API)

Run (start Ryu first, in another terminal):
    ryu-manager --ofp-tcp-listen-port 6633 bpo_switch_13.py ryu.app.ofctl_rest
    sudo python midterm_topo.py [controller_ip] [controller_port]
"""
from __future__ import print_function

import re
import sys
import time

from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.link import TCLink
from mininet.cli import CLI
from mininet.log import setLogLevel, info

# ---------------------------------------------------------------------------
# 1. CASE DATA - the whole design lives here; the code below only reads it
# ---------------------------------------------------------------------------

# Link performance tiers. Each tier shapes BANDWIDTH (Mbps) and DELAY only.
# Rubric rule: never combine bandwidth throttling with packet loss on one link.
LINK_TIERS = {
    'backbone': {'bw': 100, 'delay': '1ms',
                 'use': 'Core uplinks + server NICs (data-center grade)'},
    'access':   {'bw': 50,  'delay': '2ms',
                 'use': 'Employee workstation access links'},
    'backup':   {'bw': 50,  'delay': '5ms',
                 'use': 'Redundant Finance <-> IT/Security path (STP standby)'},
    'guest':    {'bw': 10,  'delay': '10ms',
                 'use': 'Guest Lobby public Wi-Fi (throttled, higher latency)'},
}

# One switch per zone:
# (switch, DPID, zone name, host prefix, host count, 3rd IP octet, host link tier)
ZONES = [
    ('s1', 1, 'Core Server Room',  'srv', 4, 1, 'backbone'),
    ('s2', 2, 'IT / Security',     'it',  4, 2, 'access'),
    ('s3', 3, 'Finance & Payroll', 'fin', 4, 3, 'access'),
    ('s4', 4, 'Operations Floor',  'ops', 8, 4, 'access'),
    ('s5', 5, 'Guest Lobby',       'gst', 4, 5, 'guest'),
]

# Inter-switch links. Added BEFORE host links so uplinks always get eth1/eth2.
TRUNKS = [
    ('s1', 's2', 'backbone'),   # core <-> IT/Security
    ('s1', 's3', 'backbone'),   # core <-> Finance   (PRIMARY critical uplink)
    ('s1', 's4', 'backbone'),   # core <-> Operations Floor
    ('s1', 's5', 'guest'),      # core <-> Guest Lobby (throttled)
    ('s3', 's2', 'backup'),     # Finance <-> IT/Security (REDUNDANT -> loop)
]

# STP bridge priorities (lower wins). Unlisted switches keep the default 32768.
STP_PRIORITY = {
    's1': 4096,   # Core switch is the Root Bridge
    's2': 8192,   # IT/Security is the backup root, so s3's side of the loop blocks
}

SWITCHES = [z[0] for z in ZONES]


def tier(name):
    """Return only the TCLink parameters (bw, delay) of a tier."""
    t = LINK_TIERS[name]
    return {'bw': t['bw'], 'delay': t['delay']}


# ---------------------------------------------------------------------------
# 2. TOPOLOGY - switches, trunks and loop-generated hosts
# ---------------------------------------------------------------------------
class BPOHubTopo(Topo):
    """Case B: Corporate Enterprise / BPO Hub."""

    def build(self):
        # Switches: fixed DPIDs so the REST API and the report match
        for sw, dpid, _zone, _prefix, _count, _octet, _tier in ZONES:
            self.addSwitch(sw, dpid='%016x' % dpid, protocols='OpenFlow13')

        # Inter-switch links, including the redundant loop link
        for a, b, t in TRUNKS:
            self.addLink(a, b, **tier(t))

        # Hosts: generated per zone with a loop, IP block 10.0.<zone>.0/24
        for sw, _dpid, _zone, prefix, count, octet, t in ZONES:
            for i in range(1, count + 1):
                host = self.addHost('%s%d' % (prefix, i),
                                    ip='10.0.%d.%d/16' % (octet, i))
                self.addLink(host, sw, **tier(t))


# ---------------------------------------------------------------------------
# 3. STP HELPERS - enable, wait for convergence, display
# ---------------------------------------------------------------------------
def ovs_status(node, table, record):
    """Parse the 'status' column of an OVS Bridge/Port row into a dict."""
    raw = node.cmd('ovs-vsctl get %s %s status' % (table, record))
    return dict(re.findall(r'(\w+)="?([^",}]+)"?', raw))


def enable_stp(net):
    for sw in SWITCHES:
        prio = STP_PRIORITY.get(sw, 32768)
        net.get(sw).cmd('ovs-vsctl set Bridge %s other_config:stp-priority=%d '
                        'stp_enable=true' % (sw, prio))
        info('*** STP enabled on %s (bridge priority %d)\n' % (sw, prio))


def switch_ports(node, trunks_only=False):
    """Yield (interface, peer interface) for every port of a switch."""
    for intf in node.intfList():
        if intf.link is None:
            continue
        link = intf.link
        peer = link.intf2 if link.intf1 is intf else link.intf1
        if trunks_only and not isinstance(peer.node, OVSSwitch):
            continue
        yield intf, peer


def wait_for_stp(net, timeout=60):
    """Poll every port until STP leaves listening/learning."""
    info('*** Waiting for STP convergence (listening -> learning -> forwarding)')
    start = time.time()
    while time.time() - start < timeout:
        states = [ovs_status(net.get(sw), 'Port', intf.name).get('stp_state')
                  for sw in SWITCHES
                  for intf, _peer in switch_ports(net.get(sw))]
        if states and all(s in ('forwarding', 'blocking') for s in states):
            info('\n*** STP converged in %.0f s\n' % (time.time() - start))
            return True
        info('.')
        time.sleep(2)
    info('\n*** STP not reported converged after %d s - type "stp" to check\n'
         % timeout)
    return False


def show_stp(net):
    root = ovs_status(net.get('s1'), 'Bridge', 's1').get('stp_designated_root', '?')
    print('\n=== Spanning Tree status (inter-switch links) ===')
    print('Designated Root Bridge ID: %s' % root)
    for sw in SWITCHES:
        node = net.get(sw)
        br = ovs_status(node, 'Bridge', sw)
        tag = '  <== ROOT BRIDGE' if br.get('stp_bridge_id') == root else ''
        print('%s  bridge_id=%s  root_path_cost=%s%s'
              % (sw, br.get('stp_bridge_id', '?'),
                 br.get('stp_root_path_cost', '?'), tag))
        for intf, peer in switch_ports(node, trunks_only=True):
            st = ovs_status(node, 'Port', intf.name)
            state = st.get('stp_state', '?')
            note = '  <== BLOCKED (redundant standby)' if state == 'blocking' else ''
            print('    %-8s -> %-8s state=%-11s role=%-10s%s'
                  % (intf.name, peer.name, state, st.get('stp_role', '?'), note))
    print('')


def show_design():
    print('\n=== Case B: Corporate Enterprise / BPO Hub ===')
    print('%-4s %-6s %-19s %-14s %-12s %s'
          % ('SW', 'DPID', 'ZONE', 'IP BLOCK', 'HOSTS', 'HOST TIER'))
    for sw, dpid, zone, prefix, count, octet, t in ZONES:
        print('%-4s %-6d %-19s 10.0.%d.0/24   %-12s %s'
              % (sw, dpid, zone, octet, '%s1-%s%d' % (prefix, prefix, count), t))
    print('\nLink tiers:')
    for name in ('backbone', 'access', 'backup', 'guest'):
        t = LINK_TIERS[name]
        print('  %-9s %4d Mbps  %-5s  %s' % (name, t['bw'], t['delay'], t['use']))
    print('\nInter-switch links:')
    for a, b, t in TRUNKS:
        print('  %s <-> %s  (%s)' % (a, b, t))
    print('')


class BPOCLI(CLI):
    """Mininet CLI with two extra commands for the demo: 'stp' and 'design'."""

    def do_stp(self, _line):
        "Show the STP root bridge and port states on inter-switch links."
        show_stp(self.mn)

    def do_design(self, _line):
        "Show zones, IP blocks, link tiers and inter-switch links."
        show_design()


# ---------------------------------------------------------------------------
# 4. MAIN
# ---------------------------------------------------------------------------
def run(ctrl_ip='127.0.0.1', ctrl_port=6633):
    net = Mininet(topo=BPOHubTopo(), switch=OVSSwitch, link=TCLink,
                  controller=None, autoSetMacs=True)
    net.addController('c0', controller=RemoteController,
                      ip=ctrl_ip, port=ctrl_port)
    show_design()
    net.start()
    enable_stp(net)
    wait_for_stp(net)
    show_stp(net)
    print('Extra CLI commands: "stp" (spanning tree status), "design" (case data)')
    print('Failover demo: link s1 s3 down  ->  wait ~30 s  ->  stp  ->  '
          'fin1 ping -c 5 srv1\n')
    BPOCLI(net)
    net.stop()


topos = {'bpohub': (lambda: BPOHubTopo())}

if __name__ == '__main__':
    setLogLevel('info')
    ip = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 6633
    run(ip, port)
