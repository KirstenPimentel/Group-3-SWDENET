#!/usr/bin/env python
"""
midterm_topo.py - Case B: Corporate Enterprise / BPO Hub
Course: SWDENET Midterm

Switches (OpenFlow 1.3, STP enabled on every bridge)
  s1  Core Server Room    dpid 1   10.0.1.0/24   (STP root)
  s2  IT / Security       dpid 2   10.0.2.0/24
  s3  Finance & Payroll   dpid 3   10.0.3.0/24
  s4  Operations Floor    dpid 4   10.0.4.0/24
  s5  Guest Lobby         dpid 5   10.0.5.0/24

Link tiers (no link combines bandwidth limit AND packet loss)
  Tier 1 Backbone : 1000 Mbps, 1 ms   core uplinks, servers, redundant link
  Tier 2 Staff    :  100 Mbps, 5 ms   IT, Finance, Operations workstations
  Tier 3 Guest    :   10 Mbps, 20 ms  Guest Lobby (public, throttled)

Redundant link: s4 <-> s2 (Operations Floor backup path via IT/Security)
  Loop: s1-s2-s4-s1. STP blocks one port in this loop.

All hosts share 10.0.0.0/16 so they can talk at Layer 2 (no router).
Each zone uses its own 10.0.<zone>.0/24 block of that range.

Run:  sudo python midterm_topo.py [controller_ip] [controller_port]
"""
import sys
import time

from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.link import TCLink
from mininet.cli import CLI
from mininet.log import setLogLevel, info

# ---- Link performance tiers -------------------------------------------
BACKBONE = dict(bw=1000, delay='1ms')   # Tier 1
STAFF = dict(bw=100, delay='5ms')       # Tier 2
GUEST = dict(bw=10, delay='20ms')       # Tier 3

# ---- Zones: (zone name, switch name, switch number, host prefix,
#              number of hosts, access link tier) -------------------------
ZONES = [
    ('Core Server Room',   's1', 1, 'srv', 4, BACKBONE),
    ('IT / Security',      's2', 2, 'it',  4, STAFF),
    ('Finance & Payroll',  's3', 3, 'fin', 4, STAFF),
    ('Operations Floor',   's4', 4, 'ops', 6, STAFF),
    ('Guest Lobby',        's5', 5, 'gst', 4, GUEST),
]

# Spanning Tree priorities (lower = more likely to be root bridge)
STP_PRIORITY = {'s1': 4096, 's2': 8192}   # others keep default 32768
STP_WAIT = 40   # seconds for STP to converge before we test anything


def build(ctrl_ip, ctrl_port):
    net = Mininet(controller=None, switch=OVSSwitch, link=TCLink,
                  autoSetMacs=False, build=False)

    info('*** Adding remote Ryu controller %s:%s\n' % (ctrl_ip, ctrl_port))
    net.addController('c0', controller=RemoteController,
                      ip=ctrl_ip, port=ctrl_port)

    # ---- Switches and hosts, generated with loops ----
    switches = {}
    for zone, sname, snum, prefix, count, tier in ZONES:
        info('*** %s -> %s (dpid %d)\n' % (zone, sname, snum))
        sw = net.addSwitch(sname, cls=OVSSwitch,
                           dpid='%016x' % snum,
                           protocols='OpenFlow13',
                           failMode='secure')
        switches[sname] = sw

        for i in range(1, count + 1):
            h = net.addHost('%s%d' % (prefix, i),
                            ip='10.0.%d.%d/16' % (snum, 10 + i),
                            mac='00:00:00:00:%02x:%02x' % (snum, i))
            net.addLink(h, sw, **tier)

    # ---- Inter-switch links ----
    core = switches['s1']
    for sname in ('s2', 's3', 's4', 's5'):
        info('*** Backbone uplink s1 <-> %s\n' % sname)
        net.addLink(core, switches[sname], **BACKBONE)

    info('*** Redundant link s4 <-> s2 (creates the loop)\n')
    net.addLink(switches['s4'], switches['s2'], **BACKBONE)

    return net, switches


def enable_stp(switches):
    info('*** Enabling STP on all bridges\n')
    for name, sw in sorted(switches.items()):
        if name in STP_PRIORITY:
            sw.cmd('ovs-vsctl set bridge %s other_config:stp-priority=%d'
                   % (name, STP_PRIORITY[name]))
        sw.cmd('ovs-vsctl set bridge %s stp_enable=true' % name)


def main():
    ctrl_ip = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'
    ctrl_port = int(sys.argv[2]) if len(sys.argv) > 2 else 6653

    net, switches = build(ctrl_ip, ctrl_port)

    info('*** Starting network\n')
    net.start()
    enable_stp(switches)

    info('*** Waiting %d s for STP to converge...\n' % STP_WAIT)
    time.sleep(STP_WAIT)

    info('*** Hosts: %d | Switches: %d\n' % (len(net.hosts), len(net.switches)))
    info('*** Useful checks (run in another terminal):\n')
    info('      sudo ovs-appctl stp/show s1\n')
    info('      sudo ovs-ofctl -O OpenFlow13 dump-flows s1\n')
    CLI(net)
    net.stop()


if __name__ == '__main__':
    setLogLevel('info')
    main()
