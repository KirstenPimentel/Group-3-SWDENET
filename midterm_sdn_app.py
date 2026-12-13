#!/usr/bin/env python
"""
midterm_sdn_app.py - Case B: Corporate Enterprise / BPO Hub
Interactive terminal SDN application (Python 2.7).

Talks ONLY to Ryu's Northbound REST API (ryu.app.ofctl_rest) using HTTP/JSON.
No shell or switch CLI commands are used.

Usage:  python midterm_sdn_app.py [http://controller_ip:8080]

REST endpoints used
  GET  /stats/switches            list connected switches (dpids)
  GET  /stats/flow/<dpid>         flow table of one switch
  GET  /stats/port/<dpid>         per-port counters
  POST /stats/flowentry/add       install a flow rule
  POST /stats/flowentry/delete    remove matching flow rules
"""
from __future__ import print_function
import json
import re
import sys
import time

try:                                    # Python 2.7
    import urllib2
    from urllib2 import URLError
    read_input = raw_input
except ImportError:                     # Python 3 fallback
    import urllib.request as urllib2
    from urllib.error import URLError
    read_input = input

BASE_URL = 'http://127.0.0.1:8080'
if len(sys.argv) > 1:
    BASE_URL = sys.argv[1].rstrip('/')

ETH_TYPE_IPV4 = 2048
FIREWALL_COOKIE = 2      # the controller's learned flows use cookie 1
QUARANTINE_COOKIE = 3
QUARANTINE_PRIORITY = 200


# ---------------------------------------------------------------------
# REST helpers
# ---------------------------------------------------------------------
def api_get(path):
    resp = urllib2.urlopen(BASE_URL + path, timeout=5)
    return json.loads(resp.read().decode('utf-8'))


def api_post(path, body):
    data = json.dumps(body).encode('utf-8')
    req = urllib2.Request(BASE_URL + path, data=data,
                          headers={'Content-Type': 'application/json'})
    resp = urllib2.urlopen(req, timeout=5)
    return resp.getcode()


def get_flows(dpid):
    return api_get('/stats/flow/%d' % dpid).get(str(dpid), [])


def get_ports(dpid):
    return api_get('/stats/port/%d' % dpid).get(str(dpid), [])


def get_rx_packets(dpid, port):
    for p in get_ports(dpid):
        if p['port_no'] == port:
            return p['rx_packets']
    raise ValueError('port %d not found on switch %d' % (port, dpid))


# ---------------------------------------------------------------------
# Input helpers
# ---------------------------------------------------------------------
def ask_int(prompt, default=None, lo=None, hi=None):
    while True:
        s = read_input(prompt).strip()
        if s == '' and default is not None:
            return default
        try:
            n = int(s)
        except ValueError:
            print('  Please enter a whole number.')
            continue
        if (lo is not None and n < lo) or (hi is not None and n > hi):
            print('  Value must be between %s and %s.' % (lo, hi))
            continue
        return n


def ask_ip(prompt):
    while True:
        s = read_input(prompt).strip()
        m = re.match(r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(/\d{1,2})?$', s)
        if m and all(int(g) <= 255 for g in m.groups()[:4]):
            return s
        print('  Invalid IP. Use a.b.c.d (or a.b.c.d/mask for a whole zone).')


def ip_match(src, dst):
    return {'eth_type': ETH_TYPE_IPV4, 'ipv4_src': src, 'ipv4_dst': dst}


def banner(title):
    print('\n' + '=' * 62)
    print(' ' + title)
    print('=' * 62)


# ---------------------------------------------------------------------
# 1. Telemetry
# ---------------------------------------------------------------------
def telemetry():
    banner('ORGANIZATION NETWORK TELEMETRY')
    switches = sorted(api_get('/stats/switches'))
    print('Connected switches: %d' % len(switches))
    for dpid in switches:
        flows = get_flows(dpid)
        ports = get_ports(dpid)
        print('\nSwitch s%d  (dpid %d, 0x%016x)   active flows: %d'
              % (dpid, dpid, dpid, len(flows)))
        print('  %-8s %14s %14s' % ('Port', 'RX packets', 'TX packets'))
        print('  ' + '-' * 38)
        ports.sort(key=lambda p: (0, p['port_no']) if isinstance(p['port_no'], int)
                   else (1, 0))
        for p in ports:
            print('  %-8s %14d %14d' % (p['port_no'], p['rx_packets'],
                                        p['tx_packets']))


# ---------------------------------------------------------------------
# 2. Block policy
# ---------------------------------------------------------------------
def block_policy():
    banner('ENFORCE FIREWALL / BLOCK POLICY')
    print('Example (Case B): stop Guest Lobby reaching Finance & Payroll')
    print('  switch 5, source 10.0.5.0/24 (or 10.0.5.11), dest 10.0.3.0/24\n')
    dpid = ask_int('Target switch ID (dpid): ', lo=1)
    src = ask_ip('Source IP      : ')
    dst = ask_ip('Destination IP : ')
    prio = ask_int('Priority [100]  : ', 100, 1, 65535)
    timeout = ask_int('Timeout in seconds (Enter = permanent): ', 0, 0, 86400)

    rule = {'dpid': dpid, 'table_id': 0, 'priority': prio,
            'cookie': FIREWALL_COOKIE,
            'match': ip_match(src, dst),
            'actions': []}              # empty action list = DROP
    if timeout:
        rule['hard_timeout'] = timeout

    api_post('/stats/flowentry/add', rule)
    print('\n[OK] DROP rule sent to switch %d: %s -> %s (priority %d, %s)'
          % (dpid, src, dst, prio,
             '%ds timeout' % timeout if timeout else 'permanent'))

    time.sleep(0.5)
    seen = [f for f in get_flows(dpid) if f['priority'] == prio and
            src.split('/')[0] in str(f['match'].get('ipv4_src', ''))]
    print('[OK] Verified in flow table.' if seen else
          '[!!] Rule sent but not visible in flow table yet.')


# ---------------------------------------------------------------------
# 3. Unblock policy
# ---------------------------------------------------------------------
def unblock_policy():
    banner('LIFT FIREWALL POLICY (UNBLOCK)')
    dpid = ask_int('Target switch ID (dpid): ', lo=1)
    src = ask_ip('Source IP      : ')
    dst = ask_ip('Destination IP : ')

    api_post('/stats/flowentry/delete',
             {'dpid': dpid, 'match': ip_match(src, dst)})
    print('\n[OK] Delete request sent to switch %d for %s -> %s.'
          % (dpid, src, dst))

    time.sleep(0.5)
    left = [f for f in get_flows(dpid)
            if src.split('/')[0] in str(f['match'].get('ipv4_src', ''))
            and not f['instructions'][0].get('actions')]
    print('[!!] A matching drop rule still exists.' if left else
          '[OK] Block rule removed. Traffic can resume.')


# ---------------------------------------------------------------------
# 4. Automated threat quarantine
# ---------------------------------------------------------------------
def quarantine_mode():
    banner('AUTOMATED THREAT QUARANTINE MODE')
    print('Tip (Case B): monitor a Guest Lobby host port, e.g. switch 5, port 1')
    dpid = ask_int('Switch ID to monitor (dpid): ', lo=1)
    port = ask_int('Port number to monitor    : ', lo=1)
    interval = ask_int('Polling interval, seconds [2]: ', 2, 1, 60)
    threshold = ask_int('Threshold, incoming packets per interval [300]: ',
                        300, 1)
    duration = ask_int('Quarantine duration, 10-20 seconds [15]: ', 15, 10, 20)

    print('\nMonitoring s%d port %d every %ds. Alert above %d packets/interval.'
          % (dpid, port, interval, threshold))
    print('Press Ctrl+C to return to the menu.\n')

    try:
        prev = get_rx_packets(dpid, port)
        while True:
            time.sleep(interval)
            cur = get_rx_packets(dpid, port)
            delta = cur - prev
            prev = cur
            print('[%s] s%d port %d | rx total %-8d | +%-6d pkts/%ds | %s'
                  % (time.strftime('%H:%M:%S'), dpid, port, cur, delta,
                     interval, 'NORMAL' if delta <= threshold else 'SPIKE!'))

            if delta > threshold:
                print('\n' + '!' * 62)
                print('!!  ALERT: traffic spike on s%d port %d (%d pkts in %ds)'
                      % (dpid, port, delta, interval))
                print('!!  QUARANTINE ACTIVATED for %d seconds' % duration)
                print('!' * 62)
                quarantine(dpid, port, duration)
                print('[%s] Quarantine lifted. Traffic restored. '
                      'Resuming monitoring...\n' % time.strftime('%H:%M:%S'))
                prev = get_rx_packets(dpid, port)
    except KeyboardInterrupt:
        print('\nQuarantine monitoring stopped.')


def quarantine(dpid, port, duration):
    """Drop everything arriving on the port; the switch removes the rule itself."""
    rule = {'dpid': dpid, 'table_id': 0, 'priority': QUARANTINE_PRIORITY,
            'cookie': QUARANTINE_COOKIE, 'hard_timeout': duration,
            'match': {'in_port': port}, 'actions': []}
    api_post('/stats/flowentry/add', rule)

    for left in range(duration, 0, -1):
        print('   [QUARANTINE] port %d traffic is being DROPPED... %2ds left'
              % (port, left))
        time.sleep(1)
    time.sleep(1.5)     # let the switch expire the rule

    still = [f for f in get_flows(dpid)
             if f['priority'] == QUARANTINE_PRIORITY and
             f['match'].get('in_port') == port]
    if still:
        print('   [!!] Rule still present, removing it manually.')
        api_post('/stats/flowentry/delete',
                 {'dpid': dpid, 'match': {'in_port': port},
                  'priority': QUARANTINE_PRIORITY})


# ---------------------------------------------------------------------
# Main menu
# ---------------------------------------------------------------------
MENU = [
    ('Organization Network Telemetry', telemetry),
    ('Enforce Firewall / Block Policy', block_policy),
    ('Lift Firewall Policy (Unblock)', unblock_policy),
    ('Automated Threat Quarantine Mode', quarantine_mode),
]


def main():
    print('\nBPO Hub SDN Controller App  |  REST API: %s' % BASE_URL)
    while True:
        print('\n' + '-' * 62)
        print(' MAIN MENU')
        print('-' * 62)
        for i, (label, _) in enumerate(MENU, 1):
            print('  %d. %s' % (i, label))
        print('  0. Exit')
        choice = read_input('\nSelect an option: ').strip()

        if choice == '0':
            print('Goodbye.')
            break
        if not choice.isdigit() or not 1 <= int(choice) <= len(MENU):
            print('Invalid choice, try again.')
            continue
        try:
            MENU[int(choice) - 1][1]()
        except (URLError, ValueError, KeyError) as e:
            print('\n[ERROR] %s' % e)
            print('Is Ryu running with ryu.app.ofctl_rest on %s ?' % BASE_URL)


if __name__ == '__main__':
    main()
