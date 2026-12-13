# -*- coding: utf-8 -*-
"""
bpo_switch_13.py - Ryu app for Group 3 / Case B (Module 3A)

Ryu's stock simple_switch_13 (Layer-2 learning, OpenFlow 1.3) plus one fix
that STP failover needs: when any switch port changes state (for example the
primary uplink goes down), every *learned* flow is flushed, so traffic
re-learns the new spanning-tree path instead of being sent into a dead port.

Learned flows carry cookie 0x3A, so the flush never removes the table-miss
entry or the firewall / quarantine rules teammates add through the REST API.

Run:
    ryu-manager --ofp-tcp-listen-port 6633 bpo_switch_13.py ryu.app.ofctl_rest
"""
from ryu.app import simple_switch_13
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls

LEARNED_COOKIE = 0x3A
ALL_BITS = 0xFFFFFFFFFFFFFFFF


class BPOSwitch13(simple_switch_13.SimpleSwitch13):

    def __init__(self, *args, **kwargs):
        super(BPOSwitch13, self).__init__(*args, **kwargs)
        self.datapaths = {}

    # Same as simple_switch_13, but learned flows (priority > 0) get a cookie
    def add_flow(self, datapath, priority, match, actions, buffer_id=None):
        ofp = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        kwargs = dict(datapath=datapath,
                      cookie=LEARNED_COOKIE if priority > 0 else 0,
                      priority=priority, match=match, instructions=inst)
        if buffer_id is not None and buffer_id != ofp.OFP_NO_BUFFER:
            kwargs['buffer_id'] = buffer_id
        datapath.send_msg(parser.OFPFlowMod(**kwargs))

    # Keep track of connected switches
    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change_handler(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
        elif ev.state == DEAD_DISPATCHER:
            self.datapaths.pop(dp.id, None)

    # A port went up/down or changed state -> the STP path may have changed
    @set_ev_cls(ofp_event.EventOFPPortStatus, MAIN_DISPATCHER)
    def _port_status_handler(self, ev):
        msg = ev.msg
        dp = msg.datapath
        ofp = dp.ofproto
        port = msg.desc
        reason = {ofp.OFPPR_ADD: 'ADD', ofp.OFPPR_DELETE: 'DELETE',
                  ofp.OFPPR_MODIFY: 'MODIFY'}.get(msg.reason, msg.reason)
        link_down = bool(port.state & ofp.OFPPS_LINK_DOWN)
        self.logger.info('PortStatus s%d port %d %s link_down=%s '
                         '-> flushing learned flows', dp.id, port.port_no,
                         reason, link_down)
        self.flush_learned_flows()

    def flush_learned_flows(self):
        self.mac_to_port.clear()
        for dp in self.datapaths.values():
            ofp = dp.ofproto
            parser = dp.ofproto_parser
            dp.send_msg(parser.OFPFlowMod(
                datapath=dp, cookie=LEARNED_COOKIE, cookie_mask=ALL_BITS,
                table_id=ofp.OFPTT_ALL, command=ofp.OFPFC_DELETE,
                out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY,
                match=parser.OFPMatch()))
