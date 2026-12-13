"""
midterm_l2_controller.py - Layer-2 OpenFlow 1.3 learning switch for Ryu.

Based on Ryu's simple_switch_13, with two changes needed for STP failover:
  1. Learned flows expire (idle_timeout), so they do not live forever.
  2. When any port changes state (link down, STP change), all LEARNED flows
     are deleted so traffic is re-learned over the new path.
Flows installed by the REST app (firewall rules) use a different cookie,
so they are NOT deleted by the flush.

Run together with the REST API app:
    ryu-manager midterm_l2_controller.py ryu.app.ofctl_rest
"""
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ether_types

LEARNED_COOKIE = 0x1
IDLE_TIMEOUT = 10


class MidtermL2(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(MidtermL2, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.datapaths = {}

    def add_flow(self, dp, priority, match, actions, idle=0, cookie=0):
        ofp, parser = dp.ofproto, dp.ofproto_parser
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(datapath=dp, cookie=cookie, priority=priority,
                                idle_timeout=idle, match=match,
                                instructions=inst)
        dp.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def features_handler(self, ev):
        dp = ev.msg.datapath
        ofp, parser = dp.ofproto, dp.ofproto_parser
        self.datapaths[dp.id] = dp
        # Table-miss: send unknown traffic to the controller
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER,
                                          ofp.OFPCML_NO_BUFFER)]
        self.add_flow(dp, 0, match, actions)

    @set_ev_cls(ofp_event.EventOFPPortStatus, MAIN_DISPATCHER)
    def port_status_handler(self, ev):
        self.logger.info('Port status change on dpid %s: flushing learned flows',
                         ev.msg.datapath.id)
        self.mac_to_port.clear()
        for dp in self.datapaths.values():
            ofp, parser = dp.ofproto, dp.ofproto_parser
            mod = parser.OFPFlowMod(
                datapath=dp, command=ofp.OFPFC_DELETE,
                out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY,
                cookie=LEARNED_COOKIE, cookie_mask=0xffffffffffffffff,
                match=parser.OFPMatch())
            dp.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        dp = msg.datapath
        ofp, parser = dp.ofproto, dp.ofproto_parser
        in_port = msg.match['in_port']

        eth = packet.Packet(msg.data).get_protocols(ethernet.ethernet)[0]
        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        table = self.mac_to_port.setdefault(dp.id, {})
        table[eth.src] = in_port
        out_port = table.get(eth.dst, ofp.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]

        if out_port != ofp.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=eth.dst,
                                    eth_src=eth.src)
            self.add_flow(dp, 1, match, actions, idle=IDLE_TIMEOUT,
                          cookie=LEARNED_COOKIE)

        data = None
        if msg.buffer_id == ofp.OFP_NO_BUFFER:
            data = msg.data
        out = parser.OFPPacketOut(datapath=dp, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        dp.send_msg(out)
