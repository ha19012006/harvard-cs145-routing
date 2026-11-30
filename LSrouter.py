from heapq import heappop, heappush
from itertools import count
from json import dumps, loads

from packet import Packet
from router import Router


class LSrouter(Router):
    """Flood sequenced link advertisements and compute routes with Dijkstra."""

    def __init__(self, addr, heartbeat_time):
        super().__init__(addr)
        self.heartbeat_time = heartbeat_time
        self.last_time = 0
        self.neighbors = {}
        self.link_states = {addr: (0, {})}
        self.forwarding = {}

    def handle_packet(self, port, packet):
        if packet.is_traceroute:
            next_port = self.forwarding.get(packet.dst_addr)
            if next_port is not None:
                self.send(next_port, packet)
            return

        if not packet.is_routing or port not in self.neighbors:
            return
        origin, sequence, entries = loads(packet.content)
        if origin == self.addr:
            return
        previous = self.link_states.get(origin)
        if previous is not None and sequence <= previous[0]:
            return

        edges = dict(entries)
        self.link_states[origin] = (sequence, edges)
        if previous is None or edges != previous[1]:
            self._recompute()
        self._flood(packet.content, exclude=port)

    def handle_new_link(self, port, endpoint, cost):
        self.neighbors[port] = (endpoint, cost)
        self._update_local_state()

    def handle_remove_link(self, port):
        self.neighbors.pop(port, None)
        self._update_local_state()

    def handle_time(self, time_ms):
        if time_ms - self.last_time >= self.heartbeat_time:
            self.last_time = time_ms
            self._advertise()

    def _update_local_state(self):
        sequence, _ = self.link_states[self.addr]
        edges = {}
        for endpoint, cost in self.neighbors.values():
            edges[endpoint] = min(cost, edges.get(endpoint, cost))
        self.link_states[self.addr] = (sequence, edges)
        self._recompute()
        self._advertise()

    def _advertise(self):
        sequence, edges = self.link_states[self.addr]
        sequence += 1
        self.link_states[self.addr] = (sequence, edges)
        self._flood(dumps((self.addr, sequence, list(edges.items()))))

    def _flood(self, content, exclude=None):
        for port, (endpoint, _) in self.neighbors.items():
            if port != exclude:
                self.send(port, Packet(Packet.ROUTING, self.addr, endpoint, content))

    def _recompute(self):
        direct_ports = {}
        for port, (endpoint, cost) in self.neighbors.items():
            candidate = (cost, port)
            if endpoint not in direct_ports or candidate < direct_ports[endpoint]:
                direct_ports[endpoint] = candidate

        distances = {self.addr: 0}
        forwarding = {}
        order = count()
        pending = [(0, next(order), self.addr)]
        while pending:
            distance, _, node = heappop(pending)
            if distance != distances[node]:
                continue
            _, edges = self.link_states.get(node, (None, {}))
            for endpoint, cost in edges.items():
                candidate = distance + cost
                if candidate >= distances.get(endpoint, float("inf")):
                    continue
                distances[endpoint] = candidate
                if node == self.addr:
                    forwarding[endpoint] = direct_ports[endpoint][1]
                else:
                    forwarding[endpoint] = forwarding[node]
                heappush(pending, (candidate, next(order), endpoint))
        self.forwarding = forwarding

    def __repr__(self):
        return f"LSrouter(addr={self.addr!r}, forwarding={self.forwarding!r})"
