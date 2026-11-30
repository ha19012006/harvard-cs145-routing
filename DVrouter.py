from json import dumps, loads

from packet import Packet
from router import Router


class DVrouter(Router):
    """Distributed Bellman-Ford with poisoned reverse."""

    INFINITY = 16

    def __init__(self, addr, heartbeat_time):
        super().__init__(addr)
        self.heartbeat_time = heartbeat_time
        self.last_time = 0
        self.neighbors = {}
        self.received_vectors = {}
        self.routes = {}
        self.sequence = 0

    def handle_packet(self, port, packet):
        if packet.is_traceroute:
            route = self.routes.get(packet.dst_addr)
            if route is not None:
                self.send(route[1], packet)
            return

        if not packet.is_routing or port not in self.neighbors:
            return
        endpoint, _ = self.neighbors[port]
        if packet.src_addr != endpoint:
            return

        sequence, entries = loads(packet.content)
        previous = self.received_vectors.get(port)
        if previous is not None and sequence <= previous[0]:
            return
        self.received_vectors[port] = (sequence, dict(entries))
        if self._recompute():
            self._advertise()

    def handle_new_link(self, port, endpoint, cost):
        self.neighbors[port] = (endpoint, cost)
        self.received_vectors.pop(port, None)
        self._recompute()
        self._advertise()

    def handle_remove_link(self, port):
        self.neighbors.pop(port, None)
        self.received_vectors.pop(port, None)
        if self._recompute():
            self._advertise()

    def handle_time(self, time_ms):
        if time_ms - self.last_time >= self.heartbeat_time:
            self.last_time = time_ms
            self._advertise()

    def _recompute(self):
        routes = {}
        for port, (endpoint, link_cost) in self.neighbors.items():
            _, vector = self.received_vectors.get(port, (None, {}))
            candidates = {**vector, endpoint: 0}
            for destination, distance in candidates.items():
                cost = link_cost + distance
                if destination == self.addr or cost >= self.INFINITY:
                    continue
                candidate = (cost, port)
                if destination not in routes or candidate < routes[destination]:
                    routes[destination] = candidate

        changed = routes != self.routes
        self.routes = routes
        return changed

    def _advertise(self):
        self.sequence += 1
        for port, (endpoint, _) in self.neighbors.items():
            entries = [(self.addr, 0)]
            for destination, (cost, next_port) in self.routes.items():
                next_endpoint, _ = self.neighbors[next_port]
                distance = self.INFINITY if next_endpoint == endpoint else cost
                entries.append((destination, distance))
            content = dumps((self.sequence, entries))
            self.send(port, Packet(Packet.ROUTING, self.addr, endpoint, content))

    def __repr__(self):
        return f"DVrouter(addr={self.addr!r}, routes={self.routes!r})"
