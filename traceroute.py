import util

# TTL range for traceroute probes.  IPv4 supports up to 255, but 30 is the
# conventional cap used by most implementations.
TRACEROUTE_MAX_TTL = 30

# Cisco has standardized on UDP ports [33434, 33464] for traceroute.  Many
# routers on the internet only reply with ICMP Time Exceeded to UDP packets
# destined for this range.
TRACEROUTE_PORT_NUMBER = 33434

# Maximum number of probe attempts per TTL before moving on.
PROBE_ATTEMPT_COUNT = 3


class IPv4:
    # Each member below is a field from the IPv4 packet header.  They are
    # listed below in the order they appear in the packet.  All fields should
    # be stored in host byte order.
    version: int
    header_len: int  # Length in bytes (not the raw 4-bit field value).
    tos: int         # Also known as DSCP and ECN bits.
    length: int      # Total length of the packet.
    id: int
    flags: int
    frag_offset: int
    ttl: int
    proto: int
    cksum: int
    src: str
    dst: str

    def __init__(self, buffer: bytes):
        self.version = buffer[0] >> 4
        self.header_len = (buffer[0] & 0x0F) * 4
        self.tos = buffer[1]
        self.length = int.from_bytes(buffer[2:4], byteorder='big')
        self.id = int.from_bytes(buffer[4:6], byteorder='big')
        self.flags = buffer[6] >> 5
        self.frag_offset = ((buffer[6] & 0x1F) << 8) | buffer[7]
        self.ttl = buffer[8]
        self.proto = buffer[9]
        self.cksum = int.from_bytes(buffer[10:12], byteorder='big')
        self.src = util.inet_ntoa(buffer[12:16])
        self.dst = util.inet_ntoa(buffer[16:20])

    def __str__(self) -> str:
        return f"IPv{self.version} (tos 0x{self.tos:x}, ttl {self.ttl}, " + \
            f"id {self.id}, flags 0x{self.flags:x}, " + \
            f"offset {self.frag_offset}, " + \
            f"proto {self.proto}, header_len {self.header_len}, " + \
            f"len {self.length}, cksum 0x{self.cksum:x}) " + \
            f"{self.src} > {self.dst}"


class ICMP:
    # Each member below is a field from the ICMP header.  They are listed
    # below in the order they appear in the packet.  All fields should be
    # stored in host byte order.
    type: int
    code: int
    cksum: int

    def __init__(self, buffer: bytes):
        self.type = buffer[0]
        self.code = buffer[1]
        self.cksum = int.from_bytes(buffer[2:4], byteorder='big')

    def __str__(self) -> str:
        return f"ICMP (type {self.type}, code {self.code}, " + \
            f"cksum 0x{self.cksum:x})"


class UDP:
    # Each member below is a field from the UDP header.  They are listed
    # below in the order they appear in the packet.  All fields should be
    # stored in host byte order.
    src_port: int
    dst_port: int
    len: int
    cksum: int

    def __init__(self, buffer: bytes):
        self.src_port = int.from_bytes(buffer[0:2], byteorder='big')
        self.dst_port = int.from_bytes(buffer[2:4], byteorder='big')
        self.len = int.from_bytes(buffer[4:6], byteorder='big')
        self.cksum = int.from_bytes(buffer[6:8], byteorder='big')

    def __str__(self) -> str:
        return f"UDP (src_port {self.src_port}, dst_port {self.dst_port}, " + \
            f"len {self.len}, cksum 0x{self.cksum:x})"


def traceroute(sendsock: util.Socket, recvsock: util.Socket, ip: str) \
        -> list[list[str]]:
    """Run traceroute and return the discovered path.

    Sends UDP probes with increasing TTLs and listens for ICMP responses to
    map each hop along the route.  Calls util.print_result() after each TTL
    to display progress.

    Arguments:
        sendsock: UDP socket used to send traceroute probes.
        recvsock: Raw ICMP socket used to receive responses.
        ip: IP address of the destination host.

    Returns:
        A list of lists where the i-th entry contains all router IPs
        discovered at TTL i+1.  Each sub-list may be empty if no response
        was received.  The destination IP appears as the final element of
        the last non-empty sub-list when reached.
    """
    discovered_paths = []
    processed_responses = set()

    for ttl in range(1, TRACEROUTE_MAX_TTL + 1):
        routers_for_ttl = set()

        for attempt in range(PROBE_ATTEMPT_COUNT):
            # Give each probe a unique destination port to avoid treating
            # duplicate responses from the same router as new information.
            probe_port = TRACEROUTE_PORT_NUMBER + (ttl * PROBE_ATTEMPT_COUNT) + attempt

            sendsock.set_ttl(ttl)
            sendsock.sendto("Potato".encode(), (ip, probe_port))
            received_count = 0

            while received_count < PROBE_ATTEMPT_COUNT:
                try:
                    if not recvsock.recv_select():
                        break

                    packet, addr = recvsock.recvfrom()
                    if len(packet) < 56:
                        continue

                    ip_packet = IPv4(packet)
                    if ip_packet.proto != util.IPPROTO_ICMP:
                        continue

                    icmp_packet = ICMP(packet[ip_packet.header_len:])
                    if icmp_packet.type not in [11, 3]:
                        continue

                    original_ip_header = IPv4(packet[ip_packet.header_len + 8:])
                    if original_ip_header.dst != ip:
                        continue

                    if icmp_packet.type == 11 and icmp_packet.code != 0:
                        continue

                    # Deduplicate: ignore a second response from the same
                    # router at the same TTL.
                    probe_id = (ttl, addr[0])
                    if probe_id in processed_responses:
                        continue
                    processed_responses.add(probe_id)

                    if icmp_packet.type == 11 and icmp_packet.code == 0:
                        routers_for_ttl.add(addr[0])
                        received_count += 1
                    elif icmp_packet.type == 3 and addr[0] == ip:
                        routers_for_ttl.add(ip)
                        received_count += 1
                        break

                except Exception:
                    break

        discovered_paths.append(list(routers_for_ttl))
        util.print_result(list(routers_for_ttl), ttl)

        if ip in routers_for_ttl:
            break

    return discovered_paths


if __name__ == '__main__':
    args = util.parse_args()
    ip_addr = util.gethostbyname(args.host)
    print(f"traceroute to {args.host} ({ip_addr})")
    traceroute(util.Socket.make_udp(), util.Socket.make_icmp(), ip_addr)
