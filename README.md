# Traceroute

A Python implementation of the `traceroute` utility using raw sockets. Discovers the sequence of routers between the local machine and a destination host by sending UDP probes with incrementing TTL values and listening for ICMP responses.

## How It Works

`traceroute` exploits the IP Time-To-Live (TTL) field to reveal intermediate routers:

1. A UDP probe is sent to the destination with TTL = 1.
2. The first router decrements the TTL to 0, discards the packet, and sends back an **ICMP Time Exceeded** (type 11, code 0) message — revealing its IP address.
3. The next probe uses TTL = 2, exposing the second hop, and so on.
4. When the destination is finally reached, it responds with an **ICMP Port Unreachable** (type 3) message, signaling the end of the path.

Each TTL is probed up to `PROBE_ATTEMPT_COUNT` times to handle packet loss. Unique destination ports are used per probe to distinguish responses.

## Files

| File | Description |
|---|---|
| `traceroute.py` | Core implementation: packet parsers (IPv4, ICMP, UDP) and the `traceroute()` function |
| `util.py` | Socket wrappers, argument parsing, and result printing utilities |

## Requirements

- Python 3.9+
- On Linux/macOS: **root privileges** are required to open a raw ICMP socket

## Usage

```bash
sudo python3 traceroute.py <hostname or IP>
```

### Examples

```bash
sudo python3 traceroute.py google.com
sudo python3 traceroute.py 8.8.8.8
```

### Sample Output

```
traceroute to google.com (142.250.80.46)
 1: 192.168.1.1
 2: 96.120.4.169
 3: 96.110.162.141
 4: 68.87.130.177
 5: *
 6: 72.14.202.220
 7: 142.251.49.189
 8: lax17s56-in-f14.1e100.net (142.250.80.46)
```

A `*` indicates that no response was received for that hop within the timeout window.

## Implementation Details

### Packet Parsing

Three classes parse raw bytes from received packets:

- **`IPv4`** — Decodes the IP header (version, TTL, protocol, source/destination addresses, etc.)
- **`ICMP`** — Decodes the ICMP header (type, code, checksum)
- **`UDP`** — Decodes the UDP header (source/destination ports, length, checksum)

### Probe Logic

```
for TTL in 1..30:
    for attempt in 1..3:
        send UDP probe with unique destination port
        wait for ICMP response (up to SELECT_TIMEOUT seconds)
            - ICMP type 11, code 0  → intermediate router found
            - ICMP type 3, from dst → destination reached, stop
    print results for this TTL
    if destination found: break
```

### Deduplication

A `(ttl, router_ip)` set tracks seen responses so that duplicate ICMP replies from the same router are not double-counted.

### Key Constants

| Constant | Value | Description |
|---|---|---|
| `TRACEROUTE_MAX_TTL` | 30 | Maximum hops to probe |
| `TRACEROUTE_PORT_NUMBER` | 33434 | Base UDP destination port (Cisco standard range) |
| `PROBE_ATTEMPT_COUNT` | 3 | Probes sent per TTL |

## Platform Notes

- **Linux**: Requires `sudo` for raw socket creation.
- **macOS**: Falls back to a non-privileged ICMP socket if raw socket creation fails, so `sudo` may not be required.
