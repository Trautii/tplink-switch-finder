#!/usr/bin/env python3
"""Find TP-Link Easy Smart switches (e.g. TL-SG108E) whose IP is unknown.

Sends the vendor's discovery broadcast and prints model, IP address, netmask
and DHCP state of every switch that answers. No login is needed, nothing is
changed, and the computer does not have to be in the switch's subnet.
Linux only, needs root (raw sockets), no dependencies.

    sudo python3 find_switch.py eth0
    sudo python3 find_switch.py eth0 --arp 192.0.2.0/24   # also ARP-scan

Only use this on networks you are allowed to scan.

Protocol details and key table: https://github.com/pklaus/smrt
"""
import argparse
import fcntl
import ipaddress
import random
import socket
import struct
import sys
import time

SWITCH_PORT = 29808
CLIENT_PORT = 29809
FALLBACK_SOURCE = "192.168.0.100"  # used if the interface has no IPv4 address
MAX_ARP_HOSTS = 4096
BROADCAST_MAC = b"\xff" * 6
PACKET_END = b"\xff\xff\x00\x00"

# Fixed initial cipher state used by the protocol
KEY = [
    191, 155, 227, 202, 99, 162, 79, 104, 49, 18, 190, 164, 30, 76, 189,
    131, 23, 52, 86, 106, 207, 125, 126, 169, 196, 28, 172, 58, 188, 132,
    160, 3, 36, 120, 144, 168, 12, 231, 116, 44, 41, 97, 108, 213, 42, 198,
    32, 148, 218, 107, 247, 112, 204, 14, 66, 68, 91, 224, 206, 235, 33,
    130, 203, 178, 1, 134, 199, 78, 249, 123, 7, 145, 73, 208, 209, 100, 74,
    115, 72, 118, 8, 22, 243, 147, 64, 96, 5, 87, 60, 113, 233, 152, 31,
    219, 143, 174, 232, 153, 245, 158, 254, 70, 170, 75, 77, 215, 211, 59,
    71, 133, 214, 157, 151, 6, 46, 81, 94, 136, 166, 210, 4, 43, 241, 29,
    223, 176, 67, 63, 186, 137, 129, 40, 248, 255, 55, 15, 62, 183, 222,
    105, 236, 197, 127, 54, 179, 194, 229, 185, 37, 90, 237, 184, 25, 156,
    173, 26, 187, 220, 2, 225, 0, 240, 50, 251, 212, 253, 167, 17, 193, 205,
    177, 21, 181, 246, 82, 226, 38, 101, 163, 182, 242, 92, 20, 11, 95, 13,
    230, 16, 121, 124, 109, 195, 117, 39, 98, 239, 84, 56, 139, 161, 47,
    201, 51, 135, 250, 10, 19, 150, 45, 111, 27, 24, 142, 80, 85, 83, 234,
    138, 216, 57, 93, 65, 154, 141, 122, 34, 140, 128, 238, 88, 89, 9, 146,
    171, 149, 53, 102, 61, 114, 69, 217, 175, 103, 228, 35, 180, 252, 200,
    192, 165, 159, 221, 244, 110, 119, 48,
]

FIELDS = {
    1: ("Model", "str"), 2: ("Name", "str"), 3: ("MAC", "mac"),
    4: ("IP address", "ip"), 5: ("Netmask", "ip"), 6: ("Gateway", "ip"),
    7: ("Firmware", "str"), 8: ("Hardware", "str"), 9: ("DHCP", "bool"),
}


def rc4(data):
    """Encrypt or decrypt (same operation)."""
    s, j, out = KEY[:], 0, bytearray()
    for n, byte in enumerate(data):
        i = (n + 1) % 256
        j = (j + s[i]) % 256
        s[i], s[j] = s[j], s[i]
        out.append(byte ^ s[(s[i] + s[j]) % 256])
    return bytes(out)


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def udp(src, sport, dport, data):
    """Build an IPv4/UDP packet to 255.255.255.255."""
    addrs = socket.inet_aton(src) + b"\xff" * 4
    size = 8 + len(data)
    seg = struct.pack("!HHHH", sport, dport, size, 0) + data
    pseudo = addrs + struct.pack("!BBH", 0, 17, size)
    seg = seg[:6] + struct.pack("!H", checksum(pseudo + seg) or 0xFFFF) + seg[8:]
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + size,
                       random.randrange(65536), 0, 64, 17, 0) + addrs
    return head[:10] + struct.pack("!H", checksum(head)) + head[12:] + seg


def discovery_request(mac):
    header = struct.pack("!bb6s6shihhhhi", 1, 0, b"\0" * 6, mac,
                         random.randint(0, 999), 0, 36, 0, 0, 0, 0)
    return rc4(header + PACKET_END)


def parse_reply(data):
    payload, result = rc4(data)[32:], {}
    while len(payload) > 4:
        kind, size = struct.unpack("!HH", payload[:4])
        value, payload = payload[4:4 + size], payload[4 + size:]
        if kind not in FIELDS:
            continue
        name, fmt = FIELDS[kind]
        if fmt == "ip" and size == 4:
            value = socket.inet_ntoa(value)
        elif fmt == "str":
            text = value.split(b"\0")[0].decode("ascii", "replace")
            value = "".join(c if c.isprintable() else "?" for c in text)
        elif fmt == "bool" and size == 1:
            value = "on" if value[0] else "off"
        else:
            value = value.hex(":")
        result[name] = value
    return result


def interface_ip(name):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            raw = fcntl.ioctl(s, 0x8915, struct.pack("256s", name.encode()))
        except OSError:
            return None
    return socket.inet_ntoa(raw[20:24])


def frames(sock, seconds):
    """Yield incoming frames for the given time."""
    end = time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0:
        sock.settimeout(left)
        try:
            data, addr = sock.recvfrom(65535)
        except (socket.timeout, BlockingIOError):
            return
        if addr[2] != socket.PACKET_OUTGOING:
            yield data


def discover(sock, mac, source):
    switches = {}
    for _ in range(3):
        sock.send(BROADCAST_MAC + mac + b"\x08\x00" +
                  udp(source, CLIENT_PORT, SWITCH_PORT, discovery_request(mac)))
        for f in frames(sock, 1.5):
            if len(f) < 42 or f[12:14] != b"\x08\x00" or f[23] != 17:
                continue
            start = 14 + (f[14] & 15) * 4
            if len(f) < start + 8:
                continue
            sport, _dport, size = struct.unpack("!HHH", f[start:start + 6])
            if sport != SWITCH_PORT:
                continue
            try:
                info = parse_reply(f[start + 8:start + size])
            except (struct.error, IndexError):
                continue
            if info:
                switches[f[6:12]] = info
    return switches


def arp_scan(sock, mac, net, own_ip):
    hosts, found = list(net.hosts()), set()

    def collect(seconds):
        for f in frames(sock, seconds):
            if len(f) >= 42 and f[12:14] == b"\x08\x06" and f[20:22] == b"\0\x02":
                ip = ipaddress.IPv4Address(f[28:32])
                if ip in net:
                    found.add((ip, f[22:28].hex(":")))

    own = ipaddress.IPv4Address(own_ip) if own_ip else None
    for target in hosts:
        if target == own:
            continue
        # Sender must be in the scanned subnet, otherwise many devices ignore it
        if own and own in net:
            sender = own
        else:
            sender = hosts[-1] if target != hosts[-1] else hosts[0]
        sock.send((BROADCAST_MAC + mac + b"\x08\x06" +
                   struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) +
                   mac + sender.packed + b"\0" * 6 + target.packed).ljust(60, b"\0"))
        collect(0.003)
    collect(1.5)
    return sorted(found)


def network(text):
    try:
        net = ipaddress.IPv4Network(text, strict=False)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e))
    if net.num_addresses > MAX_ARP_HOSTS:
        raise argparse.ArgumentTypeError("%s is too large, use /20 or smaller" % net)
    return net


def main():
    p = argparse.ArgumentParser(
        description="Find TP-Link Easy Smart switches with an unknown IP address.")
    p.add_argument("interface", help="wired interface, see 'ip -br link'")
    p.add_argument("--arp", metavar="SUBNET", type=network, nargs="+", default=[],
                   help="also ARP-scan these subnets for any device")
    args = p.parse_args()

    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        sock.bind((args.interface, 0))
    except PermissionError:
        sys.exit("Root is required, run this with sudo.")
    except OSError as e:
        sys.exit("Cannot use interface %s: %s" % (args.interface, e.strerror))

    try:
        mac = sock.getsockname()[4]
        own_ip = interface_ip(args.interface)
        print("Searching for switches on %s ..." % args.interface)
        switches = discover(sock, mac, own_ip or FALLBACK_SOURCE)
        for info in switches.values():
            print()
            for name, value in info.items():
                print("  %-11s %s" % (name, value))
        if not switches:
            print("  no switch answered")
        found = False
        for net in args.arp:
            print("\nARP scan of %s ..." % net)
            hits = arp_scan(sock, mac, net, own_ip)
            for ip, hw in hits:
                print("  %-15s %s" % (ip, hw))
            if not hits:
                print("  no answer")
            found = found or bool(hits)
    except OSError as e:
        sys.exit("Network error on %s: %s" % (args.interface, e.strerror))
    return 0 if switches or found else 1


if __name__ == "__main__":
    sys.exit(main())
