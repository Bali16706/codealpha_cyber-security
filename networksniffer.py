#!/usr/bin/env python3
"""
Network Sniffer & Traffic Analyzer
====================================
A learning-focused tool for capturing and analyzing network packets.
It shows you how data flows across a network and how packets are
structured at each layer (Ethernet -> IP -> TCP/UDP/ICMP -> payload).

IMPORTANT: Capturing network traffic requires elevated privileges.
  - Linux/macOS: run with sudo
        sudo python3 sniffer.py
  - Windows: install Npcap (https://npcap.com) and run as Administrator

Only sniff on networks/devices you own or have explicit permission to
monitor. Sniffing traffic you don't own may be illegal.

Usage examples:
    sudo python3 sniffer.py                          # sniff all traffic
    sudo python3 sniffer.py -i eth0                  # choose interface
    sudo python3 sniffer.py -f "tcp port 80"          # BPF filter (HTTP)
    sudo python3 sniffer.py -c 100                    # stop after 100 packets
    sudo python3 sniffer.py -o capture.pcap           # save to a pcap file
    sudo python3 sniffer.py --stats-only               # just show live stats
"""

import argparse
import sys
import time
import signal
from collections import Counter, defaultdict
from datetime import datetime

try:
    from scapy.all import (
        sniff, wrpcap, get_if_list, conf,
        Ether, IP, IPv6, TCP, UDP, ICMP, ARP, Raw, DNS
    )
except ImportError:
    print("scapy is required. Install it with:\n    pip install scapy")
    sys.exit(1)


# --------------------------------------------------------------------------
# Well-known ports -> service names, just for friendlier output
# --------------------------------------------------------------------------
COMMON_PORTS = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    123: "NTP", 143: "IMAP", 443: "HTTPS", 445: "SMB", 3306: "MySQL",
    3389: "RDP", 5353: "mDNS", 8080: "HTTP-ALT",
}


def port_name(port):
    return COMMON_PORTS.get(port, str(port))


class TrafficStats:
    """Keeps running statistics about everything captured so far."""

    def __init__(self):
        self.total_packets = 0
        self.total_bytes = 0
        self.protocol_counts = Counter()
        self.src_ip_counts = Counter()
        self.dst_ip_counts = Counter()
        self.conversation_counts = Counter()   # (src, dst) pairs
        self.top_ports = Counter()
        self.start_time = time.time()

    def update(self, pkt):
        self.total_packets += 1
        self.total_bytes += len(pkt)

        if IP in pkt:
            src, dst = pkt[IP].src, pkt[IP].dst
            self.src_ip_counts[src] += 1
            self.dst_ip_counts[dst] += 1
            self.conversation_counts[(src, dst)] += 1

        if TCP in pkt:
            self.protocol_counts["TCP"] += 1
            self.top_ports[pkt[TCP].dport] += 1
        elif UDP in pkt:
            self.protocol_counts["UDP"] += 1
            self.top_ports[pkt[UDP].dport] += 1
        elif ICMP in pkt:
            self.protocol_counts["ICMP"] += 1
        elif ARP in pkt:
            self.protocol_counts["ARP"] += 1
        else:
            self.protocol_counts["OTHER"] += 1

    def print_summary(self):
        elapsed = max(time.time() - self.start_time, 0.001)
        print("\n" + "=" * 60)
        print("TRAFFIC SUMMARY".center(60))
        print("=" * 60)
        print(f"Duration:        {elapsed:.1f}s")
        print(f"Total packets:   {self.total_packets}")
        print(f"Total bytes:     {self.total_bytes:,}")
        print(f"Avg packet/sec:  {self.total_packets/elapsed:.2f}")
        print(f"Avg bytes/sec:   {self.total_bytes/elapsed:,.0f}")

        print("\n-- Protocol breakdown --")
        for proto, count in self.protocol_counts.most_common():
            pct = 100 * count / self.total_packets if self.total_packets else 0
            print(f"  {proto:<8} {count:>6}  ({pct:5.1f}%)")

        if self.src_ip_counts:
            print("\n-- Top talkers (source IPs) --")
            for ip, count in self.src_ip_counts.most_common(5):
                print(f"  {ip:<18} {count} packets")

        if self.top_ports:
            print("\n-- Top destination ports --")
            for port, count in self.top_ports.most_common(5):
                print(f"  {port_name(port):<10} {count} packets")

        if self.conversation_counts:
            print("\n-- Top conversations (src -> dst) --")
            for (src, dst), count in self.conversation_counts.most_common(5):
                print(f"  {src:<15} -> {dst:<15} {count} packets")
        print("=" * 60)


class PacketAnalyzer:
    """Parses a single packet layer-by-layer and prints a readable report."""

    def __init__(self, verbose=False, show_payload=False):
        self.verbose = verbose
        self.show_payload = show_payload
        self.count = 0

    def analyze(self, pkt):
        self.count += 1
        timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]

        # ---- Layer 2: Ethernet ----
        eth_info = ""
        if Ether in pkt:
            eth = pkt[Ether]
            eth_info = f"{eth.src} -> {eth.dst}"

        # ---- Layer 3: IP ----
        if IP in pkt:
            ip = pkt[IP]
            proto_line = self._describe_transport(pkt)
            line = (f"[{self.count:>5}] {timestamp}  "
                    f"{ip.src:<15} -> {ip.dst:<15}  "
                    f"len={ip.len:<5} ttl={ip.ttl:<3} {proto_line}")
            print(line)

            if self.verbose:
                self._print_detail(pkt, eth_info)

        elif ARP in pkt:
            arp = pkt[ARP]
            op = "request" if arp.op == 1 else "reply"
            print(f"[{self.count:>5}] {timestamp}  ARP {op:<8} "
                  f"{arp.psrc} -> {arp.pdst}")

        elif IPv6 in pkt:
            ip6 = pkt[IPv6]
            print(f"[{self.count:>5}] {timestamp}  IPv6 "
                  f"{ip6.src} -> {ip6.dst}")

        else:
            print(f"[{self.count:>5}] {timestamp}  Non-IP frame  {eth_info}")

    def _describe_transport(self, pkt):
        if TCP in pkt:
            tcp = pkt[TCP]
            flags = tcp.sprintf("%TCP.flags%")
            return (f"TCP  {port_name(tcp.sport):>7} -> {port_name(tcp.dport):<7} "
                    f"flags={flags}")
        elif UDP in pkt:
            udp = pkt[UDP]
            extra = ""
            if DNS in pkt:
                extra = " (DNS)"
            return f"UDP  {port_name(udp.sport):>7} -> {port_name(udp.dport):<7}{extra}"
        elif ICMP in pkt:
            icmp = pkt[ICMP]
            return f"ICMP type={icmp.type} code={icmp.code}"
        else:
            return f"proto={pkt[IP].proto}"

    def _print_detail(self, pkt, eth_info):
        print(f"          Ethernet: {eth_info}")
        if pkt.haslayer(Raw) and self.show_payload:
            payload = bytes(pkt[Raw].load)
            preview = payload[:64]
            printable = "".join(
                chr(b) if 32 <= b < 127 else "." for b in preview
            )
            print(f"          Payload ({len(payload)} bytes): {printable}")
        print("-" * 60)


def build_arg_parser():
    p = argparse.ArgumentParser(
        description="Educational network sniffer and traffic analyzer"
    )
    p.add_argument("-i", "--interface", default=None,
                    help="Network interface to sniff on (default: scapy's chosen default)")
    p.add_argument("-f", "--filter", default=None,
                    help='BPF filter, e.g. "tcp port 80" or "udp port 53"')
    p.add_argument("-c", "--count", type=int, default=0,
                    help="Number of packets to capture (0 = unlimited, Ctrl+C to stop)")
    p.add_argument("-t", "--timeout", type=int, default=None,
                    help="Stop capturing after N seconds")
    p.add_argument("-o", "--output", default=None,
                    help="Save captured packets to a .pcap file (openable in Wireshark)")
    p.add_argument("-v", "--verbose", action="store_true",
                    help="Show per-layer detail for each packet")
    p.add_argument("-p", "--payload", action="store_true",
                    help="Show a printable preview of packet payloads (implies -v)")
    p.add_argument("--stats-only", action="store_true",
                    help="Suppress per-packet lines and just print live stats at the end")
    p.add_argument("--list-interfaces", action="store_true",
                    help="List available network interfaces and exit")
    return p


def main():
    args = build_arg_parser().parse_args()

    if args.list_interfaces:
        print("Available interfaces:")
        for iface in get_if_list():
            print(f"  {iface}")
        return

    if args.payload:
        args.verbose = True

    analyzer = PacketAnalyzer(verbose=args.verbose, show_payload=args.payload)
    stats = TrafficStats()
    captured_packets = []

    def handle_packet(pkt):
        stats.update(pkt)
        if args.output:
            captured_packets.append(pkt)
        if not args.stats_only:
            analyzer.analyze(pkt)

    def on_sigint(sig, frame):
        # Ctrl+C: print summary and exit cleanly instead of a stack trace
        finish_up()
        sys.exit(0)

    def finish_up():
        stats.print_summary()
        if args.output and captured_packets:
            wrpcap(args.output, captured_packets)
            print(f"\nSaved {len(captured_packets)} packets to {args.output}")

    signal.signal(signal.SIGINT, on_sigint)

    print(f"Starting capture on interface: {args.interface or conf.iface}")
    if args.filter:
        print(f"Filter: {args.filter}")
    print("Press Ctrl+C to stop.\n")

    try:
        sniff(
            iface=args.interface,
            filter=args.filter,
            prn=handle_packet,
            count=args.count,
            timeout=args.timeout,
            store=False,
        )
    except PermissionError:
        print("\nPermission denied. Packet capture needs elevated privileges.")
        print("Try: sudo python3 sniffer.py")
        sys.exit(1)
    except OSError as e:
        print(f"\nOS error while sniffing: {e}")
        print("Check that the interface name is correct (see --list-interfaces).")
        sys.exit(1)

    finish_up()


if __name__ == "__main__":
    main()
