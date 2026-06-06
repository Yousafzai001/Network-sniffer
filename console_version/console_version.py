#!/usr/bin/env python3
"""
Task 1: Basic Network Sniffer
Captures and analyzes network traffic using raw sockets / scapy.
Run as root: sudo python3 network_sniffer.py
"""

import sys
import time
import argparse
from datetime import datetime

# ── Try scapy first, fall back to raw sockets ──────────────────────────────
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, DNSQR, Raw, Ether
    USE_SCAPY = True
except ImportError:
    USE_SCAPY = False
    import socket
    import struct


# ── ANSI colour helpers ─────────────────────────────────────────────────────
RESET  = "\033[0m"
BOLD   = "\033[1m"
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BLUE   = "\033[94m"
MAGENTA= "\033[95m"
DIM    = "\033[2m"

PROTO_COLOUR = {
    "TCP":  CYAN,
    "UDP":  GREEN,
    "ICMP": YELLOW,
    "DNS":  MAGENTA,
    "RAW":  DIM,
}

# ── Statistics ──────────────────────────────────────────────────────────────
stats = {"total": 0, "TCP": 0, "UDP": 0, "ICMP": 0, "DNS": 0, "OTHER": 0}


def banner():
    print(f"""
{BOLD}{BLUE}╔══════════════════════════════════════════════════════╗
║          BASIC NETWORK SNIFFER  —  Task 1            ║
║          Captures & Analyses Network Traffic         ║
╚══════════════════════════════════════════════════════╝{RESET}
{DIM}  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{RESET}
""")


def fmt_time():
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]


# ══════════════════════════════════════════════════════════════════════════════
#  SCAPY BACKEND
# ══════════════════════════════════════════════════════════════════════════════

def scapy_callback(pkt):
    stats["total"] += 1

    if not pkt.haslayer(IP):
        return  # skip non-IP (ARP, etc.) unless you want them

    ip   = pkt[IP]
    src  = ip.src
    dst  = ip.dst
    ttl  = ip.ttl
    size = len(pkt)

    proto  = "OTHER"
    detail = ""

    # ── TCP ──────────────────────────────────────────────────────────────────
    if pkt.haslayer(TCP):
        proto = "TCP"
        tcp   = pkt[TCP]
        flags = tcp.flags
        flag_str = _tcp_flags(int(flags))
        detail = (f"sport={tcp.sport}  dport={tcp.dport}  "
                  f"flags={flag_str}  seq={tcp.seq}  ack={tcp.ack}")
        # Show payload excerpt
        if pkt.haslayer(Raw):
            payload = bytes(pkt[Raw])[:40]
            detail += f"\n        {DIM}payload: {payload}{RESET}"

    # ── UDP / DNS ─────────────────────────────────────────────────────────────
    elif pkt.haslayer(UDP):
        proto = "UDP"
        udp   = pkt[UDP]
        detail = f"sport={udp.sport}  dport={udp.dport}"

        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            proto = "DNS"
            qname = pkt[DNSQR].qname.decode(errors="replace")
            detail += f"  query={qname}"

    # ── ICMP ──────────────────────────────────────────────────────────────────
    elif pkt.haslayer(ICMP):
        proto = "ICMP"
        icmp  = pkt[ICMP]
        detail = f"type={icmp.type}  code={icmp.code}  id={icmp.id}"

    stats[proto if proto in stats else "OTHER"] += 1
    col = PROTO_COLOUR.get(proto, DIM)

    print(f"[{DIM}{fmt_time()}{RESET}] "
          f"{col}{BOLD}{proto:<5}{RESET} "
          f"{GREEN}{src:<15}{RESET} → {RED}{dst:<15}{RESET} "
          f"ttl={ttl:<3} len={size:<5} "
          f"{detail}")


def _tcp_flags(f):
    names = {0x01:"FIN",0x02:"SYN",0x04:"RST",0x08:"PSH",
             0x10:"ACK",0x20:"URG",0x40:"ECE",0x80:"CWR"}
    return "|".join(v for k,v in names.items() if f & k) or "NONE"


def run_scapy(interface, packet_count, bpf_filter, verbose):
    banner()
    print(f"{CYAN}[*] Backend  : scapy{RESET}")
    print(f"{CYAN}[*] Interface: {interface or 'default'}{RESET}")
    print(f"{CYAN}[*] Filter   : {bpf_filter or 'none'}{RESET}")
    print(f"{CYAN}[*] Count    : {packet_count or 'unlimited'}{RESET}\n")
    print("─" * 78)

    try:
        sniff(
            iface=interface,
            filter=bpf_filter,
            count=packet_count,
            prn=scapy_callback,
            store=False,
        )
    except PermissionError:
        print(f"\n{RED}[!] Permission denied — run with sudo{RESET}")
        sys.exit(1)
    except KeyboardInterrupt:
        pass
    finally:
        print_stats()


# ══════════════════════════════════════════════════════════════════════════════
#  RAW SOCKET BACKEND  (fallback — Linux only, requires root)
# ══════════════════════════════════════════════════════════════════════════════

ETH_P_ALL = 0x0003


def raw_parse(data):
    """Parse raw Ethernet frame → pretty string."""
    # Ethernet header: 14 bytes
    if len(data) < 14:
        return None

    eth_dst = ":".join(f"{b:02x}" for b in data[0:6])
    eth_src = ":".join(f"{b:02x}" for b in data[6:12])
    eth_type = struct.unpack("!H", data[12:14])[0]

    # Only handle IPv4 (0x0800)
    if eth_type != 0x0800 or len(data) < 34:
        return None

    ip_header = data[14:34]
    iph = struct.unpack("!BBHHHBBH4s4s", ip_header)
    version_ihl = iph[0]
    ihl = (version_ihl & 0xF) * 4
    ttl  = iph[5]
    proto_num = iph[6]
    src  = socket.inet_ntoa(iph[8])
    dst  = socket.inet_ntoa(iph[9])
    size = iph[2]

    ip_end = 14 + ihl
    proto  = "OTHER"
    detail = ""

    if proto_num == 6 and len(data) >= ip_end + 20:   # TCP
        proto = "TCP"
        tcp_hdr = struct.unpack("!HHLLBBHHH", data[ip_end:ip_end+20])
        sport, dport = tcp_hdr[0], tcp_hdr[1]
        flags = tcp_hdr[5]
        detail = f"sport={sport}  dport={dport}  flags=0x{flags:02x}"

    elif proto_num == 17 and len(data) >= ip_end + 8: # UDP
        proto = "UDP"
        udp_hdr = struct.unpack("!HHHH", data[ip_end:ip_end+8])
        sport, dport = udp_hdr[0], udp_hdr[1]
        detail = f"sport={sport}  dport={dport}"

    elif proto_num == 1 and len(data) >= ip_end + 4:  # ICMP
        proto = "ICMP"
        icmp_hdr = struct.unpack("!BBH", data[ip_end:ip_end+4])
        detail = f"type={icmp_hdr[0]}  code={icmp_hdr[1]}"

    return proto, src, dst, ttl, size, detail


def run_raw(packet_count, verbose):
    banner()
    print(f"{CYAN}[*] Backend  : raw socket (scapy not installed){RESET}")
    print(f"{CYAN}[*] Count    : {packet_count or 'unlimited'}{RESET}\n")
    print("─" * 78)

    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                             socket.htons(ETH_P_ALL))
    except PermissionError:
        print(f"\n{RED}[!] Permission denied — run with sudo{RESET}")
        sys.exit(1)
    except AttributeError:
        print(f"\n{RED}[!] AF_PACKET not available — Linux only{RESET}")
        sys.exit(1)

    captured = 0
    try:
        while True:
            if packet_count and captured >= packet_count:
                break
            raw, _ = sock.recvfrom(65535)
            result = raw_parse(raw)
            if result is None:
                continue

            proto, src, dst, ttl, size, detail = result
            stats["total"] += 1
            stats[proto if proto in stats else "OTHER"] += 1
            captured += 1

            col = PROTO_COLOUR.get(proto, DIM)
            print(f"[{DIM}{fmt_time()}{RESET}] "
                  f"{col}{BOLD}{proto:<5}{RESET} "
                  f"{GREEN}{src:<15}{RESET} → {RED}{dst:<15}{RESET} "
                  f"ttl={ttl:<3} len={size:<5} "
                  f"{detail}")

    except KeyboardInterrupt:
        pass
    finally:
        sock.close()
        print_stats()


# ══════════════════════════════════════════════════════════════════════════════
#  Statistics summary
# ══════════════════════════════════════════════════════════════════════════════

def print_stats():
    print("\n" + "─" * 78)
    print(f"{BOLD}  CAPTURE SUMMARY{RESET}")
    print(f"  Total packets : {BOLD}{stats['total']}{RESET}")
    for k in ("TCP","UDP","ICMP","DNS","OTHER"):
        bar = "█" * min(stats[k], 40)
        print(f"  {k:<6}: {stats[k]:<6}  {PROTO_COLOUR.get(k,DIM)}{bar}{RESET}")
    print()


# ══════════════════════════════════════════════════════════════════════════════
#  Entry point
# ══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="Task 1 – Basic Network Sniffer")
    parser.add_argument("-i", "--interface", default=None,
                        help="Network interface (e.g. eth0, wlan0). Default: auto")
    parser.add_argument("-c", "--count", type=int, default=0,
                        help="Number of packets to capture (0 = unlimited)")
    parser.add_argument("-f", "--filter", default="",
                        help='BPF filter string, e.g. "tcp port 80"  (scapy only)')
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Show extra detail")
    args = parser.parse_args()

    if USE_SCAPY:
        run_scapy(
            interface=args.interface,
            packet_count=args.count,
            bpf_filter=args.filter,
            verbose=args.verbose,
        )
    else:
        print(f"{YELLOW}[!] scapy not found — using raw socket backend (limited){RESET}")
        run_raw(packet_count=args.count, verbose=args.verbose)


if __name__ == "__main__":
    main()
