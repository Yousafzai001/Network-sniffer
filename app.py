"""
Task 1 – Network Sniffer Backend
Run: sudo python3 app.py
Then open: http://localhost:5000
"""

import threading
import json
from datetime import datetime
from flask import Flask, render_template
from flask_socketio import SocketIO

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, DNSQR, Raw
    USE_SCAPY = True
except ImportError:
    USE_SCAPY = False
    import socket as raw_socket
    import struct

app = Flask(__name__)
app.config["SECRET_KEY"] = "sniffer_secret"
socketio = SocketIO(app, cors_allowed_origins="*")

stats = {"total": 0, "TCP": 0, "UDP": 0, "ICMP": 0, "DNS": 0, "OTHER": 0}
capture_active = False
capture_thread = None
packet_id = 0


def get_tcp_flags(flags_int):
    names = {0x01:"FIN",0x02:"SYN",0x04:"RST",0x08:"PSH",
             0x10:"ACK",0x20:"URG"}
    return "|".join(v for k,v in names.items() if flags_int & k) or "NONE"


# ── Scapy packet handler ──────────────────────────────────────────────────────
def scapy_callback(pkt):
    global packet_id
    if not capture_active:
        return
    if not pkt.haslayer(IP):
        return

    ip   = pkt[IP]
    proto = "OTHER"
    detail = {}

    if pkt.haslayer(TCP):
        proto = "TCP"
        tcp   = pkt[TCP]
        detail = {
            "sport": tcp.sport,
            "dport": tcp.dport,
            "flags": get_tcp_flags(int(tcp.flags)),
            "seq":   tcp.seq,
            "ack":   tcp.ack,
        }
        if pkt.haslayer(Raw):
            detail["payload"] = bytes(pkt[Raw])[:40].hex()

    elif pkt.haslayer(UDP):
        proto = "UDP"
        udp = pkt[UDP]
        detail = {"sport": udp.sport, "dport": udp.dport}
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            proto = "DNS"
            detail["query"] = pkt[DNSQR].qname.decode(errors="replace")

    elif pkt.haslayer(ICMP):
        proto = "ICMP"
        icmp = pkt[ICMP]
        detail = {"type": icmp.type, "code": icmp.code, "id": icmp.id}

    packet_id += 1
    stats["total"] += 1
    stats[proto if proto in stats else "OTHER"] += 1

    data = {
        "id":    packet_id,
        "time":  datetime.now().strftime("%H:%M:%S.%f")[:-3],
        "proto": proto,
        "src":   ip.src,
        "dst":   ip.dst,
        "ttl":   ip.ttl,
        "len":   len(pkt),
        **detail,
    }

    socketio.emit("packet", data)
    socketio.emit("stats", stats)


# ── Raw socket fallback ───────────────────────────────────────────────────────
def raw_capture_loop():
    global packet_id
    try:
        sock = raw_socket.socket(raw_socket.AF_PACKET, raw_socket.SOCK_RAW,
                                 raw_socket.htons(0x0003))
    except Exception as e:
        socketio.emit("error", {"msg": str(e)})
        return

    while capture_active:
        try:
            raw, _ = sock.recvfrom(65535)
            if len(raw) < 34:
                continue
            eth_type = struct.unpack("!H", raw[12:14])[0]
            if eth_type != 0x0800:
                continue

            ip_hdr = struct.unpack("!BBHHHBBH4s4s", raw[14:34])
            ihl = (ip_hdr[0] & 0xF) * 4
            ttl = ip_hdr[5]
            proto_num = ip_hdr[6]
            src = raw_socket.inet_ntoa(ip_hdr[8])
            dst = raw_socket.inet_ntoa(ip_hdr[9])
            size = ip_hdr[2]
            ip_end = 14 + ihl

            proto = "OTHER"
            detail = {}

            if proto_num == 6 and len(raw) >= ip_end + 20:
                proto = "TCP"
                tcp_hdr = struct.unpack("!HHLLBBHHH", raw[ip_end:ip_end+20])
                flags_val = tcp_hdr[5]
                detail = {
                    "sport": tcp_hdr[0], "dport": tcp_hdr[1],
                    "flags": get_tcp_flags(flags_val),
                    "seq":   tcp_hdr[2], "ack":   tcp_hdr[3],
                }
            elif proto_num == 17 and len(raw) >= ip_end + 8:
                proto = "UDP"
                udp_hdr = struct.unpack("!HHHH", raw[ip_end:ip_end+8])
                detail = {"sport": udp_hdr[0], "dport": udp_hdr[1]}
            elif proto_num == 1 and len(raw) >= ip_end + 4:
                proto = "ICMP"
                icmp_hdr = struct.unpack("!BBH", raw[ip_end:ip_end+4])
                detail = {"type": icmp_hdr[0], "code": icmp_hdr[1]}

            packet_id += 1
            stats["total"] += 1
            stats[proto if proto in stats else "OTHER"] += 1

            data = {
                "id": packet_id, "time": datetime.now().strftime("%H:%M:%S.%f")[:-3],
                "proto": proto, "src": src, "dst": dst,
                "ttl": ttl, "len": size, **detail,
            }
            socketio.emit("packet", data)
            socketio.emit("stats", stats)

        except Exception:
            continue

    sock.close()


# ── Flask routes ──────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/stats")
def get_stats():
    return json.dumps(stats)


# ── SocketIO events ───────────────────────────────────────────────────────────
@socketio.on("start_capture")
def handle_start(data=None):
    global capture_active, capture_thread, stats, packet_id
    if capture_active:
        return

    iface = (data or {}).get("iface") or None
    bpf   = (data or {}).get("filter") or None

    capture_active = True
    stats = {"total":0,"TCP":0,"UDP":0,"ICMP":0,"DNS":0,"OTHER":0}
    packet_id = 0
    socketio.emit("capture_status", {"running": True})

    if USE_SCAPY:
        def run():
            sniff(iface=iface, filter=bpf, prn=scapy_callback,
                  store=False, stop_filter=lambda _: not capture_active)
        capture_thread = threading.Thread(target=run, daemon=True)
    else:
        capture_thread = threading.Thread(target=raw_capture_loop, daemon=True)

    capture_thread.start()


@socketio.on("stop_capture")
def handle_stop():
    global capture_active
    capture_active = False
    socketio.emit("capture_status", {"running": False})


@socketio.on("clear")
def handle_clear():
    global stats, packet_id
    stats = {"total":0,"TCP":0,"UDP":0,"ICMP":0,"DNS":0,"OTHER":0}
    packet_id = 0
    socketio.emit("stats", stats)


if __name__ == "__main__":
    print("\n  Network Sniffer UI")
    print("  Open: http://localhost:5000")
    print("  Backend:", "scapy" if USE_SCAPY else "raw socket")
    print("  NOTE: Must run with sudo\n")
    socketio.run(app, host="0.0.0.0", port=5000, debug=False, allow_unsafe_werkzeug=True)
