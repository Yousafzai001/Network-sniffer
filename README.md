# Task 1 — Network Sniffer UI

A real-time network packet capture tool with a web UI.

## Setup

```bash
pip install flask flask-socketio scapy --break-system-packages
```

## Run

```bash
sudo python3 app.py
```

Then open **http://localhost:5000** in your browser.

> Must run with `sudo` — raw socket capture requires root.

## Usage

1. (Optional) Enter interface name e.g. `eth0` or `wlan0`
2. (Optional) Enter BPF filter e.g. `tcp port 443`
3. Click **▶ Start**
4. Use sidebar filters to narrow down traffic
5. Click any row to inspect the full packet detail
