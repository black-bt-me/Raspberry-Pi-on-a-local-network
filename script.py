#!/usr/bin/env python3
import socket
import subprocess
import sys
from scapy.all import ARP, Ether, srp

# Official Raspberry Pi Foundation MAC OUI prefixes
RPI_OUIS = (
    "b8:27:eb",  # Pi 1, 2, 3, Zero
    "dc:a6:32",  # Pi 4, Pi 400, CM4
    "e4:5f:01",  # Pi 4, Pi 400, CM4
    "28:cd:c1",  # Pi 4 / Pi 5
    "d8:3a:dd",  # Pi 5 / Pi Zero 2 W
    "2c:cf:67",  # Pi 5
)

def get_local_subnet():
    """Detect local IP and assume a /24 subnet."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
    finally:
        s.close()
    prefix = ".".join(local_ip.split(".")[:3])
    return f"{prefix}.0/24", local_ip

def check_port(ip, port=22, timeout=0.5):
    """Check if a TCP port (e.g., SSH 22) is open."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((ip, port)) == 0

def resolve_mdns(hostname="raspberrypi.local"):
    """Try resolving mDNS hostname directly."""
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return None

def arp_scan(subnet):
    """Send ARP requests across the subnet and filter for Raspberry Pi MACs."""
    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)
    answered, _ = srp(packet, timeout=2, verbose=False)

    found = []
    for _, received in answered:
        mac = received.hwsrc.lower()
        ip = received.psrc
        is_rpi = mac.startswith(RPI_OUIS)
        ssh_open = check_port(ip, 22)
        if is_rpi:
            found.append({
                "ip": ip,
                "mac": mac,
                "ssh_open": ssh_open,
            })
    return found

if __name__ == "__main__":
    mdns_ip = resolve_mdns()
    if mdns_ip:
        print(f"[+] mDNS resolved raspberrypi.local -> {mdns_ip}")

    subnet, host_ip = get_local_subnet()
    print(f"[*] Scanning subnet {subnet} from {host_ip} (requires root/sudo for ARP)...")

    try:
        devices = arp_scan(subnet)
    except PermissionError:
        print("[!] Permission denied: run with sudo (e.g., sudo python3 discover_pi.py)")
        sys.exit(1)

    if not devices:
        print("[-] No Raspberry Pi MAC addresses detected on the subnet.")
    else:
        for d in devices:
            status = "OPEN" if d["ssh_open"] else "CLOSED"
            print(f"[+] Found Raspberry Pi | IP: {d['ip']} | MAC: {d['mac']} | SSH (22): {status}")
