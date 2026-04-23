import socket
import time
import json
import threading
import subprocess
import ctypes
import queue
import ssl
from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP
import config
from gui_app import CyberGuardGUI  # ייבוא הממשק הגרפי

#     *** חובה להריץ את PyCharm כ-ADMINISTRATOR ***

class FirewallLock:
    def __init__(self):
        self.blocked = set()
        self.whitelist = config.WHITELIST
        self._flush_ghost_rules()  # Fix 4: Force OS synchronization on startup

    def is_admin(self):
        return ctypes.windll.shell32.IsUserAnAdmin() != 0

    def _flush_ghost_rules(self):
        """Forcefully flush/delete all previous CyberGuard rules to sync OS state."""
        if not self.is_admin():
            return
        try:
            print("🧹 [Firewall] Flushing old ghost rules to start with a clean slate...")
            # Using PowerShell to cleanly handle wildcard deletions in the Windows Firewall
            cmd = 'powershell -Command "Remove-NetFirewallRule -DisplayName \'CyberGuard_Block_*\' -ErrorAction SilentlyContinue"'
            subprocess.run(cmd, shell=True, check=False, capture_output=True)
        except Exception as e:
            print(f"⚠️ [Firewall Cleanup Error] {e}")

    def block_ip(self, ip):
        if not self.is_admin() or ip in self.whitelist or ip in self.blocked:
            return
        try:
            name = f"CyberGuard_Block_{ip.replace('.', '_')}"
            cmd = f'netsh advfirewall firewall add rule name="{name}" dir=in action=block remoteip={ip}'
            subprocess.run(cmd, shell=True, check=True, capture_output=True)
            self.blocked.add(ip)
            print(f"🛡️ [Firewall] Actively BLOCKED IP: {ip}")
        except Exception as e:
            print(f"⚠️ [Firewall Error] Ensure Admin rights: {e}")


class TrafficBuffer:
    def __init__(self):
        self.stats = {}
        self.lock = threading.Lock()

    def add(self, data):
        with self.lock:
            ip = data["src_ip"]
            if ip not in self.stats:
                self.stats[ip] = {"udp": 0, "syn": 0, "ports": set()}

            if data["protocol"] == "UDP":
                self.stats[ip]["udp"] += 1
            elif "S" in data["flags"]:
                self.stats[ip]["syn"] += 1

            self.stats[ip]["ports"].add(data["dst_port"])

    def pull_summary(self):
        with self.lock:
            summary = []
            for ip, data in self.stats.items():
                summary.append({
                    "src_ip": ip,
                    "udp_count": data["udp"],
                    "syn_count": data["syn"],
                    "unique_ports": list(data["ports"])
                })
            self.stats.clear()
            return summary


lock = FirewallLock()
buffer = TrafficBuffer()


def is_suspicious(packet):
    if not packet.haslayer(IP): return False
    noise_ports = {443, 80, 53, config.SERVER_PORT, 27017}

    if packet.haslayer(TCP):
        if packet[TCP].flags & 0x02: return True
    if packet.haslayer(UDP):
        if packet[UDP].dport not in noise_ports: return True
    return False


def packet_callback(packet):
    if is_suspicious(packet):
        proto = "TCP" if packet.haslayer(TCP) else "UDP"
        data = {
            "src_ip": packet[IP].src, "dst_ip": packet[IP].dst,
            "protocol": proto, "flags": str(packet[TCP].flags) if proto == "TCP" else "",
            "dst_port": packet[proto].dport, "timestamp": time.time()
        }
        buffer.add(data)


def sender_worker():
    # הגדרת תצורת האבטחה לסוכן (Certificate Pinning)
    context = ssl.create_default_context()
    context.load_verify_locations("server.crt")
    context.check_hostname = False

    while True:
        time.sleep(1.0)
        batch = buffer.pull_summary()
        if not batch: continue

        try:
            raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw_sock.settimeout(5.0)

            # עטיפת הסוקט ב-TLS והתחברות לשרת
            sock = context.wrap_socket(raw_sock, server_hostname="CyberGuardServer")
            sock.connect((config.SERVER_IP, config.SERVER_PORT))

            # שליחה ללא הצפנה ידנית
            data_to_send = json.dumps(batch).encode()
            msg_len = len(data_to_send)
            sock.sendall(msg_len.to_bytes(4, byteorder='big'))
            sock.sendall(data_to_send)

            # קריאת תשובה
            raw_res_len = sock.recv(4)
            if raw_res_len:
                res_len = int.from_bytes(raw_res_len, byteorder='big')
                raw_res = b""
                while len(raw_res) < res_len:
                    chunk = sock.recv(min(res_len - len(raw_res), 8192))
                    if not chunk: break
                    raw_res += chunk

                if len(raw_res) == res_len:
                    decrypted_res = json.loads(raw_res.decode())
                    for ip in decrypted_res.get("block_list", []):
                        lock.block_ip(ip)

            sock.close()
            print(f"  [>] TLS Secured: Sent summary for {len(batch)} unique IPs.")
        except Exception as e:
            pass


def start_sniffer():
    """הפעלת הסניפר כפונקציה חוסמת שתורץ בתהליכון נפרד"""
    sniff(iface=config.INTERFACE_NAME, prn=packet_callback, store=0)


if __name__ == "__main__":
    if not lock.is_admin():
        print("🛑 Error: Agent & GUI must run as Administrator to control the firewall!")
    else:
        print(f"\n" + "=" * 55 + f"\n   CYBERGUARD SECURE AGENT & GUI ACTIVE ({config.INTERFACE_NAME})\n" + "=" * 55)

        # 1. הפעלת הפועלים השחורים מאחורי הקלעים (Daemons)
        threading.Thread(target=sender_worker, daemon=True).start()
        threading.Thread(target=start_sniffer, daemon=True).start()

        # 2. הבמה המרכזית: הפעלת הממשק הגרפי (חוסם את החוט הראשי)
        app = CyberGuardGUI()
        app.mainloop()