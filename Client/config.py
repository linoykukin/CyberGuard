# ==========================================
# CyberGuard - Global Configuration
# ==========================================

# --- Network Settings ---
SERVER_IP = "127.0.0.1"
SERVER_PORT = 9998

# --- Detection Thresholds (The Brain) ---
SYN_THRESHOLD = 50 #100
UDP_THRESHOLD = 200 #2000
PORT_SCAN_THRESHOLD = 12 #15

# --- Agent Settings ---
INTERFACE_NAME = "Realtek PCIe GbE Family Controller"
AGENT_MY_IP = "192.168.1.202"
BATCH_SIZE = 10 #2000
# כמה פאקטות לשלוח לניתוח בכל שנייה
MAX_QUEUE_SIZE = 10000     # הגנה על ה-RAM של הסוכן

# --- Protection ---
WHITELIST = {
    "127.0.0.1",
    "8.8.8.8",
    "192.168.1.1",
    AGENT_MY_IP
}
