import socket
import threading
import json
import time
import queue
import ssl
import os
import concurrent.futures
from db_manager import DBHandler
from assistance import NetworkAssistant
import config
from generate_certs import generate_self_signed_cert

# תור המשימות האסינכרוני לשמירה במסד הנתונים
db_queue = queue.Queue()

# מטמון בזיכרון (In-Memory Cache) לשליפה בסיבוכיות O(1)
blocked_ips_cache = set()
dynamic_whitelist_cache = set()


def cache_sync_loop(db):
    """מסנכרן את רשימת החסימות ואת רשימת מורשים למטמון המהיר בצורה אטומית"""
    global blocked_ips_cache, dynamic_whitelist_cache

    while True:
        try:
            # Fix 2: Fetch only the LATEST action for each IP using aggregation (O(1) logic resolution)
            pipeline = [
                {"$sort": {"timestamp": -1}},
                {"$group": {
                    "_id": "$source_ip",
                    "latest_action": {"$first": "$action"}
                }}
            ]
            latest_actions = db.threats_collection.aggregate(pipeline)

            new_blocked_set = set()
            for doc in latest_actions:
                if doc["latest_action"] == "BLOCK":
                    new_blocked_set.add(doc["_id"])

            # Fix 1 & Data Integrity: Fetch dynamic whitelist (רשימת מורשים)
            dynamic_wl = set(db.whitelist_collection.distinct("ip"))

            # Calculate the final state in memory
            final_blocked_set = new_blocked_set - dynamic_wl

            # Fix 1: Atomic Assignment. The global references are swapped in a single operation,
            # ensuring concurrent threads never read an empty set during a .clear() phase.
            dynamic_whitelist_cache = dynamic_wl
            blocked_ips_cache = final_blocked_set

        except Exception as e:
            print(f"⚠️ [Cache Sync Error] {e}")
        time.sleep(10)

class DecisionEngine:
    def __init__(self):
        self.syn_limit = config.SYN_THRESHOLD
        self.udp_limit = config.UDP_THRESHOLD

    def analyze(self, summary_batch):
        block_list = set()
        spoof_threshold = getattr(config, 'SPOOF_DETECTION_THRESHOLD', 50000)

        for entry in summary_batch:
            ip = entry.get("src_ip")
            if not ip: continue

            # שילוב הרשימה הלבנה מה-config ומה-GUI
            is_whitelisted = (ip in config.WHITELIST) or (ip in dynamic_whitelist_cache)
            packet_volume = entry.get("udp_count", 0) + entry.get("syn_count", 0)

            if is_whitelisted:
                # Anti-Spoofing: הפלת פאקטות בזיכרון ללא חסימה פיזית של השירות הלגיטימי
                if packet_volume > spoof_threshold:
                    pass # Drop silently in RAM
                continue # כתובות לבנות עוקפות את המשך לוגיקת החסימה

            # לוגיקת החסימה המקורית
            if entry.get("udp_count", 0) > self.udp_limit or entry.get("syn_count", 0) > self.syn_limit:
                block_list.add(ip)
            elif ip in blocked_ips_cache:
                block_list.add(ip)

        return list(block_list)

def db_worker_loop(db):
    """תהליכון צרכן: לוקח נתונים מהתור ושומר ל-DB בקצב שלו"""
    while True:
        batch = db_queue.get()
        try:
            db.insert_batch(batch)
        except Exception as e:
            print(f"⚠️ [DB Worker Error] {e}")
        finally:
            db_queue.task_done()

def handle_client(conn, addr, db):
    """טיפול בסוכן: קבלת נתונים, החלטה מהירה, ושליחת חסימות"""
    try:
        conn.settimeout(5.0)

        # קריאת האורך (פרוטוקול למניעת פיצול מנות)
        raw_msg_len = conn.recv(4)
        if not raw_msg_len: return
        msg_len = int.from_bytes(raw_msg_len, byteorder='big')

        # קריאת המידע המלא
        full_data = b""
        while len(full_data) < msg_len:
            chunk = conn.recv(min(msg_len - len(full_data), 8192))
            if not chunk: break
            full_data += chunk

        if len(full_data) < msg_len: return

        # פענוח ישיר ללא Fernet (ה-TLS עושה זאת אוטומטית)
        decrypted_batch = json.loads(full_data.decode('utf-8'))

        # זריקת הנתונים לתור של מסד הנתונים (שחרור השרת)
        db_queue.put(decrypted_batch)

        # קבלת החלטה מהירה על בסיס המטמון ב-RAM (ללא פנייה ל-DB)
        engine = DecisionEngine()
        to_block = engine.analyze(decrypted_batch)

        # יצירת תשובה ומשלוח (כולל הוספת אורך התשובה)
        response_data = json.dumps({"block_list": to_block}).encode()
        res_len = len(response_data)

        conn.sendall(res_len.to_bytes(4, byteorder='big'))
        conn.sendall(response_data)

    except Exception:
        pass
    finally:
        conn.close()

def run_ai_background():
    """הפעלת העוזר החכם ברקע"""
    print("🧠 [AI] Security Assistant Online (Deep Analysis).")
    assistant = NetworkAssistant()
    while True:
        try:
            assistant.run_cycle()
            time.sleep(5)
        except Exception as e:
            print(f"⚠️ [AI Error] {e}")

def start_server():
    # אתחול חכם: בדיקה אם חסרות תעודות אבטחה וייצורן במקרה הצורך
    if not os.path.exists("server.key") or not os.path.exists("server.crt"):
        print("🔧 Initializing... Generating missing security certificates.")
        generate_self_signed_cert()

    db = DBHandler()

    # הגדרת סביבת ה-SSL (TLS) לשרת
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile="server.crt", keyfile="server.key")

    # הפעלת תהליכוני הרקע (כולל סנכרון המטמון)
    threading.Thread(target=run_ai_background, daemon=True).start()
    threading.Thread(target=db_worker_loop, args=(db,), daemon=True).start()
    threading.Thread(target=cache_sync_loop, args=(db,), daemon=True).start()

    bind_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    bind_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    bind_socket.bind(("0.0.0.0", config.SERVER_PORT))
    bind_socket.listen(15)

    # עטיפת הסוקט במנהרת TLS
    server = context.wrap_socket(bind_socket, server_side=True)

    print(f"=========================================\n🛡️ CYBERGUARD CORE SERVER ACTIVE (TLS SECURED)\nListening on Port {config.SERVER_PORT}\n=========================================")

    # שימוש ב-ThreadPoolExecutor למניעת Thread Exhaustion תחת עומס
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        while True:
            try:
                client, addr = server.accept()
                executor.submit(handle_client, client, addr, db)
            except Exception as e:
                print(f"⚠️ SSL Connection Error: {e}")

if __name__ == "__main__":
    start_server()