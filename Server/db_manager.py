import os
import time
import json
from pymongo import MongoClient
from cryptography.fernet import Fernet
import key
from dotenv import load_dotenv

load_dotenv()

class DBHandler:
    def __init__(self):
        self.client = MongoClient(os.getenv("MONGO_URI"))
        self.db = self.client["CyberGuard"]
        self.traffic_collection = self.db["traffic_logs"]
        self.threats_collection = self.db["threat_scores"]
        self.whitelist_collection = self.db["whitelist_ips"]

        # אתחול מפתח ההצפנה עבור Data at Rest
        self.cipher = Fernet(key.FERNET_KEY)

        # יצירת אינדקסים אוטומטית (B-Tree) לשיפור ביצועי שאילתות
        self.traffic_collection.create_index([("timestamp", 1)])
        self.threats_collection.create_index([("source_ip", 1)])
        self.threats_collection.create_index([("action", 1)])
        self.whitelist_collection.create_index([("ip", 1)], unique=True)

    def insert_batch(self, batch):
        """הצפנת הנתונים הפרטיים לפני השמירה למסד הנתונים"""
        encrypted_batch = []
        for packet in batch:
            original_time = packet.get("timestamp", time.time())
            packet_bytes = json.dumps(packet).encode('utf-8')
            encrypted_payload = self.cipher.encrypt(packet_bytes)

            encrypted_batch.append({
                "timestamp": original_time,
                "encrypted_data": encrypted_payload.decode('utf-8')
            })

        if encrypted_batch:
            self.traffic_collection.insert_many(encrypted_batch)

    def fetch_logs_by_time(self, seconds_back):
        """שליפת הנתונים לפי זמן ופענוחם עבור ה-AI"""
        cutoff = time.time() - seconds_back
        cursor = self.traffic_collection.find({"timestamp": {"$gte": cutoff}})

        decrypted_logs = []
        for doc in cursor:
            try:
                encrypted_payload = doc["encrypted_data"].encode('utf-8')
                decrypted_bytes = self.cipher.decrypt(encrypted_payload)
                packet = json.loads(decrypted_bytes.decode('utf-8'))
                packet["_id"] = doc["_id"]
                packet["timestamp"] = doc["timestamp"]
                decrypted_logs.append(packet)
            except Exception:
                continue
        return decrypted_logs

    def update_threat_score(self, log_ids, ip, score, attack_type, severity, action, explanation):
        """רישום אירוע אבטחה בטבלת האיומים"""
        threat_doc = {
            "source_ip": ip,
            "confidence_score": score,
            "attack_type": attack_type,
            "severity": severity,
            "action": action,
            "explanation": explanation,
            "timestamp": time.time(),
            "related_logs": log_ids
        }
        self.threats_collection.insert_one(threat_doc)

    def get_bad_reputation_count(self, ip):
        """בדיקת היסטוריית חסימות לכתובת IP"""
        return self.threats_collection.count_documents({"source_ip": ip, "action": "BLOCK"})

    def get_recent_warnings_count(self, ip, hours=24):
        """ספירת אזהרות אחרונות לצורך הסלמה אוטומטית"""
        cutoff = time.time() - (hours * 3600)
        return self.threats_collection.count_documents({
            "source_ip": ip,
            "action": "WARN",
            "timestamp": {"$gte": cutoff}
        })

    def is_ip_recently_ignored(self, ip, hours=1):
        """בדיקה האם הכתובת נמצאת בסטטוס חנינה (IGNORE)"""
        cutoff = time.time() - (hours * 3600)
        count = self.threats_collection.count_documents(
            {"source_ip": ip, "action": "IGNORE", "timestamp": {"$gte": cutoff}})
        return count > 0

    def maintain_db_size(self, max_docs=500000):
        """תחזוקה שוטפת למניעת חריגת נפח ה-DB"""
        try:
            count = self.traffic_collection.estimated_document_count()
            if count > max_docs:
                oldest_cursor = self.traffic_collection.find({}, {"_id": 1}).sort("timestamp", 1).limit(count - max_docs)
                ids_to_delete = [doc["_id"] for doc in oldest_cursor]
                self.traffic_collection.delete_many({"_id": {"$in": ids_to_delete}})
        except Exception:
            pass

    def clear_all_data(self):
        """מחיקה מוחלטת של כל הנתונים מכל ה-Collections (לוגים ואיומים)"""
        try:
            self.traffic_collection.delete_many({})
            self.threats_collection.delete_many({})
            self.whitelist_collection.delete_many({})
            print("✅ Database wiped successfully.")
        except Exception as e:
            print(f"❌ Error wiping database: {e}")

    def mark_as_ignored(self, ip):
        """יצירת רשומת חנינה"""
        ignore_doc = {
            "source_ip": ip,
            "confidence_score": 0,
            "attack_type": "Manual Override",
            "severity": "LOW",
            "action": "IGNORE",
            "explanation": "Manually ignored via GUI by user.",
            "timestamp": time.time(),
            "related_logs": []
        }
        self.threats_collection.insert_one(ignore_doc)

    def revoke_ignore(self, ip):
        """ביטול חנינה עקב הסלמת התקפה"""
        self.threats_collection.update_many(
            {"source_ip": ip, "action": "IGNORE"},
            {"$set": {"action": "REVOKED_IGNORE"}}
        )

    def manual_block_ip(self, ip):
        """חסימה ידנית בביטחון של 100%"""
        self.update_threat_score([], ip, 100, "Manual Override", "HIGH", "BLOCK", "Manually blocked via GUI.")

    def add_to_whitelist(self, ip):
        """הוספת כתובת ל'רשימת מורשים' (Whitelist)"""
        self.whitelist_collection.update_one({"ip": ip}, {"$set": {"ip": ip, "timestamp": time.time()}}, upsert=True)