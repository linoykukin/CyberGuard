from db_manager import DBHandler
from datetime import datetime
import time

class GUIController:
    def __init__(self):
        self.db = DBHandler()

    def get_recent_logs(self, limit=100):
        """משיכת לוגים אחרונים מה-DB להצגה בטבלה"""
        try:
            threats = self.db.threats_collection.find().sort("timestamp", -1).limit(limit)
            formatted_data = []
            for t in threats:
                dt = datetime.fromtimestamp(t['timestamp']).strftime('%Y-%m-%d %H:%M:%S')
                # הצגת רמת חומרה ואחוזי ביטחון של ה-AI
                row = (dt, t.get('attack_type', 'Unknown'), t.get('source_ip', 'Unknown'),
                       f"{t.get('severity', 'LOW')} ({t.get('confidence_score', 0)}%)", t.get('action', 'Unknown'))
                formatted_data.append(row)
            return formatted_data
        except Exception as e:
            print(f"[Controller Error] Logs: {e}")
            return []

    def get_latest_threat(self):
        """שליפת האיום הכי אחרון שנוסף למסד הנתונים לצורך הקפצת התראה"""
        try:
            return self.db.threats_collection.find_one(sort=[("timestamp", -1)])
        except Exception:
            return None

    def get_latest_event_string(self):
        """יצירת מחרוזת סטטוס עבור שורת האירועים ב-Dashboard"""
        latest = self.get_latest_threat()
        if latest:
            dt = datetime.fromtimestamp(latest['timestamp']).strftime('%H:%M:%S')
            return f"Recent Event: {dt} - {latest.get('attack_type')} from {latest.get('source_ip')} ({latest.get('action')})"
        return "Recent Event: System is running quietly."

    def manual_ignore_ip(self, ip):
        """ביצוע חנינה (IGNORE) לכתובת IP מסוימת"""
        self.db.mark_as_ignored(ip)
        print(f"[Controller] IP {ip} marked as IGNORED.")

    def manual_block_ip(self, ip):
        """ביצוע חסימה ידנית (BLOCK) יזומה מהממשק"""
        self.db.manual_block_ip(ip)
        print(f"[Controller] IP {ip} manually BLOCKED.")

    def add_to_whitelist(self, ip):
        """הוספת כתובת ל'רשימת מורשים' דינמית"""
        if ip:
            self.db.add_to_whitelist(ip)
            print(f"[Controller] IP {ip} added to Whitelist.")

    def clear_all_data(self):
        """מחיקה מוחלטת של כל הנתונים במסד הנתונים דרך ה-DBHandler"""
        print("[Controller] Initiating global database wipe...")
        self.db.clear_all_data()