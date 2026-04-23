import time
import requests
import json
from db_manager import DBHandler
import config
from concurrent.futures import ThreadPoolExecutor

# הגדרות כיול
ANALYSIS_WINDOW = 10
MAX_HISTORY_LOGS = 500000


class NetworkAssistant:
    def __init__(self):
        self.db = DBHandler()
        self.executor = ThreadPoolExecutor(max_workers=10)
        self.alert_cache = {}
        self.warning_cache = {}  # In-memory dictionary for Port Scan strikes

    def run_cycle(self):
        """ריצת ניתוח מחזורית המבוססת על נתונים מסוכמים מהסוכן"""
        self.db.maintain_db_size(max_docs=MAX_HISTORY_LOGS)
        new_logs = self.db.fetch_logs_by_time(seconds_back=ANALYSIS_WINDOW)
        if not new_logs: return

        print(f"🧠 [AI] Analyzing {len(new_logs)} recent traffic records...")
        aggregated_traffic = self.aggregate_data(new_logs)

        # 1. משיכת רשימת מורשים
        dynamic_wl = set(self.db.whitelist_collection.distinct("ip"))

        # 2. חישוב סט הכתובות החסומות בפועל ברגע זה
        blocked_list = self.db.threats_collection.distinct("source_ip", {"action": "BLOCK"})
        cutoff = time.time() - 3600
        ignored_list = self.db.threats_collection.distinct("source_ip",
                                                           {"action": "IGNORE", "timestamp": {"$gte": cutoff}})

        currently_blocked = (set(blocked_list) - set(ignored_list)) - dynamic_wl

        for ip, stats in aggregated_traffic.items():
            self.executor.submit(self.analyze_single_ip, ip, stats, False, dynamic_wl, currently_blocked)

    def aggregate_data(self, logs):
        """איחוד נתונים מסוכמים: ספירה מדויקת ללא כפל"""
        aggregated = {}
        for log in logs:
            ip = log.get("src_ip")
            if not ip: continue
            if ip not in aggregated:
                aggregated[ip] = {"udp_count": 0, "syn_count": 0, "ports": set(), "log_ids": [], "packet_count": 0}

            u_count = log.get("udp_count", 0)
            s_count = log.get("syn_count", 0)
            current_ports = log.get("unique_ports", [])

            aggregated[ip]["udp_count"] += u_count
            aggregated[ip]["syn_count"] += s_count
            for p in current_ports:
                aggregated[ip]["ports"].add(p)

            # חישוב נפח תעבורה מדויק
            aggregated[ip]["packet_count"] += (u_count + s_count + len(current_ports))
            aggregated[ip]["log_ids"].append(log.get("_id"))
        return aggregated

    def analyze_single_ip(self, ip, stats, is_ddos_active, dynamic_wl, currently_blocked):
        """מנוע החלטות ממוטב ביצועים הכולל הערכה עצלנית (Lazy Evaluation) למניעת עומס על ה-DB"""

        # עצירה מוקדמת (Early Return): מניעת עיבוד כפול לכתובות שכבר חסומות בפועל
        if ip in currently_blocked:
            return

        try:
            # 1. הגנת Spoofing (רשימת מורשים)
            is_whitelisted = (ip in config.WHITELIST) or (ip in dynamic_wl)
            spoof_threshold = getattr(config, 'SPOOF_DETECTION_THRESHOLD', 50000)

            if is_whitelisted:
                if stats["packet_count"] > spoof_threshold:
                    self.db.update_threat_score(stats["log_ids"], ip, 99, "CRITICAL SPOOFING", "HIGH", "WARN",
                                                "Dropped in RAM.")
                return

            action, attack_type, score, severity = "PASS", "Normal", 0, "LOW"
            explanation = ""

            # 2. לוגיקת ספים ופרוטוקול הסלמה (Escalation Protocol)
            if stats["udp_count"] > config.UDP_THRESHOLD:
                action, attack_type, score, severity = "BLOCK", "UDP Flood", 95, "HIGH"
                explanation = f"Detected {stats['udp_count']} UDP packets."

            elif len(stats['ports']) > config.PORT_SCAN_THRESHOLD:
                # ניהול Strikes ב-RAM למניעת הצפת חיבורי DB
                current_time = time.time()
                if ip in self.warning_cache and (current_time - self.warning_cache[ip]['time'] > 86400):
                    del self.warning_cache[ip]

                strike_info = self.warning_cache.get(ip, {'strikes': 0, 'time': current_time})
                strike_info['strikes'] += 1
                strike_info['time'] = current_time
                self.warning_cache[ip] = strike_info

                if strike_info['strikes'] >= 3:
                    action, attack_type, score, severity = "BLOCK", "Port Scan", 85, "HIGH"
                    explanation = f"ESCALATED: Strike 3. Port Scan blocked from RAM cache."
                    del self.warning_cache[ip]
                else:
                    action, attack_type, score, severity = "WARN", "Port Scan", 65, "MEDIUM"
                    explanation = f"Probing {len(stats['ports'])} ports (RAM Strike {strike_info['strikes']}/3)."

            elif stats["syn_count"] > config.SYN_THRESHOLD:
                action, attack_type, score, severity = "BLOCK", "TCP SYN Flood", 90, "HIGH"
                explanation = f"Detected {stats['syn_count']} SYN attempts."

            # 3. מנגנון ה-SILENT_STRIKE (תיקון ביצועים: הערכה עצלנית)
            if action in ["BLOCK", "WARN"]:
                # השאילתה ל-DB תבוצע אך ורק אם זוהתה חריגה המחייבת חסימה או אזהרה
                is_ignored = self.db.is_ip_recently_ignored(ip, hours=1)

                if is_ignored:
                    strike_count = self.db.threats_collection.count_documents({
                        "source_ip": ip, "action": {"$in": ["SILENT_STRIKE", "WARN"]},
                        "timestamp": {"$gte": time.time() - 3600}
                    })
                    if strike_count >= 2:
                        self.db.revoke_ignore(ip)
                        action, severity = "BLOCK", "HIGH"
                        explanation = "ESCALATED: Strike 3. Automated block."
                    else:
                        action, severity = "SILENT_STRIKE", "LOW"
                        explanation = f"Strike {strike_count + 1}: Activity during ignore."

            # 4. אינטגרציית AI מקומי (Gemma) למקרים אפורים
            if action == "PASS" and stats["packet_count"] >= 1000:
                past_blocks = self.db.get_bad_reputation_count(ip)
                ai_res = self.ask_ai(ip, stats, past_blocks)
                if ai_res:
                    action = ai_res.get("recommended_action", "PASS")
                    attack_type = ai_res.get("attack_type", "AI Anomaly")
                    score = ai_res.get("confidence", 50)
                    severity = "MEDIUM" if action == "WARN" else "HIGH" if action == "BLOCK" else "LOW"
                    explanation = ai_res.get("explanation", "Gemma Analysis.")

            # 5. רישום והדפסה סופית עם איקונים
            if action in ["BLOCK", "WARN", "SILENT_STRIKE"]:
                cache_key = f"{ip}_{action}"
                if cache_key in self.alert_cache and (time.time() - self.alert_cache[cache_key] < 15):
                    return
                self.alert_cache[cache_key] = time.time()

                icon = "🚨 BLOCK" if action == "BLOCK" else "🔇 MUTE" if action == "SILENT_STRIKE" else "⚠️ WARN"
                print(f"   >>> {icon} on {ip} ({attack_type})")

                self.db.update_threat_score(stats["log_ids"], ip, score, attack_type, severity, action, explanation)

        except Exception as e:
            print(f"⚠️ [AI Error] {ip}: {e}")
    def ask_ai(self, ip, stats, past_blocks):
        """שחזור לוגיקת ה-AI המקומי באמצעות מודל Gemma עם פרומפט מפורט"""
        prompt = f"""
        Analyze network traffic for IP: {ip}
        STATS: Packets={stats.get('packet_count', 0)}, UDP={stats['udp_count']}, Unique_Ports={len(stats['ports'])}
        REPUTATION: {past_blocks} past blocks.
        PORTS: {list(stats['ports'])[:5]}
        RULES:
        - If UDP > {config.UDP_THRESHOLD}, it might be a UDP Flood.
        - If Unique Ports > {config.PORT_SCAN_THRESHOLD}, it is a Port Scan.
        Respond ONLY with a valid JSON format EXACTLY like this:
        {{ "attack_type": "string", "recommended_action": "WARN" or "BLOCK" or "PASS", "confidence": 1-100, "explanation": "Short reason" }}
        """
        try:
            response = requests.post("http://localhost:11434/api/generate",
                                     json={"model": "gemma", "prompt": prompt, "stream": False},
                                     timeout=10)
            if response.status_code == 200:
                raw_text = response.json().get("response", "{}")
                if "```json" in raw_text:
                    raw_text = raw_text.split("```json")[1].split("```")[0]
                elif "```" in raw_text:
                    raw_text = raw_text.split("```")[1].split("```")[0]
                return json.loads(raw_text.strip())
        except:
            return None

    def run_cycle_forever(self):
        print("🧠 [AI] Security Assistant Online (Gemma Ready | Anti-Nag Logic Active).")
        while True:
            try:
                self.run_cycle()
                time.sleep(5)
            except Exception as e:
                print(f"⚠️ [Main Loop Error] {e}")


if __name__ == "__main__":
    assistant = NetworkAssistant()
    assistant.run_cycle_forever()