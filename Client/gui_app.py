import customtkinter as ctk
from tkinter import ttk, messagebox
from gui_controller import GUIController
import time
import winsound

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("green")


# ==========================================
# מחלקת החלון הקופץ (Alert Pop-up)
# ==========================================
class AlertWindow(ctk.CTkToplevel):
    def __init__(self, master, threat_data):
        super().__init__(master)

        # הפעלת התראת קול מערכת (Pleasant System Sound)
        if master.sound_enabled.get():
            try:
                # שימוש בביפ מותאם אישית לפי הגדרות המשתמש או צליל מערכת
                winsound.MessageBeep(winsound.MB_ICONASTERISK)
                if master.beep_frequency.get() > 0:
                    winsound.Beep(int(master.beep_frequency.get()), 300)
            except Exception:
                pass

        self.source_ip_value = threat_data.get("source_ip", "Unknown")
        self.attack_type = threat_data.get("attack_type", "Unknown")

        self.title("Security Alert")
        self.geometry("450x300")
        self.resizable(False, False)
        self.attributes("-topmost", True)
        self.grab_set()

        # עדכון גופנים לפי הגדרות המערכת
        current_font_size = master.current_font_size
        header_font = ctk.CTkFont(weight="bold", size=current_font_size + 4)
        body_font = ctk.CTkFont(size=current_font_size)

        header_frame = ctk.CTkFrame(self, fg_color="#b8860b", corner_radius=0, height=50)
        header_frame.pack(fill="x")

        lbl_title = ctk.CTkLabel(header_frame, text="⚠️ SUSPICIOUS ACTIVITY DETECTED",
                                 text_color="white", font=header_font)
        lbl_title.pack(pady=10)

        body_frame = ctk.CTkFrame(self, fg_color="transparent")
        body_frame.pack(fill="both", expand=True, padx=25, pady=15)

        ctk.CTkLabel(body_frame, text=f"Attack Type: {self.attack_type}",
                     font=ctk.CTkFont(weight="bold", size=current_font_size)).pack(anchor="w", pady=2)
        ctk.CTkLabel(body_frame, text=f"Source IP: {self.source_ip_value}", text_color="gray",
                     font=body_font).pack(anchor="w", pady=2)
        ctk.CTkLabel(body_frame, text=f"AI Confidence: {threat_data.get('confidence_score', 0)}%",
                     font=body_font).pack(anchor="w", pady=2)
        ctk.CTkLabel(body_frame, text=f"Explanation: {threat_data.get('explanation', 'No details available')}",
                     wraplength=380, justify="left", font=body_font).pack(anchor="w", pady=2)

        btn_frame = ctk.CTkFrame(self, fg_color="transparent")
        btn_frame.pack(fill="x", padx=20, pady=(0, 15))

        btn_block = ctk.CTkButton(btn_frame, text="BLOCK IP", fg_color="#a32424", hover_color="#c42b2b",
                                  command=self.action_block)
        btn_block.pack(side="left", expand=True, padx=5)

        btn_allow = ctk.CTkButton(btn_frame, text="ALLOW / IGNORE", fg_color="#4f4f4f", hover_color="#636363",
                                  command=self.action_allow)
        btn_allow.pack(side="right", expand=True, padx=5)

    def action_block(self):
        self.master.controller.manual_block_ip(self.source_ip_value)
        self.destroy()

    def action_allow(self):
        self.master.controller.manual_ignore_ip(self.source_ip_value)
        self.destroy()


# ==========================================
# המסך הראשי
# ==========================================
class CyberGuardGUI(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.controller = GUIController()
        self.last_shown_alert_time = time.time()

        # הגדרות מערכת (גופנים וקול)
        self.current_font_size = 13
        self.sound_enabled = ctk.BooleanVar(value=True)
        self.beep_frequency = ctk.IntVar(value=800)

        self.title("CyberGuard Management Console")
        self.geometry("1100x650")
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=1)

        self.create_sidebar()
        self.create_dashboard_frame()
        self.create_logs_frame()
        self.create_settings_frame()

        self.show_frame("dashboard")
        self.refresh_data()

    def create_sidebar(self):
        self.sidebar_frame = ctk.CTkFrame(self, width=200, corner_radius=0)
        self.sidebar_frame.grid(row=0, column=0, sticky="nsew")

        self.logo_label = ctk.CTkLabel(self.sidebar_frame, text="🛡️ CyberGuard",
                                       font=ctk.CTkFont(size=20, weight="bold"))
        self.logo_label.grid(row=0, column=0, padx=20, pady=(20, 30))

        self.btn_dashboard = ctk.CTkButton(self.sidebar_frame, text="Dashboard", fg_color="transparent",
                                           border_width=1, command=lambda: self.show_frame("dashboard"))
        self.btn_dashboard.grid(row=1, column=0, padx=20, pady=10)

        self.btn_logs = ctk.CTkButton(self.sidebar_frame, text="Logs & Whitelist", fg_color="transparent",
                                      command=lambda: self.show_frame("logs"))
        self.btn_logs.grid(row=2, column=0, padx=20, pady=10)

        self.btn_settings = ctk.CTkButton(self.sidebar_frame, text="⚙️ Settings", fg_color="transparent",
                                          command=lambda: self.show_frame("settings"))
        self.btn_settings.grid(row=3, column=0, padx=20, pady=10)

    def create_dashboard_frame(self):
        self.dashboard_frame = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        self.dashboard_frame.grid_columnconfigure(0, weight=1)
        self.dashboard_frame.grid_rowconfigure(0, weight=1)

        center_container = ctk.CTkFrame(self.dashboard_frame, fg_color="transparent")
        center_container.grid(row=0, column=0)

        self.shield_label = ctk.CTkLabel(center_container, text="🛡️", font=ctk.CTkFont(size=120))
        self.shield_label.pack(pady=10)

        self.status_label = ctk.CTkLabel(center_container, text="SYSTEM PROTECTED",
                                         font=ctk.CTkFont(size=28, weight="bold"))
        self.status_label.pack(pady=5)

        self.recent_events_bar = ctk.CTkFrame(self.dashboard_frame, height=40)
        self.recent_events_bar.grid(row=1, column=0, sticky="ew", padx=20, pady=20)
        self.event_label = ctk.CTkLabel(self.recent_events_bar, text="Recent Events:  Waiting for updates...")
        self.event_label.pack(side="left", padx=20, pady=10)

    def create_logs_frame(self):
        self.logs_frame = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        self.logs_frame.grid_columnconfigure(0, weight=1)

        settings_area = ctk.CTkFrame(self.logs_frame, fg_color="transparent")
        settings_area.grid(row=0, column=0, sticky="ew", padx=30, pady=(30, 10))

        whitelist_label = ctk.CTkLabel(settings_area, text="Whitelist Manager", font=ctk.CTkFont(weight="bold"))
        whitelist_label.pack(anchor="w", pady=(0, 5))

        whitelist_input_area = ctk.CTkFrame(settings_area, fg_color="transparent")
        whitelist_input_area.pack(anchor="w", fill="x")

        self.ip_entry = ctk.CTkEntry(whitelist_input_area, placeholder_text="Add Safe IP to Whitelist", width=250)
        self.ip_entry.pack(side="left", padx=(0, 10))

        self.btn_add_ip = ctk.CTkButton(whitelist_input_area, text="ADD", width=60, fg_color="#2b7a4b",
                                        command=self.add_ip_to_whitelist)
        self.btn_add_ip.pack(side="left", padx=5)

        # כפתור מחיקת מסד נתונים (Clear All Data)
        self.btn_clear_db = ctk.CTkButton(whitelist_input_area, text="🗑️ Clear All Data", width=120,
                                          fg_color="#a32424", hover_color="#c42b2b",
                                          command=self.confirm_clear_db)
        self.btn_clear_db.pack(side="right", padx=10)

        self.style_treeview()
        columns = ("Timestamp", "Attack Type", "Source IP", "Severity", "Action")
        self.tree = ttk.Treeview(self.logs_frame, columns=columns, show="headings", height=15)
        for col in columns:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=150, anchor="center")

        self.scrollbar = ttk.Scrollbar(self.logs_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscroll=self.scrollbar.set)
        self.tree.grid(row=1, column=0, sticky="nsew", padx=(30, 0), pady=20)
        self.scrollbar.grid(row=1, column=1, sticky="ns", padx=(0, 30), pady=20)
        self.logs_frame.grid_rowconfigure(1, weight=1)

    def create_settings_frame(self):
        """מסך הגדרות מעודכן עם שליטה בקול וגופנים"""
        self.settings_frame = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        self.settings_frame.grid_columnconfigure(0, weight=1)

        header = ctk.CTkLabel(self.settings_frame, text="System Settings", font=ctk.CTkFont(size=24, weight="bold"))
        header.grid(row=0, column=0, sticky="w", padx=40, pady=(40, 20))

        # 1. בקרת גופנים (Font Size Control)
        ctk.CTkLabel(self.settings_frame, text="Display Font Size", font=ctk.CTkFont(weight="bold")).grid(row=1,
                                                                                                          column=0,
                                                                                                          sticky="w",
                                                                                                          padx=40,
                                                                                                          pady=(10, 5))
        self.font_menu = ctk.CTkOptionMenu(self.settings_frame, values=["Standard", "Large", "Extra Large"],
                                           command=self.update_font_config)
        self.font_menu.grid(row=2, column=0, sticky="w", padx=40, pady=10)

        # 2. הגדרות קול (Sound Settings)
        ctk.CTkLabel(self.settings_frame, text="Sound Settings", font=ctk.CTkFont(weight="bold")).grid(row=3, column=0,
                                                                                                       sticky="w",
                                                                                                       padx=40,
                                                                                                       pady=(20, 5))

        self.sound_switch = ctk.CTkSwitch(self.settings_frame, text="Alert Sounds Enabled", variable=self.sound_enabled)
        self.sound_switch.grid(row=4, column=0, sticky="w", padx=40, pady=10)

        ctk.CTkLabel(self.settings_frame, text="Beep Frequency (Hz)").grid(row=5, column=0, sticky="w", padx=40,
                                                                           pady=(10, 0))
        self.sound_slider = ctk.CTkSlider(self.settings_frame, from_=400, to=2000, variable=self.beep_frequency)
        self.sound_slider.grid(row=6, column=0, sticky="w", padx=40, pady=10)

        # 3. מצב תצוגה
        ctk.CTkLabel(self.settings_frame, text="Appearance Mode", font=ctk.CTkFont(weight="bold")).grid(row=7, column=0,
                                                                                                        sticky="w",
                                                                                                        padx=40,
                                                                                                        pady=(20, 5))
        self.theme_menu = ctk.CTkOptionMenu(self.settings_frame, values=["Dark", "Light"],
                                            command=lambda v: ctk.set_appearance_mode(v))
        self.theme_menu.grid(row=8, column=0, sticky="w", padx=40, pady=10)

    def update_font_config(self, choice):
        """עדכון הגדרות גופן גלובליות במערכת"""
        size_map = {"Standard": 13, "Large": 16, "Extra Large": 20}
        self.current_font_size = size_map.get(choice, 13)

        # עדכון רכיבי ממשק קיימים
        new_font = ctk.CTkFont(size=self.current_font_size)
        self.logo_label.configure(font=ctk.CTkFont(size=self.current_font_size + 7, weight="bold"))
        self.btn_dashboard.configure(font=new_font)
        self.btn_logs.configure(font=new_font)
        self.btn_settings.configure(font=new_font)
        self.status_label.configure(font=ctk.CTkFont(size=self.current_font_size + 15, weight="bold"))
        self.event_label.configure(font=new_font)

        # עדכון הטבלה (Treeview)
        style = ttk.Style()
        style.configure("Treeview", font=('Arial', self.current_font_size))
        style.configure("Treeview.Heading", font=('Arial', self.current_font_size, 'bold'))

    def confirm_clear_db(self):
        """וידוא מחיקת נתונים מול המשתמש"""
        if messagebox.askyesno("⚠️ Confirm Wipe",
                               "Are you sure you want to PERMANENTLY delete all logs and whitelist data?"):
            self.controller.clear_all_data()
            messagebox.showinfo("Success", "All database collections have been cleared.")

    def style_treeview(self):
        style = ttk.Style()
        style.theme_use("default")
        style.configure("Treeview", background="#2b2b2b", foreground="white", rowheight=30, fieldbackground="#2b2b2b",
                        borderwidth=0)
        style.map('Treeview', background=[('selected', '#1f538d')])
        style.configure("Treeview.Heading", background="#1f1f1f", foreground="white", font=('Arial', 10, 'bold'))

    def show_frame(self, frame_name):
        self.dashboard_frame.grid_forget()
        self.logs_frame.grid_forget()
        self.settings_frame.grid_forget()

        self.btn_dashboard.configure(border_width=1 if frame_name == "dashboard" else 0)
        self.btn_logs.configure(border_width=1 if frame_name == "logs" else 0)
        self.btn_settings.configure(border_width=1 if frame_name == "settings" else 0)

        if frame_name == "dashboard":
            self.dashboard_frame.grid(row=0, column=1, sticky="nsew")
        elif frame_name == "logs":
            self.logs_frame.grid(row=0, column=1, sticky="nsew")
        elif frame_name == "settings":
            self.settings_frame.grid(row=0, column=1, sticky="nsew")

    def add_ip_to_whitelist(self):
        ip = self.ip_entry.get()
        if ip:
            self.controller.add_to_whitelist(ip)
            self.ip_entry.delete(0, 'end')

    def refresh_data(self):
        self.event_label.configure(text=self.controller.get_latest_event_string())
        latest_threat = self.controller.get_latest_threat()
        if latest_threat:
            t_time = latest_threat.get("timestamp", 0)
            t_severity = latest_threat.get("severity", "LOW")
            if t_time > self.last_shown_alert_time and t_severity == "MEDIUM":
                self.last_shown_alert_time = t_time
                AlertWindow(self, latest_threat)

        # עדכון הטבלה
        for row in self.tree.get_children(): self.tree.delete(row)
        for item in self.controller.get_recent_logs(limit=50): self.tree.insert("", "end", values=item)

        self.after(3000, self.refresh_data)


if __name__ == "__main__":
    app = CyberGuardGUI()
    app.mainloop()