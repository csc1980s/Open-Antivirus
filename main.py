import os
import sys
import shutil
import yara
import threading
import time
import subprocess
import tkinter as tk
from tkinter import filedialog, scrolledtext, simpledialog, ttk, messagebox
from datetime import datetime

if sys.platform == "win32":
    try:
        if sys.stdout:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if sys.stderr:
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
from database import AuthKeyError, download_database, load_database, save_credential
from scanner import scan_directory, scan_file, inspect_pe_file
from prototype_defense import QuarantineVault, AllowlistGatekeeper, CanaryRansomwareWatchdog

import logging
import logging.handlers
import queue

VAULT_DIR = "quarantine_vault"
LOG_FILE = "logs/scan.log"
YARA_RULES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")
DB_UPDATE_INTERVAL = 86400  # 24 hours in seconds


def setup_thread_safe_logging(log_file_path=LOG_FILE):
    """
    Sets up an asynchronous, non-blocking queue logging architecture.
    Decouples UI and concurrent scan worker threads from synchronous disk I/O,
    eliminating Windows ERROR_SHARING_VIOLATION / PermissionError crashes.
    """
    os.makedirs(os.path.dirname(log_file_path), exist_ok=True)
    log_queue = queue.Queue(-1)

    file_handler = logging.handlers.RotatingFileHandler(
        log_file_path, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8"
    )
    formatter = logging.Formatter("[%(asctime)s] [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
    file_handler.setFormatter(formatter)

    listener = logging.handlers.QueueListener(log_queue, file_handler)
    listener.start()

    logger = logging.getLogger("SecurE_AV")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    logger.addHandler(logging.handlers.QueueHandler(log_queue))

    return logger, listener


class AntivirusGUI:
    def __init__(self, root):
        self.root = root
        self.logger, self.log_listener = setup_thread_safe_logging(LOG_FILE)
        self.root.title("SecurE Antivirus - Layered Defense Dashboard")
        self.root.geometry("1060x760")
        self.root.minsize(980, 700)
        
        # Color Palette - Professional Security Operations Center Dark Theme
        self.c_bg = "#0d1117"           # Deep dark background
        self.c_card = "#161b22"         # Elevated card surface
        self.c_card_border = "#30363d"  # Subtle border line
        self.c_text = "#f0f6fc"         # Bright foreground text
        self.c_muted = "#8b949e"        # Secondary description text
        self.c_safe = "#3fb950"         # Vibrant safe green
        self.c_safe_dim = "#238636"     # Button green
        self.c_danger = "#f85149"       # Alert danger red
        self.c_warn = "#d29922"         # Warning amber
        self.c_accent = "#58a6ff"       # Primary interactive blue
        self.c_active_tab = "#21262d"   # Active tab highlight

        self.root.configure(bg=self.c_bg)

        # Tkinter / TTK Style Configuration
        self.style = ttk.Style()
        self.style.theme_use('clam')
        
        self.style.configure(".", background=self.c_bg, foreground=self.c_text)
        self.style.configure("TFrame", background=self.c_bg)
        self.style.configure("Card.TFrame", background=self.c_card)
        
        # Custom TTK Scrollbars & Treeview
        self.style.configure("Treeview", 
                             background="#10141a",
                             foreground=self.c_text, 
                             fieldbackground="#10141a",
                             bordercolor=self.c_card_border,
                             rowheight=26,
                             font=("Segoe UI", 9))
        self.style.configure("Treeview.Heading", 
                             background=self.c_card, 
                             foreground=self.c_text,
                             relief="flat",
                             font=("Segoe UI", 9, "bold"))
        self.style.map("Treeview", background=[('selected', "#1f385c")])

        self.style.configure("Modern.Horizontal.TProgressbar", 
                             thickness=10, 
                             background=self.c_accent, 
                             troughcolor="#10141a",
                             borderwidth=0)

        # Initialize Core Defensive Engines
        self.vault = QuarantineVault(vault_dir=VAULT_DIR)
        self.gatekeeper = AllowlistGatekeeper()
        self.watchdog = CanaryRansomwareWatchdog()
        self.scanning = False
        self.active_tab_name = "overview"

        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

        # Build Main User Interface
        self.build_ui()

        # Start Definitions Auto-Update Thread
        self.update_thread = threading.Thread(target=self.update_database_periodically, daemon=True)
        self.update_thread.start()

        # Start Layer 3 Behavioral Canary Watchdog
        try:
            self.watchdog.start_monitoring(self.handle_ransomware_alert)
            self.log_message("🛡️ Layer 3 Behavioral Anti-Ransomware Watchdog active and monitoring.", level="SAFE")
        except Exception as e:
            self.log_message(f"⚠️ Watchdog note: {e}", level="WARN")

        # Report Hash Allowlist Status
        try:
            from hash_allowlist import _hash_allowlist
            al_stats = _hash_allowlist.get_counts()
            if al_stats["total"] > 0:
                self.log_message(f"📋 Loaded {al_stats['sha256']} SHA-256 and {al_stats['md5']} MD5 allowlisted hashes (.fp/.sfp)", level="SAFE")
            else:
                self.log_message("📋 ClamAV-style False Positive Allowlist Engine (.fp/.sfp) active.", level="SAFE")
        except Exception:
            pass

        # Initial metrics refresh
        self.refresh_metric_cards()

    # =========================================================================
    # UI CONSTRUCTION & HIERARCHY
    # =========================================================================
    def build_ui(self):
        # Top App Bar
        self.build_app_bar()

        # KPI Metric Cards Row
        self.build_metric_cards()

        # Segmented Navigation Tab Bar
        self.build_navigation_bar()

        # Tab Content Container (Multi-frame container)
        self.tab_container = tk.Frame(self.root, bg=self.c_bg)
        self.tab_container.pack(fill=tk.BOTH, expand=True, padx=20, pady=(0, 15))

        # Build Tab Views
        self.frames = {}
        self.frames["overview"] = self.build_tab_overview()
        self.frames["vault"] = self.build_tab_vault()
        self.frames["allowlist"] = self.build_tab_allowlist()
        self.frames["inspector"] = self.build_tab_inspector()
        self.frames["logs"] = self.build_tab_logs()

        # Show Initial Tab
        self.switch_tab("overview")

    def build_app_bar(self):
        app_bar = tk.Frame(self.root, bg=self.c_bg, height=65)
        app_bar.pack(fill=tk.X, padx=24, pady=(16, 10))

        # Brand Title & Icon
        brand_frame = tk.Frame(app_bar, bg=self.c_bg)
        brand_frame.pack(side=tk.LEFT)

        logo_lbl = tk.Label(brand_frame, text="🛡️", font=("Segoe UI", 20), bg=self.c_bg, fg=self.c_safe)
        logo_lbl.pack(side=tk.LEFT, padx=(0, 10))

        title_box = tk.Frame(brand_frame, bg=self.c_bg)
        title_box.pack(side=tk.LEFT)

        main_title = tk.Label(title_box, text="SecurE Endpoint Antivirus", 
                              font=("Segoe UI", 16, "bold"), fg=self.c_text, bg=self.c_bg)
        main_title.pack(anchor="w")

        sub_title = tk.Label(title_box, text="Multi-Layered Autonomous Threat Defense & Heuristic Protection", 
                             font=("Segoe UI", 9), fg=self.c_muted, bg=self.c_bg)
        sub_title.pack(anchor="w")

        # System Status Pill on the Right
        self.status_pill_frame = tk.Frame(app_bar, bg="#1a3826", padx=14, pady=6, 
                                          highlightbackground=self.c_safe, highlightthickness=1)
        self.status_pill_frame.pack(side=tk.RIGHT)

        self.status_pill_text = tk.Label(self.status_pill_frame, text="● SYSTEM PROTECTED", 
                                         font=("Segoe UI", 10, "bold"), fg=self.c_safe, bg="#1a3826")
        self.status_pill_text.pack()

    def build_metric_cards(self):
        """Builds responsive stat / metric KPI cards row"""
        self.metrics_frame = tk.Frame(self.root, bg=self.c_bg)
        self.metrics_frame.pack(fill=tk.X, padx=20, pady=(0, 12))

        for i in range(4):
            self.metrics_frame.columnconfigure(i, weight=1, uniform="metric_cards")

        # Metric 1: Shield Engine
        self.card_engine = self._create_card(self.metrics_frame, col=0, 
                                             title="SHIELD ENGINE", value="ACTIVE", sub="Signatures + YARA Heuristics", 
                                             accent=self.c_safe)
        
        # Metric 2: Isolated Threats
        self.card_vault = self._create_card(self.metrics_frame, col=1, 
                                            title="QUARANTINE VAULT", value="0 Files", sub="XOR-0x5A Encrypted Isolation", 
                                            accent=self.c_accent)
        
        # Metric 3: Allowlist Hashes
        self.card_allow = self._create_card(self.metrics_frame, col=2, 
                                            title="ALLOWLIST GUARD", value="0 Hashes", sub="Default-Deny Posture Enforced", 
                                            accent=self.c_warn)
        
        # Metric 4: Anti-Ransomware
        self.card_watchdog = self._create_card(self.metrics_frame, col=3, 
                                               title="BEHAVIORAL CANARY", value="ARMED", sub="Honeypot Tripwires Active", 
                                               accent=self.c_safe)

    def _create_card(self, parent, col, title, value, sub, accent):
        frame = tk.Frame(parent, bg=self.c_card, padx=14, pady=10, 
                         highlightbackground=self.c_card_border, highlightthickness=1)
        frame.grid(row=0, column=col, padx=4, sticky="nsew")

        lbl_title = tk.Label(frame, text=title, font=("Segoe UI", 8, "bold"), fg=self.c_muted, bg=self.c_card)
        lbl_title.pack(anchor="w")

        lbl_val = tk.Label(frame, text=value, font=("Segoe UI", 15, "bold"), fg=accent, bg=self.c_card)
        lbl_val.pack(anchor="w", pady=(2, 0))

        lbl_sub = tk.Label(frame, text=sub, font=("Segoe UI", 8), fg=self.c_muted, bg=self.c_card)
        lbl_sub.pack(anchor="w")

        return {"frame": frame, "val": lbl_val, "sub": lbl_sub}

    def refresh_metric_cards(self):
        try:
            catalog = self.vault.get_catalog()
            self.card_vault["val"].config(text=f"{len(catalog)} Threats")
            
            allowed = self.gatekeeper.trusted_hashes
            self.card_allow["val"].config(text=f"{len(allowed)} Allowed")
        except Exception:
            pass

    def build_navigation_bar(self):
        nav_frame = tk.Frame(self.root, bg=self.c_bg)
        nav_frame.pack(fill=tk.X, padx=24, pady=(0, 10))

        self.tab_buttons = {}
        tabs = [
            ("overview", "🚀 Overview & Scanner"),
            ("vault", "📦 Quarantine Vault"),
            ("allowlist", "🛡️ Allowlist Gatekeeper"),
            ("inspector", "🔬 PE Binary Inspector"),
            ("logs", "📋 Security Event Log")
        ]

        for tab_id, label_text in tabs:
            btn = tk.Button(nav_frame, text=label_text, 
                            font=("Segoe UI", 10, "bold"),
                            bg=self.c_card, fg=self.c_muted,
                            activebackground=self.c_active_tab, activeforeground=self.c_text,
                            relief="flat", padx=16, pady=8,
                            bd=0, cursor="hand2",
                            command=lambda t=tab_id: self.switch_tab(t))
            btn.pack(side=tk.LEFT, padx=(0, 6))
            self.tab_buttons[tab_id] = btn

    def switch_tab(self, tab_id):
        self.active_tab_name = tab_id
        for name, btn in self.tab_buttons.items():
            if name == tab_id:
                btn.config(bg=self.c_active_tab, fg=self.c_text, 
                           highlightbackground=self.c_accent, highlightthickness=1)
            else:
                btn.config(bg=self.c_card, fg=self.c_muted, highlightthickness=0)

        for name, frame in self.frames.items():
            if name == tab_id:
                frame.pack(fill=tk.BOTH, expand=True)
            else:
                frame.pack_forget()

        # Trigger specific tab refreshes
        if tab_id == "vault":
            self.populate_vault_table()
        elif tab_id == "allowlist":
            self.populate_allowlist_table()
        self.refresh_metric_cards()

    # =========================================================================
    # TAB 1: OVERVIEW & SCANNER
    # =========================================================================
    def build_tab_overview(self):
        container = tk.Frame(self.tab_container, bg=self.c_bg)

        # Hero Status Banner
        self.hero_card = tk.Frame(container, bg=self.c_card, padx=25, pady=20,
                                  highlightbackground=self.c_card_border, highlightthickness=1)
        self.hero_card.pack(fill=tk.X, pady=(0, 15))

        hero_left = tk.Frame(self.hero_card, bg=self.c_card)
        hero_left.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        self.hero_icon = tk.Label(hero_left, text="🛡️", font=("Segoe UI", 48), fg=self.c_safe, bg=self.c_card)
        self.hero_icon.pack(side=tk.LEFT, padx=(0, 20))

        hero_text_box = tk.Frame(hero_left, bg=self.c_card)
        hero_text_box.pack(side=tk.LEFT, fill=tk.Y)

        self.hero_title_var = tk.StringVar(value="System Shields Fully Operational")
        self.hero_title = tk.Label(hero_text_box, textvariable=self.hero_title_var, 
                                   font=("Segoe UI", 18, "bold"), fg=self.c_text, bg=self.c_card)
        self.hero_title.pack(anchor="w")

        self.hero_sub_var = tk.StringVar(value="All real-time file shields, YARA heuristics, and canary honeytraps are online.")
        self.hero_sub = tk.Label(hero_text_box, textvariable=self.hero_sub_var, 
                                 font=("Segoe UI", 10), fg=self.c_muted, bg=self.c_card)
        self.hero_sub.pack(anchor="w", pady=(4, 0))

        # Main Action Bar
        action_bar = tk.Frame(container, bg=self.c_bg)
        action_bar.pack(fill=tk.X, pady=(0, 15))

        self.btn_smart_scan = tk.Button(action_bar, text="⚡ RUN SMART SCAN", 
                                        font=("Segoe UI", 12, "bold"), 
                                        bg=self.c_safe_dim, fg="white", 
                                        activebackground=self.c_safe, activeforeground="white",
                                        relief="flat", padx=28, pady=12, bd=0, cursor="hand2",
                                        command=self.start_smart_scan)
        self.btn_smart_scan.pack(side=tk.LEFT, padx=(0, 10))

        self.btn_folder_scan = tk.Button(action_bar, text="📁 Scan Custom Folder", 
                                         font=("Segoe UI", 10, "bold"), 
                                         bg=self.c_card, fg=self.c_text, 
                                         activebackground=self.c_active_tab, activeforeground=self.c_text,
                                         relief="flat", padx=18, pady=12, bd=0, cursor="hand2",
                                         highlightbackground=self.c_card_border, highlightthickness=1,
                                         command=self.start_custom_folder_scan)
        self.btn_folder_scan.pack(side=tk.LEFT, padx=(0, 10))

        self.btn_file_scan = tk.Button(action_bar, text="📄 Quick Scan File", 
                                       font=("Segoe UI", 10, "bold"), 
                                       bg=self.c_card, fg=self.c_text, 
                                       activebackground=self.c_active_tab, activeforeground=self.c_text,
                                       relief="flat", padx=18, pady=12, bd=0, cursor="hand2",
                                       highlightbackground=self.c_card_border, highlightthickness=1,
                                       command=self.start_single_file_scan)
        self.btn_file_scan.pack(side=tk.LEFT, padx=(0, 10))

        self.btn_update = tk.Button(action_bar, text="🔄 Update Definitions", 
                                    font=("Segoe UI", 10, "bold"), 
                                    bg=self.c_card, fg=self.c_text, 
                                    activebackground=self.c_active_tab, activeforeground=self.c_text,
                                    relief="flat", padx=18, pady=12, bd=0, cursor="hand2",
                                    highlightbackground=self.c_card_border, highlightthickness=1,
                                    command=self.manual_update_db)
        self.btn_update.pack(side=tk.RIGHT)

        self.btn_auth_key = tk.Button(action_bar, text="🔑", 
                                      font=("Segoe UI", 10, "bold"), 
                                      bg=self.c_card, fg=self.c_text, 
                                      activebackground=self.c_active_tab, activeforeground=self.c_text,
                                      relief="flat", padx=12, pady=12, bd=0, cursor="hand2",
                                      highlightbackground=self.c_card_border, highlightthickness=1,
                                      command=self.prompt_auth_key)
        self.btn_auth_key.pack(side=tk.RIGHT, padx=(0, 10))

        # Active Scan Progress Card
        self.scan_progress_card = tk.Frame(container, bg=self.c_card, padx=20, pady=16,
                                           highlightbackground=self.c_card_border, highlightthickness=1)
        self.scan_progress_card.pack(fill=tk.X, pady=(0, 15))

        prog_header = tk.Frame(self.scan_progress_card, bg=self.c_card)
        prog_header.pack(fill=tk.X)

        self.lbl_scan_status = tk.Label(prog_header, text="Scanner Ready", 
                                        font=("Segoe UI", 11, "bold"), fg=self.c_text, bg=self.c_card)
        self.lbl_scan_status.pack(side=tk.LEFT)

        self.lbl_scan_counts = tk.Label(prog_header, text="Ready to scan", 
                                        font=("Segoe UI", 9), fg=self.c_muted, bg=self.c_card)
        self.lbl_scan_counts.pack(side=tk.RIGHT)

        self.scan_path_var = tk.StringVar(value="Select a scan action above to inspect files against signatures and heuristics.")
        self.lbl_scan_path = tk.Label(self.scan_progress_card, textvariable=self.scan_path_var, 
                                      font=("Consolas", 9), fg=self.c_muted, bg=self.c_card, anchor="w")
        self.lbl_scan_path.pack(fill=tk.X, pady=(6, 8))

        self.progressbar = ttk.Progressbar(self.scan_progress_card, orient="horizontal", 
                                           mode="indeterminate", style="Modern.Horizontal.TProgressbar")
        self.progressbar.pack(fill=tk.X)

        # Quick Live Feed Card
        quick_feed_card = tk.Frame(container, bg=self.c_card, padx=16, pady=12,
                                   highlightbackground=self.c_card_border, highlightthickness=1)
        quick_feed_card.pack(fill=tk.BOTH, expand=True)

        feed_lbl = tk.Label(quick_feed_card, text="Recent Security Activity", 
                            font=("Segoe UI", 11, "bold"), fg=self.c_text, bg=self.c_card)
        feed_lbl.pack(anchor="w", pady=(0, 8))

        self.quick_feed_text = scrolledtext.ScrolledText(quick_feed_card, wrap=tk.WORD, height=6,
                                                         bg="#080b0f", fg=self.c_safe, 
                                                         font=("Consolas", 9),
                                                         bd=0, relief="flat", insertbackground="white")
        self.quick_feed_text.pack(fill=tk.BOTH, expand=True)

        return container

    # =========================================================================
    # TAB 2: QUARANTINE VAULT
    # =========================================================================
    def build_tab_vault(self):
        container = tk.Frame(self.tab_container, bg=self.c_bg)

        # Header Info Card
        info_card = tk.Frame(container, bg=self.c_card, padx=18, pady=12,
                             highlightbackground=self.c_card_border, highlightthickness=1)
        info_card.pack(fill=tk.X, pady=(0, 10))

        title = tk.Label(info_card, text="📦 Encrypted Quarantine Isolation Vault", 
                         font=("Segoe UI", 13, "bold"), fg=self.c_text, bg=self.c_card)
        title.pack(anchor="w")

        desc = tk.Label(info_card, 
                        text="Infected binaries are XOR-0x5A byte-masked and stored with execution rights stripped. False positives can be restored safely.",
                        font=("Segoe UI", 9), fg=self.c_muted, bg=self.c_card)
        desc.pack(anchor="w", pady=(2, 0))

        # Vault Table
        table_frame = tk.Frame(container, bg=self.c_card, padx=12, pady=12,
                               highlightbackground=self.c_card_border, highlightthickness=1)
        table_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 10))

        cols = ("id", "original_path", "threat", "timestamp")
        self.vault_tree = ttk.Treeview(table_frame, columns=cols, show="headings", selectmode="browse")
        self.vault_tree.heading("id", text="Vault Identifier")
        self.vault_tree.heading("original_path", text="Original File Location")
        self.vault_tree.heading("threat", text="Threat Signature")
        self.vault_tree.heading("timestamp", text="Quarantined Date / Time")

        self.vault_tree.column("id", width=140, anchor="w")
        self.vault_tree.column("original_path", width=420, anchor="w")
        self.vault_tree.column("threat", width=160, anchor="w")
        self.vault_tree.column("timestamp", width=150, anchor="center")

        v_scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.vault_tree.yview)
        self.vault_tree.configure(yscrollcommand=v_scroll.set)

        self.vault_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        v_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        # Action Bar
        act_frame = tk.Frame(container, bg=self.c_bg)
        act_frame.pack(fill=tk.X)

        btn_restore = tk.Button(act_frame, text="↩️ Restore File", 
                                font=("Segoe UI", 10, "bold"), 
                                bg=self.c_safe_dim, fg="white", 
                                activebackground=self.c_safe, activeforeground="white",
                                relief="flat", padx=16, pady=8, bd=0, cursor="hand2",
                                command=self.restore_quarantined_file)
        btn_restore.pack(side=tk.LEFT, padx=(0, 8))

        btn_false_positive = tk.Button(act_frame, text="✅ Mark as False Positive", 
                                       font=("Segoe UI", 10, "bold"), 
                                       bg=self.c_safe, fg="#0d1117", 
                                       activebackground="#2ea043", activeforeground="white",
                                       relief="flat", padx=16, pady=8, bd=0, cursor="hand2",
                                       command=self.mark_quarantined_false_positive)
        btn_false_positive.pack(side=tk.LEFT, padx=(0, 8))

        btn_del = tk.Button(act_frame, text="🗑️ Delete Permanently", 
                            font=("Segoe UI", 10, "bold"), 
                            bg=self.c_danger, fg="white", 
                            relief="flat", padx=16, pady=8, bd=0, cursor="hand2",
                            command=self.delete_quarantined_file)
        btn_del.pack(side=tk.LEFT, padx=(0, 8))

        btn_refresh = tk.Button(act_frame, text="🔄 Refresh Table", 
                                font=("Segoe UI", 10), 
                                bg=self.c_card, fg=self.c_text, 
                                relief="flat", padx=14, pady=8, bd=0, cursor="hand2",
                                highlightbackground=self.c_card_border, highlightthickness=1,
                                command=self.populate_vault_table)
        btn_refresh.pack(side=tk.LEFT, padx=(0, 8))

        btn_open_folder = tk.Button(act_frame, text="📁 Open Vault Folder", 
                                    font=("Segoe UI", 10), 
                                    bg=self.c_card, fg=self.c_text, 
                                    relief="flat", padx=14, pady=8, bd=0, cursor="hand2",
                                    highlightbackground=self.c_card_border, highlightthickness=1,
                                    command=self.open_vault_folder)
        btn_open_folder.pack(side=tk.RIGHT)

        return container

    def populate_vault_table(self):
        for item in self.vault_tree.get_children():
            self.vault_tree.delete(item)
        catalog = self.vault.get_catalog()
        for record in catalog:
            self.vault_tree.insert("", tk.END, values=(
                record.get("quarantined_id", ""),
                record.get("original_path", ""),
                record.get("threat_label", ""),
                record.get("timestamp", "")[:19].replace("T", " ")
            ))

    def restore_quarantined_file(self):
        sel = self.vault_tree.selection()
        if not sel:
            messagebox.showinfo("Vault Action", "Please select a quarantined threat from the table.")
            return
        item = self.vault_tree.item(sel[0])
        quar_id = item["values"][0]
        orig_path = item["values"][1]
        
        if messagebox.askyesno("Confirm Restoration", f"Restore file back to original location?\n\n{orig_path}"):
            success = self.vault.restore_threat(quar_id)
            if success:
                messagebox.showinfo("Restored", f"Successfully restored:\n{orig_path}")
                self.log_message(f"✅ Restored quarantined file to: {orig_path}", level="SAFE")
                self.populate_vault_table()
                self.refresh_metric_cards()
            else:
                messagebox.showerror("Error", "Failed to restore quarantined file.")

    def mark_quarantined_false_positive(self):
        sel = self.vault_tree.selection()
        if not sel:
            messagebox.showinfo("Vault Action", "Please select a quarantined threat from the table to mark as a false positive.")
            return
        item = self.vault_tree.item(sel[0])
        quar_id = item["values"][0]
        orig_path = item["values"][1]

        catalog = self.vault.get_catalog()
        match = next((record for record in catalog if record.get("quarantined_id") == quar_id), None)
        if not match:
            messagebox.showerror("Error", f"Catalog record not found for threat ID: {quar_id}")
            return

        file_hash = match.get("sha256", "")
        filename = os.path.basename(orig_path)

        confirm_msg = (
            f"Mark '{filename}' as a False Positive?\n\n"
            f"This action will:\n"
            f"1. Safely restore the file to its original location:\n   {orig_path}\n"
            f"2. Add SHA-256 hash to the persistent allowlist (.sfp)\n"
            f"3. Register in Bloom filter and Gatekeeper to prevent re-quarantine\n\n"
            f"Are you confident this binary is legitimate and safe?"
        )

        if not messagebox.askyesno("Confirm False Positive", confirm_msg):
            return

        try:
            success = self.vault.restore_threat(quar_id)
            if not success:
                messagebox.showerror("Restoration Failed", "Failed to restore quarantined file from vault.")
                return

            # Register with ClamAV-style Hash Allowlist (.sfp)
            from hash_allowlist import _hash_allowlist
            _hash_allowlist.add_to_allowlist(file_hash, hash_type="sha256", note=f"False Positive: {filename}")

            # Register with Gatekeeper allowlist
            if hasattr(self, "gatekeeper") and self.gatekeeper:
                self.gatekeeper.add_hash_to_allowlist(file_hash)

            # Register with Bloom Filter in memory for instantaneous O(1) clean verdict
            import scanner
            with scanner._clean_bloom_lock:
                scanner._global_clean_bloom.add(file_hash)

            self.log_message(f"✅ Marked False Positive: {filename} restored and added to allowlist.", level="SAFE")
            self.log_message(f"   SHA-256 Allowlisted: {file_hash[:20]}...", level="INFO")
            self.populate_vault_table()
            self.refresh_metric_cards()

            messagebox.showinfo(
                "False Positive Registered",
                f"Successfully restored:\n{orig_path}\n\n"
                f"SHA-256: {file_hash[:16]}...\n\n"
                f"This file is now permanently allowlisted and will be trusted in all future scans."
            )
        except Exception as e:
            messagebox.showerror("Error", f"An error occurred while marking false positive:\n{e}")
            self.log_message(f"❌ Error marking false positive: {e}", level="DANGER")

    def delete_quarantined_file(self):
        sel = self.vault_tree.selection()
        if not sel:
            messagebox.showinfo("Vault Action", "Please select a quarantined threat to purge.")
            return
        item = self.vault_tree.item(sel[0])
        quar_id = item["values"][0]
        
        if messagebox.askyesno("Permanently Purge", f"Permanently delete {quar_id} from vault? This cannot be undone."):
            self.vault.delete_threat(quar_id)
            self.log_message(f"🗑️ Purged quarantined file: {quar_id}", level="WARN")
            self.populate_vault_table()
            self.refresh_metric_cards()

    def open_vault_folder(self):
        path = os.path.abspath(VAULT_DIR)
        os.makedirs(path, exist_ok=True)
        os.startfile(path)

    # =========================================================================
    # TAB 3: ALLOWLIST GATEKEEPER
    # =========================================================================
    def build_tab_allowlist(self):
        container = tk.Frame(self.tab_container, bg=self.c_bg)

        # Header Info Card
        info_card = tk.Frame(container, bg=self.c_card, padx=18, pady=12,
                             highlightbackground=self.c_card_border, highlightthickness=1)
        info_card.pack(fill=tk.X, pady=(0, 10))

        title = tk.Label(info_card, text="🛡️ Allowlist Gatekeeper (Default-Deny)", 
                         font=("Segoe UI", 13, "bold"), fg=self.c_text, bg=self.c_card)
        title.pack(anchor="w")

        desc = tk.Label(info_card, 
                        text="Under a Default-Deny posture, only applications whose SHA-256 hashes are listed below will be exempted from heuristic quarantine.",
                        font=("Segoe UI", 9), fg=self.c_muted, bg=self.c_card)
        desc.pack(anchor="w", pady=(2, 0))

        # Allowlist Table
        table_frame = tk.Frame(container, bg=self.c_card, padx=12, pady=12,
                               highlightbackground=self.c_card_border, highlightthickness=1)
        table_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 10))

        cols = ("hash", "status")
        self.allow_tree = ttk.Treeview(table_frame, columns=cols, show="headings", selectmode="browse")
        self.allow_tree.heading("hash", text="Cryptographic SHA-256 Hash")
        self.allow_tree.heading("status", text="Trust Status")

        self.allow_tree.column("hash", width=620, anchor="w")
        self.allow_tree.column("status", width=180, anchor="center")

        a_scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.allow_tree.yview)
        self.allow_tree.configure(yscrollcommand=a_scroll.set)

        self.allow_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        a_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        # Action Bar
        act_frame = tk.Frame(container, bg=self.c_bg)
        act_frame.pack(fill=tk.X)

        btn_add = tk.Button(act_frame, text="➕ Add File to Allowlist", 
                            font=("Segoe UI", 10, "bold"), 
                            bg=self.c_safe_dim, fg="white", 
                            activebackground=self.c_safe, activeforeground="white",
                            relief="flat", padx=16, pady=8, bd=0, cursor="hand2",
                            command=self.add_file_to_allowlist)
        btn_add.pack(side=tk.LEFT, padx=(0, 8))

        btn_del = tk.Button(act_frame, text="🗑️ Remove Selected Hash", 
                            font=("Segoe UI", 10), 
                            bg=self.c_card, fg=self.c_danger, 
                            relief="flat", padx=14, pady=8, bd=0, cursor="hand2",
                            highlightbackground=self.c_card_border, highlightthickness=1,
                            command=self.remove_hash_from_allowlist)
        btn_del.pack(side=tk.LEFT, padx=(0, 8))

        btn_refresh = tk.Button(act_frame, text="🔄 Reload", 
                                font=("Segoe UI", 10), 
                                bg=self.c_card, fg=self.c_text, 
                                relief="flat", padx=14, pady=8, bd=0, cursor="hand2",
                                highlightbackground=self.c_card_border, highlightthickness=1,
                                command=self.populate_allowlist_table)
        btn_refresh.pack(side=tk.LEFT)

        return container

    def populate_allowlist_table(self):
        for item in self.allow_tree.get_children():
            self.allow_tree.delete(item)
        for h in sorted(list(self.gatekeeper.trusted_hashes)):
            self.allow_tree.insert("", tk.END, values=(h, "TRUSTED_EXECUTION_AUTHORIZED"))

    def add_file_to_allowlist(self):
        file_path = filedialog.askopenfilename(title="Select Executable to Allowlist")
        if file_path and os.path.exists(file_path):
            import hashlib
            with open(file_path, "rb") as f:
                file_hash = hashlib.sha256(f.read()).hexdigest().lower()
            self.gatekeeper.add_hash_to_allowlist(file_hash)
            self.log_message(f"🛡️ Added to Allowlist: {os.path.basename(file_path)} ({file_hash[:12]}...)", level="SAFE")
            self.populate_allowlist_table()
            self.refresh_metric_cards()
            messagebox.showinfo("Allowlist Updated", f"File added to trusted allowlist:\n{os.path.basename(file_path)}")

    def remove_hash_from_allowlist(self):
        sel = self.allow_tree.selection()
        if not sel:
            messagebox.showinfo("Allowlist Action", "Please select a hash to remove.")
            return
        item = self.allow_tree.item(sel[0])
        h = item["values"][0]
        if messagebox.askyesno("Remove Hash", f"Revoke authorization for:\n{h}?"):
            if h in self.gatekeeper.trusted_hashes:
                self.gatekeeper.trusted_hashes.remove(h)
                import json
                with open(self.gatekeeper.allowlist_file, "w", encoding="utf-8") as f:
                    json.dump({"trusted_hashes": sorted(list(self.gatekeeper.trusted_hashes))}, f, indent=2)
                self.log_message(f"Revoked allowlist permission for: {h[:16]}...", level="WARN")
                self.populate_allowlist_table()
                self.refresh_metric_cards()

    # =========================================================================
    # TAB 4: PE BINARY INSPECTOR
    # =========================================================================
    def build_tab_inspector(self):
        container = tk.Frame(self.tab_container, bg=self.c_bg)

        # Controls & Target Selection Bar
        ctrl_card = tk.Frame(container, bg=self.c_card, padx=16, pady=12,
                             highlightbackground=self.c_card_border, highlightthickness=1)
        ctrl_card.pack(fill=tk.X, pady=(0, 10))

        title = tk.Label(ctrl_card, text="🔬 Deep Portable Executable (PE) Security Inspector", 
                         font=("Segoe UI", 13, "bold"), fg=self.c_text, bg=self.c_card)
        title.pack(anchor="w")

        desc = tk.Label(ctrl_card, 
                        text="Dissects PE headers, ASLR/DEP exploit mitigations, Authenticode signature tables, section entropy, and W+X memory permissions.",
                        font=("Segoe UI", 9), fg=self.c_muted, bg=self.c_card)
        desc.pack(anchor="w", pady=(2, 8))

        input_row = tk.Frame(ctrl_card, bg=self.c_card)
        input_row.pack(fill=tk.X)

        self.inspector_path_var = tk.StringVar(value="")
        self.entry_inspect = tk.Entry(input_row, textvariable=self.inspector_path_var, 
                                      font=("Consolas", 10), bg="#090d12", fg=self.c_text,
                                      insertbackground="white", bd=0, 
                                      highlightbackground=self.c_card_border, highlightthickness=1)
        self.entry_inspect.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=6, padx=(0, 10))

        btn_browse = tk.Button(input_row, text="Browse Binary...", 
                               font=("Segoe UI", 9, "bold"), 
                               bg=self.c_card, fg=self.c_text, 
                               relief="flat", padx=14, pady=6, bd=0, cursor="hand2",
                               highlightbackground=self.c_card_border, highlightthickness=1,
                               command=self.browse_and_inspect_pe)
        btn_browse.pack(side=tk.LEFT, padx=(0, 8))

        btn_inspect = tk.Button(input_row, text="Analyze Binary", 
                                font=("Segoe UI", 9, "bold"), 
                                bg=self.c_accent, fg="#0d1117", 
                                relief="flat", padx=16, pady=6, bd=0, cursor="hand2",
                                command=self.run_pe_inspection)
        btn_inspect.pack(side=tk.LEFT)

        # Results Panes
        results_container = tk.Frame(container, bg=self.c_bg)
        results_container.pack(fill=tk.BOTH, expand=True)

        results_container.columnconfigure(0, weight=1)
        results_container.columnconfigure(1, weight=1)
        results_container.rowconfigure(0, weight=1)
        results_container.rowconfigure(1, weight=2)

        # Card: Header & Mitigations Overview
        self.pe_meta_card = tk.Frame(results_container, bg=self.c_card, padx=14, pady=12,
                                     highlightbackground=self.c_card_border, highlightthickness=1)
        self.pe_meta_card.grid(row=0, column=0, padx=(0, 5), pady=(0, 10), sticky="nsew")

        lbl_hdr = tk.Label(self.pe_meta_card, text="Binary Format & Architecture", 
                           font=("Segoe UI", 11, "bold"), fg=self.c_text, bg=self.c_card)
        lbl_hdr.pack(anchor="w", pady=(0, 6))

        self.lbl_pe_machine = tk.Label(self.pe_meta_card, text="Architecture: -", font=("Segoe UI", 9), fg=self.c_muted, bg=self.c_card)
        self.lbl_pe_machine.pack(anchor="w")
        self.lbl_pe_subsys = tk.Label(self.pe_meta_card, text="Subsystem: -", font=("Segoe UI", 9), fg=self.c_muted, bg=self.c_card)
        self.lbl_pe_subsys.pack(anchor="w")
        self.lbl_pe_time = tk.Label(self.pe_meta_card, text="Compile Time: -", font=("Segoe UI", 9), fg=self.c_muted, bg=self.c_card)
        self.lbl_pe_time.pack(anchor="w")
        self.lbl_pe_sig = tk.Label(self.pe_meta_card, text="Authenticode Signature: -", font=("Segoe UI", 9), fg=self.c_muted, bg=self.c_card)
        self.lbl_pe_sig.pack(anchor="w")
        self.lbl_pe_imphash = tk.Label(self.pe_meta_card, text="IMPHash: -", font=("Segoe UI", 9), fg=self.c_muted, bg=self.c_card)
        self.lbl_pe_imphash.pack(anchor="w", pady=(2, 0))

        # Card: Exploit Mitigations
        self.pe_mitig_card = tk.Frame(results_container, bg=self.c_card, padx=14, pady=12,
                                      highlightbackground=self.c_card_border, highlightthickness=1)
        self.pe_mitig_card.grid(row=0, column=1, padx=(5, 0), pady=(0, 10), sticky="nsew")

        lbl_mitig = tk.Label(self.pe_mitig_card, text="Exploit Mitigations Checklist", 
                             font=("Segoe UI", 11, "bold"), fg=self.c_text, bg=self.c_card)
        lbl_mitig.pack(anchor="w", pady=(0, 6))

        self.lbl_mitig_aslr = tk.Label(self.pe_mitig_card, text="[ ] ASLR (Dynamic Base)", font=("Segoe UI", 9), fg=self.c_muted, bg=self.c_card)
        self.lbl_mitig_aslr.pack(anchor="w")
        self.lbl_mitig_dep = tk.Label(self.pe_mitig_card, text="[ ] DEP / NX (Data Execution Prevention)", font=("Segoe UI", 9), fg=self.c_muted, bg=self.c_card)
        self.lbl_mitig_dep.pack(anchor="w")
        self.lbl_mitig_cfg = tk.Label(self.pe_mitig_card, text="[ ] Control Flow Guard (CFG)", font=("Segoe UI", 9), fg=self.c_muted, bg=self.c_card)
        self.lbl_mitig_cfg.pack(anchor="w")
        self.lbl_mitig_verdict = tk.Label(self.pe_mitig_card, text="Verdict: PENDING INSPECTION", 
                                          font=("Segoe UI", 10, "bold"), fg=self.c_accent, bg=self.c_card)
        self.lbl_mitig_verdict.pack(anchor="w", pady=(8, 0))

        # Bottom Card: Section Entropy Table
        sections_card = tk.Frame(results_container, bg=self.c_card, padx=12, pady=12,
                                 highlightbackground=self.c_card_border, highlightthickness=1)
        sections_card.grid(row=1, column=0, columnspan=2, sticky="nsew")

        sec_title = tk.Label(sections_card, text="Section Headers & Shannon Entropy Distribution", 
                             font=("Segoe UI", 11, "bold"), fg=self.c_text, bg=self.c_card)
        sec_title.pack(anchor="w", pady=(0, 6))

        sec_cols = ("name", "virt_size", "raw_size", "entropy", "wx", "status")
        self.sec_tree = ttk.Treeview(sections_card, columns=sec_cols, show="headings", height=6)
        self.sec_tree.heading("name", text="Section Name")
        self.sec_tree.heading("virt_size", text="Virtual Size")
        self.sec_tree.heading("raw_size", text="Raw Size")
        self.sec_tree.heading("entropy", text="Entropy (0.0 - 8.0)")
        self.sec_tree.heading("wx", text="W+X Permissions")
        self.sec_tree.heading("status", text="Security Status")

        self.sec_tree.column("name", width=120, anchor="w")
        self.sec_tree.column("virt_size", width=110, anchor="e")
        self.sec_tree.column("raw_size", width=110, anchor="e")
        self.sec_tree.column("entropy", width=130, anchor="center")
        self.sec_tree.column("wx", width=130, anchor="center")
        self.sec_tree.column("status", width=220, anchor="w")

        s_scroll = ttk.Scrollbar(sections_card, orient="vertical", command=self.sec_tree.yview)
        self.sec_tree.configure(yscrollcommand=s_scroll.set)

        self.sec_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        s_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        return container

    def browse_and_inspect_pe(self):
        file_path = filedialog.askopenfilename(
            title="Select PE Binary for Deep Inspection",
            filetypes=[("Executable Binaries", "*.exe;*.dll;*.sys;*.scr;*.ocx"), ("All Files", "*.*")]
        )
        if file_path:
            self.inspector_path_var.set(file_path)
            self.run_pe_inspection()

    def run_pe_inspection(self):
        file_path = self.inspector_path_var.get().strip()
        if not file_path or not os.path.exists(file_path):
            messagebox.showwarning("PE Inspector", "Please select a valid executable binary file.")
            return

        res = inspect_pe_file(file_path)
        if "error" in res:
            messagebox.showerror("PE Format Error", res["error"])
            return

        # Update metadata card
        self.lbl_pe_machine.config(text=f"Architecture: {res['machine']}")
        self.lbl_pe_subsys.config(text=f"Subsystem: {res['subsystem']}")
        self.lbl_pe_time.config(text=f"Compile Time: {res['timestamp']}")

        # IMPHash + Threat Cluster
        imphash_val = res.get('imphash', 'N/A')
        intel = res.get('imphash_intel')
        if intel:
            self.lbl_pe_imphash.config(
                text=f"IMPHash: {imphash_val[:16]}... [{intel['family']} - {intel['severity']}]",
                fg=self.c_danger if intel['severity'] == "CRITICAL" else self.c_warn
            )
        else:
            self.lbl_pe_imphash.config(text=f"IMPHash: {imphash_val}", fg=self.c_muted)

        # Authenticode Digital Signature Status
        auth = res.get("auth_info", {})
        if auth.get("is_signed"):
            signer = auth.get("signer_name", "Commercial Vendor")
            status = auth.get("status", "VALID")
            if auth.get("is_trusted_vendor"):
                self.lbl_pe_sig.config(text=f"Authenticode: [✓] Verified ({signer})", fg=self.c_safe)
            else:
                self.lbl_pe_sig.config(text=f"Authenticode: [ℹ] Signed ({signer}) [{status}]", fg=self.c_accent)
        elif auth.get("status") == "CORRUPT_OR_TAMPERED":
            self.lbl_pe_sig.config(text="Authenticode: [✗] FORGED / CORRUPT SIGNATURE TABLE", fg=self.c_danger)
        else:
            self.lbl_pe_sig.config(text="Authenticode: [✗] Unsigned Binary", fg=self.c_muted)

        # Update mitigations card
        m = res["mitigations"]
        self.lbl_mitig_aslr.config(text=f"[{'✓' if m['aslr'] else '✗'}] ASLR (Dynamic Base)", 
                                   fg=self.c_safe if m['aslr'] else self.c_danger)
        self.lbl_mitig_dep.config(text=f"[{'✓' if m['dep_nx'] else '✗'}] DEP / NX (Data Execution Prevention)", 
                                  fg=self.c_safe if m['dep_nx'] else self.c_danger)
        self.lbl_mitig_cfg.config(text=f"[{'✓' if m['cfg'] else '✗'}] Control Flow Guard (CFG)", 
                                  fg=self.c_safe if m['cfg'] else self.c_muted)

        verdict_color = self.c_safe if res["verdict_color"] == "safe" else (self.c_warn if res["verdict_color"] == "warning" else self.c_danger)
        self.lbl_mitig_verdict.config(text=f"Verdict: {res['verdict']}", fg=verdict_color)

        # Update section table
        for item in self.sec_tree.get_children():
            self.sec_tree.delete(item)

        for s in res["sections"]:
            self.sec_tree.insert("", tk.END, values=(
                s["name"],
                f"{s['virtual_size']:,} bytes",
                f"{s['raw_size']:,} bytes",
                s["entropy"],
                "YES (ALERT)" if s["is_wx"] else "No",
                s["status"]
            ))

        self.log_message(f"🔬 PE Analysis completed for {os.path.basename(file_path)}: {res['verdict']}", 
                         level="SAFE" if res["verdict_color"] == "safe" else "WARN")

    # =========================================================================
    # TAB 5: SECURITY EVENT LOG
    # =========================================================================
    def build_tab_logs(self):
        container = tk.Frame(self.tab_container, bg=self.c_bg)

        # Header Info Card
        hdr_card = tk.Frame(container, bg=self.c_card, padx=18, pady=12,
                            highlightbackground=self.c_card_border, highlightthickness=1)
        hdr_card.pack(fill=tk.X, pady=(0, 10))

        title = tk.Label(hdr_card, text="📋 Security Event & Detection Audit Log", 
                         font=("Segoe UI", 13, "bold"), fg=self.c_text, bg=self.c_card)
        title.pack(anchor="w")

        desc = tk.Label(hdr_card, 
                        text="Real-time chronological events from signature scanning, heuristic evaluations, quarantine vaults, and watchdog honeypots.",
                        font=("Segoe UI", 9), fg=self.c_muted, bg=self.c_card)
        desc.pack(anchor="w", pady=(2, 0))

        # Console Text Box
        console_frame = tk.Frame(container, bg=self.c_card, padx=10, pady=10,
                                 highlightbackground=self.c_card_border, highlightthickness=1)
        console_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 10))

        self.full_log_text = scrolledtext.ScrolledText(console_frame, wrap=tk.WORD, 
                                                       bg="#05070a", fg="#c9d1d9",
                                                       font=("Consolas", 10),
                                                       bd=0, relief="flat", insertbackground="white")
        self.full_log_text.pack(fill=tk.BOTH, expand=True)

        # Configure rich color tags
        self.full_log_text.tag_config("SAFE", foreground=self.c_safe)
        self.full_log_text.tag_config("WARN", foreground=self.c_warn)
        self.full_log_text.tag_config("DANGER", foreground=self.c_danger)
        self.full_log_text.tag_config("INFO", foreground=self.c_accent)

        # Controls Bar
        ctrl_bar = tk.Frame(container, bg=self.c_bg)
        ctrl_bar.pack(fill=tk.X)

        btn_clear = tk.Button(ctrl_bar, text="Clear Console", 
                              font=("Segoe UI", 10), 
                              bg=self.c_card, fg=self.c_muted, 
                              relief="flat", padx=14, pady=6, bd=0, cursor="hand2",
                              highlightbackground=self.c_card_border, highlightthickness=1,
                              command=lambda: self.full_log_text.delete(1.0, tk.END))
        btn_clear.pack(side=tk.LEFT, padx=(0, 8))

        btn_export = tk.Button(ctrl_bar, text="💾 Export Log...", 
                               font=("Segoe UI", 10), 
                               bg=self.c_card, fg=self.c_text, 
                               relief="flat", padx=14, pady=6, bd=0, cursor="hand2",
                               highlightbackground=self.c_card_border, highlightthickness=1,
                               command=self.export_log_file)
        btn_export.pack(side=tk.LEFT)

        return container

    def export_log_file(self):
        target = filedialog.asksaveasfilename(defaultextension=".txt", 
                                              filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")],
                                              initialfile=f"secure_antivirus_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")
        if target:
            with open(target, "w", encoding="utf-8") as f:
                f.write(self.full_log_text.get(1.0, tk.END))
            messagebox.showinfo("Log Exported", f"Log saved to:\n{target}")

    # =========================================================================
    # LOGGING & FEEDBACK ENGINE
    # =========================================================================
    def log_message(self, message, level="INFO"):
        lvl = level.upper()
        if hasattr(self, "logger") and self.logger:
            if lvl in ("DANGER", "CRITICAL"):
                self.logger.error(message)
            elif lvl in ("WARN", "WARNING"):
                self.logger.warning(message)
            elif lvl == "SAFE":
                self.logger.info(f"[SAFE] {message}")
            else:
                self.logger.info(message)

        timestamp = datetime.now().strftime("%H:%M:%S")
        log_entry = f"[{timestamp}] [{level}] {message}"
        try:
            print(log_entry)
        except Exception:
            pass

        self.root.after(0, lambda: self._append_logs(log_entry, level))

    def _append_logs(self, log_entry, level):
        # Update overview quick feed
        self.quick_feed_text.insert(tk.END, log_entry + "\n")
        self.quick_feed_text.see(tk.END)

        # Update full audit log tab
        self.full_log_text.insert(tk.END, log_entry + "\n", level)
        self.full_log_text.see(tk.END)

    def set_gui_state(self, state, msg, submsg=""):
        def _update():
            self.hero_title_var.set(msg)
            self.hero_sub_var.set(submsg)

            if state == "safe":
                self.hero_icon.config(text="🛡️", fg=self.c_safe)
                self.hero_title.config(fg=self.c_safe)
                self.status_pill_frame.config(bg="#1a3826", highlightbackground=self.c_safe)
                self.status_pill_text.config(text="● SYSTEM PROTECTED", fg=self.c_safe, bg="#1a3826")
            elif state == "danger":
                self.hero_icon.config(text="⚠️", fg=self.c_danger)
                self.hero_title.config(fg=self.c_danger)
                self.status_pill_frame.config(bg="#3d1d1f", highlightbackground=self.c_danger)
                self.status_pill_text.config(text="● THREATS BLOCKED", fg=self.c_danger, bg="#3d1d1f")
            elif state == "scanning":
                self.hero_icon.config(text="🔍", fg=self.c_accent)
                self.hero_title.config(fg=self.c_accent)
                self.status_pill_frame.config(bg="#15283f", highlightbackground=self.c_accent)
                self.status_pill_text.config(text="● SCAN ACTIVE", fg=self.c_accent, bg="#15283f")

        self.root.after(0, _update)

    def handle_ransomware_alert(self, path, reason):
        self.log_message(f"🚨 CRITICAL RANSOMWARE ALERT: {reason} on canary trap {path}", level="DANGER")
        self.set_gui_state("danger", "Ransomware Alert!", "Suspicious file modification pattern detected.")
        now = time.time()
        if now - getattr(self, "_last_canary_popup_time", 0) > 10.0:
            self._last_canary_popup_time = now
            def _popup():
                messagebox.showwarning("Anti-Ransomware Honeytrap", 
                                       f"Suspicious activity intercepted!\n\nCanary tripwire triggered: {os.path.basename(path)}\nPossible ransomware attack neutralized.")
            self.root.after(0, _popup)

    def on_close(self):
        try:
            self.watchdog.stop_monitoring()
        except Exception:
            pass
        try:
            if hasattr(self, "log_listener") and self.log_listener:
                self.log_listener.stop()
                for h in getattr(self.log_listener, "handlers", []):
                    h.close()
        except Exception:
            pass
        self.root.destroy()

    # =========================================================================
    # SCANNING OPERATIONS
    # =========================================================================
    def start_smart_scan(self):
        user_home = os.path.expanduser("~")
        smart_targets = [
            os.path.join(user_home, "Downloads"),
            os.path.join(user_home, "Desktop"),
            os.path.join(user_home, "Documents")
        ]
        # Find first existing target or prompt
        valid_targets = [p for p in smart_targets if os.path.exists(p)]
        target = valid_targets[0] if valid_targets else user_home
        self._initiate_scan(target, scan_label="Smart Scan")

    def start_custom_folder_scan(self):
        target = filedialog.askdirectory(title="Select Folder to Scan")
        if target:
            self._initiate_scan(target, scan_label="Custom Folder Scan")

    def start_single_file_scan(self):
        target = filedialog.askopenfilename(title="Select File to Scan")
        if target:
            self._initiate_scan(target, scan_label="Single File Scan", is_file=True)

    def _initiate_scan(self, path_to_scan, scan_label="Scan", is_file=False):
        if self.scanning:
            messagebox.showinfo("Scan in Progress", "A scan is already actively running.")
            return

        self.scanning = True
        self.btn_smart_scan.config(state=tk.DISABLED)
        self.lbl_scan_status.config(text=f"Running {scan_label}...")
        self.scan_path_var.set(f"Target: {path_to_scan}")
        self.progressbar.start(15)
        self.set_gui_state("scanning", f"Scanning: {os.path.basename(path_to_scan) or path_to_scan}", "Analyzing signatures and heuristic structures...")

        self.log_message(f"Starting {scan_label} on: {path_to_scan}")

        t = threading.Thread(target=self._run_scan_thread, args=(path_to_scan, is_file), daemon=True)
        t.start()

    def _run_scan_thread(self, path_to_scan, is_file):
        try:
            signatures = load_database()
            self.log_message(f"Loaded {len(signatures):,} threat signatures from local database.")

            yara_rules = self.load_yara_rules()
            if yara_rules:
                self.log_message("YARA heuristic rule engine initialized.")

            infected_files = []
            if is_file:
                if scan_file(path_to_scan, signatures, yara_rules):
                    infected_files.append(path_to_scan)
            else:
                infected_files = scan_directory(path_to_scan, signatures, yara_rules)

            if infected_files:
                self.log_message(f"🚨 DANGER! Identified {len(infected_files)} infected file(s):", level="DANGER")
                for f in infected_files:
                    self.log_message(f"  - Infected: {f}", level="DANGER")
                    self.quarantine_file(f)

                self.set_gui_state("danger", f"{len(infected_files)} Threats Quarantined", 
                                   "Malware threats isolated in the encrypted Quarantine Vault.")
                self.root.after(0, lambda: self.lbl_scan_counts.config(text=f"{len(infected_files)} Threats Caught"))
            else:
                self.log_message("✅ Scan complete. Zero malicious anomalies found.", level="SAFE")
                self.set_gui_state("safe", "System Shields Fully Operational", 
                                   f"Scan clean on {os.path.basename(path_to_scan) or path_to_scan}. No threats found.")
                self.root.after(0, lambda: self.lbl_scan_counts.config(text="Clean - No Threats Found"))

        except Exception as e:
            self.log_message(f"❌ Error during scan execution: {str(e)}", level="DANGER")
            self.set_gui_state("danger", "Scan Interrupted", f"Error: {str(e)}")
        finally:
            self.root.after(0, self._finish_scan_ui)

    def _finish_scan_ui(self):
        self.scanning = False
        self.progressbar.stop()
        self.btn_smart_scan.config(state=tk.NORMAL)
        self.lbl_scan_status.config(text="Scan Finished")
        self.refresh_metric_cards()
        self.populate_vault_table()

    def quarantine_file(self, file_path):
        eval_result = self.gatekeeper.evaluate_execution_permission(file_path)
        if eval_result.get("verdict") == "ALLOW":
            self.log_message(f"🛡️ SKIPPED (Allowlisted): {file_path}", level="SAFE")
            return

        try:
            quar_id = self.vault.isolate_threat(file_path, threat_name="Generic.Malware.Blocked")
            self.log_message(f"⚠️ ENCRYPTED & VAULTED: {file_path} -> [{quar_id}]", level="WARN")
        except Exception as e:
            self.log_message(f"❌ Error isolating {file_path} in vault: {e}", level="DANGER")

    def load_yara_rules(self):
        rule_files = {}
        if os.path.exists(YARA_RULES_DIR):
            for filename in os.listdir(YARA_RULES_DIR):
                if filename.endswith(".yar") or filename.endswith(".yara"):
                    filepath = os.path.join(YARA_RULES_DIR, filename)
                    rule_files[filename] = filepath
        if not rule_files:
            return None
        try:
            return yara.compile(filepaths=rule_files)
        except yara.Error as e:
            self.log_message(f"❌ Error compiling YARA rules: {e}", level="WARN")
            return None

    def update_database_periodically(self):
        while True:
            time.sleep(DB_UPDATE_INTERVAL)
            self.do_update_db()

    def manual_update_db(self):
        threading.Thread(target=self.do_update_db, daemon=True).start()

    def prompt_auth_key(self):
        """Saves an optional abuse.ch key or export link, then updates with it."""
        text = simpledialog.askstring(
            "abuse.ch Auth-Key",
            "Optional: updates already work without a key.\n\n"
            "Paste your Auth-Key (adds malware from the last 48 hours), or the full SHA256\n"
            "download link from https://bazaar.abuse.ch/export/ (gets the complete list).\n\n"
            "It is stored encrypted on this PC.",
            show="*", parent=self.root)
        if not text:
            return
        try:
            save_credential(text)
        except Exception as e:
            messagebox.showerror("abuse.ch Auth-Key", str(e))
            return
        self.manual_update_db()

    def do_update_db(self):
        self.log_message("Downloading latest signature definitions...")
        self.root.after(0, lambda: self.btn_update.config(state=tk.DISABLED))
        try:
            try:
                count = download_database()
            except AuthKeyError as e:
                self.log_message(f"⚠️ {e} Using the free list instead. Click 🔑 to enter a new key.", level="WARN")
                count = download_database(use_key=False)
            self.log_message(f"✅ Definitions downloaded and synced successfully: {count:,} signatures.", level="SAFE")
            self.set_gui_state("safe", "System Shields Fully Operational", "Database definitions updated to current release.")
        except Exception as e:
            self.log_message(f"❌ Failed to download definitions: {e}", level="WARN")
        finally:
            self.root.after(0, lambda: self.btn_update.config(state=tk.NORMAL))


def main():
    try:
        root = tk.Tk()
        app = AntivirusGUI(root)
        root.mainloop()
    except Exception as e:
        import traceback
        os.makedirs("logs", exist_ok=True)
        try:
            with open("logs/crash.log", "w", encoding="utf-8") as f:
                traceback.print_exc(file=f)
        except PermissionError:
            # If crash log is locked, try to delete and recreate
            try:
                os.remove("logs/crash.log")
                with open("logs/crash.log", "w", encoding="utf-8") as f:
                    traceback.print_exc(file=f)
            except Exception:
                # Print to console if file write fails
                traceback.print_exc()
        except Exception:
            # Print to console if any other error
            traceback.print_exc()


if __name__ == "__main__":
    main()
