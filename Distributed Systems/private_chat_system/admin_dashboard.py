import tkinter as tk
from tkinter import scrolledtext, messagebox
import json
import os

class AdminDashboard:
    def __init__(self):
        self.log_file = 'permanent_threat_logs.json'
        self.root = tk.Tk()
        self.root.title("Admin Threat Monitor - Level 1")
        self.root.geometry("800x600")
        self.root.configure(bg="#1a1a1a")

        # Header
        header = tk.Label(self.root, text="🚨 Permanent Threat Logs (Admin View)", 
                         font=("Helvetica", 18, "bold"), bg="#c0392b", fg="white", pady=15)
        header.pack(fill=tk.X)

        # Content area
        self.display_area = scrolledtext.ScrolledText(self.root, state=tk.DISABLED, 
                                                     wrap=tk.WORD, bg="#2b2b2b", fg="#ecf0f1", 
                                                     font=("Consolas", 11))
        self.display_area.pack(padx=20, pady=20, fill=tk.BOTH, expand=True)

        # Buttons
        btn_frame = tk.Frame(self.root, bg="#1a1a1a")
        btn_frame.pack(pady=10)

        refresh_btn = tk.Button(btn_frame, text="🔄 Refresh Logs", command=self.load_logs, 
                               bg="#2980b9", fg="white", font=("Arial", 10, "bold"), padx=20)
        refresh_btn.pack(side=tk.LEFT, padx=10)

        clear_btn = tk.Button(btn_frame, text="🗑️ Close Dashboard", command=self.root.quit, 
                             bg="#7f8c8d", fg="white", font=("Arial", 10, "bold"), padx=20)
        clear_btn.pack(side=tk.LEFT, padx=10)

        self.load_logs()
        self.root.mainloop()

    def load_logs(self):
        self.display_area.config(state=tk.NORMAL)
        self.display_area.delete(1.0, tk.END)

        if not os.path.exists(self.log_file):
            self.display_area.insert(tk.END, "No threat logs found yet.\n")
        else:
            try:
                with open(self.log_file, 'r') as f:
                    logs = json.load(f)
                
                if not logs:
                    self.display_area.insert(tk.END, "Logs are empty.\n")
                
                for entry in reversed(logs): # Show newest first
                    self.display_area.insert(tk.END, f"[{entry['timestamp']}] ALERT\n", "alert")
                    self.display_area.insert(tk.END, f"SENDER IP: {entry['ip_address']}\n")
                    self.display_area.insert(tk.END, f"REASON: {entry['reason']}\n")
                    self.display_area.insert(tk.END, "--- CHAT HISTORY ---\n")
                    for msg in entry['chat_history']:
                        self.display_area.insert(tk.END, f"  {msg['time']} | {msg['sender']}: {msg['message']}\n")
                    self.display_area.insert(tk.END, "="*50 + "\n\n")
            except Exception as e:
                self.display_area.insert(tk.END, f"Error loading logs: {e}\n")

        self.display_area.tag_config("alert", foreground="#e74c3c", font=("Consolas", 12, "bold"))
        self.display_area.config(state=tk.DISABLED)

if __name__ == "__main__":
    AdminDashboard()
