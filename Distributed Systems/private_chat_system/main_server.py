import socket
import json
import threading
import datetime
import os

# Main Server (Level 1) Configuration
MAIN_HOST = '127.0.0.1'
MAIN_PORT = 5000
LOG_FILE = 'permanent_threat_logs.json'

def log_danger(data):
    """Saves flagged chat data permanently in JSON and Text format."""
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ip = data.get('ip_address')
    reason = data.get('reason')
    history = data.get('chat_history', [])
    
    # JSON Log
    entry = {
        "timestamp": timestamp,
        "ip_address": ip,
        "reason": reason,
        "chat_history": history
    }
    
    logs = []
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, 'r') as f:
            try: logs = json.load(f)
            except: logs = []
    logs.append(entry)
    with open(LOG_FILE, 'w') as f:
        json.dump(logs, f, indent=4)

    # TEXT Log (Human Readable as requested)
    with open('threat_report.txt', 'a') as f:
        f.write("="*50 + "\n")
        f.write(f"ALERT TIMESTAMP: {timestamp}\n")
        f.write(f"SENDER IP: {ip}\n")
        f.write(f"VIOLATION: {reason}\n")
        f.write("-" * 20 + " CHAT LOG " + "-" * 20 + "\n")
        for msg in history:
            f.write(f"[{msg['time']}] {msg['sender']}: {msg['message']}\n")
        f.write("="*50 + "\n\n")
    
    print(f"[Level 1] ALERT: Threat logged to 'threat_report.txt' for IP {ip}")

def handle_edge_server(conn, addr):
    print(f"[Level 1] Edge Server connected from {addr}")
    while True:
        try:
            data = conn.recv(4096).decode('utf-8')
            if not data:
                break
            
            payload = json.loads(data)
            if payload.get('type') == 'DANGER_ALERT':
                log_danger(payload)
        except Exception as e:
            print(f"[Level 1] Error handling Edge Server: {e}")
            break
    conn.close()

def start_main_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind((MAIN_HOST, MAIN_PORT))
    server.listen(5)
    print(f"[Level 1] Main Server listening on {MAIN_HOST}:{MAIN_PORT}")
    
    while True:
        conn, addr = server.accept()
        client_thread = threading.Thread(target=handle_edge_server, args=(conn, addr))
        client_thread.start()

if __name__ == "__main__":
    start_main_server()
