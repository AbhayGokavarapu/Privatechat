import socket
import json
import threading
import datetime
import requests # Added for fetching threat words
import re # Added for exact word matching

# Edge Server (Level 2) Configuration
EDGE_HOST = '127.0.0.1'
EDGE_PORT = 5001
MAIN_HOST = '127.0.0.1'
MAIN_PORT = 5000

# Base danger categories
THREAT_KEYWORDS = ["threat", "kill", "bomb", "attack", "suicide", "murder", "gun", "poison", "terrorist", "hijack"]
ABUSIVE_KEYWORDS = ["stupid", "idiot", "shame", "vulgar", "abuse", "ugly", "useless", "disgusting"]
MISBEHAVE_KEYWORDS = ["illegal", "hack", "steal", "drugs", "darkweb", "ransomware", "virus"]

def fetch_threat_words():
    """Fetches a comprehensive list of bad words from the web."""
    all_words = set(THREAT_KEYWORDS + ABUSIVE_KEYWORDS + MISBEHAVE_KEYWORDS)
    try:
        # Fetching from a known repository (Google Profanity Words)
        url = "https://raw.githubusercontent.com/coffee-and-fun/google-profanity-words/main/data/en.txt"
        response = requests.get(url, timeout=5)
        if response.status_code == 200:
            web_words = response.text.splitlines()
            all_words.update([word.strip().lower() for word in web_words if word.strip()])
            print(f"[Level 2] Successfully fetched {len(web_words)} words from the web.")
        else:
            print("[Level 2] Failed to fetch words from web, using fallback list.")
    except Exception as e:
        print(f"[Level 2] Error fetching words from web: {e}. Using fallback list.")
    return list(all_words)

ALL_DANGER_WORDS = fetch_threat_words()

class EdgeServer:
    def __init__(self):
        self.clients = []
        self.client_keys = {}
        self.chat_history = []
        self.flagged = False
        self.threat_reason = None
        self.main_conn = None
        self.lock = threading.Lock()

    def connect_to_main(self):
        try:
            self.main_conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.main_conn.connect((MAIN_HOST, MAIN_PORT))
            print("[Level 2] Connected to Main Server (Level 1)")
        except Exception as e:
            print(f"[Level 2] Could not connect to Level 1: {e}")

    def scan_for_danger(self, message):
        """Scans for danger words using regex for exact word matching."""
        message_lower = message.lower()
        for word in ALL_DANGER_WORDS:
            # Use \b to ensure we match only whole words
            pattern = rf"\b{re.escape(word)}\b"
            if re.search(pattern, message_lower):
                self.flagged = True
                self.threat_reason = f"Keyword detected: {word}"
                return True
        return False

    def handle_client(self, conn, addr):
        print(f"[Level 2] Client connected from {addr}")
        with self.lock:
            self.clients.append(conn)

        # Buffer key sync logic
        for other_addr, key_payload in self.client_keys.items():
            if other_addr != addr:
                try: conn.send(json.dumps(key_payload).encode('utf-8'))
                except: pass

        while True:
            try:
                data = conn.recv(4096).decode('utf-8')
                if not data: break

                payload = json.loads(data)

                if payload.get('type') == 'KEY_EXCHANGE':
                    self.client_keys[addr] = payload
                    for client in self.clients:
                        if client != conn:
                            client.send(data.encode('utf-8'))

                elif payload.get('type') == 'MESSAGE':
                    msg_content = payload.get('scan_content', '')
                    self.chat_history.append({
                        "sender": addr[0],
                        "time": datetime.datetime.now().strftime("%H:%M:%S"),
                        "message": msg_content
                    })
                    
                    if self.scan_for_danger(msg_content):
                        print(f"[Level 2] ALERT: Violation from {addr[0]} detected.")
                        print(f"[Level 2] Reason: {self.threat_reason}. CLOSING ROOM...")
                        self.terminate_session(addr[0])
                        return # Stop handler thread for this client

                    # Normal forwarding
                    for client in self.clients:
                        if client != conn:
                            client.send(data.encode('utf-8'))

            except Exception as e:
                break

        # Normal cleanup if thread finishes without threat
        with self.lock:
            if conn in self.clients:
                self.clients.remove(conn)
            
            # If no clients are left and no threat was flagged, destroy temporary data
            if not self.clients and not self.flagged:
                print("[Level 2] All clients disconnected normally. Destroying temporary chat history.")
                self.chat_history = []
                self.client_keys = {}
        conn.close()

    def terminate_session(self, ip_addr):
        """Forces room closure and logs to Level 1."""
        # Report to Level 1
        if self.flagged and self.main_conn:
            payload = {
                "type": "DANGER_ALERT",
                "ip_address": ip_addr,
                "reason": self.threat_reason,
                "chat_history": self.chat_history
            }
            try: self.main_conn.send(json.dumps(payload).encode('utf-8'))
            except: pass
        
        # Disconnect EVERYONE in the room
        print("[Level 2] Terminating all active client connections.")
        with self.lock:
            for client in self.clients:
                try: client.close()
                except: pass
            self.clients.clear()
            self.client_keys.clear()
            self.chat_history = []
            self.flagged = False

    def start(self):
        self.connect_to_main()
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind((EDGE_HOST, EDGE_PORT))
        server.listen(5)
        print(f"[Level 2] Edge Server listening on {EDGE_HOST}:{EDGE_PORT}")
        
        while True:
            conn, addr = server.accept()
            threading.Thread(target=self.handle_client, args=(conn, addr)).start()

if __name__ == "__main__":
    edge = EdgeServer()
    edge.start()
