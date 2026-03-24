import socket
import json
import threading
import sys
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import os
import tkinter as tk
from tkinter import scrolledtext, messagebox

# Client Configuration
EDGE_HOST = '127.0.0.1'
EDGE_PORT = 5001

class SecureClient:
    def __init__(self):
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        self.public_key = self.private_key.public_key()
        self.shared_key = None
        self.ratchet_key = None
        self.conn = None
        self.root = None
        self.chat_area = None
        self.msg_entry = None

    def derive_key(self, peer_public_key_bytes):
        peer_public_key = serialization.load_pem_public_key(peer_public_key_bytes)
        shared_secret = self.private_key.exchange(ec.ECDH(), peer_public_key)
        self.shared_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b'handshake data',
        ).derive(shared_secret)
        self.ratchet_key = self.shared_key
        self.display_message("[System] Shared key derived successfully. Room is now secure.")

    def ratchet(self):
        """Simple ratchet: Update key for next message."""
        digest = hashes.Hash(hashes.SHA256())
        digest.update(self.ratchet_key)
        self.ratchet_key = digest.finalize()

    def encrypt(self, plaintext):
        iv = os.urandom(16)
        cipher = Cipher(algorithms.AES(self.ratchet_key), modes.CFB(iv))
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(plaintext.encode('utf-8')) + encryptor.finalize()
        return iv.hex() + ciphertext.hex()

    def decrypt(self, encrypted_hex):
        iv = bytes.fromhex(encrypted_hex[:32])
        ciphertext = bytes.fromhex(encrypted_hex[32:])
        cipher = Cipher(algorithms.AES(self.ratchet_key), modes.CFB(iv))
        decryptor = cipher.decryptor()
        return (decryptor.update(ciphertext) + decryptor.finalize()).decode('utf-8')

    def send_message(self, event=None):
        content = self.msg_entry.get()
        if not content:
            return
        
        if not self.ratchet_key:
            self.display_message("[System] Waiting for partner to connect...")
            return

        try:
            encrypted = self.encrypt(content)
            payload = {
                "type": "MESSAGE",
                "content": encrypted,
                "scan_content": content 
            }
            self.conn.send(json.dumps(payload).encode('utf-8'))
            self.display_message(f"You: {content}")
            self.msg_entry.delete(0, tk.END)
            self.ratchet()
        except Exception as e:
            self.display_message(f"[Error] Failed to send: {e}")

    def receive_loop(self):
        while True:
            try:
                data = self.conn.recv(4096).decode('utf-8')
                if not data:
                    break
                
                payload = json.loads(data)
                if payload.get('type') == 'KEY_EXCHANGE':
                    self.display_message("[System] Received Peer Public Key.")
                    self.derive_key(payload['key'].encode('utf-8'))
                elif payload.get('type') == 'MESSAGE':
                    decrypted = self.decrypt(payload['content'])
                    self.display_message(f"Partner: {decrypted}")
                    self.ratchet()
            except Exception as e:
                self.display_message(f"[System] Connection closed or error: {e}")
                break

    def display_message(self, msg):
        if self.chat_area:
            self.chat_area.config(state=tk.NORMAL)
            self.chat_area.insert(tk.END, msg + "\n")
            self.chat_area.see(tk.END)
            self.chat_area.config(state=tk.DISABLED)

    def setup_gui(self):
        self.root = tk.Tk()
        self.root.title("Private Chat - Secure Room")
        self.root.geometry("450x600")
        self.root.configure(bg="#2c3e50")

        # Header
        header = tk.Label(self.root, text="🛡️ Secure Private Chat", font=("Helvetica", 16, "bold"), bg="#34495e", fg="white", pady=10)
        header.pack(fill=tk.X)

        # Chat display area
        self.chat_area = scrolledtext.ScrolledText(self.root, state=tk.DISABLED, wrap=tk.WORD, bg="#ecf0f1", font=("Arial", 11))
        self.chat_area.pack(padx=15, pady=10, fill=tk.BOTH, expand=True)

        # Input frame
        input_frame = tk.Frame(self.root, bg="#2c3e50")
        input_frame.pack(fill=tk.X, padx=15, pady=10)

        self.msg_entry = tk.Entry(input_frame, font=("Arial", 12), relief=tk.FLAT)
        self.msg_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=8)
        self.msg_entry.bind("<Return>", self.send_message)

        send_button = tk.Button(input_frame, text="Send", command=self.send_message, bg="#27ae60", fg="white", font=("Helvetica", 10, "bold"), relief=tk.FLAT, padx=20)
        send_button.pack(side=tk.RIGHT, padx=(10, 0))

        self.display_message("[System] Connecting to server...")

    def start(self):
        try:
            self.conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.conn.connect((EDGE_HOST, EDGE_PORT))
        except Exception as e:
            messagebox.showerror("Connection Error", f"Could not connect to Edge Server: {e}")
            return

        self.setup_gui()

        # Send Public Key
        pub_bytes = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')
        
        exchange_payload = {
            "type": "KEY_EXCHANGE",
            "key": pub_bytes
        }
        self.conn.send(json.dumps(exchange_payload).encode('utf-8'))

        threading.Thread(target=self.receive_loop, daemon=True).start()
        
        self.root.mainloop()

if __name__ == "__main__":
    client = SecureClient()
    client.start()
