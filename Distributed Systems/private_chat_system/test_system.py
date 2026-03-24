import subprocess
import time
import os
import json

def test_chat_system():
    project_dir = r"C:\Users\abhay\OneDrive - Amrita vishwa vidyapeetham\SEM6\private_chat_system"
    
    print("Step 1: Starting Main Server (Level 1)...")
    main_server = subprocess.Popen(["python", "main_server.py"], cwd=project_dir)
    time.sleep(2)
    
    print("Step 2: Starting Edge Server (Level 2)...")
    edge_server = subprocess.Popen(["python", "edge_server.py"], cwd=project_dir)
    time.sleep(2)
    
    # We will simulate two clients using a script that sends predefined messages
    client_script = """
import socket
import json
import time
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import os

def run_test_client(name, messages):
    conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    conn.connect(('127.0.0.1', 5001))
    
    private_key = ec.generate_private_key(ec.SECP256R1())
    pub_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('utf-8')
    conn.send(json.dumps({"type": "KEY_EXCHANGE", "key": pub_bytes}).encode('utf-8'))
    
    # Simple wait for exchange
    time.sleep(1)
    
    for msg in messages:
        payload = {
            "type": "MESSAGE",
            "content": "encrypted_placeholder", # In real test we'd derive key, but for server scan we need scan_content
            "scan_content": msg
        }
        conn.send(json.dumps(payload).encode('utf-8'))
        print(f"[{name}] Sent: {msg}")
        time.sleep(1)
    
    conn.close()

if __name__ == '__main__':
    import sys
    name = sys.argv[1]
    is_danger = sys.argv[2] == 'True'
    if is_danger:
        run_test_client(name, ["Hello", "This is a danger threat test"])
    else:
        run_test_client(name, ["Hi", "Everything is safe here"])
"""
    with open(os.path.join(project_dir, "sim_client.py"), "w") as f:
        f.write(client_script)

    print("Step 3: Running Safe Session...")
    c1 = subprocess.Popen(["python", "sim_client.py", "ClientA", "False"], cwd=project_dir)
    c2 = subprocess.Popen(["python", "sim_client.py", "ClientB", "False"], cwd=project_dir)
    c1.wait()
    c2.wait()
    time.sleep(2)
    
    print("Step 4: Running Danger Session...")
    c3 = subprocess.Popen(["python", "sim_client.py", "ClientC", "True"], cwd=project_dir)
    c4 = subprocess.Popen(["python", "sim_client.py", "ClientD", "True"], cwd=project_dir)
    c3.wait()
    c4.wait()
    time.sleep(2)
    
    print("Step 5: Verifying Logs...")
    log_path = os.path.join(project_dir, "permanent_threat_logs.json")
    if os.path.exists(log_path):
        with open(log_path, 'r') as f:
            logs = json.load(f)
            print(f"Found {len(logs)} threat entries.")
            print(json.dumps(logs, indent=2))
    else:
        print("ERROR: No threat logs found!")

    # Cleanup
    main_server.terminate()
    edge_server.terminate()

if __name__ == "__main__":
    test_chat_system()
