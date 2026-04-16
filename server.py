import socket
import threading
import random
import math
import hashlib
import time

class Server:
    def __init__(self, port: int) -> None:
        self.host = '127.0.0.1'
        self.port = port
        self.clients = []
        self.username_lookup = {}
        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.client_keys = {}

    def start(self):
        self.s.bind((self.host, self.port))
        self.s.listen(100)
        print(f"[*] Server started on {self.host}:{self.port}")

        p, q = 157, 163
        self.n = p * q
        phi = (p - 1) * (q - 1)
        self.e = 65537
        while math.gcd(self.e, phi) != 1:
            self.e += 2
        self.d = pow(self.e, -1, phi)

        self.secret_key = random.randint(1000, 9999)

        while True:
            c, addr = self.s.accept()
            username = c.recv(1024).decode()
            client_key_data = c.recv(1024).decode()
            cn, ce = map(int, client_key_data.split(','))

            self.client_keys[c] = (cn, ce)
            self.username_lookup[c] = username

            c.send(f"{self.n},{self.e}".encode())
            time.sleep(0.1)

            encrypted_secret = pow(self.secret_key, ce, cn)
            c.send(str(encrypted_secret).encode())

            print(f"{username} joined")
            self.clients.append(c)
            self.broadcast(f'System: {username} has joined the chat', sender=None)

            threading.Thread(target=self.handle_client, args=(c, addr)).start()

    def broadcast(self, msg: str, sender: socket.socket = None):
        for client in self.clients:
            if client != sender:
                try:
                    cn, ce = self.client_keys[client]

                    msg_hash = hashlib.sha256(msg.encode()).hexdigest()

                    encrypted_vals = [str(pow(ord(char), ce, cn)) for char in msg]
                    encrypted_str = ",".join(encrypted_vals)

                    final_msg = f"{msg_hash}|{encrypted_str}"
                    client.send(final_msg.encode())
                except KeyError:
                    client.send(msg.encode())

    def handle_client(self, c: socket.socket, addr):
        print(f"[*] Handling connection from {addr}")
        while True:
            try:
                raw_data = c.recv(4096).decode()
                if not raw_data:
                    break

                if '|' in raw_data:
                    received_hash, encrypted_part = raw_data.split('|')

                    encrypted_values = [int(x) for x in encrypted_part.split(',')]
                    decrypted_msg = "".join([chr(pow(v, self.d, self.n)) for v in encrypted_values])

                    calc_hash = hashlib.sha256(decrypted_msg.encode()).hexdigest()
                    if calc_hash == received_hash:
                        print(f"[Server Log] {decrypted_msg}")
                        self.broadcast(decrypted_msg, sender=c)
                    else:
                        print(f"[!] Integrity error from {self.username_lookup[c]}")
                else:
                    self.broadcast(raw_data, sender=c)

            except Exception as e:
                print(f"Error handling client: {e}")
                break

        if c in self.clients:
            self.clients.remove(c)
            username = self.username_lookup.get(c, "Unknown")
            print(f"[*] {username} disconnected.")
            self.broadcast(f"System: {username} left the chat.", sender=None)
            c.close()

if __name__ == "__main__":
    s = Server(9001)
    s.start()
