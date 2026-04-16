import socket
import threading
import hashlib
import math
import time

class Client:
    def __init__(self, server_ip: str, port: int, username: str) -> None:
        self.server_ip = server_ip
        self.port = port
        self.username = username

        self.private_key = None
        self.public_key = None
        self.peer_public_key = None

    def init_connection(self):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.s.connect((self.server_ip, self.port))
        except Exception as e:
            print("[client]: could not connect to server: ", e)
            return

        self.s.send(self.username.encode())
        time.sleep(0.1)

        p, q = 167, 173
        n = p * q
        phi = (p - 1) * (q - 1)
        e = 65537
        while math.gcd(e, phi) != 1:
            e += 2
        d = pow(e, -1, phi)
        self.public_key = (n, e)
        self.private_key = (n, d)

        self.s.send(f"{n},{e}".encode())
        peer_data = self.s.recv(1024).decode()
        pn, pe = map(int, peer_data.split(','))
        self.peer_public_key = (pn, pe)

        try:
            self.s.settimeout(2.0)
            enc_secret = self.s.recv(4096).decode()
        except:
            pass
        finally:
            self.s.settimeout(None)

        threading.Thread(target=self.read_handler, daemon=True).start()
        self.write_handler()

    def read_handler(self):
        while True:
            try:
                raw_data = self.s.recv(4096).decode()
                if not raw_data:
                    break

                if '|' not in raw_data:
                    print(raw_data)
                    continue

                received_hash, encrypted_part = raw_data.split('|')
                n, d = self.private_key

                encrypted_values = [int(x) for x in encrypted_part.split(',')]
                decrypted_msg = "".join([chr(pow(v, d, n)) for v in encrypted_values])

                calc_hash = hashlib.sha256(decrypted_msg.encode()).hexdigest()

                if calc_hash == received_hash:
                    print(f"\n{decrypted_msg}")
                else:
                    print("\n[!] Integrity error: Hash mismatch (Повідомлення змінено!)")
            except Exception as e:
                print(f"\n[!] Read error: {e}")
                break

    def write_handler(self):
        while True:
            message = input().strip()
            if not message:
                continue

            full_msg = f"{self.username}: {message}"

            msg_hash = hashlib.sha256(full_msg.encode()).hexdigest()

            n, e = self.peer_public_key
            encrypted_values = [str(pow(ord(char), e, n)) for char in full_msg]
            encrypted_str = ",".join(encrypted_values)

            final_packet = f"{msg_hash}|{encrypted_str}"

            self.s.send(final_packet.encode())

if __name__ == "__main__":
    name = input("Введіть ваше ім'я: ")
    cl = Client("127.0.0.1", 9001, name)
    cl.init_connection()
