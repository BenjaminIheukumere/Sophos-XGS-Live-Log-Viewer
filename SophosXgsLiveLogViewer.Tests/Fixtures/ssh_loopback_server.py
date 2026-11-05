"""Loopback-only SSH test fixture. Generated credentials use pipes, never disk or arguments."""

import base64
import hashlib
import json
import logging
import secrets
import socket
import sys
import threading
import time

import paramiko
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

logging.getLogger("paramiko").addHandler(logging.NullHandler())
logging.getLogger("paramiko").propagate = False


def main() -> None:
    password = secrets.token_urlsafe(32)
    phrase = secrets.token_urlsafe(32)
    host_keys = [paramiko.ECDSAKey.generate(), paramiko.ECDSAKey.generate()]
    allowed_keys: set[str] = set()
    cases: list[dict[str, str]] = []
    for name, key in [
        ("RSA", rsa.generate_private_key(public_exponent=65537, key_size=2048)),
        ("ECDSA", ec.generate_private_key(ec.SECP256R1())),
        ("Ed25519", ed25519.Ed25519PrivateKey.generate()),
    ]:
        public = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        allowed_keys.add(public.decode().split()[1])
        for encrypted in (False, True):
            encryption = serialization.BestAvailableEncryption(phrase.encode()) if encrypted else serialization.NoEncryption()
            data = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, encryption)
            cases.append({"name": f"{name}-OpenSSH-{'encrypted' if encrypted else 'plain'}", "key": data.decode(), "phrase": phrase if encrypted else ""})
        data = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(phrase.encode()))
        cases.append({"name": f"{name}-PKCS8-encrypted", "key": data.decode(), "phrase": phrase})

    lock = threading.Lock()
    state = {"host": 0, "auth_requests": 0, "shells": 0, "bootstrap": 0, "banner": False, "banner_accepted": 0}

    class Server(paramiko.ServerInterface):
        def get_allowed_auths(self, username: str) -> str:
            return "publickey,password"

        def check_auth_password(self, username: str, supplied: str) -> int:
            with lock:
                state["auth_requests"] += 1
            return paramiko.AUTH_SUCCESSFUL if username == "test-admin" and secrets.compare_digest(supplied, password) else paramiko.AUTH_FAILED

        def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
            with lock:
                state["auth_requests"] += 1
            return paramiko.AUTH_SUCCESSFUL if username == "test-admin" and key.get_base64() in allowed_keys else paramiko.AUTH_FAILED

        def check_channel_request(self, kind: str, chanid: int) -> int:
            return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

        def check_channel_pty_request(self, channel: paramiko.Channel, term: bytes, width: int, height: int, pixelwidth: int, pixelheight: int, modes: bytes) -> bool:
            return True

        def check_channel_shell_request(self, channel: paramiko.Channel) -> bool:
            with lock:
                state["shells"] += 1
            return True

    def serve(client: socket.socket) -> None:
        transport = paramiko.Transport(client)
        transport.banner_timeout = transport.auth_timeout = 10
        try:
            with lock:
                host = host_keys[state["host"]]
                banner = state["banner"]
            transport.add_server_key(host)
            transport.start_server(server=Server())
            channel = transport.accept(10)
            if channel is None:
                return
            channel.settimeout(12)
            time.sleep(0.5)
            if banner:
                channel.sendall(b"ACCESS WARNING\r\nAre you sure you want to Continue (y/n):")
            data = b""
            emitted = False
            while transport.is_active() and not channel.closed:
                chunk = channel.recv(65536)
                if not chunk:
                    break
                data += chunk
                if len(data) > 262144:
                    break
                if not emitted and b"SXLV_CPU_PREV=" in data:
                    lines = data.decode(errors="replace").splitlines()
                    expected = ["y", "5", "3"] if banner else ["5", "3"]
                    if lines[:len(expected)] != expected:
                        break
                    with lock:
                        state["bootstrap"] += 1
                        state["banner_accepted"] += int(banner)
                    # Only emit synthetic text. Never execute anything sent by the client.
                    channel.sendall(b"__SXLV_CONNTRACK__\x1e[NEW] proto=udp orig-src=192.0.2.10 orig-dst=203.0.113.53 orig-sport=53001 orig-dport=53 [UNREPLIED] fw_action=1 fwid=1 id=15 startstamp=1800000000\n")
                    emitted = True
        except (OSError, EOFError, paramiko.SSHException):
            pass
        finally:
            transport.close()
            client.close()

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)

        def accept_connections() -> None:
            while True:
                try:
                    client, _ = listener.accept()
                except OSError:
                    return
                threading.Thread(target=serve, args=(client,), daemon=True).start()

        threading.Thread(target=accept_connections, daemon=True).start()
        fingerprints = ["SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=") for key in host_keys]
        print(json.dumps({"port": listener.getsockname()[1], "password": password, "fingerprints": fingerprints, "cases": cases}), flush=True)
        for line in sys.stdin:
            command = line.strip()
            if command == "quit":
                break
            with lock:
                if command == "rotate":
                    state["host"] = 1
                elif command == "banner":
                    state["banner"] = True
                print(json.dumps(state), flush=True)


if __name__ == "__main__":
    main()
