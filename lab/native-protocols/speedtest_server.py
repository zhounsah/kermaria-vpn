"""Bounded LAB_ONLY TCP payload benchmark, only inside the owned gateway namespace.

The protocol frames uncompressed random payload in 256 KiB blocks. TCP framing
bytes are excluded from the reported useful payload. This is not Internet Speedtest.
"""
import json
import os
import socket
import struct
import threading
import time
import uuid

MAXIMUM = 262144
PAYLOAD = os.urandom(MAXIMUM)


def exact(sock, size):
    data = bytearray(size)
    offset = 0
    while offset < size:
        count = sock.recv_into(memoryview(data)[offset:])
        if not count:
            raise EOFError("Truncated speedtest frame")
        offset += count
    return data


def read_frame(sock):
    length = struct.unpack("!I", exact(sock, 4))[0]
    if length > MAXIMUM:
        raise ValueError("Oversized speedtest frame")
    return exact(sock, length) if length else b""


def write_json(sock, body):
    data = json.dumps(body, separators=(",", ":")).encode()
    sock.sendall(struct.pack("!I", len(data)) + data)


class SpeedServer:
    def __init__(self, address, expected_client, protocol, results, lock):
        self.address, self.expected_client, self.protocol = address, expected_client, protocol
        self.results, self.lock = results, lock
        self.stop = threading.Event()
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Address becomes local when the corresponding tunnel/PPP interface exists.
        self.socket.setsockopt(socket.SOL_IP, 15, 1)  # Linux IP_FREEBIND, socket-local only.
        self.socket.bind((address, 5201))
        self.socket.listen(2)
        self.socket.settimeout(0.5)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.stop.is_set():
            try:
                connection, remote = self.socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with connection:
                if remote[0] != self.expected_client:
                    with self.lock:
                        self.results.append({"protocol": self.protocol, "error_type": "UnexpectedClient", "client": remote[0], "expected": self.expected_client})
                    continue
                try:
                    connection.settimeout(80)
                    connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1048576)
                    connection.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1048576)
                    connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    self.handle(connection)
                except Exception as error:
                    with self.lock:
                        self.results.append({"protocol": self.protocol, "error_type": type(error).__name__})

    def handle(self, connection):
        header = read_frame(connection)
        if len(header) > 1024:
            raise ValueError("Oversized control frame")
        request = json.loads(header)
        if set(request) != {"magic", "testId", "direction", "seconds", "warmup", "run"} or request["magic"] != "KVPN_SPEED_V1":
            raise ValueError("Invalid benchmark request")
        test_id = str(uuid.UUID(request["testId"]))
        seconds = request["seconds"]
        if request["direction"] not in ["upload", "download"] or type(seconds) is not int or not 1 <= seconds <= 60 or type(request["warmup"]) is not bool or not 0 <= request["run"] <= 5:
            raise ValueError("Invalid benchmark scope")
        write_json(connection, {"ready": True, "testId": test_id})
        count, frames, started = 0, 0, None
        if request["direction"] == "upload":
            started = time.monotonic()
            while True:
                block = read_frame(connection)
                if not block:
                    break
                if started is None:
                    started = time.monotonic()
                count += len(block)
                frames += 1
            elapsed = time.monotonic() - started if started is not None else 0
        else:
            packet = struct.pack("!I", MAXIMUM) + PAYLOAD
            started = time.monotonic()
            while time.monotonic() - started < seconds:
                connection.sendall(packet)
                count += MAXIMUM
                frames += 1
            connection.sendall(b"\0\0\0\0")
            elapsed = time.monotonic() - started
        if not count or elapsed <= 0:
            raise ValueError("No measured payload")
        result = {"testId": test_id, "protocol": self.protocol, "direction": request["direction"],
                  "run": request["run"], "warmup": request["warmup"], "bytes": count,
                  "seconds": elapsed, "frames": frames, "serverAddress": self.address,
                  "clientAddress": self.expected_client, "payloadMbitPerSecond": count * 8 / elapsed / 1000000}
        write_json(connection, result)
        confirmation = json.loads(read_frame(connection))
        if confirmation.get("testId") != test_id or confirmation.get("receivedBytes") != count:
            raise ValueError("Payload accounting mismatch")
        result["accountingConfirmed"] = True
        if request["direction"] == "download":
            duration = confirmation.get("receivedSeconds")
            if not isinstance(duration, (int, float)) or not 0 < duration <= 90:
                raise ValueError("Invalid receiver duration")
            result["receiverSeconds"] = duration
            result["receiverMbitPerSecond"] = count * 8 / duration / 1000000
        else:
            result["receiverSeconds"] = elapsed
            result["receiverMbitPerSecond"] = result["payloadMbitPerSecond"]
        with self.lock:
            self.results.append(result)
        write_json(connection, {"confirmed": True, "testId": test_id})

    def close(self):
        self.stop.set()
        self.socket.close()
        self.thread.join(timeout=3)
