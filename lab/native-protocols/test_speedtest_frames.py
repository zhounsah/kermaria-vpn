"""Local socket-pair framing/accounting tests, no VPN performance claim."""
import json
import socket
import struct
import threading
import time
import unittest
import uuid
from speedtest_server import SpeedServer, MAXIMUM, read_frame, write_json


class FramingTests(unittest.TestCase):
    def test_upload_accounting(self):
        service = object.__new__(SpeedServer)
        service.protocol, service.address, service.expected_client = "test", "lab", "peer"
        service.results, service.lock = [], threading.Lock()
        client, server = socket.socketpair()
        errors = []
        def handle():
            try:
                service.handle(server)
            except Exception as error:
                errors.append(error)
            finally:
                server.close()
        thread = threading.Thread(target=handle)
        thread.start()
        with client:
            identifier = str(uuid.uuid4())
            write_json(client, {"magic": "KVPN_SPEED_V1", "testId": identifier, "direction": "upload", "seconds": 1, "warmup": False, "run": 1})
            self.assertTrue(json.loads(read_frame(client))["ready"])
            block = b"x" * MAXIMUM
            for _ in range(3):
                client.sendall(struct.pack("!I", len(block)) + block)
            client.sendall(b"\0\0\0\0")
            response = json.loads(read_frame(client))
            self.assertEqual(response["bytes"], 3 * MAXIMUM)
            self.assertEqual(response["frames"], 3)
            write_json(client, {"testId": identifier, "receivedBytes": 3 * MAXIMUM})
            self.assertTrue(json.loads(read_frame(client))["confirmed"])
        thread.join(timeout=3)
        self.assertFalse(thread.is_alive())
        self.assertFalse(errors)
        self.assertTrue(service.results[0]["accountingConfirmed"])

    def test_download_accounting(self):
        service = object.__new__(SpeedServer)
        service.protocol, service.address, service.expected_client = "test", "lab", "peer"
        service.results, service.lock = [], threading.Lock()
        client, server = socket.socketpair()
        errors = []
        def handle():
            try: service.handle(server)
            except Exception as error: errors.append(error)
            finally: server.close()
        thread = threading.Thread(target=handle); thread.start()
        with client:
            identifier = str(uuid.uuid4())
            write_json(client, {"magic": "KVPN_SPEED_V1", "testId": identifier, "direction": "download", "seconds": 1, "warmup": False, "run": 1})
            self.assertTrue(json.loads(read_frame(client))["ready"])
            started = time.monotonic(); count = 0
            while True:
                frame = read_frame(client)
                if not frame: break
                count += len(frame)
            elapsed = time.monotonic() - started
            result = json.loads(read_frame(client)); self.assertEqual(count, result["bytes"])
            self.assertGreater(count, 0)
            write_json(client, {"testId": identifier, "receivedBytes": count, "receivedSeconds": elapsed})
            self.assertTrue(json.loads(read_frame(client))["confirmed"])
        thread.join(timeout=3)
        self.assertFalse(thread.is_alive()); self.assertFalse(errors)
        self.assertTrue(service.results[0]["accountingConfirmed"])

    def test_truncated_and_oversized_rejected(self):
        for data in [b"\0\0", struct.pack("!I", MAXIMUM + 1), struct.pack("!I", 10) + b"abc"]:
            a, b = socket.socketpair()
            with a, b:
                a.sendall(data)
                a.shutdown(socket.SHUT_WR)
                with self.assertRaises((EOFError, ValueError)):
                    read_frame(b)


if __name__ == "__main__":
    unittest.main()
