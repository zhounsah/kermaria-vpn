"""Tests sans privilèges, certificat, processus OpenVPN ni namespace."""
import copy
import os
from pathlib import Path
import socket
import unittest
from unittest.mock import patch

import native_tun_lab as lab


class NativeTunContracts(unittest.TestCase):
    def test_opt_in_precedes_all_native_effects(self):
        for value in (None, "", "lab_only", "true", "PRODUCTION"):
            with self.subTest(value=value), patch.dict(os.environ, {}, clear=True), \
                    patch.object(lab.os, "open", side_effect=AssertionError("native-effect")), \
                    patch.object(lab, "snapshot", side_effect=AssertionError("native-effect")):
                if value is not None:
                    os.environ["KVP_OPENVPN_NATIVE_TUN"] = value
                with self.assertRaisesRegex(lab.Refused, "opt-in-required"):
                    lab.run_lab("none")

    def test_root_required_before_resource_creation(self):
        with patch.dict(os.environ, {"KVP_OPENVPN_NATIVE_TUN": "LAB_ONLY"}), \
                patch.object(lab.os, "geteuid", return_value=1000), \
                patch.object(lab.os, "open", side_effect=AssertionError("native-effect")):
            with self.assertRaisesRegex(lab.Refused, "root-required"):
                lab.run_lab("none")

    def test_route_sets_refuse_widening_and_ambiguity(self):
        for own in (1, 2):
            valid = [{"dst": "192.0.2.0/30", "dev": "wire"},
                     {"dst": f"10.253.0.{3-own}", "dev": "kvptun"},
                     {"dst": f"10.254.0.{3-own}", "dev": "kvptun"}]
            self.assertTrue(lab.routes_exact(valid, own))
            bad = [valid[:-1], valid + [valid[0]], valid + [{"dst": "0.0.0.0/0", "dev": "kvptun"}]]
            for field, value in (("dst", "10.254.0.0/24"), ("dst", "default"), ("dst", "invalid"), ("dev", "wire"),
                                 ("gateway", "192.0.2.1"), ("multipath", []),
                                 ("nhid", 1), ("type", "blackhole")):
                rows = copy.deepcopy(valid)
                rows[-1][field] = value
                bad.append(rows)
            for rows in bad:
                with self.subTest(own=own, rows=rows):
                    self.assertFalse(lab.routes_exact(rows, own))

    def test_config_has_fixed_minimal_tls13_and_exact_routes(self):
        for side, other in (("server", 2), ("client", 1)):
            config = lab.configuration(Path("/private"), side, ["PIN_SERVER", "PIN_CLIENT"])
            lines = config.splitlines()
            for required in ("tls-version-min 1.3", "tls-version-max 1.3", "proto udp4",
                             "dev-type tun", "allow-compression no", "route-noexec",
                             f"route 10.254.0.{other} 255.255.255.255", "script-security 1"):
                self.assertIn(required, lines)
            for forbidden in ("redirect-gateway", "push ", "plugin ", "daemon", "auth-user-pass",
                              "management-client-auth", "client-auth-nt", "ca ", "persist-tun"):
                self.assertFalse(any(line.startswith(forbidden) for line in lines))

    def test_peer_credentials_use_kernel_pid(self):
        left, right = socket.socketpair()
        try:
            lab.peer_credentials(left, os.getpid())
            with self.assertRaisesRegex(lab.Refused, "management-peer-mismatch"):
                lab.peer_credentials(left, os.getpid() + 1)
        finally:
            left.close()
            right.close()

    def test_management_overlong_and_truncated_refused(self):
        import io
        for value in (b"", b"truncated", b"x" * 4096 + b"\n"):
            backend = object.__new__(lab.Backend)
            backend.reader = io.BytesIO(value)
            with self.assertRaisesRegex(lab.Refused, "management-invalid-line"):
                backend.line()

    def test_management_state_is_not_admission(self):
        import io
        for raw, expected in ((b"1,CONNECTED,SUCCESS\nEND\n", True),
                              (b"1,CONNECTED,ERROR\nEND\n", False),
                              (b"1,CONNECTED,ROUTE_ERROR\nEND\n", False),
                              (b"1,CONNECTED,\nEND\n", False),
                              (b"1,WAIT,\nEND\n", False), (b"END\n", False)):
            backend = object.__new__(lab.Backend)
            backend.reader = io.BytesIO(raw)
            backend.command = lambda _: None
            self.assertEqual(backend.connected(), expected)
        for raw in (b"1,CONNECTED,\n1,WAIT,\nEND\n", b"ERROR: test\n", b"invalid\nEND\n"):
            backend.reader = io.BytesIO(raw)
            with self.assertRaises(lab.Refused):
                backend.connected()

    def test_tls_requires_control_channel_evidence(self):
        import io
        for raw, expected in ((b"1,I,Control Channel: TLSv1.3\nEND\n", True),
                              (b"1,I,Control Channel: TLSv1.2\nEND\n", False),
                              (b"1,I,TLSv1.3 available\nEND\n", False)):
            backend = object.__new__(lab.Backend)
            backend.reader = io.BytesIO(raw)
            backend.command = lambda _: None
            backend.diagnostics = set()
            self.assertEqual(backend.tls13(), expected)


if __name__ == "__main__":
    unittest.main()
