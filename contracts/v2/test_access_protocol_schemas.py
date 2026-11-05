"""Contrats v2 : test local de schémas, sans provider ni admission."""
import json
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator


HERE = Path(__file__).resolve().parent


def validator(name):
    schema = json.loads((HERE / name).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


class AccessProtocolSchemas(unittest.TestCase):
    def test_gateway_and_observation_protocols(self):
        gateway = {"version": 2, "data": {"id": "gw", "organization_id": "org-a", "node_id": "node", "protocol": "QUIC", "enabled": True}}
        observation = {"version": 2, "data": {"session_id": "session", "organization_id": "org-a", "protocol": "QUIC", "state": "UNAVAILABLE", "observed_at_unix_ms": 1}}
        for filename, value in [("gateway.schema.json", gateway), ("access-observation.schema.json", observation)]:
            check = validator(filename)
            for protocol in ["QUIC", "IKEV2", "OPENVPN", "SSTP", "WIREGUARD"]:
                value["data"]["protocol"] = protocol
                self.assertTrue(check.is_valid(value), (filename, protocol))
            for protocol in ["PPTP", "WIRE_GUARD", "WireGuard", "sstp"]:
                value["data"]["protocol"] = protocol
                self.assertFalse(check.is_valid(value), (filename, protocol))

    def test_sessions_are_l3_only_except_quic(self):
        session = {"version": 2, "data": {"id": "session", "organization_id": "org-a", "principal_id": "user", "device_id": "device", "hub_id": "hub", "node_id": "node", "state": "PENDING"}}
        check = validator("session.schema.json")
        self.assertTrue(check.is_valid(session))  # ancien objet v2 sans access
        access = {"gateway_id": "gw", "protocol": "QUIC", "binding": {"kind": "PORT", "id": "port"}, "policy_id": "policy"}
        session["data"]["access"] = access
        self.assertTrue(check.is_valid(session))
        for protocol in ["IKEV2", "OPENVPN", "SSTP", "WIREGUARD"]:
            access["protocol"] = protocol
            access["binding"] = {"kind": "PORT", "id": "port"}
            self.assertFalse(check.is_valid(session), protocol)
            access["binding"] = {"kind": "ROUTE", "id": "route"}
            self.assertTrue(check.is_valid(session), protocol)
        access["protocol"] = "PPTP"
        self.assertFalse(check.is_valid(session))


if __name__ == "__main__":
    unittest.main()
