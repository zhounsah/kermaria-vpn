import copy
import unittest

from evaluate import STAGES, evaluate


def fixture():
    events = []
    for index, (stage, role) in enumerate(STAGES):
        events.append({
            "stage": stage, "role": role, "host": role, "session": f"session-{role}",
            "epoch": f"epoch-{role}", "organization": "org-lab", "hub": "hub-lab",
            "evidence_ref": f"journal-{index}", "kind": "synthetic", "bytes": 100,
            "port": 1, "vlan": 10,
            "sha256": "a" * 64, "timestamp": f"2026-11-03T20:00:{index:02}Z",
        })
    return {"schema": "kvp.phase10d.correlation.v1", "run_id": "lab-1", "events": events}


class CorrelationTests(unittest.TestCase):
    def test_complete_synthetic_never_passes(self):
        result = evaluate(fixture())
        self.assertEqual(result["result"], "NON PROUVÉ")
        self.assertEqual(result["structure"], "complète à examiner")
        self.assertTrue(result["synthetic_present"])
        self.assertEqual(result["missing_stages"], [])
        self.assertEqual(result["errors"], [])

    def test_real_declarations_do_not_prove_themselves(self):
        document = fixture()
        for event in document["events"]:
            event["kind"] = "real"
        result = evaluate(document)
        self.assertEqual(result["result"], "NON PROUVÉ")
        self.assertFalse(result["synthetic_present"])

    def test_incomplete_lists_each_missing_stage(self):
        document = fixture()
        document["events"] = document["events"][1:-2]
        self.assertEqual(evaluate(document)["missing_stages"], ["windows_tx", "ndis_indication", "windows_rx"])

    def test_inconsistent_epoch_digest_role_and_duplicate(self):
        document = fixture()
        document["events"][1]["epoch"] = "stale"
        document["events"][2]["sha256"] = "b" * 64
        document["events"][4]["role"] = "source"
        document["events"].append(copy.deepcopy(document["events"][0]))
        errors = evaluate(document)["errors"]
        self.assertTrue(any("identité locale" in e for e in errors))
        self.assertIn("valeurs sha256 incohérentes", errors)
        self.assertIn("rôle incorrect: peer_quic_read", errors)
        self.assertIn("étape dupliquée: windows_tx", errors)

    def test_malformed_and_local_order(self):
        document = fixture()
        document["events"][1]["timestamp"] = "2026-11-03T19:59:59Z"
        document["events"][2]["timestamp"] = "2026-11-03T20:00:02"
        document["events"].append({"stage": []})
        errors = evaluate(document)["errors"]
        self.assertIn("tx_pull: ordre local incohérent", errors)
        self.assertIn("quic_write: horodatage invalide", errors)
        self.assertIn("étape inconnue", errors)


if __name__ == "__main__":
    unittest.main()
