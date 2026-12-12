from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from compare_vpn_performance import aggregate, cell_resources, queue_deltas, validate_cell


def put(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.base = datetime(2026, 12, 12, tzinfo=timezone.utc)

    def time(self, seconds):
        return (self.base + timedelta(seconds=seconds)).isoformat()

    def fixture(self, stage, mbps, seconds=3, passes=1):
        root = self.root / stage
        root.mkdir()
        manifest = {
            "stage": stage, "schema": 1, "state": "complete", "scenario": "test", "engine": "tls",
            "receipt": stage.lower(), "route": {"mtu": 1500},
            "startedUtc": self.time(0), "endedUtc": self.time(20), "source": "192.0.2.1",
            "peer": "192.0.2.2", "port": 5201, "iperfVersion": "iperf 3.22",
            "iperfSha256": "a" * 64, "cygwinSha256": "b" * 64, "passes": passes,
            "seconds": seconds, "omitSeconds": 1, "tcpStreams": [1], "udpMbps": [],
            "udpPayloadBytes": None, "enduranceSeconds": 0,
        }
        put(root / "run.json", manifest)
        rows = []
        for direction in ("forward", "reverse"):
            name = direction + ".json"
            byte_count = mbps * 125_000 * seconds
            raw = {
                "start": {
                    "test_start": {"protocol": "TCP", "duration": seconds, "omit": 1,
                                   "reverse": int(direction == "reverse")},
                    "connected": [{"local_host": "192.0.2.1", "remote_host": "192.0.2.2", "remote_port": 5201}],
                },
                "end": {"sum_sent": {"bytes": byte_count}, "sum_received": {
                    "bytes": byte_count, "bits_per_second": mbps * 1_000_000, "seconds": seconds,
                }},
            }
            put(root / name, raw)
            rows.append({"load": "tcp", "pass": 1, "direction": direction, "seconds": seconds,
                         "streams": 1, "omitSeconds": 1, "offeredMbps": None, "udpPayloadBytes": None,
                         "receiverMbps": mbps, "receivedBytes": byte_count, "retransmissions": None,
                         "lossPercent": None, "jitterMs": None,
                         "iperfClientCpuPercent": None, "iperfPeerCpuPercent": None,
                         "startedUtc": self.time(1), "endedUtc": self.time(seconds + 2), "resultFile": name})
        put(root / "cells.json", {"rows": rows})
        return root

    def test_comparison_surfaces_missing_reference_and_keeps_retransmissions_unknown(self):
        roots = [self.fixture("Before", 50), self.fixture("After", 75)]
        cells = aggregate(roots)["matrix"]
        self.assertEqual(len(cells), 2)
        for cell in cells:
            self.assertEqual(cell["missingStages"], ["Native", "SoftEther"])
            self.assertEqual(cell["candidateThroughputRatios"], {"Before": 1.5})
            self.assertIsNone(cell["stages"]["Before"]["retransmissionsMedian"])

    def test_different_durations_never_get_a_ratio(self):
        roots = [self.fixture("Before", 50), self.fixture("After", 75, seconds=4)]
        self.assertEqual(len(aggregate(roots)["matrix"]), 4)
        self.assertTrue(all(not cell.get("candidateThroughputRatios") for cell in aggregate(roots)["matrix"]))

    def test_different_peer_output_modes_never_get_a_ratio(self):
        roots = [self.fixture("Before", 50), self.fixture("After", 75)]
        run = roots[1] / "run.json"
        data = json.loads(run.read_text(encoding="utf-8"))
        data["requestServerOutput"] = False
        put(run, data)
        cells = aggregate(roots)["matrix"]
        self.assertEqual(len(cells), 4)
        self.assertEqual({cell["requestServerOutput"] for cell in cells}, {True, False})
        self.assertTrue(all(not cell.get("candidateThroughputRatios") for cell in cells))
        raw_path = roots[1] / "forward.json"
        raw = json.loads(raw_path.read_text(encoding="utf-8"))
        raw["server_output_json"] = {}
        put(raw_path, raw)
        with self.assertRaisesRegex(ValueError, "unexpected optional peer output"):
            aggregate(roots)

    def test_four_stages_compare_against_the_real_reference_median(self):
        roots = [self.fixture(stage, rate) for stage, rate in (
            ("Native", 100), ("SoftEther", 90), ("Before", 50), ("After", 75)
        )]
        for cell in aggregate(roots)["matrix"]:
            self.assertEqual(cell["missingStages"], [])
            self.assertEqual(cell["candidateThroughputRatios"]["Native"], 0.75)
            self.assertEqual(cell["softEtherReference"]["receiverMbpsMedian"], 90)
            self.assertFalse(cell["softEtherReference"]["candidateAtLeastReference"])

    def test_changed_mtu_between_versions_requires_a_distinct_scenario(self):
        roots = [self.fixture("Before", 10), self.fixture("After", 20)]
        run = roots[1] / "run.json"
        data = json.loads(run.read_text(encoding="utf-8"))
        data["route"]["mtu"] = 1400
        put(run, data)
        with self.assertRaisesRegex(ValueError, "MTU changed"):
            aggregate(roots)

    def test_repeated_receipt_cannot_supply_a_second_pass(self):
        root = self.fixture("After", 75, passes=2)
        file = root / "cells.json"
        data = json.loads(file.read_text(encoding="utf-8"))
        data["rows"].extend([dict(row, **{"pass": 2}) for row in data["rows"]])
        put(file, data)
        with self.assertRaisesRegex(ValueError, "Reused raw result"):
            aggregate([root])

    def test_udp_only_uses_receiver_packet_totals_and_requested_pps(self):
        root = self.fixture("After", 12)
        run = root / "run.json"
        plan = json.loads(run.read_text(encoding="utf-8"))
        plan.update(tcpStreams=[], directions=["forward"], udpMbps=[16], udpPayloadBytes=1200)
        put(run, plan)
        cells = root / "cells.json"
        row = json.loads(cells.read_text(encoding="utf-8"))["rows"][0]
        row.update(load="udp", offeredMbps=16, udpPayloadBytes=1200, jitterMs=0.1, lossPercent=25)
        put(cells, {"rows": [row]})
        raw_path = root / "forward.json"
        raw = json.loads(raw_path.read_text(encoding="utf-8"))
        raw["start"]["test_start"].update(protocol="UDP", target_bitrate=16000000, blksize=1200)
        # Same shape as the 3.22 client JSON when the omit boundaries differ.
        raw["end"]["sum_sent"].update(packets=4975)
        raw["end"]["sum_received"].update(packets=5000, lost_packets=1250, lost_percent=1250 / 4975 * 100,
                                         jitter_ms=0.1)
        row["lossPercent"] = raw["end"]["sum_received"]["lost_percent"]
        put(cells, {"rows": [row]})
        put(raw_path, raw)
        measurement = aggregate([root])["matrix"][0]["stages"]["After"]
        self.assertAlmostEqual(measurement["offeredPacketsPerSecond"], 1666.6666667)
        self.assertEqual(measurement["udpPayloadDatagramsReceivedTotal"], 3750)
        self.assertEqual(measurement["udpSenderPacketsTotal"], 4975)
        self.assertEqual(measurement["udpReceiverSequenceSpanTotal"], 5000)
        self.assertEqual(measurement["udpReceiverGapPacketsTotal"], 1250)
        self.assertEqual(measurement["udpReceiverGapPercent"], 25)
        self.assertAlmostEqual(measurement["lossPercentMedian"], 1250 / 4975 * 100)
        # The delivered count comes from receive bytes even if it differs from sequence gaps.
        row["receivedBytes"] -= 1200
        row["receiverMbps"] = row["receivedBytes"] * 8 / 3e6
        raw["end"]["sum_received"].update(bytes=row["receivedBytes"], bits_per_second=row["receiverMbps"] * 1e6)
        put(raw_path, raw)
        put(cells, {"rows": [row]})
        observed = aggregate([root])["matrix"][0]["stages"]["After"]
        self.assertEqual(observed["udpPayloadDatagramsReceivedTotal"], 3749)
        row["lostPackets"] = 1251
        put(cells, {"rows": [row]})
        with self.assertRaisesRegex(ValueError, "inconsistent UDP packet counts"):
            aggregate([root])

    def test_failed_series_is_rejected(self):
        root = self.fixture("Before", 20)
        file = root / "run.json"
        data = json.loads(file.read_text(encoding="utf-8"))
        data["state"] = "failed"
        put(file, data)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            aggregate([root])

    def test_engine_events_are_filtered_by_window_hub_mode_and_destination_port(self):
        root = self.fixture("After", 75)
        put(root / "engine-scope.json", {"organizationId": "fixture", "hubId": "h",
                                        "sessionPort": 8, "bridgePort": 1, "mode": "LAB_ONLY"})
        event = {"event": "delivery_queue_full", "organization_id": "fixture", "hub_id": "h", "mode": "LAB_ONLY",
                 "port_id": 8, "timestamp_unix_ms": int(self.base.timestamp() * 1000) + 2000}
        lines = [event, dict(event, port_id=9), dict(event, mode="COMMERCIAL"), dict(event, hub_id="other"),
                 dict(event, organization_id="other"), dict(event, timestamp_unix_ms=42),
                 dict(event, event="bridge_delivery_queue_full", port_id=1)]
        (root / "engine-events.jsonl").write_text("".join(json.dumps(item) + "\n" for item in lines), encoding="utf-8")
        counts = aggregate([root])["matrix"][0]["stages"]["After"]["engineEventWindows"][0]
        self.assertEqual(counts, {"delivery_queue_full": 1, "bridge_delivery_queue_full": 1,
                                  "bridge_capture_oversized_rejected": 0})

    def test_endurance_reads_receiver_intervals_and_excludes_warmup(self):
        root = self.fixture("After", 75)
        manifest = json.loads((root / "run.json").read_text(encoding="utf-8"))
        for row in json.loads((root / "cells.json").read_text(encoding="utf-8"))["rows"]:
            row["load"] = "endurance"
            path = root / row["resultFile"]
            raw = json.loads(path.read_text(encoding="utf-8"))
            receiver = raw if row["direction"] == "reverse" else raw.setdefault("server_output_json", {})
            receiver["intervals"] = [{"sum": {"sender": False, "omitted": i == 0,
                                               "seconds": 1, "bits_per_second": rate * 1_000_000}}
                                     for i, rate in enumerate([8, 0, 60, 75])]
            put(path, raw)
            validate_cell(root, manifest, row)
            self.assertEqual(row["sustained"], {"receiverIntervals": 3, "receiverMbpsMin": 0,
                                                "receiverMbpsMedian": 60, "zeroRateIntervals": 1})

    def test_incomplete_passes_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "missing, extra, or duplicate"):
            aggregate([self.fixture("After", 75, passes=2)])

    def test_raw_tuple_mismatch_is_rejected(self):
        root = self.fixture("After", 75)
        path = root / "reverse.json"
        raw = json.loads(path.read_text(encoding="utf-8"))
        raw["start"]["connected"][0]["remote_port"] = 5202
        put(path, raw)
        with self.assertRaisesRegex(ValueError, "mismatched tuple"):
            aggregate([root])

    def test_resources_compute_per_core_time_and_flag_reset(self):
        rows = {"startedUtc": self.time(0), "endedUtc": self.time(10), "omitSeconds": 1}
        times = [(self.base + timedelta(seconds=s), {
            "collectionMs": 10, "guestCpuPercent": 50, "systemTcpV4SegmentsResent": n,
            "interfaces": [], "processes": [{"id": 1, "started": self.time(0), "name": "test",
                                            "present": True, "cpuSeconds": s / 2,
                                            "workingSetBytes": 2048, "privateBytes": 4096}],
        }) for s, n in [(2, 20), (4, 10)]]
        cell = cell_resources({"Client": times}, rows)["Client"]
        self.assertEqual(cell["samples"], 2)
        self.assertEqual(cell["processes"][0]["usedCorePercentMean"], 50)
        self.assertIsNone(cell["systemTcpV4SegmentsResentDelta"])

    def test_resets_are_unknown_and_generation_mismatch_is_rejected(self):
        row = {"startedUtc": self.time(1), "endedUtc": self.time(4)}
        snapshots = {"before": {"instance": "1", "utc": self.time(0), "counters": {"full": "1", "closed": "2"}},
                     "after": {"instance": "1", "utc": self.time(5), "counters": {"full": "6", "closed": "1"}}}
        put(self.root / "queues.json", snapshots)
        self.assertEqual(queue_deltas(self.root, [row]), {"full": 5, "closed": None})
        snapshots["after"]["instance"] = "2"
        put(self.root / "queues.json", snapshots)
        with self.assertRaisesRegex(ValueError, "instances differ"):
            queue_deltas(self.root, [row])


if __name__ == "__main__":
    unittest.main()
