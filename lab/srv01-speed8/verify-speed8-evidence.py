#!/usr/bin/env python3
"""LAB_ONLY: validate local evidence export without printing captured identities."""
import http.client
import json


def get(path):
    conn = http.client.HTTPConnection("198.18.90.1", 8082, timeout=4)
    conn.request("GET", path)
    response = conn.getresponse()
    data = response.read()
    conn.close()
    if response.status != 200:
        raise RuntimeError(f"{path}: HTTP {response.status}")
    return data


health = get("/health")
body = json.loads(get("/server-results.json"))
traces = get("/protocol-traces.log").decode("utf-8")
assert health == b"OK"
assert body["resources"]["logicalProcessors"] == 8 and isinstance(body["speedtests"], list)
assert all(marker in traces for marker in (
    "LAB_ONLY_SAMPLE_UTC=", "IPSEC_SAS", "WIREGUARD_HANDSHAKES",
    "WIREGUARD_TRANSFERS", "PPP_INTERFACES_AND_COUNTERS", "SAMPLE_END"))
print("EVIDENCE_HTTP_OK")
print("RESULTS_JSON_OK")
print("TRACE_SAMPLE_OK")
