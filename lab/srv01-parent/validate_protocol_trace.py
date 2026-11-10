"""Check server protocol-state samples without reading private keys or XFRM secrets."""
import argparse
import gzip
import json
from pathlib import Path
import re


def validate(raw):
    text = raw.decode("utf-8")
    samples = text.split("LAB_ONLY_SAMPLE_UTC=")[1:]
    counts = {"ikev2Installed": 0, "l2tpIpsecInstalled": 0, "pppUpWithTraffic": 0, "wireguardHandshakeAndTraffic": 0}
    maximum_rx, maximum_tx = 0, 0
    for sample in samples:
        if re.search(r"^ikev2: #\d+, ESTABLISHED, IKEv2", sample, re.M) and re.search(r"data-ikev2:.*INSTALLED, TUNNEL", sample):
            counts["ikev2Installed"] += 1
        if re.search(r"^l2tp: #\d+, ESTABLISHED, IKEv1", sample, re.M) and re.search(r"data-l2tp:.*INSTALLED, TRANSPORT", sample):
            counts["l2tpIpsecInstalled"] += 1
        if re.search(r"ppp\d+: <[^>]*\bUP\b", sample) and any(int(x) > 0 for x in re.findall(r"(?:RX|TX):\s+bytes[^\n]*\n\s*(\d+)", sample)):
            counts["pppUpWithTraffic"] += 1
        handshake = re.search(r"WIREGUARD_HANDSHAKES\n\S+\s+(\d+)\n", sample)
        counters = re.search(r"WIREGUARD_TRANSFERS\n\S+\s+(\d+)\s+(\d+)\n", sample)
        if handshake and counters and int(handshake[1]) > 0 and int(counters[1]) > 0 and int(counters[2]) > 0:
            counts["wireguardHandshakeAndTraffic"] += 1
            maximum_rx = max(maximum_rx, int(counters[1]))
            maximum_tx = max(maximum_tx, int(counters[2]))
    if not samples or not all(counts.values()):
        raise ValueError("Server native protocol/traffic observations missing")
    return {"scope": "LAB_ONLY_SERVER_PROTOCOL_OBSERVATIONS", "sampleCount": len(samples), "positiveSamples": counts,
            "wireguardMaximumRxBytes": maximum_rx, "wireguardMaximumTxBytes": maximum_tx,
            "optionalPluginsNotInstalled": sorted(set(re.findall(r"plugin '([^']+)': failed to load", text)))}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--trace", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raw = gzip.decompress(args.trace.read_bytes()) if args.trace.suffix == ".gz" else args.trace.read_bytes()
    report = validate(raw)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report))
