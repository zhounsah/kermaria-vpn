"""Read an MSI log locally; report evidence positions without declaring rollback success."""

import argparse
import hashlib
import json
import re
from pathlib import Path


def inspect(data):
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        content = data.decode("utf-16")
    elif data.startswith(b"\xef\xbb\xbf"):
        content = data.decode("utf-8-sig")
    else:
        try:
            content = data.decode("utf-8")
        except UnicodeDecodeError:
            content = data.decode("cp1252", errors="replace")
    skipped, steps = [], []
    for number, line in enumerate(content.splitlines(), 1):
        # Match the two exact expressions used by the campaign harness.
        if re.search(r"Error in rollback skipped\.", line, re.IGNORECASE):
            skipped.append(number)
        if re.search(r"ActionStart\(RestoreKermariaServerServices\)|CustomActionRollback", line, re.IGNORECASE):
            steps.append(number)
    return {
        "sha256": hashlib.sha256(data).hexdigest().upper(),
        "bytes": len(data),
        "skipped_rollback_lines": skipped,
        "rollback_step_lines": steps,
        "interpretation": "incomplete_evidence",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--sha256", help="expected SHA-256 of the original log")
    args = parser.parse_args()
    if args.sha256 is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", args.sha256):
        parser.error("--sha256 must contain exactly 64 hexadecimal characters")
    data = args.log.read_bytes()
    result = inspect(data)
    if args.sha256 is not None and result["sha256"] != args.sha256.upper():
        parser.error("log SHA-256 does not match the expected value")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
