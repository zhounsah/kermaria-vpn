"""Inspect an explicit, unpacked release payload; never edit it or read key files.

This deterministic known-value gate complements source review. Passing it is not
proof of semantic neutrality, signature validity, MSI contents, or native VPN.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import re
from pathlib import Path

PATTERNS = {
    "personal_domain": r"home\.bzh|zacharyhounsa|zachary-it",
    "personal_host": r"KERMARIA-SRV|RDC-07|SRV-25|SRV25",
    "personal_network": r"192\.168\.100\.",
    "personal_path": r"Users[\\/]+zhounsah|C:[\\/]+Kermaria(?:VPN|SSL|Rust)",
    "personal_lab": r"org-lab|speed8-l3|KVP-SPEED8|KVP-MANAGED-CTRL",
    "historical_authority": r"77931DA59EA5084AA8538C084B816C2CBFEEA034|CAB32FF8AE6C463911CB72E5089A2329EA64E30F0075D3CB26B3172EBEC0D113|B0E4E6183D87F0D5AAD3ED1E006AFC97ACED194F605A9AB0BF45538A12E19F8C|20d68a6c",
}
REGEX = {name: re.compile(value, re.I) for name, value in PATTERNS.items()}
SENSITIVE = {".key", ".pfx", ".p12", ".pkcs8", ".pem", ".jks", ".kdbx"}
TEXT = {".json", ".ps1", ".js", ".mjs", ".css", ".html", ".txt", ".xml", ".config", ".wxs"}


def inspect(root: Path) -> dict:
    # Check the lexical path before resolve(): resolving first would hide a
    # redirected root or ancestor and audit a different payload silently.
    for component in (root.absolute(), *root.absolute().parents):
        if component.is_symlink() or component.is_junction():
            raise ValueError("Redirected payload root/ancestor refused")
    root = root.resolve(strict=True)
    if not root.is_dir() or root.is_symlink():
        raise ValueError("Explicit unpacked regular payload directory required")
    files, findings = [], []
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink() or path.is_junction():
            findings.append({"path": relative, "rule": "redirected_path"})
            continue
        if not path.is_file():
            continue
        if path.suffix.lower() in SENSITIVE or re.search(r"(^|[/_.-])(private[-_]?key|secrets?|signer[-_]?journal)([/_.-]|$)", relative, re.I):
            findings.append({"path": relative, "rule": "sensitive_file_not_read"})
            continue
        data = path.read_bytes()
        files.append({"path": relative, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        # Separate byte alignments are needed: a PE user-string heap need not
        # start at an even absolute file offset. No secret match is printed.
        views = [data.decode("latin1"), data.decode("utf-16-le", errors="ignore"), data[1:].decode("utf-16-le", errors="ignore")]
        for name, pattern in REGEX.items():
            if any(pattern.search(view) for view in views):
                findings.append({"path": relative, "rule": name})
        if path.suffix.lower() in TEXT:
            text = data.decode("utf-8-sig", errors="replace")
            if re.search(r"\b9443\b", text):
                findings.append({"path": relative, "rule": "qualification_port_in_payload_text"})
        if path.suffix.lower() in {".msi", ".zip", ".cab", ".pdb"}:
            findings.append({"path": relative, "rule": "opaque_or_debug_payload_requires_separate_inspection"})
    if not files:
        findings.append({"path": ".", "rule": "empty_payload_is_not_a_release"})
    return {"schema": "kermaria-commercial-payload-audit-v1", "knownValueGate": "PASS" if not findings else "FAIL", "files": files, "findings": findings,
            "limitations": ["Known patterns only; source/dependency review required", "Unpacked payload only; MSI/CAB/ZIP and signatures require separate validation", "No native installation or VPN qualification"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("payload", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    options = parser.parse_args()
    result = inspect(options.payload)
    options.report.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"{result['knownValueGate']}: {len(result['files'])} files, {len(result['findings'])} findings; no native or signature claim")
    raise SystemExit(0 if not result["findings"] else 1)
