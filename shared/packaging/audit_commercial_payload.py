"""Inspect an explicit, unpacked release payload; never edit it or read key files.

This deterministic known-value gate complements source review. Passing it is not
proof of semantic neutrality, signature validity, MSI contents, or native VPN.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import base64
import os
import struct
import subprocess
import sys
from array import array
from contextlib import contextmanager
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


def _tlv(data: bytes, pos: int, limit: int) -> tuple[int, int, int]:
    if pos + 2 > limit:
        raise ValueError("truncated DER")
    tag, length = data[pos], data[pos + 1]
    start = pos + 2
    if length & 128:
        n = length & 127
        if n == 0 or n > 4 or start + n > limit or data[start] == 0:
            raise ValueError("invalid DER length")
        length = int.from_bytes(data[start:start+n], "big")
        if length < 128:
            raise ValueError("noncanonical DER length")
        start += n
    if start + length > limit:
        raise ValueError("DER out of bounds")
    return tag, start, start + length


def _cms_structure(data: bytes) -> tuple[list[tuple[int, int]], tuple[int, int], tuple[bytes, bytes]]:
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("not a PE")
    pe = struct.unpack_from("<I", data, 60)[0]
    if pe < 64 or pe + 24 > len(data) or data[pe:pe+4] != b"PE\0\0":
        raise ValueError("invalid PE")
    optional = pe + 24
    size = struct.unpack_from("<H", data, pe + 20)[0]
    if optional + size > len(data) or size < 2:
        raise ValueError("invalid optional header")
    magic = struct.unpack_from("<H", data, optional)[0]
    relative = 112 if magic == 0x20b else 96 if magic == 0x10b else 0
    if not relative or size < relative + 40 or struct.unpack_from("<I", data, optional + relative - 4)[0] < 5:
        raise ValueError("no certificate directory")
    sections = struct.unpack_from("<H", data, pe + 6)[0]
    section_table = optional + size
    alignment = struct.unpack_from("<I", data, optional + 36)[0]
    headers = struct.unpack_from("<I", data, optional + 60)[0]
    if not sections or sections > 96 or alignment < 512 or alignment > 65536 or alignment & (alignment - 1) or \
            section_table + sections * 40 > headers or headers > len(data) or headers % alignment:
        raise ValueError("ambiguous PE headers")
    raw_ranges = []
    for i in range(sections):
        raw_size, raw_offset = struct.unpack_from("<II", data, section_table + 40*i + 16)
        if raw_size:
            if raw_offset < headers or raw_offset % alignment or raw_size % alignment or raw_offset + raw_size > min(len(data), 0xffffffff):
                raise ValueError("invalid PE section")
            raw_ranges.append((raw_offset, raw_offset + raw_size))
    raw_ranges.sort()
    if any(left[1] > right[0] for left, right in zip(raw_ranges, raw_ranges[1:])):
        raise ValueError("overlapping PE sections")
    offset, table_size = struct.unpack_from("<II", data, optional + relative + 32)
    if offset % 8 or offset < headers or any(offset < end and start < offset + table_size for start, end in raw_ranges) or table_size < 9 or offset + table_size > min(len(data), 0xffffffff):
        raise ValueError("invalid certificate table")
    length, revision, kind = struct.unpack_from("<IHH", data, offset)
    if length != table_size or revision != 0x200 or kind != 2:
        raise ValueError("unsupported certificate table")
    base = offset + 8
    tag, body, end = _tlv(data, base, offset + length)
    if tag != 0x30 or any(data[end:offset+length]):
        raise ValueError("invalid CMS")
    tag, oid, p = _tlv(data, body, end)
    if tag != 6 or data[oid:p] != bytes.fromhex("2a864886f70d010702"):
        raise ValueError("not CMS SignedData")
    tag, wrapped, wrapped_end = _tlv(data, p, end)
    if tag != 0xa0 or wrapped_end != end:
        raise ValueError("invalid SignedData wrapper")
    tag, signed, signed_end = _tlv(data, wrapped, wrapped_end)
    if tag != 0x30 or signed_end != wrapped_end:
        raise ValueError("invalid SignedData")
    p = signed
    for expected in (2, 0x31, 0x30):
        tag, _, p = _tlv(data, p, signed_end)
        if tag != expected:
            raise ValueError("invalid SignedData fields")
    tag, certs, certs_end = _tlv(data, p, signed_end)
    if tag != 0xa0:
        raise ValueError("no certificate choices")
    choices = []
    while certs < certs_end:
        start = certs
        tag, _, certs = _tlv(data, certs, certs_end)
        if tag != 0x30:
            raise ValueError("unsupported certificate choice")
        choices.append((start, certs))
    if not choices or len(set(data[a:b] for a, b in choices)) != len(choices):
        raise ValueError("ambiguous certificates")
    p = certs_end
    tag, _, following = _tlv(data, p, signed_end)
    if tag == 0xa1:  # Optional CRLs are inspected, never exempted.
        p = following
        tag, _, following = _tlv(data, p, signed_end)
    if tag != 0x31 or following != signed_end:
        raise ValueError("invalid signer set")
    tag, signers, signers_end = _tlv(data, p, signed_end)
    tag, signer, signer_end = _tlv(data, signers, signers_end)
    if tag != 0x30 or signer_end != signers_end:
        raise ValueError("multiple or ambiguous signers")
    tag, _, p = _tlv(data, signer, signer_end)
    if tag != 2:
        raise ValueError("invalid signer version")
    sid_start = p
    tag, sid, sid_end = _tlv(data, p, signer_end)
    if tag != 0x30:
        raise ValueError("issuer-and-serial signer identifier required")
    tag, _, issuer_end = _tlv(data, sid, sid_end)
    if tag != 0x30:
        raise ValueError("invalid signer issuer")
    tag, serial, serial_end = _tlv(data, issuer_end, sid_end)
    if tag != 2 or serial_end != sid_end:
        raise ValueError("invalid signer serial")
    _require_serial(data[serial:serial_end])
    return choices, (sid_start, sid_end), (data[sid:issuer_end], data[issuer_end:serial_end])


def _require_serial(serial: bytes) -> None:
    if not serial or serial[0] & 0x80 or (len(serial) > 1 and serial[0] == 0 and not serial[1] & 0x80) or not any(serial):
        raise ValueError("invalid DER certificate serial")


def _certificate_identity(certificate: bytes) -> tuple[bytes, bytes]:
    tag, body, end = _tlv(certificate, 0, len(certificate))
    if tag != 0x30 or end != len(certificate):
        raise ValueError("invalid certificate")
    tag, tbs, tbs_end = _tlv(certificate, body, end)
    if tag != 0x30:
        raise ValueError("invalid certificate body")
    p = tbs
    tag, _, next_pos = _tlv(certificate, p, tbs_end)
    if tag == 0xa0:
        p = next_pos
    serial_start = p
    tag, serial, serial_end = _tlv(certificate, p, tbs_end)
    if tag != 2:
        raise ValueError("invalid certificate serial")
    _require_serial(certificate[serial:serial_end])
    tag, _, issuer_start = _tlv(certificate, serial_end, tbs_end)
    if tag != 0x30:
        raise ValueError("invalid certificate signature algorithm")
    tag, _, issuer_end = _tlv(certificate, issuer_start, tbs_end)
    if tag != 0x30:
        raise ValueError("invalid certificate issuer")
    return certificate[issuer_start:issuer_end], certificate[serial_start:serial_end]


def _certificate_choices(data: bytes) -> list[tuple[int, int]]:
    return _cms_structure(data)[0]


@contextmanager
def _locked_windows_file(path: Path):
    if sys.platform != "win32":
        raise ValueError("LAB verification requires Windows")
    import ctypes
    import msvcrt
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    handle = create(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
    if handle == wintypes.HANDLE(-1).value:
        raise OSError(ctypes.get_last_error(), "Cannot lock payload file")
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        kernel.CloseHandle(handle)
        raise
    with os.fdopen(fd, "rb") as stream:
        yield stream


def _verified_certificate_ranges(path: Path, data: bytes) -> list[tuple[int, int]]:
    choices, sid_range, sid_identity = _cms_structure(data)
    helper = Path(__file__).resolve().parents[2] / "lab/ssl-vpn-p0/AuditSignatureVerify.ps1"
    digest = hashlib.sha256(data).hexdigest()
    result = subprocess.run(["pwsh.exe", "-NoProfile", "-NonInteractive", "-File", str(helper),
                             "-Path", str(path), "-Sha256", digest], capture_output=True, timeout=60, check=True)
    verified = json.loads(result.stdout)
    if verified.get("sha256") != digest or not isinstance(verified.get("certificates"), list):
        raise ValueError("invalid signature verifier response")
    chain = {base64.b64decode(value, validate=True) for value in verified["certificates"]}
    if not chain:
        raise ValueError("empty verified chain")
    signer = base64.b64decode(verified.get("signer", ""), validate=True)
    if signer not in chain or sum(data[a:b] == signer for a, b in choices) != 1 or _certificate_identity(signer) != sid_identity:
        raise ValueError("signer identity does not exactly match verified certificate")
    ranges = [(a, b) for a, b in choices if data[a:b] in chain]
    if not ranges:
        raise ValueError("verified chain not present in certificate set")
    if any(sid_range[0] < b and a < sid_range[1] for a, b in ranges):
        raise ValueError("overlapping verified regions")
    ranges.append(sid_range)
    return ranges


def _utf16_view(data: bytes, offset: int, decoded: str | None = None) -> tuple[str, array]:
    if len(data) > 0xffffffff:
        raise ValueError("PE too large for bounded offset map")
    spans = array("I")
    i = offset
    while i + 1 < len(data):
        unit = data[i] | data[i+1] << 8
        if 0xd800 <= unit <= 0xdbff and i + 3 < len(data):
            low = data[i+2] | data[i+3] << 8
            if 0xdc00 <= low <= 0xdfff:
                spans.append(i); i += 4; continue
        if not 0xd800 <= unit <= 0xdfff:
            spans.append(i)
        i += 2
    view = data[offset:].decode("utf-16-le", errors="ignore") if decoded is None else decoded
    if len(view) != len(spans):
        raise ValueError("UTF-16 offset mapping mismatch")
    return view, spans


def _lab_matches(data: bytes, ranges: list[tuple[int, int]], pattern: re.Pattern, views) -> bool:
    for view, spans in views:
        position = 0
        while match := pattern.search(view, position):
            start = match.start() if spans is None else spans[match.start()]
            last = match.end() - 1 if spans is None else spans[match.end()-1]
            end = last + (1 if spans is None else 4 if 0xd800 <= (data[last] | data[last+1] << 8) <= 0xdbff else 2)
            if not any(a <= start and end <= b for a, b in ranges):
                return True
            position = match.start() + 1
    return False


def inspect(root: Path, lab_verified_signatures: bool = False) -> dict:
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
        ranges = []
        if lab_verified_signatures and path.suffix.lower() in {".dll", ".exe"}:
            try:
                with _locked_windows_file(path) as locked:
                    data = locked.read()
                    initial_views = (data.decode("latin1"), data.decode("utf-16-le", errors="ignore"), data[1:].decode("utf-16-le", errors="ignore"))
                    if any(pattern.search(view) for pattern in REGEX.values() for view in initial_views):
                        ranges = _verified_certificate_ranges(path, data)
                        views = [(initial_views[0], None), _utf16_view(data, 0, initial_views[1]), _utf16_view(data, 1, initial_views[2])]
                        matched = {name for name, pattern in REGEX.items() if _lab_matches(data, ranges, pattern, views)}
                    else:
                        matched = set()
            except Exception:
                # Verification failure never grants an exception.
                ranges = []
                data = path.read_bytes()
                matched = {name for name, pattern in REGEX.items() if any(pattern.search(view) for view in (data.decode("latin1"), data.decode("utf-16-le", errors="ignore"), data[1:].decode("utf-16-le", errors="ignore")))}
                findings.append({"path": relative, "rule": "lab_signature_verification_unavailable"})
        else:
            data = path.read_bytes()
            matched = None
        file_record = {"path": relative, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        if lab_verified_signatures and ranges:
            file_record["labVerifiedCertificateDer"] = [{"offset": a, "length": b-a, "sha256": hashlib.sha256(data[a:b]).hexdigest()} for a, b in ranges[:-1]]
            a, b = ranges[-1]
            file_record["labVerifiedSignerIdentifier"] = {"offset": a, "length": b-a, "sha256": hashlib.sha256(data[a:b]).hexdigest()}
        files.append(file_record)
        # Separate byte alignments are needed: a PE user-string heap need not
        # start at an even absolute file offset. No secret match is printed.
        views = [data.decode("latin1"), data.decode("utf-16-le", errors="ignore"), data[1:].decode("utf-16-le", errors="ignore")]
        for name, pattern in REGEX.items():
            found = name in matched if matched is not None else any(pattern.search(view) for view in views)
            if found:
                findings.append({"path": relative, "rule": name})
        if path.suffix.lower() in TEXT:
            text = data.decode("utf-8-sig", errors="replace")
            if re.search(r"\b9443\b", text):
                findings.append({"path": relative, "rule": "qualification_port_in_payload_text"})
        if path.suffix.lower() in {".msi", ".zip", ".cab", ".pdb"}:
            findings.append({"path": relative, "rule": "opaque_or_debug_payload_requires_separate_inspection"})
    if not files:
        findings.append({"path": ".", "rule": "empty_payload_is_not_a_release"})
    result = {"schema": "kermaria-commercial-payload-audit-v1", "knownValueGate": "PASS" if not findings else "FAIL", "files": files, "findings": findings,
            "limitations": ["Known patterns only; source/dependency review required", "Unpacked payload only; MSI/CAB/ZIP and signatures require separate validation", "No native installation or VPN qualification"]}
    if lab_verified_signatures:
        result["auditMode"] = "LAB_ONLY_VERIFIED_CERTIFICATES"
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("payload", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--lab-verified-signatures", action="store_true", help="Internal LAB only: exempt verified chain DER and the exact authenticated signer identifier")
    options = parser.parse_args()
    result = inspect(options.payload, options.lab_verified_signatures)
    options.report.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    claim = "verified LAB exception only; no MSI or native claim" if options.lab_verified_signatures else "no native or signature claim"
    print(f"{result['knownValueGate']}: {len(result['files'])} files, {len(result['findings'])} findings; {claim}")
    raise SystemExit(0 if not result["findings"] else 1)
