"""Create one protected PKCS#12 for a LAB_ONLY client; stdout is captured by PowerShell."""
import os
import pathlib
import secrets
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12

RUN = "p10c2-20261104-1351"


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in ("A", "B"):
        raise SystemExit("Client role must be A or B")
    role = sys.argv[1]
    base = pathlib.Path(os.environ["LOCALAPPDATA"]) / "KermariaVPN" / "Phase10PolicySigning" / RUN
    if not base.is_dir() or base.is_symlink():
        raise SystemExit("Protected run directory absent")
    target = base / f"client{role}.pfx"
    key = serialization.load_der_private_key((base / f"client{role}.key.der").read_bytes(), password=None)
    cert = x509.load_der_x509_certificate((base / f"client{role}.der").read_bytes())
    ca = x509.load_der_x509_certificate((base / "ca.der").read_bytes())
    password = secrets.token_bytes(32).hex().encode("ascii")
    payload = pkcs12.serialize_key_and_certificates(
        f"KVP Phase 10 Client {role}".encode(), key, cert, [ca],
        serialization.BestAvailableEncryption(password),
    )
    with target.open("xb") as stream:
        stream.write(payload)
    loaded_key, loaded_cert, _ = pkcs12.load_key_and_certificates(payload, password)
    if loaded_key is None or loaded_cert is None or loaded_cert.fingerprint(hashes.SHA256()) != cert.fingerprint(hashes.SHA256()):
        raise SystemExit("PKCS#12 verification failed")
    sys.stdout.write(password.decode("ascii"))


if __name__ == "__main__":
    main()
