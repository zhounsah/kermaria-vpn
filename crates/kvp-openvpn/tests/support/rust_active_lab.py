"""Préparation/assertions du banc historique ; aucun accès management ici.

L'adaptateur remplace seulement le contrôleur de processus du banc partagé.
OpenVPN est lancé, libéré, interrogé et récolté par le binaire Rust.
"""
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import ssl
import subprocess
import sys
import time

import native_tun_lab as lab

FAULT = "none"
PROBE = ""
ORIGINAL_CONFIGURATION = lab.configuration
ORIGINAL_MATERIAL = lab.create_material
ORIGINAL_COUNTERS = lab.tun_counters
BACKENDS = []
COUNTER_READS = 0


def material(ns, directory):
    pins = ORIGINAL_MATERIAL(ns, directory)
    lab.bounded(["/usr/bin/openssl", "genpkey", "-algorithm", "ED25519",
                 "-out", str(directory / "issuer.key")])
    public = lab.bounded(["/usr/bin/openssl", "pkey", "-in", str(directory / "issuer.key"),
                          "-pubout", "-outform", "DER"])
    lab.require(len(public) == 44 and public[:12] == bytes.fromhex("302a300506032b6570032100"),
                "issuer-invalid")
    (directory / "anchor.raw").write_bytes(public[12:])
    return pins


def configuration(directory, side, pins):
    text = ORIGINAL_CONFIGURATION(directory, side, [pin.lower() for pin in pins])
    cert = (directory / (side + ".crt")).read_text()
    key = (directory / (side + ".key")).read_text()
    text = text.replace(f"cert {directory}/{side}.crt\nkey {directory}/{side}.key\n",
                        f"<cert>\n{cert}</cert>\n<key>\n{key}</key>\n")
    if FAULT == "config-injection":
        text += "script-security 2\nup /bin/false\n"
    return text


class DirectBackend:
    """Handle du PID communiqué par Rust, qui en reste le parent/récolteur."""
    def __init__(self, pid):
        self.pid = pid

    def poll(self):
        return None if Path(f"/proc/{self.pid}").exists() else 1

    def kill(self):
        os.kill(self.pid, signal.SIGKILL)

    def wait(self, timeout):
        end = time.monotonic() + timeout
        while self.poll() is None:
            lab.require(time.monotonic() < end, "backend-not-reaped")
            time.sleep(0.02)


class RustBackend:
    owns_tun = lab.Backend.owns_tun
    owns_private_udp = lab.Backend.owns_private_udp

    def __init__(self, ns, _binary_fd, config, directory, tag):
        self.ns = ns
        self.directory = directory
        self.child = None
        self.controller = None
        self.ready = False
        self.failed = False
        self.diagnostics = set()
        own = 1 if tag == "server" else 2
        cert = ssl.PEM_cert_to_DER_cert((directory / (tag + ".crt")).read_text())
        other = "client" if own == 1 else "server"
        peer = ssl.PEM_cert_to_DER_cert((directory / (other + ".crt")).read_text())
        time_now = int(time.time())
        grant = dict(scope="KVP_OPENVPN_ACTIVE_LAB_V1", organization="LAB_ONLY",
                     principal=f"LAB_ONLY-peer-{own}", permission="isolated-p2p-only", role=own,
                     netns_device=os.fstat(ns.fd).st_dev, netns_inode=ns.inode,
                     issued=time_now, expires=time_now + (4 if FAULT == "expiry" else
                                                          8 if FAULT == "active-expiry" else 55),
                     nonce=os.urandom(32).hex(), config_sha256=hashlib.sha256(config.read_bytes()).hexdigest(),
                     own_cert_sha256=hashlib.sha256(cert).hexdigest(),
                     peer_cert_sha256=hashlib.sha256(peer).hexdigest(), route=f"10.254.0.{3-own}/32", dns=[])
        # Le test wrong-peer signe effectivement le pin incorrect configuré,
        # afin d'atteindre et d'observer le vrai refus TLS d'OpenVPN.
        if FAULT == "wrong-peer" and tag == "client":
            grant["peer_cert_sha256"] = grant["own_cert_sha256"]
            # Un troisième certificat autorisé mais absent du pair évite le
            # refus préalable d'une association à soi-même.
            original_peer_pin = grant["peer_cert_sha256"]
            grant["peer_cert_sha256"] = "ab" * 32
            pin = ":".join(original_peer_pin[i:i+2] for i in range(0, 64, 2))
            config.write_text(config.read_text().replace(pin, ":".join(["ab"] * 32)))
            grant["config_sha256"] = hashlib.sha256(config.read_bytes()).hexdigest()
        if FAULT == "expired":
            grant.update(issued=time_now - 20, expires=time_now - 1)
        elif FAULT == "route-grant":
            grant["route"] = "0.0.0.0/0"
        elif FAULT == "dns-grant":
            grant["dns"] = ["192.0.2.1"]
        elif FAULT == "namespace-grant":
            grant["netns_inode"] += 1
        elif FAULT == "cert-grant":
            grant["own_cert_sha256"] = "cd" * 32
        elif FAULT == "expiry":
            # Identique au cas no-client, mais expiration signée avant le
            # délai handshake ; le contrôleur doit s'arrêter de lui-même.
            pass
        document, signature = directory / (tag + ".grant"), directory / (tag + ".sig")
        document.write_text(json.dumps(grant, separators=(",", ":")))
        lab.bounded(["/usr/bin/openssl", "pkeyutl", "-sign", "-rawin",
                     "-inkey", str(directory / "issuer.key"), "-in", str(document),
                     "-out", str(signature)])
        if FAULT == "tampered-signature":
            sig = bytearray(signature.read_bytes())
            sig[0] ^= 1
            signature.write_bytes(sig)
        if FAULT == "wrong-signer":
            (directory / "anchor.raw").write_bytes(os.urandom(32))
        if FAULT == "tampered-config":
            config.write_text(config.read_text() + "verb 4\n")
        if FAULT == "key-mismatch":
            text = config.read_text()
            own_key = (directory / (tag + ".key")).read_text()
            other_key = (directory / (other + ".key")).read_text()
            config.write_text(text.replace(own_key, other_key))
            grant["config_sha256"] = hashlib.sha256(config.read_bytes()).hexdigest()
            document.write_text(json.dumps(grant, separators=(",", ":")))
            lab.bounded(["/usr/bin/openssl", "pkeyutl", "-sign", "-rawin",
                         "-inkey", str(directory / "issuer.key"), "-in", str(document),
                         "-out", str(signature)])
        try:
            for attempt in range(2 if FAULT == "replay" else 1):
                self.controller = subprocess.Popen(ns.prefix() + [PROBE,
                    "/usr/bin/false" if FAULT == "unqualified-binary" else os.environ["KVP_OPENVPN_BINARY"],
                    str(config), str(directory),
                    str(document), str(signature), str(directory / "anchor.raw")],
                    pass_fds=(ns.fd,), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, bufsize=0,
                    preexec_fn=lambda parent=os.getpid(): lab.backend_parent_death(parent),
                    env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C", "KVP_OPENVPN_RUST_ACTIVE": "LAB_ONLY"})
                lab.require(select.select([self.controller.stdout], [], [], 8)[0], "rust-startup-timeout")
                line = self.controller.stdout.readline(256)
                if not line.startswith(b"LAB_ONLY held_released_by_rust=true pid="):
                    self.controller.wait(timeout=4)
                    if FAULT == "replay":
                        lab.require(attempt == 1, "replay-first-launch-failed")
                    raise lab.Refused("authority-refused")
                lab.require(attempt == 0, "replay-released-twice")
                pid = int(line.strip().split(b"=")[-1])
                lab.require(pid > 1, "invalid-backend-pid")
                self.child = DirectBackend(pid)
                lab.require(os.stat(f"/proc/{pid}/ns/net").st_ino == ns.inode, "rust-backend-netns")
                if FAULT == "replay":
                    self.close()
                    print("LAB_ONLY replay_first_release_stopped=true", flush=True)
            if FAULT == "controller-eof" and tag == "server":
                self.controller.stdin.close()
            BACKENDS.append(self)
        except BaseException:
            self.close()
            raise

    def connected(self):
        if self.failed:
            return False
        lab.require(self.controller is not None, "backend-exited")
        if select.select([self.controller.stdout], [], [], 0.05)[0]:
            line = self.controller.stdout.readline(256)
            if line == b"LAB_ONLY tls13=true backend_connected=true product_admission=false\n":
                self.ready = True
            elif line == b"":
                self.controller.wait(timeout=4)
                error = self.controller.stderr.read(4096)
                if b"LAB_ONLY peer_pin_rejected=true\n" in error:
                    self.diagnostics.add("peer-pin-rejected")
                    raise lab.Refused("wrong-peer-rejected")
                if b"LAB_ONLY signed_lease_expired=true\n" in error:
                    raise lab.Refused("signed-lease-expired")
                if b"LAB_ONLY handshake_deadline=true\n" in error:
                    raise lab.Refused("rust-handshake-deadline")
                if FAULT == "wrong-peer" and self.ns is not None:
                    # L'autre pair peut s'arrêter avant le pair qui détient
                    # le diagnostic local précis ; on exige ce dernier.
                    self.failed = True
                    return False
                raise lab.Refused("backend-exited")
            elif line == b"LAB_ONLY stopped=true reaped=true\n" and FAULT == "controller-eof":
                raise lab.Refused("controller-eof-stopped")
            else:
                raise lab.Refused("rust-invalid-proof")
        return self.ready

    def tls13(self):
        return self.ready

    def close(self):
        if self.controller is not None:
            requested = False
            if self.controller.poll() is None:
                try:
                    self.controller.stdin.write(b"stop\n")
                    self.controller.stdin.flush()
                    requested = True
                except (BrokenPipeError, ValueError):
                    pass
                try:
                    self.controller.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.controller.kill()
                    self.controller.wait(timeout=3)
                    raise lab.Refused("rust-controller-stop-timeout")
            remaining = self.controller.stdout.read(4096)
            if FAULT == "none" and requested:
                lab.require(self.controller.returncode == 0 and
                            b"LAB_ONLY stopped=true reaped=true\n" in remaining,
                            "rust-stop-proof-missing")
            if self.child is not None:
                lab.require(self.child.poll() is not None, "backend-not-reaped")
            lab.require(not list(self.directory.glob(f"kvp-openvpn-{self.controller.pid}-*")),
                        "rust-socket-residue")
            for pipe in (self.controller.stdin, self.controller.stdout, self.controller.stderr):
                pipe.close()
            self.controller = None


def counters(ns):
    global COUNTER_READS
    result = ORIGINAL_COUNTERS(ns)
    COUNTER_READS += 1
    if FAULT == "active-expiry" and COUNTER_READS == 4:
        # Appelé après les deux handshakes et ICMP bidirectionnel du banc.
        lab.require(len(BACKENDS) == 2 and all(b.ready for b in BACKENDS), "active-expiry-not-ready")
        for backend in BACKENDS:
            backend.controller.wait(timeout=10)
            lab.require(b"LAB_ONLY signed_lease_expired=true\n" in backend.controller.stderr.read(4096),
                        "active-expiry-not-observed")
            lab.require(backend.child.poll() is not None, "active-expiry-not-reaped")
        print("LAB_ONLY active_traffic_before_expiry=true tls13=true icmp_each_direction=2/2", flush=True)
        raise lab.Refused("active-signed-lease-expired")
    return result


if __name__ == "__main__":
    try:
        lab.require(os.environ.get("KVP_OPENVPN_RUST_ACTIVE") == "LAB_ONLY", "opt-in-required")
        lab.require(len(sys.argv) == 3, "arguments-required")
        PROBE, FAULT = sys.argv[1:]
        lab.require(Path(PROBE).is_absolute(), "absolute-probe-required")
        lab.require(FAULT in ("none", "after-server", "after-routes", "wrong-peer", "backend-exit",
                              "no-client", "expired", "expiry", "route-grant", "dns-grant",
                              "namespace-grant", "cert-grant", "tampered-signature", "wrong-signer",
                              "config-injection", "replay", "key-mismatch", "tampered-config",
                              "controller-eof", "active-expiry", "unqualified-binary"), "invalid-fault")
        def interrupted(_signum, _frame):
            raise lab.Refused("interrupted")
        signal.signal(signal.SIGTERM, interrupted)
        signal.signal(signal.SIGINT, interrupted)
        lab.Backend = RustBackend
        lab.configuration = configuration
        lab.create_material = material
        lab.tun_counters = counters
        os.environ["KVP_OPENVPN_NATIVE_TUN"] = "LAB_ONLY"
        lab.run_lab("no-client" if FAULT == "expiry" else FAULT)
        print("LAB_ONLY rust_active=true management_python=false", flush=True)
    except BaseException as error:
        print("LAB_ONLY refused=" + (str(error) if isinstance(error, lab.Refused) else type(error).__name__),
              file=sys.stderr)
        sys.exit(1)
