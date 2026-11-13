"""LAB_ONLY : reconstruire le matériel officiel local sans installer de paquet.

Les écritures restent sous target/provider-openvpn. La compilation s'exécute
dans bubblewrap sans réseau, racine en lecture seule et /tmp privé. Cette
reconstruction ne qualifie ni un provider ni l'identité Kermaria.
"""
import hashlib
import os
from pathlib import Path
import subprocess
import sys


def main():
    if os.environ.get("KVPN_PROVIDER_BUILD_LAB") != "LAB_ONLY" or len(sys.argv) != 2:
        raise RuntimeError("opt-in LAB_ONLY et répertoire du matériel requis")
    artifacts = Path(sys.argv[1]).resolve(strict=True)
    root = Path(__file__).resolve().parents[1]
    target = root / "target/provider-openvpn"
    target.mkdir(parents=True, exist_ok=True)
    source = artifacts / "openvpn-2.7.8.tar.gz"
    if hashlib.sha256(source.read_bytes()).hexdigest() != "c070d1d2440b5a6fca6c2c68645c98cd492116ac36ef4f0946177115532c8e36":
        raise RuntimeError("empreinte archive différente du matériel qualifié")
    # Compare each .deb against an index whose complete uncompressed contents
    # are covered by a locally verified Ubuntu InRelease signature.
    trusted = {}
    lists = Path("/var/lib/apt/lists")
    for index in lists.glob("*_binary-amd64_Packages"):
        release = lists / (index.name.rsplit("_", 3)[0] + "_InRelease")
        if not release.exists():
            continue
        verify = subprocess.run(["/usr/bin/gpgv", "--keyring", "/usr/share/keyrings/ubuntu-archive-keyring.gpg", str(release)], capture_output=True)
        if verify.returncode:
            continue
        data = index.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if not any(line.split()[:2] == [digest, str(len(data))] for line in release.read_text().splitlines()):
            continue
        for block in data.decode().split("\n\n"):
            fields = dict(line.split(": ", 1) for line in block.splitlines() if ": " in line and not line.startswith(" "))
            if "Filename" in fields and "SHA256" in fields:
                trusted[Path(fields["Filename"]).name] = fields["SHA256"]
    packages = sorted(artifacts.glob("*.deb"))
    if not packages or any(trusted.get(p.name) != hashlib.sha256(p.read_bytes()).hexdigest() for p in packages):
        raise RuntimeError("paquets absents ou non couverts par les index Ubuntu locaux signés")
    build = """set -eu
mkdir -p /lab/deps /lab/source
for package in /material/*.deb; do /usr/bin/dpkg-deb -x "$package" /lab/deps; done
/usr/bin/tar --no-same-owner -xzf /material/openvpn-2.7.8.tar.gz -C /lab/source
export PATH=/lab/deps/usr/bin:/usr/bin:/bin
export LD_LIBRARY_PATH=/lab/deps/usr/lib/x86_64-linux-gnu
export PKG_CONFIG=/lab/deps/usr/bin/pkgconf
export PKG_CONFIG_SYSROOT_DIR=/lab/deps
export PKG_CONFIG_LIBDIR=/lab/deps/usr/lib/x86_64-linux-gnu/pkgconfig:/lab/deps/usr/share/pkgconfig
export CPPFLAGS="-I/lab/deps/usr/include -I/lab/deps/usr/include/x86_64-linux-gnu"
export LDFLAGS=-L/lab/deps/usr/lib/x86_64-linux-gnu
cd /lab/source/openvpn-2.7.8
./configure --disable-lzo --disable-lz4 --disable-dco --disable-plugins --disable-unit-tests
/lab/deps/usr/bin/make -j2
src/openvpn/openvpn --version
"""
    build = build.replace("/lab", "/tmp/lab").replace("/material", "/tmp/material")
    with (target / "build.log").open("wb") as log:
        result = subprocess.run(["/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--ro-bind", "/", "/",
            "--tmpfs", "/tmp", "--dir", "/tmp/lab", "--dir", "/tmp/material",
            "--bind", str(target), "/tmp/lab", "--ro-bind", str(artifacts), "/tmp/material", "--proc", "/proc", "--dev", "/dev",
            "/bin/sh", "-c", build], stdout=log, stderr=subprocess.STDOUT)
    if result.returncode:
        raise RuntimeError("compilation isolée échouée : consulter target/provider-openvpn/build.log")
    binary = target / "source/openvpn-2.7.8/src/openvpn/openvpn"
    print("LAB_ONLY OpenVPN reconstruit ; SHA-256=" + hashlib.sha256(binary.read_bytes()).hexdigest())
    print(str(binary))


if __name__ == "__main__":
    main()
