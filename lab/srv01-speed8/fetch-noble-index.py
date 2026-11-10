"""LAB_ONLY: mirror signed Noble indexes on the Windows workstation."""
import hashlib
import pathlib
import subprocess
import sys
import urllib.request

root = pathlib.Path(sys.argv[1]).resolve()
if not root.name.startswith("kvp-speed8-"):
    raise SystemExit("Nom de répertoire refusé")
for suite in ("noble", "noble-updates", "noble-security"):
    dest = root / "dists" / suite
    dest.mkdir(parents=True, exist_ok=True)
    base = f"https://archive.ubuntu.com/ubuntu/dists/{suite}/"
    release = dest / "InRelease"
    with urllib.request.urlopen(base + "InRelease", timeout=60) as r:
        release.write_bytes(r.read())
    wsl_path = subprocess.check_output(["wsl", "-d", "Ubuntu-26.04", "--exec", "wslpath", "-a", str(release)], text=True).strip()
    subprocess.run(["wsl", "-d", "Ubuntu-26.04", "--exec", "gpgv", "--keyring", "/usr/share/keyrings/ubuntu-archive-keyring.gpg", wsl_path], check=True)
    lines = release.read_text(encoding="utf-8").splitlines()
    start = lines.index("SHA256:") + 1
    hashes = {}
    for line in lines[start:]:
        if not line.startswith(" "):
            break
        digest, size, name = line.split()
        hashes[name] = (digest, int(size))
    for component in ("main", "universe"):
        name = f"{component}/binary-amd64/Packages.xz"
        expected, size = hashes[name]
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(base + name, timeout=120) as r:
            data = r.read()
        if len(data) != size or hashlib.sha256(data).hexdigest() != expected:
            raise SystemExit(f"Empreinte incorrecte : {suite}/{name}")
        target.write_bytes(data)
        print(f"Vérifié : {suite}/{name}, {size} octets", flush=True)
