"""Download named Ubuntu lab packages with the digest in the local APT metadata.

Uses Windows HTTPS when WSL has no outbound route. Installs no host package/service.
"""
import concurrent.futures
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import urllib.request

if __name__ == "__main__":
    output = Path(sys.argv[1])
    names = sys.argv[2:]
    if not names or any(not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", name) for name in names):
        raise SystemExit("Explicit distribution package names required")
    query = subprocess.run(["wsl.exe", "-d", "Ubuntu-26.04", "--", "apt-get", "--print-uris", "download", *names], capture_output=True, text=True)
    items = re.findall(r"'([^']+)' (\S+) (\d+) SHA512:(\w+)", query.stdout)
    if query.returncode or len(items) != len(names):
        raise SystemExit(query.stderr or "Incomplete package metadata")
    output.mkdir(parents=True, exist_ok=True)

    def fetch(item):
        url, name, size, digest = item
        if not url.startswith(("http://archive.ubuntu.com/ubuntu/", "http://security.ubuntu.com/ubuntu/")):
            raise ValueError("Unexpected package origin")
        body = urllib.request.urlopen(url.replace("http:", "https:", 1), timeout=40).read()
        if len(body) != int(size) or hashlib.sha512(body).hexdigest() != digest:
            raise ValueError("Package integrity rejected")
        (output / name).write_bytes(body)
        return name

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for name in pool.map(fetch, items):
            print("VERIFIED", name)
