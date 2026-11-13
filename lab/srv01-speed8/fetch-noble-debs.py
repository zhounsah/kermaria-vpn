"""LAB_ONLY : download APT-selected packages, verify signed-index SHA256."""
import concurrent.futures
import hashlib
import lzma
import pathlib
import re
import sys
import urllib.parse
import urllib.request

root = pathlib.Path(sys.argv[1]).resolve()
if not root.name.startswith("kvp-speed8-"):
    raise SystemExit("Nom de répertoire refusé")
text = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
paths = []
for line in text.splitlines():
    match = re.match(r"'file:.*?/(pool/[^']+)'", line)
    if match:
        paths.append(urllib.parse.unquote(match.group(1)))
expected = {}
for index in root.glob("dists/*/*/binary-amd64/Packages.xz"):
    with lzma.open(index, "rt", encoding="utf-8") as source:
        record = {}
        for line in source:
            if line == "\n":
                if record.get("Filename") in paths:
                    expected[record["Filename"]] = (record.get("SHA256"), int(record.get("Size", 0)))
                record = {}
            elif not line[0].isspace() and ": " in line:
                k, v = line.rstrip("\n").split(": ", 1)
                if k in ("Filename", "SHA256", "Size"):
                    record[k] = v
if not paths or any(p not in expected or not expected[p][0] for p in paths):
    raise SystemExit("Liste de paquets incomplète ou sans SHA256 signé")

def fetch(p):
    digest, size = expected[p]
    with urllib.request.urlopen("https://archive.ubuntu.com/ubuntu/" + urllib.parse.quote(p, safe="/"), timeout=120) as r:
        data = r.read()
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"Empreinte incorrecte : {p}")
    dest = root / pathlib.PurePosixPath(p)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return size

with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
    total = sum(pool.map(fetch, paths))
print(f"{len(paths)} paquets vérifiés, {total} octets")
