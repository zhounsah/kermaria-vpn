"""Extract current miniport functions unchanged, compile, and run under a deadline."""
from pathlib import Path
import hashlib
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
source_path = root / "ndis_skeleton.c"
source = source_path.read_text(encoding="utf-8")
names = ("KvpDrainSends", "KvpPause", "KvpSend")
chunks = []
for name in names:
    matches = list(re.finditer(r"(?m)^(?:static\s+)?(?:VOID|NDIS_STATUS)\s+" + name + r"\s*\(", source))
    if len(matches) != 1:
        raise SystemExit(f"Expected exactly one definition of {name}, found {len(matches)}")
    start = matches[0].start()
    brace = source.index("{", matches[0].end())
    depth = 0
    for pos in range(brace, len(source)):
        depth += (source[pos] == "{") - (source[pos] == "}")
        if depth == 0:
            chunks.append(source[start : pos + 1])
            break
    else:
        raise SystemExit(f"Unclosed body: {name}")
with tempfile.TemporaryDirectory(prefix="kvp-pause-send-") as temporary:
    folder = Path(temporary)
    (folder / "adversarial_pause_send_extracted.inc").write_text("\n\n".join(chunks), encoding="utf-8")
    exe = folder / "test"
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread",
                    "-fsanitize=address,undefined", "-I", str(folder),
                    str(root / "tests" / "adversarial_pause_send_test.c"), "-o", str(exe)], check=True, timeout=20)
    print("SHA-256 ndis_skeleton.c:", hashlib.sha256(source_path.read_bytes()).hexdigest(), flush=True)
    subprocess.run([str(exe)], check=True, timeout=10)
