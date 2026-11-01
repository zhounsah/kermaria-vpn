"""Compile unchanged extracted miniport functions with and without candidate flag."""
from pathlib import Path
import hashlib
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
source_path = root / "ndis_skeleton.c"
source = source_path.read_text(encoding="utf-8")
chunks = []
for name in ("KvpDrainSends", "KvpPause", "KvpSend"):
    matches = list(re.finditer(r"(?m)^(?:static\s+)?(?:VOID|NDIS_STATUS)\s+" + name + r"\s*\(", source))
    if len(matches) != 1: raise SystemExit(f"Expected one definition: {name}")
    start = matches[0].start(); brace = source.index("{", matches[0].end()); depth = 0
    for pos in range(brace, len(source)):
        depth += (source[pos] == "{") - (source[pos] == "}")
        if not depth: chunks.append(source[start:pos+1]); break
    else: raise SystemExit(f"Unclosed body: {name}")
with tempfile.TemporaryDirectory(prefix="kvp-candidate-tx-") as temporary:
    folder = Path(temporary)
    (folder / "adversarial_candidate_tx_extracted.inc").write_text("\n\n".join(chunks), encoding="utf-8")
    for variant in ("undefined", "zero", "on"):
        exe = folder / variant
        flags = ([] if variant == "undefined" else ["-DKVP_LAB_DATA_CANDIDATE=0"] if variant == "zero"
                 else ["-DKVP_LAB_DATA_CANDIDATE=1", "-DKVP_LAB_CANDIDATE_ISOLATED=1"])
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                        "-pthread", "-fsanitize=address,undefined", "-I", str(folder), *flags,
                        str(root / "tests" / "adversarial_candidate_tx_test.c"), "-o", str(exe)], check=True, timeout=20)
        subprocess.run([str(exe)], check=True, timeout=10)
print("SHA-256 ndis_skeleton.c:", hashlib.sha256(source_path.read_bytes()).hexdigest(), flush=True)
