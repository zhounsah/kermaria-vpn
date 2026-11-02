"""LAB_ONLY diagnostic: late rejected TX versus the last trial link reference.

This test records an ordering in extracted C, not a Windows/NDIS finding.
No existing campaign or driver build is run.
"""
from pathlib import Path
import hashlib
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
source_path = root / "ndis_skeleton.c"
source = source_path.read_text(encoding="utf-8")
chunks = []
for name in ("KvpAdapterCandidateWorkFinish", "KvpTrialLinkPauseWorker",
             "KvpTrialLinkPauseDrained", "KvpPause", "KvpSend"):
    matches = list(re.finditer(
        r"(?m)^(?:static\s+)?(?:VOID|NDIS_STATUS)\s+" + name + r"\s*\(", source))
    if len(matches) != 1:
        raise RuntimeError(f"Expected one definition: {name}")
    start = matches[0].start()
    brace = source.index("{", matches[0].end())
    depth = 0
    for pos in range(brace, len(source)):
        depth += (source[pos] == "{") - (source[pos] == "}")
        if depth == 0:
            chunks.append(source[start:pos + 1])
            break
    else:
        raise RuntimeError(f"Unclosed function: {name}")

with tempfile.TemporaryDirectory(prefix="kvp-late-send-review-") as temp:
    path = Path(temp)
    (path / "trial_pause_late_send_extracted.inc").write_text(
        "\n\n".join(chunks), encoding="utf-8")
    exe = path / "test"
    subprocess.run([
        "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread",
        "-fsanitize=address,undefined", "-DKVP_LAB_DATA_CANDIDATE=1",
        "-DKVP_LAB_CANDIDATE_ISOLATED=1", "-DKVP_LAB_REALDATA_TRIAL=1",
        "-I", str(path), str(root / "tests" / "trial_pause_late_send_review.c"),
        "-o", str(exe)], check=True, timeout=30)
    subprocess.run([str(exe)], check=True, timeout=10)
print("SHA-256 ndis_skeleton.c:", hashlib.sha256(source_path.read_bytes()).hexdigest())
