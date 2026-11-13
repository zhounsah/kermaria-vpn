"""LAB_ONLY diagnostic: late rejected TX versus the last trial link reference.

Records late rejection and a counted sender's direct completion before the
physical PENDING return, with original gates. These are extracted C orderings,
not Windows/NDIS findings. No synthetic Halt is injected during Pausing.
No existing campaign or driver build is run.
The terminal-poison case checks both extracted DATA_TRIAL tails without adapter
storage. --selftest-terminal-guard verifies detection of a temporary bad access.
"""
from pathlib import Path
import hashlib
import re
import subprocess
import tempfile
import sys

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
    subprocess.run([str(exe), "tracked-before-return"], check=True, timeout=10)
    subprocess.run([str(exe), "tracked-terminal-poison"], check=True, timeout=10)
    if "--selftest-terminal-guard" in sys.argv:
        # Mutate only the temporary extracted source: prove the new oracle
        # rejects an adapter access after publishing the PENDING decision.
        extracted = "\n\n".join(chunks)
        needle = "if (pending) return NDIS_STATUS_PENDING;"
        if extracted.count(needle) != 1:
            raise RuntimeError("Pending tail changed: review mutation anchor")
        extracted = extracted.replace(needle,
            "if (pending) { volatile BOOLEAN forbidden = adapter->stopping; "
            "(void)forbidden; return NDIS_STATUS_PENDING; }")
        (path / "trial_pause_late_send_extracted.inc").write_text(extracted, encoding="utf-8")
        subprocess.run([
            "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread",
            "-fsanitize=address,undefined", "-DKVP_LAB_DATA_CANDIDATE=1",
            "-DKVP_LAB_CANDIDATE_ISOLATED=1", "-DKVP_LAB_REALDATA_TRIAL=1",
            "-I", str(path), str(root / "tests" / "trial_pause_late_send_review.c"),
            "-o", str(exe)], check=True, timeout=30)
        negative = subprocess.run([str(exe), "tracked-terminal-poison"],
            capture_output=True, text=True, timeout=10)
        if negative.returncode == 0 or "use-after-poison" not in negative.stderr:
            raise RuntimeError("Terminal oracle did not catch the injected access: " + negative.stderr)
        print("PASS LAB_ONLY: negative mutation rejected by ASan use-after-poison")
print("SHA-256 ndis_skeleton.c:", hashlib.sha256(source_path.read_bytes()).hexdigest())
