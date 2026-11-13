from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
source = (root / "ndis_skeleton.c").read_text(encoding="utf-8")
chunks = []
for name in ("KvpAdapterCandidateWorkFinish", "KvpTrialLinkPauseWorker", "KvpTrialLinkPauseDrained", "KvpPause"):
    matches = list(re.finditer(r"(?m)^(?:static\s+)?(?:VOID|NDIS_STATUS)\s+" + name + r"\s*\(", source))
    assert len(matches) == 1, name
    start = matches[0].start(); brace = source.index("{", matches[0].end()); depth = 0
    for pos in range(brace, len(source)):
        depth += (source[pos] == "{") - (source[pos] == "}")
        if not depth:
            chunks.append(source[start:pos+1]); break
    else:
        raise RuntimeError(name)
with tempfile.TemporaryDirectory(prefix="kvp-pause-link-") as temp:
    path = Path(temp)
    (path / "trial_pause_link_extracted.inc").write_text("\n".join(chunks), encoding="utf-8")
    exe = path / "test"
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                    "-DKVP_LAB_DATA_CANDIDATE=1", "-DKVP_LAB_REALDATA_TRIAL=1", "-I", str(path),
                    str(root / "tests" / "trial_pause_link_test.c"), "-o", str(exe)], check=True, timeout=20)
    subprocess.run([str(exe)], check=True, timeout=10)
