"""Exercise exact extracted miniport RX/Pause functions with the RX helper."""
from pathlib import Path
import hashlib
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
path = root / "ndis_skeleton.c"
source = path.read_text(encoding="utf-8")
chunks = []
for name in ("KvpAdapterCandidateRxAcquire", "KvpAdapterCandidateRxFinish", "KvpAdapterCandidatePauseComplete", "KvpPause"):
    matches = list(re.finditer(r"(?m)^(?:BOOLEAN|VOID|NDIS_STATUS)\s+" + name + r"\s*\(", source))
    if len(matches) != 1:
        raise SystemExit(f"Expected one definition: {name}")
    start = matches[0].start()
    brace = source.index("{", matches[0].end())
    depth = 0
    for pos in range(brace, len(source)):
        depth += (source[pos] == "{") - (source[pos] == "}")
        if not depth:
            chunks.append(source[start:pos + 1])
            break
    else:
        raise SystemExit(f"Unclosed body: {name}")
with tempfile.TemporaryDirectory(prefix="kvp-rx-pipeline-") as temp:
    directory = Path(temp)
    (directory / "ownership_rx_pipeline_extracted.inc").write_text("\n\n".join(chunks), encoding="utf-8")
    binary = directory / "test"
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-multichar", "-pthread",
                    "-fsanitize=address,undefined", "-DKVP_STUB_RX", "-DKVP_LAB_DATA_CANDIDATE=1",
                    "-DKVP_LAB_CANDIDATE_ISOLATED=1", "-I", str(directory),
                    "-I", str(root / "tests" / "ownership_rx_pipeline_stubs"), "-I", str(root),
                    str(root / "ndis_receive_lab.c"), str(root / "ndis_queue_lab.c"),
                    str(root / "kvp_instance_registry_lab.c"), str(root / "kvp_file_binding_lab.c"),
                    str(root / "kvp_session_lease_lab.c"), str(root / "kvp_session_state_lab.c"),
                    str(root / "tests" / "ownership_rx_pipeline_test.c"), "-o", str(binary)], check=True, timeout=30)
    subprocess.run([str(binary)], check=True, timeout=10)
print("SHA-256 ndis_skeleton.c:", hashlib.sha256(path.read_bytes()).hexdigest())
