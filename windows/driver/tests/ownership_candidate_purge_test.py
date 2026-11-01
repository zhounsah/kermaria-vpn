"""Compile the unchanged miniport purge helper with user-mode doubles."""
from pathlib import Path
import hashlib
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
source_path = root / "ndis_skeleton.c"
source = source_path.read_text(encoding="utf-8")
matches = list(re.finditer(r"(?m)^NDIS_STATUS\s+KvpAdapterCandidatePurge\s*\(", source))
if len(matches) != 1:
    raise SystemExit(f"Expected exactly one purge definition, found {len(matches)}")
start = matches[0].start()
brace = source.index("{", matches[0].end())
depth = 0
for pos in range(brace, len(source)):
    depth += (source[pos] == "{") - (source[pos] == "}")
    if depth == 0:
        body = source[start:pos + 1]
        break
else:
    raise SystemExit("Unclosed purge function")
with tempfile.TemporaryDirectory(prefix="kvp-purge-") as temp:
    directory = Path(temp)
    (directory / "ownership_candidate_purge_extracted.inc").write_text(body, encoding="utf-8")
    binary = directory / "test"
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-multichar",
                    "-fsanitize=address,undefined", "-pthread", "-DKVP_STUB_RX", "-DKVP_STUB_QUEUE_HOOK",
                    "-DKVP_LAB_DATA_CANDIDATE=1", "-DKVP_LAB_CANDIDATE_ISOLATED=1", "-I", str(directory),
                    "-I", str(root / "tests" / "ownership_lease_stubs"), "-I", str(root),
                    str(root / "ndis_queue_lab.c"), str(root / "kvp_instance_registry_lab.c"),
                    str(root / "kvp_file_binding_lab.c"), str(root / "kvp_session_lease_lab.c"),
                    str(root / "kvp_session_state_lab.c"),
                    str(root / "tests" / "ownership_candidate_purge_test.c"), "-o", str(binary)], check=True, timeout=30)
    subprocess.run([str(binary)], check=True, timeout=10)
print("SHA-256 ndis_skeleton.c:", hashlib.sha256(source_path.read_bytes()).hexdigest())
