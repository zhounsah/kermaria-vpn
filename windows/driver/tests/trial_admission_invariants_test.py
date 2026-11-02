"""New LAB_ONLY invariants: actual C sources, synthetic NDIS and clock."""
from pathlib import Path
import hashlib
import re
import subprocess
import tempfile
import sys

root = Path(__file__).resolve().parent.parent
source_path = root / "ndis_skeleton.c"
source = source_path.read_text(encoding="utf-8")
match, = re.finditer(r"(?m)^VOID KvpSend\s*\(", source)
brace = source.index("{", match.end())
depth = 0
for pos in range(brace, len(source)):
    depth += (source[pos] == "{") - (source[pos] == "}")
    if depth == 0:
        body = source[match.start():pos + 1]
        break
else:
    raise RuntimeError("Unclosed KvpSend")

with tempfile.TemporaryDirectory(prefix="kvp-trial-admission-") as temp:
    folder = Path(temp)
    (folder / "trial_admission_send_extracted.inc").write_text(body, encoding="utf-8")
    exe = folder / "test"
    sources = ["ndis_data_candidate_lab.c", "ndis_link_owner_trial_lab.c",
               "kvp_session_state_lab.c", "kvp_session_lease_lab.c",
               "kvp_file_binding_lab.c", "kvp_instance_registry_lab.c",
               "ndis_queue_lab.c", "ndis_oid_lab.c", "ndis_send_lab.c",
               "tests/trial_admission_invariants_test.c"]
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-multichar",
                    "-pthread", "-fsanitize=address,undefined", "-DKVP_STUB_RX=1",
                    "-DKVP_LAB_DATA_CANDIDATE=1", "-DKVP_LAB_CANDIDATE_ISOLATED=1",
                    "-DKVP_LAB_REALDATA_TRIAL=1", "-I", str(root / "tests/trial_admission_stubs"),
                    "-I", str(root), "-I", str(folder),
                    *[str(root / name) for name in sources], "-o", str(exe)],
                   check=True, timeout=30)
    failed = []
    for scenario in sys.argv[1:] or ("tx", "rollback", "stop", "match-stop", "rollback-drain",
                                   "expiry-match", "query-renew", "cleanup-before-wait"):
        result = subprocess.run([str(exe), scenario], timeout=10)
        print(f"scenario={scenario} exit={result.returncode}", flush=True)
        if result.returncode:
            failed.append(scenario)
    print("SHA-256 ndis_skeleton.c:", hashlib.sha256(source_path.read_bytes()).hexdigest())
    if failed:
        raise SystemExit("Failed invariants: " + ", ".join(failed))
